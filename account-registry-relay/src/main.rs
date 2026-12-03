//! `account-relay`: the account relay as a service. See the crate docs. The payer's key comes
//! from `ACCOUNT_REGISTRY_PAYER`.

use std::{path::PathBuf, process::ExitCode, sync::Arc, sync::mpsc, thread};

use account_registry_client::{
    AccountId, PublicAccountSecret, Registry, Zone, relay::service_data, signer_id,
};
use account_registry_relay::{
    auth::{Auth, Open, Scheme, SharedToken},
    discovery,
    ledger::Ledger,
    metrics::{self, Metrics},
    p2p::{self, Discovery, P2p},
    relay::{Policy, QUEUE, Relay},
    transport::Transport,
};
use clap::{Parser, ValueEnum};

/// The payer `./run-local-sequencer` funds at genesis. Never use it on a real network.
const LOCAL_PAYER_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Parser)]
#[command(name = "account-relay", version, about)]
struct Args {
    /// The sequencer's JSON-RPC URL.
    #[arg(long, env = "SEQUENCER_URL", default_value = "http://localhost:3040")]
    sequencer: String,

    /// The registry's program account, base58.
    #[arg(long, env = "ACCOUNT_REGISTRY_PROGRAM")]
    program: AccountId,

    /// The zone the sequencer must be on, 64 hex characters, as its `getZoneId` answers. The
    /// relay signs for no other. Unset, the sequencer's zone is trusted.
    #[arg(long, env = "ZONE_ID")]
    zone: Option<Zone>,

    /// Take submissions over libp2p on this address, as Logos Core's libp2p_module sends them.
    /// The relay's peer id is printed on start.
    #[arg(
        long,
        env = "ACCOUNT_RELAY_P2P",
        default_value = "/ip4/0.0.0.0/tcp/9010"
    )]
    p2p: libp2p::Multiaddr,

    /// Advertise the relay on libp2p service discovery, so clients find it by its registry:
    /// peers of the DHT to advertise on, each a multiaddr ending in /p2p/<peer id>, separated
    /// by commas. Unset, the relay is not advertised.
    #[arg(long, env = "ACCOUNT_RELAY_BOOTSTRAP", value_delimiter = ',')]
    bootstrap: Vec<libp2p::Multiaddr>,

    /// The addresses clients reach the relay on, as advertised, separated by commas. Unset,
    /// the public addresses the relay listens on.
    #[arg(long, env = "ACCOUNT_RELAY_ADVERTISE_ADDRS", value_delimiter = ',')]
    advertise_addr: Vec<libp2p::Multiaddr>,

    /// Serve Prometheus metrics on this address, at /metrics, e.g. 0.0.0.0:9464.
    #[arg(long, env = "ACCOUNT_RELAY_METRICS")]
    metrics: Option<String>,

    /// Where the relay keeps its record of what it sponsored, and its libp2p key.
    #[arg(long, env = "ACCOUNT_RELAY_STATE", default_value = "relay-state")]
    state: PathBuf,

    /// Who may be sponsored. `token` reads the shared token from ACCOUNT_RELAY_TOKEN.
    #[arg(long, env = "ACCOUNT_RELAY_AUTH", value_enum, default_value_t = AuthKind::Open)]
    auth: AuthKind,

    /// Sponsored updates per existing account in any 24 hours. A new account's first log is
    /// always sponsored; 0 sponsors new accounts only.
    #[arg(long, env = "ACCOUNT_RELAY_MAX_APPENDS_PER_DAY", default_value_t = 2)]
    max_appends_per_day: usize,

    /// The largest log payload sponsored, in bytes.
    #[arg(long, env = "ACCOUNT_RELAY_MAX_LOG_BYTES", default_value_t = 4096)]
    max_log_bytes: usize,

    /// Sponsored writes in any hour, across all accounts.
    #[arg(long, env = "ACCOUNT_RELAY_MAX_PER_HOUR", default_value_t = 30)]
    max_per_hour: usize,

    /// Sponsored writes in any 24 hours, across all accounts.
    #[arg(long, env = "ACCOUNT_RELAY_MAX_PER_DAY", default_value_t = 200)]
    max_per_day: usize,

    /// Refuse everything below this payer balance, in units.
    #[arg(long, env = "ACCOUNT_RELAY_MIN_BALANCE", default_value_t = 70_000_000)]
    min_balance: u128,
}

#[derive(Clone, Copy, ValueEnum)]
enum AuthKind {
    Open,
    Token,
}

impl AuthKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Token => "token",
        }
    }
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let payer = payer_key(&args.sequencer)?;
    let payer_id = signer_id(&payer);
    let registry = Registry::connect(&args.sequencer, args.program)
        .map_err(|error| error.to_string())?
        .with_payer(payer);
    let registry = match args.zone {
        Some(zone) => registry.with_zone(zone),
        None => registry,
    };
    let auth = Auth::new(vec![scheme(args.auth)?]);
    let ledger = Ledger::open(&args.state).map_err(|error| error.to_string())?;
    let policy = Policy {
        max_appends_per_day: args.max_appends_per_day,
        max_log_bytes: args.max_log_bytes,
        max_per_hour: args.max_per_hour,
        max_per_day: args.max_per_day,
        min_balance: args.min_balance,
    };
    let metrics = Arc::new(Metrics::new(vec![
        ("version".into(), env!("CARGO_PKG_VERSION").into()),
        ("program".into(), args.program.to_string()),
        ("payer".into(), payer_id.to_string()),
        ("auth".into(), args.auth.as_str().into()),
    ]));
    eprintln!(
        "account-relay: registry {} on {}, payer {payer_id}",
        args.program, args.sequencer
    );

    if let Some(address) = &args.metrics {
        let server = tiny_http::Server::http(address).map_err(|error| error.to_string())?;
        eprintln!("metrics: serving on http://{address}/metrics");
        let metrics = metrics.clone();
        thread::spawn(move || metrics::serve(&server, &metrics));
    }

    let key = p2p::identity(&args.state).map_err(|error| error.to_string())?;
    let mut p2p = P2p::new(key, args.p2p, metrics.clone());
    let bootstrap = bootstrap_peers(&args.bootstrap)?;
    let advertised = advertised_addrs(args.advertise_addr)?;
    if !bootstrap.is_empty() {
        p2p = p2p.with_discovery(Discovery {
            bootstrap,
            addrs: advertised,
            data: service_data(&args.program, &auth.kinds()).map_err(|error| error.to_string())?,
        });
    }
    let transports: Vec<Box<dyn Transport>> = vec![Box::new(p2p)];

    let (jobs, queue) = mpsc::sync_channel(QUEUE);
    for transport in transports {
        let jobs = jobs.clone();
        thread::spawn(move || {
            let name = transport.name();
            if let Err(error) = transport.serve(jobs) {
                eprintln!("error: {name}: {error}");
                std::process::exit(1);
            }
        });
    }
    drop(jobs);

    let mut relay = Relay::new(registry, payer_id, auth, policy, ledger, metrics);
    relay.run(&queue);
    Ok(())
}

fn scheme(kind: AuthKind) -> Result<Box<dyn Scheme>, String> {
    match kind {
        AuthKind::Open => Ok(Box::new(Open)),
        AuthKind::Token => match std::env::var("ACCOUNT_RELAY_TOKEN") {
            Ok(token) if !token.is_empty() => Ok(Box::new(SharedToken(token))),
            _ => Err("--auth token needs ACCOUNT_RELAY_TOKEN".into()),
        },
    }
}

/// The bootstrap peers in `addrs`, one entry a peer with every address given for it. An empty
/// address is none, as an unset variable arrives from compose.
fn bootstrap_peers(addrs: &[libp2p::Multiaddr]) -> Result<Vec<discovery::Dial>, String> {
    let mut peers: Vec<discovery::Dial> = Vec::new();
    for addr in addrs.iter().filter(|addr| !addr.is_empty()) {
        let (peer, addr) =
            discovery::peer_address(addr).map_err(|error| format!("--bootstrap: {error}"))?;
        if !discovery::is_tcp(&addr) {
            return Err(format!(
                "--bootstrap: {addr} is not an IP or DNS address with a TCP port"
            ));
        }
        match peers.iter_mut().find(|(known, _)| *known == peer) {
            Some((_, known)) => known.push(addr),
            None => peers.push((peer, vec![addr])),
        }
    }
    Ok(peers)
}

/// The addresses to advertise among `addrs`, each one a client can dial over TCP.
fn advertised_addrs(addrs: Vec<libp2p::Multiaddr>) -> Result<Vec<libp2p::Multiaddr>, String> {
    let addrs: Vec<_> = addrs.into_iter().filter(|addr| !addr.is_empty()).collect();
    match addrs.iter().find(|addr| !discovery::is_tcp(addr)) {
        Some(addr) => Err(format!(
            "--advertise-addr: {addr} is not an IP or DNS address with a TCP port"
        )),
        None => Ok(addrs),
    }
}

/// The payer's key from the environment, or the public local one against a local sequencer.
fn payer_key(sequencer: &str) -> Result<PublicAccountSecret, String> {
    let key = match std::env::var("ACCOUNT_REGISTRY_PAYER") {
        Ok(key) if !key.is_empty() => key,
        _ if is_local(sequencer) => LOCAL_PAYER_KEY.to_owned(),
        _ => return Err("set ACCOUNT_REGISTRY_PAYER to the relay's funded key".into()),
    };
    key.parse()
        .map_err(|_| "ACCOUNT_REGISTRY_PAYER is not a 64-character hex key".into())
}

fn is_local(url: &str) -> bool {
    url::Url::parse(url)
        .is_ok_and(|url| matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}
