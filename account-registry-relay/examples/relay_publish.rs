//! Publishes a throwaway account through an account relay, which pays the fee, and waits until
//! the chain holds it. The account needs no funds.
//!
//! ```sh
//! cargo run -p account-registry-relay --example relay_publish -- <peer id> /ip4/127.0.0.1/tcp/9010
//! cargo run -p account-registry-relay --example relay_publish -- --discover <bootstrap multiaddr>...
//! ```
//!
//! With `--discover` it finds the relay itself, on libp2p service discovery: the relays for this
//! registry that serve anyone, advertised on the DHT the bootstrap peers are on, asked one after
//! another until one accepts.
//!
//! `SEQUENCER_URL` and `ACCOUNT_REGISTRY_PROGRAM` name the registry, as for the CLI;
//! `ACCOUNT_RELAY_TOKEN`, if set, is sent as `token` credentials to the relay named. A relay
//! only discovered is anyone's, so it is never sent the token.

use std::time::Duration;

use account_log::{AccountAddr, AccountLogDraft, Context, Ed25519SigningKey, EntryData};
use account_registry_client::{
    AccountId, Registry,
    relay::{RelayAuth, RelayRequest, advertises},
    sign,
};
use account_registry_relay::{
    discovery::{Dial, peer_address},
    p2p,
};

const WAIT: Duration = Duration::from_secs(600);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sequencer = std::env::var("SEQUENCER_URL").unwrap_or("http://localhost:3040".into());
    let program: AccountId = std::env::var("ACCOUNT_REGISTRY_PROGRAM")
        .expect("set ACCOUNT_REGISTRY_PROGRAM to the registry's program account")
        .parse()
        .expect("ACCOUNT_REGISTRY_PROGRAM is not a base58 account id");
    let registry = Registry::connect(&sequencer, program).expect("registry failed init");

    let key = Ed25519SigningKey::generate();
    let addr_of_account = AccountAddr::from(key.verifying_key());
    let mut draft = AccountLogDraft::new();
    let name = EntryData::Text("Saro".into());
    draft
        .add(Context::literal("profile.displayname"), name)
        .unwrap();
    let log = sign(&key, draft.log()).unwrap();
    let prepared = registry
        .prepare_append(&addr_of_account, &log)
        .expect("a new account");

    let discover = args.first().map(String::as_str) == Some("--discover");
    let auth = match std::env::var("ACCOUNT_RELAY_TOKEN") {
        Ok(token) if !discover => RelayAuth {
            kind: "token".into(),
            payload: token,
        },
        Ok(_) => {
            println!("ACCOUNT_RELAY_TOKEN is not sent to a discovered relay");
            RelayAuth::default()
        }
        Err(_) => RelayAuth::default(),
    };
    let request = RelayRequest::new(&addr_of_account, &log, auth);
    println!("Addr: {addr_of_account}");
    let relays = relays(&args, &program, &request.auth.kind);
    let accepted =
        relays
            .into_iter()
            .any(|(peer, addrs)| match p2p::submit(peer, addrs, &request) {
                Ok(reply) if reply.accepted => {
                    println!("relay {peer} accepted it");
                    true
                }
                Ok(reply) => {
                    println!("relay {peer} refused: {:?}", reply.reason);
                    false
                }
                Err(error) => {
                    println!("relay {peer} was not reached: {error}");
                    false
                }
            });
    assert!(accepted, "no relay accepted the log");

    registry
        .await_append(&prepared, WAIT)
        .expect("the log appears on chain");
    println!("on chain: {addr_of_account}");
}

/// The relays to ask: the one given, or those discovery finds for `program` and `auth_kind`.
fn relays(args: &[String], program: &AccountId, auth_kind: &str) -> Vec<Dial> {
    let usage = "give the relay's peer id and multiaddr, or --discover and bootstrap multiaddrs";
    if args.first().map(String::as_str) != Some("--discover") {
        let [peer, addr] = args else {
            panic!("{usage}")
        };
        return vec![(
            peer.parse().expect("a peer id"),
            vec![addr.parse().expect("a multiaddr")],
        )];
    }
    let bootstrap: Vec<Dial> = args[1..]
        .iter()
        .map(|addr| {
            let addr: libp2p::Multiaddr = addr.parse().expect("a multiaddr");
            let (peer, addr) = peer_address(&addr).expect("a bootstrap peer");
            (peer, vec![addr])
        })
        .collect();
    assert!(!bootstrap.is_empty(), "{usage}");
    let found: Vec<Dial> = p2p::lookup(&bootstrap)
        .expect("look relays up")
        .into_iter()
        .filter(|relay| advertises(&relay.data, program, auth_kind))
        .map(|relay| (relay.peer, relay.addrs))
        .collect();
    println!("discovery found {} relays for {program}", found.len());
    found
}
