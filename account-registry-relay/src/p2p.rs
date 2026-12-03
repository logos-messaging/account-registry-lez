//! Submissions over libp2p: one request and one reply on `/logos/accounts/relay/1.0.0`, as Logos
//! Core's `libp2p_module` sends them with `protocolRequest`. That is how the RLN membership
//! allocation service is reached too.
//!
//! The request is a [`RelayRequest`] and the reply a [`RelayReply`], both as JSON, each framed by
//! an unsigned-varint length. The client does not close its side before reading the reply, so a
//! request is read by its length, never to the end of the stream. The connection is TCP with
//! Noise and mplex, the only muxer `libp2p_module` offers over TCP.
//!
//! Given bootstrap peers, the same node advertises the relay on libp2p service discovery; see
//! [`discovery`](crate::discovery).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs, io,
    path::Path,
    sync::{Arc, mpsc::SyncSender},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use account_registry_client::relay::PROTOCOL;
use account_registry_client::relay::{RelayReply, RelayRequest};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, identify,
    identity::{Keypair, secp256k1},
    noise, ping,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp,
};

use crate::{
    discovery::{self, Advertiser, Dial, Provider, Reply},
    metrics::Metrics,
    relay::{Reason, Refusal, Submission, ask},
    transport::Transport,
};

/// A submission's largest frame: a log at the registry's limit, in base64, with room to spare.
const MAX_FRAME_BYTES: usize = 128 * 1024;
/// How long one submission may take, from reading it to writing the reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a registrar may take to answer.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the node takes to learn the addresses it listens on, before it advertises them.
const LISTEN_SETTLE: Duration = Duration::from_secs(2);
/// How often the advertiser is looked at when nothing is due.
const DISCOVERY_IDLE: Duration = Duration::from_secs(60);
/// Registrars one lookup asks at most.
const MAX_LOOKUP_QUERIES: usize = 24;

#[derive(NetworkBehaviour)]
struct Behaviour {
    relay: request_response::Behaviour<Framed>,
    discovery: request_response::Behaviour<Framed>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

/// One varint-framed message each way, of at most `max` bytes.
#[derive(Clone)]
struct Framed {
    max: usize,
}

#[async_trait::async_trait]
impl request_response::Codec for Framed {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io, self.max).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io, self.max).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &request).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &response).await?;
        io.close().await
    }
}

async fn read_frame<T: AsyncRead + Unpin>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut length: usize = 0;
    for shift in (0..).step_by(7).take(3) {
        let mut byte = [0u8];
        io.read_exact(&mut byte).await?;
        length |= usize::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if length > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "frame too large",
                ));
            }
            let mut frame = vec![0; length];
            io.read_exact(&mut frame).await?;
            return Ok(frame);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "length prefix too long",
    ))
}

async fn write_frame<T: AsyncWrite + Unpin>(io: &mut T, frame: &[u8]) -> io::Result<()> {
    let mut prefix = Vec::with_capacity(10);
    let mut length = frame.len();
    loop {
        let byte = (length & 0x7f) as u8;
        length >>= 7;
        if length == 0 {
            prefix.push(byte);
            break;
        }
        prefix.push(byte | 0x80);
    }
    io.write_all(&[prefix.as_slice(), frame].concat()).await?;
    io.flush().await
}

/// The relay's libp2p identity, kept in `dir`: a secp256k1 key, as `libp2p_module` nodes and the
/// allocation service use, made on first start. Its peer id is what clients pin.
pub fn identity(dir: &Path) -> io::Result<Keypair> {
    fs::create_dir_all(dir)?;
    let path = dir.join("node_key.hex");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let bytes = hex::decode(text.trim()).map_err(io::Error::other)?;
            Keypair::from_protobuf_encoding(&bytes).map_err(io::Error::other)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = Keypair::from(secp256k1::Keypair::generate());
            let encoded = key.to_protobuf_encoding().map_err(io::Error::other)?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            io::Write::write_all(&mut options.open(&path)?, hex::encode(encoded).as_bytes())?;
            Ok(key)
        }
        Err(error) => Err(error),
    }
}

/// What the relay advertises on libp2p service discovery, and where.
pub struct Discovery {
    /// Peers of the DHT to advertise on.
    pub bootstrap: Vec<Dial>,
    /// The addresses clients reach the relay on. Empty advertises the public ones it listens on.
    pub addrs: Vec<Multiaddr>,
    /// The registry and credentials served: `account_registry_client::relay::service_data`.
    pub data: String,
}

/// The libp2p transport: serves the relay protocol on `listen` as `key`'s peer.
pub struct P2p {
    key: Keypair,
    listen: Multiaddr,
    metrics: Arc<Metrics>,
    discovery: Option<Discovery>,
}

impl P2p {
    #[must_use]
    pub const fn new(key: Keypair, listen: Multiaddr, metrics: Arc<Metrics>) -> Self {
        Self {
            key,
            listen,
            metrics,
            discovery: None,
        }
    }

    /// Advertises the relay as `discovery` says.
    #[must_use]
    pub fn with_discovery(mut self, discovery: Discovery) -> Self {
        self.discovery = Some(discovery);
        self
    }
}

impl Transport for P2p {
    fn name(&self) -> &'static str {
        "p2p"
    }

    fn serve(self: Box<Self>, jobs: SyncSender<Submission>) -> Result<(), String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?
            .block_on(run(*self, jobs))
    }
}

async fn run(p2p: P2p, jobs: SyncSender<Submission>) -> Result<(), String> {
    let P2p {
        key,
        listen,
        metrics,
        mut discovery,
    } = p2p;
    let mut swarm = swarm(
        key.clone(),
        ProtocolSupport::Inbound,
        ProtocolSupport::Outbound,
    )?;
    swarm.listen_on(listen).map_err(|error| error.to_string())?;
    let (replies, mut ready) = tokio::sync::mpsc::unbounded_channel();
    let mut listening = Vec::new();
    let mut advertiser: Option<Advertiser> = None;
    let mut held = 0;
    let wake = tokio::time::sleep(LISTEN_SETTLE);
    tokio::pin!(wake);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => {
                    eprintln!("p2p: listening on {address}, peer {}", swarm.local_peer_id());
                    listening.push(address);
                }
                SwarmEvent::ConnectionEstablished { .. } => {
                    metrics.connections.inc();
                }
                SwarmEvent::ConnectionClosed { .. } => {
                    metrics.connections.dec();
                }
                SwarmEvent::Behaviour(BehaviourEvent::Relay(request_response::Event::Message {
                    message: request_response::Message::Request { request, channel, .. },
                    ..
                })) => {
                    let jobs = jobs.clone();
                    let metrics = metrics.clone();
                    let replies = replies.clone();
                    tokio::task::spawn_blocking(move || {
                        let reply = answer(&request, &jobs, &metrics);
                        let _gone = replies.send((channel, reply));
                    });
                }
                SwarmEvent::Behaviour(BehaviourEvent::Relay(
                    request_response::Event::InboundFailure { peer, error, .. },
                )) => eprintln!("p2p: request from {peer} failed: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::Discovery(event)) => {
                    if let (Some(advertiser), Some((peer, reply))) =
                        (advertiser.as_mut(), registrar_answer(event))
                    {
                        if let Err(error) = &reply {
                            eprintln!("discovery: registrar {peer} gave no answer: {error}");
                        }
                        advertiser.answered(peer, reply.ok(), Instant::now());
                        wake.as_mut().reset(tokio::time::Instant::now());
                    }
                }
                _ => {}
            },
            Some((channel, reply)) = ready.recv() => {
                let bytes = serde_json::to_vec(&reply).expect("a reply serializes");
                if swarm.behaviour_mut().relay.send_response(channel, bytes).is_err() {
                    eprintln!("p2p: the requester left before the reply");
                }
            }
            () = &mut wake, if discovery.is_some() || advertiser.is_some() => {
                if let Some(discovery) = discovery.take() {
                    match advertise(&key, discovery, &listening) {
                        Ok(new) => advertiser = Some(new),
                        Err(error) => eprintln!("discovery: not advertising: {error}"),
                    }
                }
                let Some(advertiser) = advertiser.as_mut() else { continue };
                let now = Instant::now();
                for (peer, addrs, request) in advertiser.due(now) {
                    swarm
                        .behaviour_mut()
                        .discovery
                        .send_request_with_addresses(&peer, request, addrs);
                }
                if advertiser.held(now) != held {
                    held = advertiser.held(now);
                    eprintln!("discovery: {held} registrars hold the relay's advertisement");
                    metrics.registrars.set(i64::try_from(held).unwrap_or(i64::MAX));
                }
                let next = advertiser.next().unwrap_or(now + DISCOVERY_IDLE);
                wake.as_mut().reset(next.min(now + DISCOVERY_IDLE).into());
            }
        }
    }
}

/// The advertiser of the relay at `discovery.addrs`, or at the public addresses in `listening`.
fn advertise(
    key: &Keypair,
    discovery: Discovery,
    listening: &[Multiaddr],
) -> Result<Advertiser, String> {
    let addrs = if discovery.addrs.is_empty() {
        listening
            .iter()
            .filter(|addr| discovery::is_public(addr))
            .cloned()
            .collect()
    } else {
        discovery.addrs
    };
    if addrs.is_empty() {
        return Err(
            "the relay listens on no public address; give the one clients reach it on with \
             --advertise-addr"
                .into(),
        );
    }
    let seq_no = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let advert =
        discovery::advertisement(key, &addrs, PROTOCOL, discovery.data.as_bytes(), seq_no)?;
    let shown: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    eprintln!(
        "discovery: advertising {PROTOCOL} at {} through {} bootstrap peers",
        shown.join(", "),
        discovery.bootstrap.len()
    );
    Ok(Advertiser::new(
        key.public().to_peer_id(),
        PROTOCOL,
        advert,
        &discovery.bootstrap,
    ))
}

/// The registrar and what it answered, or why it gave no answer, from a discovery `event` that
/// ends a request.
fn registrar_answer(
    event: request_response::Event<Vec<u8>, Vec<u8>>,
) -> Option<(PeerId, Result<Reply, String>)> {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => Some((peer, Reply::decode(&response))),
        request_response::Event::OutboundFailure { peer, error, .. } => {
            Some((peer, Err(error.to_string())))
        }
        _ => None,
    }
}

/// A node serving the relay protocol as `relay` says, and service discovery as `discovery` says.
fn swarm(
    key: Keypair,
    relay: ProtocolSupport,
    discovery: ProtocolSupport,
) -> Result<Swarm<Behaviour>, String> {
    let (relay_support, discovery_support) = (relay, discovery);
    let identify = identify::Config::new(PROTOCOL.into(), key.public())
        .with_agent_version(format!("account-relay/{}", env!("CARGO_PKG_VERSION")));
    let relay = request_response::Behaviour::with_codec(
        Framed {
            max: MAX_FRAME_BYTES,
        },
        [(StreamProtocol::new(PROTOCOL), relay_support)],
        request_response::Config::default().with_request_timeout(REQUEST_TIMEOUT),
    );
    let discovery = request_response::Behaviour::with_codec(
        Framed {
            max: discovery::MAX_MESSAGE_BYTES,
        },
        [(StreamProtocol::new(discovery::PROTOCOL), discovery_support)],
        request_response::Config::default().with_request_timeout(DISCOVERY_TIMEOUT),
    );
    Ok(libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            libp2p_mplex::Config::default,
        )
        .map_err(|error| error.to_string())?
        .with_dns()
        .map_err(|error| error.to_string())?
        .with_behaviour(|_| Behaviour {
            relay,
            discovery,
            identify: identify::Behaviour::new(identify),
            ping: ping::Behaviour::default(),
        })
        .map_err(|error| error.to_string())?
        .with_swarm_config(|config| config.with_idle_connection_timeout(IDLE_TIMEOUT))
        .build())
}

/// The relay's answer to `request`, a submission.
fn answer(request: &[u8], jobs: &SyncSender<Submission>, metrics: &Metrics) -> RelayReply {
    match RelayRequest::from_bytes(request) {
        Ok(request) => ask(jobs, metrics, request, "p2p"),
        Err(error) => {
            metrics.refused("p2p", Reason::Invalid);
            Refusal::new(Reason::Invalid, error.to_string()).reply()
        }
    }
}

/// Sends `request` to the relay `peer` at `addrs`, as `libp2p_module` does, and returns its
/// answer. For tools and tests; the Accounts app goes through `libp2p_module` itself.
pub fn submit(
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    request: &RelayRequest,
) -> Result<RelayReply, String> {
    client(async |swarm| {
        swarm
            .behaviour_mut()
            .relay
            .send_request_with_addresses(&peer, request.to_bytes(), addrs);
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::Behaviour(BehaviourEvent::Relay(
                    request_response::Event::Message {
                        message: request_response::Message::Response { response, .. },
                        ..
                    },
                )) => {
                    return serde_json::from_slice(&response)
                        .map_err(|error| format!("the relay answered something else: {error}"));
                }
                SwarmEvent::Behaviour(BehaviourEvent::Relay(
                    request_response::Event::OutboundFailure { error, .. },
                )) => return Err(error.to_string()),
                _ => {}
            }
        }
    })
}

/// The relays advertised on the DHT `bootstrap` peers are on, each with the data it advertises:
/// what `libp2p_module`'s `discoLookup` finds. It asks the bootstrap peers and the registrars
/// they name, [`MAX_LOOKUP_QUERIES`] at most. For tools and tests.
pub fn lookup(bootstrap: &[Dial]) -> Result<Vec<Provider>, String> {
    let key = discovery::service_key(PROTOCOL);
    let mut queue: VecDeque<Dial> = bootstrap.iter().cloned().collect();
    client(async |swarm| {
        let mut asked = HashSet::new();
        let mut found: HashMap<PeerId, Provider> = HashMap::new();
        let mut open = 0;
        loop {
            while let Some((peer, addrs)) = queue.pop_front() {
                if asked.len() < MAX_LOOKUP_QUERIES && asked.insert(peer) {
                    let request = discovery::get_ads(&key);
                    swarm
                        .behaviour_mut()
                        .discovery
                        .send_request_with_addresses(&peer, request, addrs);
                    open += 1;
                }
            }
            if open == 0 {
                return Ok(found.into_values().collect());
            }
            let SwarmEvent::Behaviour(BehaviourEvent::Discovery(event)) =
                swarm.select_next_some().await
            else {
                continue;
            };
            let Some((_, reply)) = registrar_answer(event) else {
                continue;
            };
            open -= 1;
            let Ok(reply) = reply else { continue };
            for provider in reply
                .ads
                .iter()
                .filter_map(|advert| discovery::provider(advert, PROTOCOL))
            {
                if found
                    .get(&provider.peer)
                    .is_none_or(|known| known.seq_no <= provider.seq_no)
                {
                    found.insert(provider.peer, provider);
                }
            }
            queue.extend(reply.closer.into_iter().filter_map(|(peer, addrs)| {
                let addrs: Vec<_> = addrs.into_iter().filter(discovery::is_tcp).collect();
                (!addrs.is_empty()).then_some((peer, addrs))
            }));
        }
    })
}

/// Runs `ask` on a node of its own, under a throwaway key.
fn client<T>(
    ask: impl AsyncFnOnce(&mut Swarm<Behaviour>) -> Result<T, String>,
) -> Result<T, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?
        .block_on(async {
            let key = Keypair::from(secp256k1::Keypair::generate());
            let mut swarm = swarm(key, ProtocolSupport::Outbound, ProtocolSupport::Outbound)?;
            ask(&mut swarm).await
        })
}

#[cfg(test)]
mod tests {
    use futures::io::Cursor;

    use super::*;

    #[test]
    fn a_frame_round_trips() {
        futures::executor::block_on(async {
            for size in [0, 1, 127, 128, 300, 70_000] {
                let frame = vec![7u8; size];
                let mut wire = Cursor::new(Vec::new());
                write_frame(&mut wire, &frame).await.unwrap();
                let mut wire = Cursor::new(wire.into_inner());
                assert_eq!(read_frame(&mut wire, MAX_FRAME_BYTES).await.unwrap(), frame);
            }
        });
    }

    #[test]
    fn a_frame_over_the_limit_is_refused() {
        futures::executor::block_on(async {
            let mut wire = Cursor::new(Vec::new());
            write_frame(&mut wire, &vec![0; MAX_FRAME_BYTES + 1])
                .await
                .unwrap();
            let mut wire = Cursor::new(wire.into_inner());
            assert!(read_frame(&mut wire, MAX_FRAME_BYTES).await.is_err());
        });
    }

    #[test]
    fn a_short_length_prefix_is_read_as_libp2p_writes_it() {
        futures::executor::block_on(async {
            let mut wire = Cursor::new(vec![0x03, b'a', b'b', b'c', 0xff]);
            assert_eq!(
                read_frame(&mut wire, MAX_FRAME_BYTES).await.unwrap(),
                b"abc"
            );
        });
    }

    /// A registrar that keeps what it is sent: confirms a `REGISTER` on the second try, with a
    /// ticket in between, and answers a `GET_ADS` with every advertisement it holds.
    async fn registrar(mut swarm: Swarm<Behaviour>, also: Option<Dial>) {
        let mut ads: Vec<Vec<u8>> = Vec::new();
        loop {
            let SwarmEvent::Behaviour(BehaviourEvent::Discovery(
                request_response::Event::Message {
                    message:
                        request_response::Message::Request {
                            request, channel, ..
                        },
                    ..
                },
            )) = swarm.select_next_some().await
            else {
                continue;
            };
            let mut reply = Vec::new();
            if let Some((peer, addrs)) = &also {
                let mut closer = Vec::new();
                discovery::field(&mut closer, 1, &peer.to_bytes());
                discovery::field(&mut closer, 2, &addrs[0].to_vec());
                discovery::field(&mut reply, 8, &closer);
            }
            match discovery::only_bytes(&request, 21) {
                Some(register) => {
                    let advert = discovery::only_bytes(&register, 1).unwrap();
                    let mut verdict = Vec::new();
                    if discovery::only_bytes(&register, 3).is_some() {
                        ads.push(advert);
                        discovery::varint(&mut verdict, 2, 0);
                    } else {
                        let mut ticket = Vec::new();
                        discovery::field(&mut ticket, 1, &advert);
                        discovery::varint(&mut ticket, 4, 1);
                        discovery::varint(&mut verdict, 2, 1);
                        discovery::field(&mut verdict, 3, &ticket);
                    }
                    discovery::field(&mut reply, 21, &verdict);
                }
                None => {
                    let mut held = Vec::new();
                    for advert in &ads {
                        discovery::field(&mut held, 1, advert);
                    }
                    discovery::field(&mut reply, 22, &held);
                }
            }
            let _gone = swarm
                .behaviour_mut()
                .discovery
                .send_response(channel, reply);
        }
    }

    /// Starts a registrar on a port of its own and returns how to dial it.
    fn start_registrar(also: Option<Dial>) -> Dial {
        let (ready, listening) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let key = Keypair::from(secp256k1::Keypair::generate());
                    let peer = key.public().to_peer_id();
                    let mut swarm =
                        swarm(key, ProtocolSupport::Outbound, ProtocolSupport::Inbound).unwrap();
                    swarm
                        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
                        .unwrap();
                    loop {
                        if let SwarmEvent::NewListenAddr { address, .. } =
                            swarm.select_next_some().await
                        {
                            ready.send((peer, vec![address])).unwrap();
                            break;
                        }
                    }
                    registrar(swarm, also).await;
                });
        });
        listening.recv().unwrap()
    }

    #[test]
    fn an_advertised_relay_is_found_through_the_registrars() {
        let far = start_registrar(None);
        let near = start_registrar(Some(far.clone()));

        let key = Keypair::from(secp256k1::Keypair::generate());
        let peer = key.public().to_peer_id();
        let listen: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let reached: Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();
        let relay =
            P2p::new(key, listen, Arc::new(Metrics::new(Vec::new()))).with_discovery(Discovery {
                bootstrap: vec![near.clone()],
                addrs: vec![reached.clone()],
                data: "data".into(),
            });
        let (jobs, _queue) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || Box::new(relay).serve(jobs));

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = lookup(std::slice::from_ref(&far)).unwrap();
            if !found.is_empty() {
                assert_eq!(
                    found,
                    vec![Provider {
                        peer,
                        seq_no: found[0].seq_no,
                        addrs: vec![reached],
                        data: b"data".to_vec(),
                    }]
                );
                break;
            }
            assert!(Instant::now() < deadline, "the relay was never advertised");
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(lookup(&[near]).unwrap().len(), 1);
    }
}
