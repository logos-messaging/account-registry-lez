//! Discovery: the relay advertises itself on libp2p service discovery, the way RLN membership
//! allocators do, so a client finds a relay for its registry without being given one.
//!
//! The advertisement is a signed extended peer record: the relay's peer id, the addresses it is
//! reached on, and one service, [`PROTOCOL`](crate::p2p::PROTOCOL), whose data names the
//! registry and credentials served (`account_registry_client::relay::service_data`). The relay
//! registers it with registrars, the peers of the DHT it is given bootstrap peers of, over
//! `/logos/service-discovery/1.0.0` as nim-libp2p speaks it: a `REGISTER` is confirmed, or
//! answered with a ticket to come back with after a wait, or rejected. A registrar keeps an
//! advertisement for [`AD_LIFETIME`], so the relay registers again after that.
//!
//! The relay only asks: it serves no discovery request, and is no registrar.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use libp2p::{Multiaddr, PeerId, core::SignedEnvelope, identity::Keypair, multiaddr::Protocol};
use quick_protobuf::{BytesReader, Writer};
use sha2::{Digest as _, Sha256};

/// The service discovery protocol.
pub const PROTOCOL: &str = "/logos/service-discovery/1.0.0";
/// The largest discovery message, either way.
pub const MAX_MESSAGE_BYTES: usize = 4096;
/// The largest advertisement a registrar keeps.
pub const MAX_ADVERT_BYTES: usize = 1024;
/// The largest data one advertised service carries.
pub const MAX_SERVICE_DATA_BYTES: usize = 33;
/// How long a registrar keeps an advertisement.
pub const AD_LIFETIME: Duration = Duration::from_secs(900);

const RECORD_DOMAIN: &str = "libp2p-peer-record";
const RECORD_PAYLOAD_TYPE: [u8; 2] = [0x03, 0x01];
const REGISTER: u64 = 16;
const GET_ADS: u64 = 17;

/// A registrar's table of a service has this many buckets, by distance from the service.
const BUCKETS: usize = 16;
/// Registrars asked to hold the advertisement, per bucket.
const REGISTRARS_PER_BUCKET: usize = 3;
/// Registrars remembered at most; the rest of what registrars name is dropped.
const MAX_REGISTRARS: usize = 128;
const MAX_ADDRS_PER_PEER: usize = 4;
/// The most registrars taken from one reply: nim-libp2p names 10.
const MAX_NAMED_PER_REPLY: usize = 10;
/// How long after a confirmation the next ticket is asked for.
const RENEWAL_DELAY: Duration = Duration::from_secs(2);
/// Tickets taken from one registrar in a row before the relay leaves it alone for a while.
const MAX_WAITS: u32 = 8;
const MIN_TICKET_WAIT: Duration = Duration::from_secs(1);
const REJECTED_REST: Duration = Duration::from_secs(600);
const FAILURE_REST: Duration = Duration::from_secs(30);
const MAX_FAILURE_REST: Duration = Duration::from_secs(1800);
/// Failures in a row after which a registrar that is no bootstrap peer is forgotten.
const MAX_FAILURES: u32 = 5;

/// A peer and the addresses it is dialled on.
pub type Dial = (PeerId, Vec<Multiaddr>);

/// The key of `service` on the DHT.
#[must_use]
pub fn service_key(service: &str) -> [u8; 32] {
    Sha256::digest(service.as_bytes()).into()
}

/// Splits `/…/p2p/<peer id>` into the peer and the address it is dialled on.
pub fn peer_address(addr: &Multiaddr) -> Result<(PeerId, Multiaddr), String> {
    let mut dial = addr.clone();
    match dial.pop() {
        Some(Protocol::P2p(peer)) if !dial.is_empty() => Ok((peer, dial)),
        _ => Err(format!("{addr} does not end in /p2p/<peer id>")),
    }
}

/// Whether `addr` is a TCP address at an IP a stranger could dial: no loopback, private or
/// link-local address. A DNS name is not, since nothing says what it resolves to.
#[must_use]
pub fn is_public(addr: &Multiaddr) -> bool {
    let host = match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => public_v4(ip),
        Some(Protocol::Ip6(ip)) => public_v6(ip),
        _ => false,
    };
    host && is_tcp(addr)
}

fn is_name(addr: &Multiaddr) -> bool {
    matches!(
        addr.iter().next(),
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_))
    )
}

/// Whether `addr` is an IP or DNS address with a TCP port and nothing after it, the only kind
/// the relay listens on and dials.
#[must_use]
pub fn is_tcp(addr: &Multiaddr) -> bool {
    let mut parts = addr.iter();
    matches!(
        parts.next(),
        Some(
            Protocol::Ip4(_)
                | Protocol::Ip6(_)
                | Protocol::Dns(_)
                | Protocol::Dns4(_)
                | Protocol::Dns6(_)
        )
    ) && matches!(parts.next(), Some(Protocol::Tcp(port)) if port != 0)
        && parts.next().is_none()
}

const fn public_v4(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.octets()[0] >= 240
        // 100.64.0.0/10, 192.0.0.0/24 and 198.18.0.0/15
        || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
        || (ip.octets()[0] == 192 && ip.octets()[1] == 0 && ip.octets()[2] == 0)
        || (ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18))
}

const fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let segments = ip.segments();
    // ::/96, 64:ff9b::/96 and 2002::/16 carry an IPv4 address
    let embeds_v4 = matches!(
        segments,
        [0, 0, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 0, 0, 0, 0, _, _]
    ) || segments[0] == 0x2002;
    !(embeds_v4
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.segments()[0] & 0xfe00 == 0xfc00
        || ip.segments()[0] & 0xffc0 == 0xfe80)
}

pub(crate) fn field(out: &mut Vec<u8>, number: u32, bytes: &[u8]) {
    Writer::new(out)
        .write_with_tag(number << 3 | 2, |w| w.write_bytes(bytes))
        .expect("writing to a Vec does not fail");
}

pub(crate) fn varint(out: &mut Vec<u8>, number: u32, value: u64) {
    Writer::new(out)
        .write_with_tag(number << 3, |w| w.write_uint64(value))
        .expect("writing to a Vec does not fail");
}

/// The advertisement of `service` at `addrs`, signed by `key`: what registrars keep and clients
/// are handed. `seq_no` orders a peer's advertisements; a registrar drops an older one.
pub fn advertisement(
    key: &Keypair,
    addrs: &[Multiaddr],
    service: &str,
    data: &[u8],
    seq_no: u64,
) -> Result<Vec<u8>, String> {
    if data.len() > MAX_SERVICE_DATA_BYTES {
        return Err(format!(
            "service data is {} bytes, over the {MAX_SERVICE_DATA_BYTES} a registrar takes",
            data.len()
        ));
    }
    let mut record = Vec::new();
    field(&mut record, 1, &key.public().to_peer_id().to_bytes());
    varint(&mut record, 2, seq_no);
    for addr in addrs {
        let mut info = Vec::new();
        field(&mut info, 1, &addr.to_vec());
        field(&mut record, 3, &info);
    }
    let mut info = Vec::new();
    field(&mut info, 1, service.as_bytes());
    field(&mut info, 2, data);
    field(&mut record, 4, &info);
    let advert = SignedEnvelope::new(
        key,
        RECORD_DOMAIN.to_owned(),
        RECORD_PAYLOAD_TYPE.to_vec(),
        record,
    )
    .map_err(|error| error.to_string())?
    .into_protobuf_encoding();
    if advert.len() > MAX_ADVERT_BYTES {
        return Err(format!(
            "the advertisement is {} bytes, over the {MAX_ADVERT_BYTES} a registrar takes: \
             advertise fewer addresses",
            advert.len()
        ));
    }
    Ok(advert)
}

/// Who an advertisement is for, once its signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub peer: PeerId,
    /// The record's sequence number: of two records by one peer, the higher is the newer.
    pub seq_no: u64,
    pub addrs: Vec<Multiaddr>,
    /// The data of the service asked about.
    pub data: Vec<u8>,
}

/// The provider `advert` names for `service`, if the peer it names signed it.
#[must_use]
pub fn provider(advert: &[u8], service: &str) -> Option<Provider> {
    if advert.len() > MAX_ADVERT_BYTES {
        return None;
    }
    let envelope = SignedEnvelope::from_protobuf_encoding(advert).ok()?;
    let (record, key) = envelope
        .payload_and_signing_key(RECORD_DOMAIN.to_owned(), &RECORD_PAYLOAD_TYPE)
        .ok()?;
    let mut peer = None;
    let mut seq_no = 0;
    let mut addrs = Vec::new();
    let mut data = None;
    let mut reader = BytesReader::from_bytes(record);
    while !reader.is_eof() {
        match reader.next_tag(record).ok()? {
            10 => peer = PeerId::from_bytes(reader.read_bytes(record).ok()?).ok(),
            16 => seq_no = reader.read_uint64(record).ok()?,
            26 => {
                let info = reader.read_bytes(record).ok()?;
                if let Some(addr) = only_bytes(info, 1).and_then(|a| Multiaddr::try_from(a).ok()) {
                    addrs.push(addr);
                }
            }
            34 => {
                let info = reader.read_bytes(record).ok()?;
                if only_bytes(info, 1).as_deref() == Some(service.as_bytes()) {
                    data = Some(only_bytes(info, 2).unwrap_or_default());
                }
            }
            tag => reader.read_unknown(record, tag).ok()?,
        }
    }
    let peer = peer.filter(|peer| *peer == key.to_peer_id())?;
    Some(Provider {
        peer,
        seq_no,
        addrs,
        data: data?,
    })
}

/// The last length-delimited field `number` of the message `bytes`.
pub(crate) fn only_bytes(bytes: &[u8], number: u32) -> Option<Vec<u8>> {
    let mut found = None;
    let mut reader = BytesReader::from_bytes(bytes);
    while !reader.is_eof() {
        match reader.next_tag(bytes).ok()? {
            tag if tag == number << 3 | 2 => found = Some(reader.read_bytes(bytes).ok()?.to_vec()),
            tag => reader.read_unknown(bytes, tag).ok()?,
        }
    }
    found
}

fn request(kind: u64, key: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::new();
    varint(&mut message, 1, kind);
    field(&mut message, 2, key);
    message
}

/// A `REGISTER` of `advert` under `key`, with the registrar's `ticket` when it gave one.
#[must_use]
pub fn register(key: &[u8; 32], advert: &[u8], ticket: Option<&[u8]>) -> Vec<u8> {
    let mut register = Vec::new();
    field(&mut register, 1, advert);
    if let Some(ticket) = ticket {
        field(&mut register, 3, ticket);
    }
    let mut message = request(REGISTER, key);
    field(&mut message, 21, &register);
    message
}

/// A `GET_ADS` for the service under `key`.
#[must_use]
pub fn get_ads(key: &[u8; 32]) -> Vec<u8> {
    request(GET_ADS, key)
}

/// What a registrar made of a `REGISTER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Confirmed,
    /// Come back with `ticket` after `wait`.
    Wait {
        ticket: Vec<u8>,
        wait: Duration,
    },
    Rejected,
}

/// A registrar's answer to either request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    /// Its verdict on a `REGISTER`.
    pub verdict: Option<Verdict>,
    /// The advertisements it holds, for a `GET_ADS`.
    pub ads: Vec<Vec<u8>>,
    /// Other registrars of the service.
    pub closer: Vec<Dial>,
}

impl Reply {
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Self::read(bytes).ok_or_else(|| "not a discovery message".to_owned())
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut reply = Self::default();
        let mut reader = BytesReader::from_bytes(bytes);
        while !reader.is_eof() {
            match reader.next_tag(bytes).ok()? {
                66 => {
                    if let Some(peer) = closer_peer(reader.read_bytes(bytes).ok()?) {
                        reply.closer.push(peer);
                    }
                }
                170 => reply.verdict = verdict(reader.read_bytes(bytes).ok()?),
                178 => {
                    let ads = reader.read_bytes(bytes).ok()?;
                    let mut reader = BytesReader::from_bytes(ads);
                    while !reader.is_eof() {
                        match reader.next_tag(ads).ok()? {
                            10 => reply.ads.push(reader.read_bytes(ads).ok()?.to_vec()),
                            tag => reader.read_unknown(ads, tag).ok()?,
                        }
                    }
                }
                tag => reader.read_unknown(bytes, tag).ok()?,
            }
        }
        Some(reply)
    }
}

fn closer_peer(bytes: &[u8]) -> Option<Dial> {
    let mut peer = None;
    let mut addrs = Vec::new();
    let mut reader = BytesReader::from_bytes(bytes);
    while !reader.is_eof() {
        match reader.next_tag(bytes).ok()? {
            10 => peer = PeerId::from_bytes(reader.read_bytes(bytes).ok()?).ok(),
            18 => {
                if let Ok(addr) = Multiaddr::try_from(reader.read_bytes(bytes).ok()?.to_vec()) {
                    addrs.push(addr);
                }
            }
            tag => reader.read_unknown(bytes, tag).ok()?,
        }
    }
    Some((peer?, addrs))
}

fn verdict(bytes: &[u8]) -> Option<Verdict> {
    let mut status = None;
    let mut ticket = None;
    let mut reader = BytesReader::from_bytes(bytes);
    while !reader.is_eof() {
        match reader.next_tag(bytes).ok()? {
            16 => status = Some(reader.read_uint64(bytes).ok()?),
            26 => ticket = Some(reader.read_bytes(bytes).ok()?),
            tag => reader.read_unknown(bytes, tag).ok()?,
        }
    }
    match (status?, ticket) {
        (0, _) => Some(Verdict::Confirmed),
        (1, Some(ticket)) => {
            let mut wait = None;
            let mut reader = BytesReader::from_bytes(ticket);
            while !reader.is_eof() {
                match reader.next_tag(ticket).ok()? {
                    32 => wait = Some(reader.read_uint64(ticket).ok()?),
                    tag => reader.read_unknown(ticket, tag).ok()?,
                }
            }
            Some(Verdict::Wait {
                ticket: ticket.to_vec(),
                wait: Duration::from_secs(wait?),
            })
        }
        _ => Some(Verdict::Rejected),
    }
}

enum State {
    Idle,
    Asked,
    /// Holds a ticket to come back with.
    Waiting {
        until: Instant,
        ticket: Vec<u8>,
    },
    Resting {
        until: Instant,
    },
}

struct Registrar {
    addrs: Vec<Multiaddr>,
    bucket: usize,
    state: State,
    /// Until when it holds the advertisement.
    held: Option<Instant>,
    ticket: Option<Vec<u8>>,
    waits: u32,
    failures: u32,
    bootstrap: bool,
}

/// Keeps one advertisement registered: decides which registrar to ask next and when, from what
/// they answered. It does no I/O; the caller sends what [`Advertiser::due`] returns and reports
/// each outcome to [`Advertiser::answered`].
pub struct Advertiser {
    local: PeerId,
    key: [u8; 32],
    advert: Vec<u8>,
    registrars: HashMap<PeerId, Registrar>,
    private: bool,
}

impl Advertiser {
    /// Advertises `advert`, an [`advertisement`] of `service` by `local`, to the DHT `bootstrap`
    /// peers are on. A bootstrap peer is dialled where it is said to be. A registrar another
    /// names is taken at IP addresses only, and at private ones only if a bootstrap peer is at
    /// one, as on a test network.
    #[must_use]
    pub fn new(local: PeerId, service: &str, advert: Vec<u8>, bootstrap: &[Dial]) -> Self {
        let mut advertiser = Self {
            local,
            key: service_key(service),
            advert,
            registrars: HashMap::new(),
            private: bootstrap.iter().any(|(_, addrs)| {
                addrs
                    .iter()
                    .any(|addr| is_tcp(addr) && !is_name(addr) && !is_public(addr))
            }),
        };
        for (peer, addrs) in bootstrap {
            advertiser.learn(*peer, addrs, true);
        }
        advertiser
    }

    fn learn(&mut self, peer: PeerId, addrs: &[Multiaddr], bootstrap: bool) {
        if peer == self.local || self.registrars.contains_key(&peer) {
            return;
        }
        if self.registrars.len() >= MAX_REGISTRARS {
            let failing = self.registrars.iter().find_map(|(known, registrar)| {
                let spare = !registrar.bootstrap && registrar.failures > 0;
                (spare && registrar.held.is_none()).then_some(*known)
            });
            match failing {
                Some(failing) => self.registrars.remove(&failing),
                None => return,
            };
        }
        let addrs: Vec<Multiaddr> = addrs
            .iter()
            .filter(|addr| {
                is_tcp(addr) && (bootstrap || is_public(addr) || (self.private && !is_name(addr)))
            })
            .take(MAX_ADDRS_PER_PEER)
            .cloned()
            .collect();
        if addrs.is_empty() {
            return;
        }
        let distance = Sha256::digest(peer.to_bytes())
            .iter()
            .zip(self.key)
            .map(|(a, b)| a ^ b)
            .collect::<Vec<u8>>();
        let shared = distance
            .iter()
            .position(|byte| *byte != 0)
            .map_or(distance.len() * 8, |i| {
                i * 8 + distance[i].leading_zeros() as usize
            });
        self.registrars.insert(
            peer,
            Registrar {
                addrs,
                bucket: shared.min(BUCKETS - 1),
                state: State::Idle,
                held: None,
                ticket: None,
                waits: 0,
                failures: 0,
                bootstrap,
            },
        );
    }

    /// The requests to send at `now`: each registrar's addresses and the `REGISTER` for it. A
    /// registrar that holds the advertisement is asked for its next ticket well before its copy
    /// expires: it makes the holder of a live copy wait about as long as the copy has left.
    pub fn due(&mut self, now: Instant) -> Vec<(PeerId, Vec<Multiaddr>, Vec<u8>)> {
        let mut busy = [0usize; BUCKETS];
        let mut ask = Vec::new();
        for (peer, registrar) in &mut self.registrars {
            if registrar.held.is_some_and(|until| until <= now) {
                registrar.held = None;
            }
            match &registrar.state {
                State::Resting { until } if *until <= now => registrar.state = State::Idle,
                State::Waiting { until, ticket } if *until <= now => {
                    registrar.ticket = Some(ticket.clone());
                    registrar.state = State::Idle;
                }
                _ => {}
            }
            let idle = matches!(registrar.state, State::Idle);
            if idle && (registrar.held.is_some() || registrar.ticket.is_some()) {
                ask.push(*peer);
            }
            if registrar.held.is_some()
                || registrar.ticket.is_some()
                || matches!(registrar.state, State::Asked | State::Waiting { .. })
            {
                busy[registrar.bucket] += 1;
            }
        }
        for (peer, registrar) in &self.registrars {
            if matches!(registrar.state, State::Idle)
                && registrar.ticket.is_none()
                && registrar.held.is_none()
                && busy[registrar.bucket] < REGISTRARS_PER_BUCKET
            {
                busy[registrar.bucket] += 1;
                ask.push(*peer);
            }
        }
        ask.into_iter()
            .filter_map(|peer| {
                let registrar = self.registrars.get_mut(&peer)?;
                registrar.state = State::Asked;
                let ticket = registrar.ticket.take();
                Some((
                    peer,
                    registrar.addrs.clone(),
                    register(&self.key, &self.advert, ticket.as_deref()),
                ))
            })
            .collect()
    }

    /// When [`Advertiser::due`] next has something to send, unless an answer comes first.
    #[must_use]
    pub fn next(&self) -> Option<Instant> {
        self.registrars
            .values()
            .flat_map(|registrar| {
                let state = match &registrar.state {
                    State::Waiting { until, .. } | State::Resting { until } => Some(*until),
                    State::Idle | State::Asked => None,
                };
                [state, registrar.held]
            })
            .flatten()
            .min()
    }

    /// Takes `peer`'s answer to a `REGISTER`, or `None` if it gave none.
    pub fn answered(&mut self, peer: PeerId, reply: Option<Reply>, now: Instant) {
        let Some(registrar) = self.registrars.get_mut(&peer) else {
            return;
        };
        let Some(reply) = reply else {
            registrar.failures += 1;
            registrar.waits = 0;
            if registrar.failures >= MAX_FAILURES && !registrar.bootstrap {
                self.registrars.remove(&peer);
                return;
            }
            let rest = FAILURE_REST
                .saturating_mul(1 << registrar.failures.min(8))
                .min(MAX_FAILURE_REST);
            registrar.state = State::Resting { until: now + rest };
            return;
        };
        registrar.failures = 0;
        registrar.state = match reply.verdict {
            Some(Verdict::Confirmed) => {
                // Confirmed again within moments: this registrar makes no holder wait.
                let at_once = registrar
                    .held
                    .is_some_and(|until| until + 5 * RENEWAL_DELAY > now + AD_LIFETIME);
                registrar.waits = 0;
                registrar.held = Some(now + AD_LIFETIME);
                State::Resting {
                    until: now
                        + if at_once {
                            AD_LIFETIME / 2
                        } else {
                            RENEWAL_DELAY
                        },
                }
            }
            Some(Verdict::Wait { ticket, wait }) if registrar.waits < MAX_WAITS => {
                registrar.waits += 1;
                State::Waiting {
                    until: now + wait.clamp(MIN_TICKET_WAIT, AD_LIFETIME),
                    ticket,
                }
            }
            _ => {
                registrar.waits = 0;
                State::Resting {
                    until: now + REJECTED_REST,
                }
            }
        };
        for (closer, addrs) in reply.closer.iter().take(MAX_NAMED_PER_REPLY) {
            self.learn(*closer, addrs, false);
        }
    }

    /// How many registrars hold the advertisement at `now`.
    #[must_use]
    pub fn held(&self, now: Instant) -> usize {
        self.registrars
            .values()
            .filter(|registrar| registrar.held.is_some_and(|until| until > now))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use libp2p::identity::secp256k1;

    use super::*;

    const SERVICE: &str = "/logos/accounts/relay/1.0.0";

    fn key() -> Keypair {
        Keypair::from(secp256k1::Keypair::generate())
    }

    fn addr(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn peer() -> PeerId {
        key().public().to_peer_id()
    }

    fn confirmed(closer: Vec<Dial>) -> Reply {
        Reply {
            verdict: Some(Verdict::Confirmed),
            closer,
            ..Reply::default()
        }
    }

    fn advertiser(bootstrap: &[Dial]) -> Advertiser {
        Advertiser::new(peer(), SERVICE, b"advert".to_vec(), bootstrap)
    }

    #[test]
    fn an_advertisement_names_its_signer_addresses_and_service() {
        let key = key();
        let addrs = [
            addr("/ip4/203.0.113.7/tcp/9010"),
            addr("/dns4/relay.example/tcp/9010"),
        ];
        let advert = advertisement(&key, &addrs, SERVICE, b"abcd", 7).unwrap();
        assert_eq!(
            provider(&advert, SERVICE),
            Some(Provider {
                peer: key.public().to_peer_id(),
                seq_no: 7,
                addrs: addrs.to_vec(),
                data: b"abcd".to_vec(),
            })
        );
        assert_eq!(provider(&advert, "/another/1.0.0"), None);
    }

    #[test]
    fn a_tampered_advertisement_names_no_one() {
        let advert = advertisement(
            &key(),
            &[addr("/ip4/203.0.113.7/tcp/9010")],
            SERVICE,
            b"abcd",
            7,
        )
        .unwrap();
        let at = advert.windows(4).position(|w| w == b"abcd").unwrap();
        let mut forged = advert.clone();
        forged[at] = b'x';
        assert_eq!(provider(&forged, SERVICE), None);
        assert_eq!(provider(&advert[..advert.len() - 1], SERVICE), None);
        assert_eq!(provider(&[0xff; MAX_ADVERT_BYTES + 1], SERVICE), None);
    }

    #[test]
    fn an_advertisement_a_registrar_would_drop_is_not_built() {
        let key = key();
        let one = [addr("/ip4/203.0.113.7/tcp/9010")];
        assert!(advertisement(&key, &one, SERVICE, &[0; MAX_SERVICE_DATA_BYTES + 1], 1).is_err());
        let many = vec![addr("/dns4/a-rather-long-name.relay.example/tcp/9010"); 40];
        assert!(advertisement(&key, &many, SERVICE, b"", 1).is_err());
    }

    #[test]
    fn a_reply_is_read_field_by_field() {
        let other = peer();
        let mut closer = Vec::new();
        field(&mut closer, 1, &other.to_bytes());
        field(&mut closer, 2, &addr("/ip4/203.0.113.9/tcp/1").to_vec());
        let mut ticket = Vec::new();
        field(&mut ticket, 1, b"advert");
        varint(&mut ticket, 4, 12);
        let mut register = Vec::new();
        varint(&mut register, 2, 1);
        field(&mut register, 3, &ticket);
        let mut ads = Vec::new();
        field(&mut ads, 1, b"one");
        field(&mut ads, 1, b"two");
        let mut message = Vec::new();
        varint(&mut message, 1, REGISTER);
        field(&mut message, 8, &closer);
        field(&mut message, 21, &register);
        field(&mut message, 22, &ads);
        varint(&mut message, 99, 5);
        assert_eq!(
            Reply::decode(&message).unwrap(),
            Reply {
                verdict: Some(Verdict::Wait {
                    ticket,
                    wait: Duration::from_secs(12)
                }),
                ads: vec![b"one".to_vec(), b"two".to_vec()],
                closer: vec![(other, vec![addr("/ip4/203.0.113.9/tcp/1")])],
            }
        );
        assert!(Reply::decode(&[0x0a, 0x05, 1]).is_err());
    }

    #[test]
    fn a_wait_without_a_ticket_is_a_rejection() {
        let mut register = Vec::new();
        varint(&mut register, 2, 1);
        let mut message = Vec::new();
        field(&mut message, 21, &register);
        assert_eq!(
            Reply::decode(&message).unwrap().verdict,
            Some(Verdict::Rejected)
        );
    }

    #[test]
    fn a_held_advertisement_is_renewed_before_it_expires() {
        let registrar = peer();
        let mut advertiser = advertiser(&[(registrar, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        let asked = advertiser.due(start);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].2, register(&service_key(SERVICE), b"advert", None));
        assert!(advertiser.due(start).is_empty());

        advertiser.answered(registrar, Some(confirmed(vec![])), start);
        assert_eq!(advertiser.held(start), 1);
        assert_eq!(advertiser.next(), Some(start + RENEWAL_DELAY));
        let probe = start + RENEWAL_DELAY;
        assert_eq!(advertiser.due(probe).len(), 1);

        let wait = Reply {
            verdict: Some(Verdict::Wait {
                ticket: b"ticket".to_vec(),
                wait: AD_LIFETIME,
            }),
            ..Reply::default()
        };
        advertiser.answered(registrar, Some(wait), probe);
        assert!(advertiser.due(start + AD_LIFETIME).is_empty());
        assert_eq!(advertiser.held(start + AD_LIFETIME), 0);
        let renewal = advertiser.due(probe + AD_LIFETIME);
        assert_eq!(
            renewal[0].2,
            register(&service_key(SERVICE), b"advert", Some(b"ticket"))
        );
        advertiser.answered(registrar, Some(confirmed(vec![])), probe + AD_LIFETIME);
        assert_eq!(advertiser.held(probe + AD_LIFETIME), 1);
        assert_eq!(advertiser.due(probe + AD_LIFETIME + RENEWAL_DELAY).len(), 1);
    }

    #[test]
    fn a_registrar_that_confirms_at_once_is_not_asked_every_moment() {
        let registrar = peer();
        let mut advertiser = advertiser(&[(registrar, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        advertiser.due(start);
        advertiser.answered(registrar, Some(confirmed(vec![])), start);
        let probe = start + RENEWAL_DELAY;
        assert_eq!(advertiser.due(probe).len(), 1);
        advertiser.answered(registrar, Some(confirmed(vec![])), probe);
        assert!(advertiser.due(probe + AD_LIFETIME / 4).is_empty());
        assert_eq!(advertiser.due(probe + AD_LIFETIME / 2).len(), 1);
    }

    #[test]
    fn one_reply_names_only_so_many_registrars_and_a_full_table_drops_a_failing_one() {
        let bootstrap = peer();
        let mut advertiser = advertiser(&[(bootstrap, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        advertiser.due(start);
        let named = |count: usize| -> Vec<Dial> {
            (0..count)
                .map(|_| (peer(), vec![addr("/ip4/203.0.113.2/tcp/2")]))
                .collect()
        };
        advertiser.answered(bootstrap, Some(confirmed(named(40))), start);
        assert_eq!(advertiser.registrars.len(), 1 + MAX_NAMED_PER_REPLY);

        while advertiser.registrars.len() < MAX_REGISTRARS {
            advertiser.learn(peer(), &[addr("/ip4/203.0.113.3/tcp/3")], false);
        }
        let newcomer = peer();
        advertiser.learn(newcomer, &[addr("/ip4/203.0.113.4/tcp/4")], false);
        assert!(!advertiser.registrars.contains_key(&newcomer));

        let silent = advertiser.due(start).first().map(|asked| asked.0).unwrap();
        advertiser.answered(silent, None, start);
        advertiser.learn(newcomer, &[addr("/ip4/203.0.113.4/tcp/4")], false);
        assert!(advertiser.registrars.contains_key(&newcomer));
        assert!(!advertiser.registrars.contains_key(&silent));
        assert_eq!(advertiser.registrars.len(), MAX_REGISTRARS);
    }

    #[test]
    fn a_ticket_is_brought_back_after_its_wait() {
        let registrar = peer();
        let mut advertiser = advertiser(&[(registrar, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        advertiser.due(start);
        let wait = Reply {
            verdict: Some(Verdict::Wait {
                ticket: b"ticket".to_vec(),
                wait: Duration::from_secs(5),
            }),
            ..Reply::default()
        };
        advertiser.answered(registrar, Some(wait.clone()), start);
        assert!(advertiser.due(start + Duration::from_secs(4)).is_empty());
        let again = advertiser.due(start + Duration::from_secs(5));
        assert_eq!(
            again[0].2,
            register(&service_key(SERVICE), b"advert", Some(b"ticket"))
        );

        let mut now = start + Duration::from_secs(5);
        for _ in 1..MAX_WAITS {
            advertiser.answered(registrar, Some(wait.clone()), now);
            now += Duration::from_secs(5);
            assert_eq!(advertiser.due(now).len(), 1);
        }
        advertiser.answered(registrar, Some(wait), now);
        assert_eq!(advertiser.next(), Some(now + REJECTED_REST));
    }

    #[test]
    fn registrars_named_in_answers_are_asked_too_three_to_a_bucket() {
        let first = peer();
        let mut advertiser = advertiser(&[(first, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        advertiser.due(start);
        let named: Vec<Dial> = (0..60)
            .map(|_| (peer(), vec![addr("/ip4/203.0.113.2/tcp/1")]))
            .collect();
        advertiser.answered(first, Some(confirmed(named)), start);
        let asked = advertiser.due(start);
        assert!(!asked.is_empty());
        let mut per_bucket = [0; BUCKETS];
        for registrar in advertiser.registrars.values() {
            if !matches!(registrar.state, State::Idle) {
                per_bucket[registrar.bucket] += 1;
            }
        }
        assert!(per_bucket.iter().all(|n| *n <= REGISTRARS_PER_BUCKET));
        assert!(per_bucket[0] == REGISTRARS_PER_BUCKET);
    }

    #[test]
    fn what_a_registrar_names_is_bounded_and_dialable() {
        let first = peer();
        let local = peer();
        let mut advertiser = Advertiser::new(
            local,
            SERVICE,
            b"advert".to_vec(),
            &[(first, vec![addr("/ip4/203.0.113.1/tcp/1")])],
        );
        let start = Instant::now();
        advertiser.due(start);
        let named: Vec<Dial> = vec![
            (local, vec![addr("/ip4/203.0.113.3/tcp/1")]),
            (peer(), vec![addr("/ip4/127.0.0.1/tcp/1")]),
            (peer(), vec![addr("/ip4/10.0.0.8/tcp/1")]),
            (peer(), vec![addr("/ip4/169.254.169.254/tcp/80")]),
            (peer(), vec![addr("/ip6/::1/tcp/1")]),
            (peer(), vec![addr("/ip6/fd00::1/tcp/1")]),
            (peer(), vec![addr("/ip4/203.0.113.3/udp/1/quic-v1")]),
            (peer(), vec![addr("/ip4/203.0.113.3/tcp/1/ws")]),
            (peer(), vec![]),
        ];
        advertiser.answered(first, Some(confirmed(named.clone())), start);
        assert_eq!(advertiser.registrars.len(), 1);

        for _ in 0..2 * MAX_REGISTRARS {
            advertiser.learn(peer(), &vec![addr("/ip4/203.0.113.2/tcp/1"); 9], false);
        }
        assert_eq!(advertiser.registrars.len(), MAX_REGISTRARS);
        assert!(
            advertiser
                .registrars
                .values()
                .all(|registrar| registrar.addrs.len() <= MAX_ADDRS_PER_PEER)
        );
    }

    #[test]
    fn a_test_network_at_private_addresses_is_advertised_on() {
        let first = peer();
        let mut advertiser = advertiser(&[(first, vec![addr("/ip4/127.0.0.1/tcp/1")])]);
        let start = Instant::now();
        assert_eq!(advertiser.due(start).len(), 1);
        let named = vec![(peer(), vec![addr("/ip4/127.0.0.1/tcp/2")])];
        advertiser.answered(first, Some(confirmed(named)), start);
        assert_eq!(advertiser.registrars.len(), 2);
    }

    #[test]
    fn a_silent_registrar_is_left_alone_longer_each_time_then_forgotten() {
        let bootstrap = peer();
        let mut advertiser = advertiser(&[(bootstrap, vec![addr("/ip4/203.0.113.1/tcp/1")])]);
        let start = Instant::now();
        advertiser.due(start);
        let named = peer();
        advertiser.answered(
            bootstrap,
            Some(confirmed(vec![(
                named,
                vec![addr("/ip4/203.0.113.2/tcp/1")],
            )])),
            start,
        );
        let mut now = start;
        let mut rest = FAILURE_REST;
        for _ in 1..MAX_FAILURES {
            assert!(advertiser.due(now).iter().any(|(peer, ..)| *peer == named));
            advertiser.answered(named, None, now);
            rest *= 2;
            assert!(
                advertiser
                    .due(now + rest - Duration::from_secs(1))
                    .iter()
                    .all(|(peer, ..)| *peer != named)
            );
            now += rest;
        }
        advertiser.due(now);
        advertiser.answered(named, None, now);
        assert!(!advertiser.registrars.contains_key(&named));

        for _ in 0..2 * MAX_FAILURES {
            now += MAX_FAILURE_REST + AD_LIFETIME;
            advertiser.due(now);
            advertiser.answered(bootstrap, None, now);
        }
        assert!(advertiser.registrars.contains_key(&bootstrap));
    }

    #[test]
    fn a_named_registrar_is_dialled_only_as_a_bootstrap_peer() {
        let bootstrap = peer();
        let mut advertiser = advertiser(&[(bootstrap, vec![addr("/dns4/boot.example/tcp/1")])]);
        let start = Instant::now();
        assert_eq!(advertiser.due(start).len(), 1);
        let named = vec![
            (peer(), vec![addr("/dns4/inside.example/tcp/2")]),
            (peer(), vec![addr("/ip4/10.0.0.1/tcp/2")]),
            (peer(), vec![addr("/ip4/203.0.113.2/tcp/2")]),
        ];
        advertiser.answered(bootstrap, Some(confirmed(named)), start);
        assert_eq!(advertiser.registrars.len(), 2);
    }

    #[test]
    fn peer_addresses_end_in_the_peer() {
        let id = peer();
        let full = addr(&format!("/ip4/203.0.113.1/tcp/9000/p2p/{id}"));
        assert_eq!(
            peer_address(&full).unwrap(),
            (id, addr("/ip4/203.0.113.1/tcp/9000"))
        );
        assert!(peer_address(&addr("/ip4/203.0.113.1/tcp/9000")).is_err());
        assert!(peer_address(&addr(&format!("/p2p/{id}"))).is_err());
    }

    #[test]
    fn only_addresses_a_stranger_can_dial_are_public() {
        for public in [
            "/ip4/8.8.8.8/tcp/1",
            "/ip4/198.51.100.7/tcp/1",
            "/ip6/2001:db8::1/tcp/1",
        ] {
            assert!(is_public(&addr(public)), "{public}");
        }
        for private in [
            "/ip4/0.0.0.0/tcp/1",
            "/ip4/127.0.0.1/tcp/1",
            "/ip4/192.168.1.4/tcp/1",
            "/ip4/172.17.0.2/tcp/1",
            "/ip4/100.64.0.1/tcp/1",
            "/ip4/8.8.8.8/tcp/0",
            "/ip4/8.8.8.8/udp/1",
            "/ip4/198.18.0.1/tcp/1",
            "/ip4/192.0.0.8/tcp/1",
            "/ip4/240.0.0.1/tcp/1",
            "/dns4/a.example/tcp/1",
            "/ip6/::ffff:10.0.0.1/tcp/1",
            "/ip6/::10.0.0.1/tcp/1",
            "/ip6/64:ff9b::a00:1/tcp/1",
            "/ip6/2002:a00:1::1/tcp/1",
            "/ip6/fe80::1/tcp/1",
        ] {
            assert!(!is_public(&addr(private)), "{private}");
        }
    }
}
