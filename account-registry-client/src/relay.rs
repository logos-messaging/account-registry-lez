//! What a client sends an account relay: a signed log for the relay to publish to the registry,
//! paying the fee itself.
//!
//! The log authorizes its own write, so a relay can neither forge nor alter one, only decline it.
//! A client therefore sends and forgets, then waits for the log on chain with
//! [`Registry::await_append`](crate::Registry::await_append), and falls back to paying itself if
//! it does not appear.
//!
//! A submission reaches a relay over libp2p, on `/logos/accounts/relay/1.0.0` as one
//! varint-framed message; `account-registry-relay` has the transport.
//!
//! A relay advertises itself on libp2p service discovery under the same name, with
//! [`service_data`] saying which registry it publishes to and which credentials it takes.
//! [`candidates`] reads the relays for a registry out of what a lookup returned.

use account_log::{AccountAddr, SignedAccountLog};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{AccountId, LezAccountRegError};

/// The submission format's version.
pub const RELAY_REQUEST_VERSION: u8 = 1;

/// One submission: the log the client wants published under `addr`, and its credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRequest {
    pub version: u8,
    /// The account's address, as its 64-character hex.
    pub addr: String,
    /// `SignedAccountLog::to_bytes()`, in standard base64.
    pub log: String,
    #[serde(default)]
    pub auth: RelayAuth,
}

/// Credentials for a relay that does not serve everyone. `kind` names how `payload` is checked;
/// an empty `kind` is no credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAuth {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub payload: String,
}

/// A relay's answer. Accepting a submission is no promise to publish it: only the chain
/// says whether it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReply {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RelayRequest {
    #[must_use]
    pub fn new(addr: &AccountAddr, log: &SignedAccountLog, auth: RelayAuth) -> Self {
        Self {
            version: RELAY_REQUEST_VERSION,
            addr: addr.to_string(),
            log: STANDARD.encode(log.to_bytes()),
            auth,
        }
    }

    /// The submission as it goes on the wire.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a request serializes")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LezAccountRegError> {
        let request: Self = serde_json::from_slice(bytes)?;
        if request.version != RELAY_REQUEST_VERSION {
            return Err(LezAccountRegError::Relay(format!(
                "submission version {} is not {RELAY_REQUEST_VERSION}",
                request.version
            )));
        }
        Ok(request)
    }

    /// The address and log, after checking that the address signed the log.
    pub fn decode(&self) -> Result<(AccountAddr, SignedAccountLog), LezAccountRegError> {
        let addr: AccountAddr = self
            .addr
            .parse()
            .map_err(|_| LezAccountRegError::Relay(format!("{} is not an address", self.addr)))?;
        let bytes = STANDARD
            .decode(&self.log)
            .map_err(|_| LezAccountRegError::Relay("the log is not base64".into()))?;
        let log = SignedAccountLog::from_bytes(&bytes)?;
        log.verify(&addr)?;
        Ok((addr, log))
    }
}

/// The relay's libp2p protocol, and the service relays advertise on libp2p service discovery.
pub const PROTOCOL: &str = "/logos/accounts/relay/1.0.0";

/// The most (registry, credentials) pairs one advertisement names: libp2p caps a service's data.
pub const MAX_ADVERTISED_PAIRS: usize = 8;
const PAIR_DIGEST_BYTES: usize = 3;
/// The most relays [`candidates`] returns, and addresses for each.
const MAX_CANDIDATES: usize = 8;
const MAX_CANDIDATE_ADDRS: usize = 8;

fn pair_digest(registry: &AccountId, auth_kind: &str) -> [u8; PAIR_DIGEST_BYTES] {
    let pair = format!("{}/{auth_kind}", hex::encode(registry.value()));
    let mut digest = [0; PAIR_DIGEST_BYTES];
    digest.copy_from_slice(&Sha256::digest(pair.as_bytes())[..PAIR_DIGEST_BYTES]);
    digest
}

/// What a relay of `registry` taking `auth_kinds` credentials advertises as its service data: a
/// short digest of each (registry, kind) pair, in unpadded base64, as RLN membership allocators
/// advertise the registries and auth types they serve. A client looks for the pair it needs
/// with [`advertises`].
pub fn service_data(
    registry: &AccountId,
    auth_kinds: &[&str],
) -> Result<String, LezAccountRegError> {
    let mut digests: Vec<_> = auth_kinds
        .iter()
        .map(|kind| pair_digest(registry, kind))
        .collect();
    digests.sort_unstable();
    digests.dedup();
    if digests.len() > MAX_ADVERTISED_PAIRS {
        return Err(LezAccountRegError::Relay(format!(
            "an advertisement names at most {MAX_ADVERTISED_PAIRS} kinds of credentials, not {}",
            digests.len()
        )));
    }
    Ok(STANDARD_NO_PAD.encode(digests.concat()))
}

/// Whether `data`, a relay's advertised service data, names `registry` with `auth_kind`
/// credentials. A digest is 3 bytes, so a match is a hint: the relay itself has the last word.
#[must_use]
pub fn advertises(data: &[u8], registry: &AccountId, auth_kind: &str) -> bool {
    let want = pair_digest(registry, auth_kind);
    STANDARD_NO_PAD
        .decode(data)
        .is_ok_and(|digests| digests.as_chunks().0.contains(&want))
}

/// A relay found through discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    #[serde(rename = "peerId")]
    pub peer_id: String,
    /// The multiaddrs it is dialled on.
    pub addrs: Vec<String>,
}

/// The relays for `registry` taking `auth_kind` credentials among `records`, the JSON array
/// `libp2p_module` answers `discoLookup` of [`PROTOCOL`] with: `{peerId, addrs, services:
/// [{id, data}]}`, each `data` in base64. A relay is listed once, and one without addresses not
/// at all. `libp2p_module` checked each record's signature; nothing here vouches for the relay.
#[must_use]
pub fn candidates(
    records: &serde_json::Value,
    registry: &AccountId,
    auth_kind: &str,
) -> Vec<Candidate> {
    let text = |value: &serde_json::Value, key: &str| {
        value.get(key).and_then(|v| v.as_str()).map(str::to_owned)
    };
    let list = |value: &serde_json::Value, key: &str| {
        value
            .get(key)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };
    let mut found: Vec<Candidate> = Vec::new();
    for record in records.as_array().map_or(&[][..], Vec::as_slice) {
        if found.len() == MAX_CANDIDATES {
            break;
        }
        let Some(peer_id) = text(record, "peerId") else {
            continue;
        };
        let listed = list(record, "services").iter().any(|service| {
            text(service, "id").as_deref() == Some(PROTOCOL)
                && text(service, "data")
                    .and_then(|data| STANDARD.decode(data).ok())
                    .is_some_and(|data| advertises(&data, registry, auth_kind))
        });
        let addrs: Vec<String> = list(record, "addrs")
            .iter()
            .filter_map(|addr| addr.as_str().map(str::to_owned))
            .take(MAX_CANDIDATE_ADDRS)
            .collect();
        if listed && !addrs.is_empty() && found.iter().all(|c| c.peer_id != peer_id) {
            found.push(Candidate { peer_id, addrs });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use account_log::{AccountLogDraft, Context, Ed25519SigningKey, EntryData};

    use super::*;
    use crate::sign;

    fn signed() -> (AccountAddr, SignedAccountLog) {
        let key = Ed25519SigningKey::generate();
        let mut draft = AccountLogDraft::new();
        let data = EntryData::Text("Saro".into());
        draft
            .add(Context::literal("profile.displayname"), data)
            .unwrap();
        let log = sign(&key, draft.log()).unwrap();
        (AccountAddr::from(key.verifying_key()), log)
    }

    #[test]
    fn a_submission_round_trips_and_verifies() {
        let (addr, log) = signed();
        let request = RelayRequest::new(&addr, &log, RelayAuth::default());
        let back = RelayRequest::from_bytes(&request.to_bytes()).unwrap();
        assert_eq!(back, request);
        assert_eq!(back.decode().unwrap(), (addr, log));
    }

    #[test]
    fn a_log_under_another_address_is_refused() {
        let (_, log) = signed();
        let (other, _) = signed();
        let request = RelayRequest::new(&other, &log, RelayAuth::default());
        assert!(matches!(request.decode(), Err(LezAccountRegError::Log(_))));
    }

    #[test]
    fn another_version_is_refused() {
        let (addr, log) = signed();
        let mut request = RelayRequest::new(&addr, &log, RelayAuth::default());
        request.version = 2;
        assert!(matches!(
            RelayRequest::from_bytes(&request.to_bytes()),
            Err(LezAccountRegError::Relay(_))
        ));
    }

    #[test]
    fn missing_credentials_read_as_none() {
        let (addr, log) = signed();
        let request = RelayRequest::new(&addr, &log, RelayAuth::default());
        let json = format!(
            r#"{{"version":1,"addr":"{}","log":"{}"}}"#,
            request.addr, request.log
        );
        assert_eq!(
            RelayRequest::from_bytes(json.as_bytes()).unwrap().auth,
            RelayAuth::default()
        );
    }

    const REGISTRY: AccountId = AccountId::new([0xd; 32]);
    const OTHER: AccountId = AccountId::new([0xa; 32]);

    #[test]
    fn service_data_names_each_pair_once_and_fits_libp2p() {
        let data = service_data(&REGISTRY, &["", "token", ""]).unwrap();
        assert_eq!(data.len(), 8);
        for kind in ["", "token"] {
            assert!(advertises(data.as_bytes(), &REGISTRY, kind), "{kind}");
        }
        assert!(!advertises(data.as_bytes(), &REGISTRY, "keycard"));
        assert!(!advertises(data.as_bytes(), &OTHER, ""));
        assert!(!advertises(b"", &REGISTRY, ""));
        assert!(!advertises(b"not*base64", &REGISTRY, ""));

        let kinds: Vec<String> = (0..9).map(|i| format!("k{i}")).collect();
        let kinds: Vec<&str> = kinds.iter().map(String::as_str).collect();
        assert_eq!(service_data(&REGISTRY, &kinds[..8]).unwrap().len(), 32);
        assert!(service_data(&REGISTRY, &kinds).is_err());
    }

    #[test]
    fn service_data_is_what_an_allocator_would_advertise_for_the_pair() {
        // sha256("0d…0d/")[..3] and sha256("0d…0d/token")[..3], sorted, in unpadded base64.
        let open = Sha256::digest(format!("{}/", "0d".repeat(32)));
        let token = Sha256::digest(format!("{}/token", "0d".repeat(32)));
        let mut digests = [open[..3].to_vec(), token[..3].to_vec()];
        digests.sort();
        assert_eq!(
            service_data(&REGISTRY, &["token", ""]).unwrap(),
            STANDARD_NO_PAD.encode(digests.concat())
        );
    }

    #[test]
    fn candidates_are_the_relays_advertising_the_pair() {
        let data = |registry: &AccountId, kind: &str| {
            STANDARD.encode(service_data(registry, &[kind]).unwrap())
        };
        let record = |peer: &str, service: &str, data: String| {
            serde_json::json!({
                "peerId": peer,
                "seqNo": 1,
                "addrs": ["/ip4/203.0.113.1/tcp/9010"],
                "services": [{ "id": service, "data": data }],
            })
        };
        let mut addressless = record("E", PROTOCOL, data(&REGISTRY, ""));
        addressless["addrs"] = serde_json::json!([]);
        let records = serde_json::json!([
            record("A", PROTOCOL, data(&REGISTRY, "")),
            record("A", PROTOCOL, data(&REGISTRY, "")),
            record("B", PROTOCOL, data(&REGISTRY, "token")),
            record("C", PROTOCOL, data(&OTHER, "")),
            record("D", "/another/1.0.0", data(&REGISTRY, "")),
            addressless,
            record("F", PROTOCOL, "not base64".into()),
            "a string",
            { "peerId": 7 },
        ]);
        assert_eq!(
            candidates(&records, &REGISTRY, ""),
            vec![Candidate {
                peer_id: "A".into(),
                addrs: vec!["/ip4/203.0.113.1/tcp/9010".into()],
            }]
        );
        assert_eq!(candidates(&records, &REGISTRY, "token")[0].peer_id, "B");
        assert!(candidates(&serde_json::json!({}), &REGISTRY, "").is_empty());

        let many: Vec<_> = (0..20)
            .map(|i| record(&format!("P{i}"), PROTOCOL, data(&REGISTRY, "")))
            .collect();
        assert_eq!(
            candidates(&serde_json::json!(many), &REGISTRY, "").len(),
            MAX_CANDIDATES
        );
    }
}
