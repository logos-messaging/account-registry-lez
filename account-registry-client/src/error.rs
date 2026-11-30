use account_log::AccountLogError;

use crate::Zone;

#[derive(Debug, thiserror::Error)]
pub enum LezAccountRegError {
    #[error("invalid sequencer URL: {0}")]
    Url(#[from] url::ParseError),
    #[error("talking to the sequencer: {0}")]
    Transport(#[from] ureq::Error),
    #[error("the sequencer refused the call: {message} (code {code})")]
    Rpc { code: i32, message: String },
    #[error("unexpected response from the sequencer: {0}")]
    Response(#[from] serde_json::Error),
    #[error("building the transaction: {0}")]
    Transaction(#[from] lee::error::LeeError),
    #[error("invalid log: {0}")]
    Log(#[from] AccountLogError),
    #[error("the chain returned a log that does not verify for this address: {0}")]
    Unverified(AccountLogError),
    #[error("the log does not extend the one on chain; fetch and rebuild it")]
    NotAnExtension,
    #[error("the log exceeds the registry's {0}-byte limit")]
    TooLarge(usize),
    #[error("the sequencer is on zone {found}, not {expected}")]
    WrongZone { expected: Zone, found: Zone },
    #[error("writing needs a fee payer; see Registry::with_payer")]
    NoPayer,
    #[error("another write landed first; fetch and rebuild the log")]
    Conflict,
    #[error("the transaction did not take effect in time")]
    Timeout,
    #[error("relay submission: {0}")]
    Relay(String),
}
