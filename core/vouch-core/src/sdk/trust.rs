//! Fleets, status lists and the root of trust.
//!
//! [`StatusList`] is the issuer's side of a list of cancelled credentials,
//! with the reference's refusal texts. Checking a credential against a list
//! is [`crate::status_list::check_credential_status`].

use std::fmt;

use serde_json::{json, Map, Value};

use crate::status_list::{decode_bitstring, encode_bitstring, DEFAULT_BITSTRING_LENGTH};

const PURPOSES: [&str; 3] = ["revocation", "suspension", "message"];

/// The lifetime of a status list credential when none is given: 30 days.
pub const DEFAULT_STATUS_LIST_VALID_SECONDS: i64 = 30 * 24 * 60 * 60;

/// A status list operation that was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListError(pub String);

impl fmt::Display for StatusListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StatusListError {}

fn refuse<T>(text: impl Into<String>) -> Result<T, StatusListError> {
    Err(StatusListError(text.into()))
}

/// The core's error without its "json error: " prefix.
fn core_text(error: crate::CoreError) -> StatusListError {
    let text = error.to_string();
    StatusListError(text.strip_prefix("json error: ").unwrap_or(&text).into())
}

fn check_purpose(purpose: &str) -> Result<(), StatusListError> {
    if PURPOSES.contains(&purpose) {
        return Ok(());
    }
    refuse(format!(
        "status_purpose must be one of ('revocation', 'suspension', 'message'), got '{purpose}'"
    ))
}

/// A list of bits, one per credential. A set bit means revoked, suspended or
/// message-bit-on. Bit `i` is the most significant bit first in byte `i / 8`.
#[derive(Debug, Clone)]
pub struct StatusList {
    id: String,
    purpose: String,
    bits: Vec<u8>,
    next_index: usize,
}

impl StatusList {
    /// A list published at `id`, with `purpose` ("revocation", "suspension"
    /// or "message") and 131,072 bits.
    pub fn new(id: &str, purpose: &str) -> Result<Self, StatusListError> {
        Self::with_length(id, purpose, DEFAULT_BITSTRING_LENGTH)
    }

    /// [`new`](Self::new) with `length` bits: at least 131,072, a multiple of 8.
    pub fn with_length(id: &str, purpose: &str, length: usize) -> Result<Self, StatusListError> {
        check_purpose(purpose)?;
        if length < DEFAULT_BITSTRING_LENGTH {
            return refuse(format!(
                "bitstring length must be at least {DEFAULT_BITSTRING_LENGTH} per BitstringStatusList §4.2, got {length}"
            ));
        }
        if !length.is_multiple_of(8) {
            return refuse(format!(
                "bitstring length must be a multiple of 8, got {length}"
            ));
        }
        if id.is_empty() {
            return refuse("status_list_id is required");
        }
        Ok(Self {
            id: id.into(),
            purpose: purpose.into(),
            bits: vec![0; length / 8],
            next_index: 0,
        })
    }

    /// Read a list from its `encodedList`. Verify the list credential's proof
    /// first.
    pub fn decode(encoded: &str, id: &str, purpose: &str) -> Result<Self, StatusListError> {
        let mut list = Self::new(id, purpose)?;
        list.bits = decode_bitstring(encoded).map_err(core_text)?;
        Ok(list)
    }

    pub fn status_list_id(&self) -> &str {
        &self.id
    }

    pub fn status_purpose(&self) -> &str {
        &self.purpose
    }

    /// The number of bits.
    pub fn length(&self) -> usize {
        self.bits.len() * 8
    }

    /// The next unused index.
    pub fn allocate_index(&mut self) -> Result<usize, StatusListError> {
        if self.next_index >= self.length() {
            return refuse(format!(
                "status list exhausted: all {} indices allocated",
                self.length()
            ));
        }
        self.next_index += 1;
        Ok(self.next_index - 1)
    }

    fn check_index(&self, index: i64) -> Result<usize, StatusListError> {
        match usize::try_from(index) {
            Ok(i) if i < self.length() => Ok(i),
            _ => refuse(format!("index {index} out of range [0, {})", self.length())),
        }
    }

    pub fn set_status(&mut self, index: i64, value: bool) -> Result<(), StatusListError> {
        let i = self.check_index(index)?;
        let bit = 1u8 << (7 - i % 8);
        if value {
            self.bits[i / 8] |= bit;
        } else {
            self.bits[i / 8] &= !bit;
        }
        Ok(())
    }

    pub fn get_status(&self, index: i64) -> Result<bool, StatusListError> {
        let i = self.check_index(index)?;
        Ok(self.bits[i / 8] & (1 << (7 - i % 8)) != 0)
    }

    pub fn revoke(&mut self, index: i64) -> Result<(), StatusListError> {
        self.set_status(index, true)
    }

    pub fn reinstate(&mut self, index: i64) -> Result<(), StatusListError> {
        self.set_status(index, false)
    }

    pub fn is_set(&self, index: i64) -> Result<bool, StatusListError> {
        self.get_status(index)
    }

    /// The `encodedList` text, the same in every language.
    pub fn encode(&self) -> Result<String, StatusListError> {
        encode_bitstring(&self.bits).map_err(core_text)
    }

    /// Everything needed to build this list again, the next index included.
    pub fn to_state_dict(&self) -> Result<Value, StatusListError> {
        Ok(json!({
            "version": 1,
            "status_list_id": self.id,
            "status_purpose": self.purpose,
            "length": self.length(),
            "next_index": self.next_index,
            "encoded_list": self.encode()?,
        }))
    }

    /// A list from [`to_state_dict`](Self::to_state_dict).
    pub fn from_state_dict(state: &Value) -> Result<Self, StatusListError> {
        let Some(state) = state.as_object() else {
            return refuse("state must be a dict");
        };
        let missing: Vec<String> = [
            "status_list_id",
            "status_purpose",
            "length",
            "next_index",
            "encoded_list",
        ]
        .iter()
        .filter(|k| !state.contains_key(**k))
        .map(|k| format!("'{k}'"))
        .collect();
        if !missing.is_empty() {
            return refuse(format!(
                "state dict missing required keys: [{}]",
                missing.join(", ")
            ));
        }
        let text = |name: &str| state[name].as_str().unwrap_or("");
        let mut list = Self::decode(
            text("encoded_list"),
            text("status_list_id"),
            text("status_purpose"),
        )?;
        if state["length"].as_u64() != Some(list.length() as u64) {
            return refuse(format!(
                "length mismatch: state declares {}, decoded bitstring has {}",
                state["length"],
                list.length()
            ));
        }
        let next = &state["next_index"];
        let Some(next) = next.as_i64() else {
            return refuse("next_index must be an integer");
        };
        match usize::try_from(next) {
            Ok(n) if n <= list.length() => list.next_index = n,
            _ => {
                return refuse(format!(
                    "next_index {next} out of range [0, {}]",
                    list.length()
                ))
            }
        }
        Ok(list)
    }
}

/// The unsigned BitstringStatusListCredential for `list`, to be signed with a
/// Data Integrity proof. `valid_from` is a protocol time.
pub fn build_status_list_credential(
    issuer_did: &str,
    list: &StatusList,
    credential_id: Option<&str>,
    valid_seconds: i64,
    valid_from: &str,
) -> Result<Value, StatusListError> {
    if valid_seconds <= 0 {
        return refuse("valid_seconds must be a whole number of seconds greater than zero");
    }
    let from = crate::time::iso_to_epoch_seconds(valid_from).map_err(core_text)?;
    let until = from
        .checked_add(valid_seconds)
        .filter(|t| *t < 253_402_300_800)
        .ok_or_else(|| StatusListError("date value out of range".into()))?;
    let id = credential_id.unwrap_or(list.status_list_id());
    Ok(json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": id,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": issuer_did,
        "validFrom": crate::time::epoch_seconds_to_iso(from),
        "validUntil": crate::time::epoch_seconds_to_iso(until),
        "credentialSubject": {
            "id": format!("{id}#list"),
            "type": "BitstringStatusList",
            "statusPurpose": list.status_purpose(),
            "encodedList": list.encode()?,
        },
    }))
}

/// The `credentialStatus` of a credential that points at bit
/// `status_list_index` of the list published at `status_list_credential`.
pub fn build_status_list_entry(
    status_list_credential: &str,
    status_list_index: i64,
    status_purpose: &str,
    entry_id: Option<&str>,
) -> Result<Value, StatusListError> {
    check_purpose(status_purpose)?;
    if status_list_index < 0 {
        return refuse("status_list_index must be non-negative");
    }
    if status_list_credential.is_empty() {
        return refuse("status_list_credential URL is required");
    }
    let id = match entry_id {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => format!("{status_list_credential}#{status_list_index}"),
    };
    let mut entry = Map::new();
    entry.insert("id".into(), id.into());
    entry.insert("type".into(), "BitstringStatusListEntry".into());
    entry.insert("statusPurpose".into(), status_purpose.into());
    entry.insert(
        "statusListIndex".into(),
        status_list_index.to_string().into(),
    );
    entry.insert("statusListCredential".into(), status_list_credential.into());
    Ok(Value::Object(entry))
}
