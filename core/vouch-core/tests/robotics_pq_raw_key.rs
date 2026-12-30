#![cfg(feature = "std")]

//! A raw ML-DSA-44 public key is read as the key whatever its first byte is.
//! About one key in 256 begins with the byte `{`, which a key map also begins
//! with; such a key must still verify its robot credentials.

use serde_json::json;

use vouch_core::pq::MlDsaKeyPair;
use vouch_core::robotics_json as rj;

const NOW: &str = "2026-06-01T00:00:00Z";

fn key_starting_with(byte: u8) -> MlDsaKeyPair {
    for _ in 0..50_000 {
        let k = MlDsaKeyPair::generate(vouch_core::pq::MlDsaLevel::L44).unwrap();
        if k.public_key()[0] == byte {
            return k;
        }
    }
    panic!("no ML-DSA-44 key starting with {byte:#04x} in 50,000 tries");
}

fn signed_with(ml: &MlDsaKeyPair) -> (String, Vec<u8>) {
    let seed = [7u8; 32];
    let ed_public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
        .to_vec();
    let body = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": ["VerifiableCredential", "RobotIdentityCredential"],
        "issuer": "did:web:robot.example.com",
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": "did:web:robot.example.com", "serial": "SN-000123"}
    });
    let signed = rj::sign_pq(
        &body.to_string(),
        &seed,
        &ml.secret_key(),
        &ml.public_key(),
        "2026-01-02T00:00:00Z",
    )
    .unwrap();
    (signed, ed_public)
}

#[test]
fn a_raw_key_starting_with_a_brace_verifies() {
    let ml = key_starting_with(b'{');
    let (signed, ed) = signed_with(&ml);
    let ok = rj::verify_robot_credential(
        &signed,
        &ed,
        Some(&ml.public_key()),
        Some("did:web:robot.example.com"),
        NOW,
        true,
    )
    .unwrap();
    assert!(ok);
}

#[test]
fn a_raw_key_starting_with_a_brace_still_refuses_a_tampered_credential() {
    let ml = key_starting_with(b'{');
    let (signed, ed) = signed_with(&ml);
    let tampered = signed.replace("SN-000123", "SN-999999");
    let ok = rj::verify_robot_credential(
        &tampered,
        &ed,
        Some(&ml.public_key()),
        Some("did:web:robot.example.com"),
        NOW,
        true,
    )
    .unwrap();
    assert!(!ok);
}

#[test]
fn a_key_map_still_picks_the_issuers_entry() {
    let ml = key_starting_with(b'{');
    let (signed, ed) = signed_with(&ml);
    let multikey = vouch_core::multikey::encode_mldsa_public(&ml.public_key()).unwrap();
    let map = json!({"did:web:robot.example.com": multikey}).to_string();
    let ok = rj::verify_robot_credential(
        &signed,
        &ed,
        Some(map.as_bytes()),
        Some("did:web:robot.example.com"),
        NOW,
        true,
    )
    .unwrap();
    // A map naming another issuer never verifies.
    let wrong = json!({"did:web:other.example.com": multikey}).to_string();
    let wrong_ok = rj::verify_robot_credential(
        &signed,
        &ed,
        Some(wrong.as_bytes()),
        Some("did:web:robot.example.com"),
        NOW,
        true,
    )
    .unwrap();
    assert!(!wrong_ok);
    assert!(ok);
}
