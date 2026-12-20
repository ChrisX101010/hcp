//! Experimental Lab02 signature verification over an immutable in-memory snapshot.
//!
//! The caller supplies trusted keys, an expected target and an expected epoch.
//! A valid pair authenticates these bytes only. Schema validation, persistent
//! rollback protection and any permission to use a device are separate checks.
//! Never reopen a path in place of the bytes that were verified.

use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, ML_DSA_65};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN: &[u8] = b"HCP-LAB/package/v2/Ed25519+ML-DSA-65\0";
const MAX_BYTES: usize = 32 * 1024 * 1024;
const PROOF_LEN: usize = 64 + 3309;

/// Raw public keys supplied by the local policy, never taken from the package.
pub struct Pins {
    pub ed25519: [u8; 32],
    pub ml_dsa_65: [u8; 1952],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    Profile,
    Signature,
}

fn field(buf: &mut Vec<u8>, bytes: &[u8]) {
    // Called only after bounding both path and target length.
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn message(
    files: &BTreeMap<String, Vec<u8>>,
    target: &str,
    epoch: u64,
) -> Result<Vec<u8>, ProofError> {
    if !(1..=4096).contains(&files.len())
        || !(1..=64).contains(&target.len())
        || !target
            .bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        || !(1..=i64::MAX as u64).contains(&epoch)
    {
        return Err(ProofError::Profile);
    }
    let mut remaining = MAX_BYTES;
    let mut aliases = BTreeSet::new();
    let mut buf = DOMAIN.to_vec();
    field(&mut buf, target.as_bytes());
    buf.extend_from_slice(&epoch.to_be_bytes());
    for (name, data) in files {
        if !(1..160).contains(&name.len())
            || !name.is_ascii()
            || name.split('/').any(|part| matches!(part, "" | "." | ".."))
            || name.bytes().any(|b| b.is_ascii_control() || b == b'\\')
            || !aliases.insert(name.to_ascii_lowercase())
        {
            return Err(ProofError::Profile);
        }
        remaining = remaining
            .checked_sub(data.len())
            .ok_or(ProofError::Profile)?;
        field(&mut buf, name.as_bytes());
        buf.extend_from_slice(&Sha384::digest(data));
    }
    Ok(buf)
}

/// Require both detached signatures over the same Lab02 message.
/// The input map must be built from unique names with bounded reads.
pub fn verify_signatures(
    files: &BTreeMap<String, Vec<u8>>,
    expected_target: &str,
    expected_epoch: u64,
    proof: &[u8],
    pins: &Pins,
) -> Result<(), ProofError> {
    if proof.len() != PROOF_LEN {
        return Err(ProofError::Profile);
    }
    let data = message(files, expected_target, expected_epoch)?;
    let (ed, pq) = proof.split_at(64);
    UnparsedPublicKey::new(&ED25519, &pins.ed25519[..])
        .verify(&data, ed)
        .map_err(|_| ProofError::Signature)?;
    UnparsedPublicKey::new(&ML_DSA_65, &pins.ml_dsa_65[..])
        .verify(&data, pq)
        .map_err(|_| ProofError::Signature)
}
