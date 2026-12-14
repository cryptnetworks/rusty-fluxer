// SPDX-License-Identifier: AGPL-3.0-or-later
//! Versioned, resource-bounded password policy. Opaque tokens use separate digests.
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use std::{io, sync::Mutex};

pub(crate) const MEMORY_KIB: u32 = 32768;
pub(crate) const PASSES: u32 = 3;
pub(crate) const LANES: u32 = 1;
const OUTPUT_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
// ponytail: one KDF at a time bounds accepted legacy 128-MiB hashes under the
// 256-MiB deployment profile; use a measured weighted budget for more throughput.
// Existing request-worker permits bound the number of waiting HTTP workers.
static WORKER: Mutex<()> = Mutex::new(());

pub(crate) struct Verified {
    pub(crate) replacement: Option<String>,
}

pub(crate) fn supported(phc: &str) -> bool {
    let Some((parameters, _)) = phc
        .strip_prefix("$argon2id$v=19$")
        .and_then(|hash| hash.split_once('$'))
    else {
        return false;
    };
    let mut pairs = parameters.split(',');
    for (name, maximum) in [("m=", 131072), ("t=", 10), ("p=", 8)] {
        let value = pairs
            .next()
            .and_then(|p| p.strip_prefix(name))
            .and_then(|v| v.parse::<u32>().ok());
        if !value.is_some_and(|v| (1..=maximum).contains(&v)) {
            return false;
        }
    }
    pairs.next().is_none() && PasswordHash::new(phc).is_ok()
}

fn parsed(phc: &str) -> Option<(PasswordHash, Params)> {
    if !supported(phc) {
        return None;
    }
    let hash = PasswordHash::new(phc).ok()?;
    let params = Params::try_from(&hash).ok()?;
    Some((hash, params))
}

fn hash_with(password: &[u8], params: Params) -> io::Result<String> {
    let mut salt = [0u8; SALT_BYTES];
    getrandom::fill(&mut salt).map_err(|_| io::Error::other("Password salt generation failed"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password, &salt)
        .map(|value| value.to_string())
        .map_err(|_| io::Error::other("Password hashing failed"))
}

pub(crate) fn hash(password: &[u8]) -> io::Result<String> {
    let _permit = WORKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let params =
        Params::new(MEMORY_KIB, PASSES, LANES, Some(OUTPUT_BYTES)).map_err(io::Error::other)?;
    hash_with(password, params)
}

pub(crate) fn verify(phc: &str, password: &[u8]) -> bool {
    let Some((hash, _)) = parsed(phc) else {
        return false;
    };
    let _permit = WORKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Argon2::default().verify_password(password, &hash).is_ok()
}

/// No replacement is computed before the supplied password verifies. Preserve
/// any greater memory/pass/lane/output cost instead of silently downgrading it.
pub(crate) fn verify_and_rehash(phc: &str, password: &[u8]) -> io::Result<Option<Verified>> {
    let Some((hash, params)) = parsed(phc) else {
        return Ok(None);
    };
    let _permit = WORKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if Argon2::default().verify_password(password, &hash).is_err() {
        return Ok(None);
    }
    let output = params.output_len().unwrap_or(OUTPUT_BYTES);
    let salt_len = hash.salt.as_ref().map_or(0, |salt| salt.len());
    let replacement = if params.m_cost() < MEMORY_KIB
        || params.t_cost() < PASSES
        || output < OUTPUT_BYTES
        || salt_len < SALT_BYTES
    {
        let upgraded = Params::new(
            params.m_cost().max(MEMORY_KIB),
            params.t_cost().max(PASSES),
            params.p_cost().max(LANES),
            Some(output.max(OUTPUT_BYTES)),
        )
        .map_err(io::Error::other)?;
        Some(hash_with(password, upgraded)?)
    } else {
        None
    };
    Ok(Some(Verified { replacement }))
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWORD: &[u8] = b"ordinary synthetic passphrase";
    #[test]
    fn independent_password_records_have_unique_128_bit_salts_and_explicit_cost() {
        let a = hash(PASSWORD).unwrap();
        let b = hash(PASSWORD).unwrap();
        let (a_hash, p) = parsed(&a).unwrap();
        let (b_hash, _) = parsed(&b).unwrap();
        assert!(a != b && a_hash.salt != b_hash.salt);
        assert_eq!(a_hash.salt.as_ref().unwrap().len(), 16);
        assert_eq!(
            (p.m_cost(), p.t_cost(), p.p_cost()),
            (MEMORY_KIB, PASSES, LANES)
        );
        assert!(verify(&a, PASSWORD) && verify(&b, PASSWORD));
        assert!(!verify(&a, b"incorrect synthetic password"));
    }
    #[test]
    fn legacy_password_is_accepted_and_only_verified_password_can_upgrade() {
        let legacy = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, Some(32)).unwrap(),
        )
        .hash_password_with_salt(PASSWORD, b"legacy-public-salt")
        .unwrap()
        .to_string();
        assert!(
            verify_and_rehash(&legacy, b"incorrect synthetic password")
                .unwrap()
                .is_none()
        );
        let upgraded = verify_and_rehash(&legacy, PASSWORD)
            .unwrap()
            .unwrap()
            .replacement
            .unwrap();
        assert!(verify(&upgraded, PASSWORD));
        assert!(
            verify_and_rehash(&upgraded, PASSWORD)
                .unwrap()
                .unwrap()
                .replacement
                .is_none()
        );
        assert!(
            Argon2::default()
                .verify_password(PASSWORD, &PasswordHash::new(&upgraded).unwrap())
                .is_ok()
        );
    }
    #[test]
    fn stronger_existing_costs_are_not_downgraded() {
        let stronger = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(65536, 3, 4, Some(32)).unwrap(),
        )
        .hash_password_with_salt(PASSWORD, b"public-strong-salt")
        .unwrap()
        .to_string();
        assert!(
            verify_and_rehash(&stronger, PASSWORD)
                .unwrap()
                .unwrap()
                .replacement
                .is_none()
        );
    }
}
