// SPDX-License-Identifier: AGPL-3.0-or-later

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ctutils::CtEq;
use sha2::{Digest, Sha256};
use std::io;

pub(super) const BOOTSTRAP_PREFIX: &str = "rf_boot_";
pub(crate) const BROWSER_BOOTSTRAP_PREFIX: &str = "rf_setup_";
pub(super) const SESSION_PREFIX: &str = "rf_admin_";
pub(crate) type SecretDigest = [u8; 32];

pub(crate) fn issued_secret(prefix: &str) -> io::Result<(String, SecretDigest)> {
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random)
        .map_err(|_| io::Error::other("could not generate an operator credential"))?;
    let token = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(random));
    Ok((token, digest(prefix, &random)))
}

pub(crate) fn parse_digest(token: &str, prefix: &str) -> Option<SecretDigest> {
    let encoded = token.strip_prefix(prefix)?;
    if encoded.len() != 43 {
        return None;
    }
    let random: [u8; 32] = URL_SAFE_NO_PAD.decode(encoded).ok()?.try_into().ok()?;
    Some(digest(prefix, &random))
}

pub(crate) fn matches_digest(expected: &[u8], actual: &SecretDigest) -> bool {
    <&[u8; 32]>::try_from(expected).is_ok_and(|expected| bool::from(expected.ct_eq(actual)))
}

fn digest(prefix: &str, random: &[u8; 32]) -> SecretDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"rusty-fluxer-operator-v1\0");
    hasher.update(prefix.as_bytes());
    hasher.update(random);
    hasher.finalize().into()
}

pub(crate) fn password_hash(password: &[u8]) -> io::Result<String> {
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|_| io::Error::other("could not generate an operator password salt"))?;
    Argon2::default()
        .hash_password_with_salt(password, &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| io::Error::other("could not hash the operator password"))
}

pub(super) fn verify_password(phc: &str, password: &[u8]) -> bool {
    PasswordHash::new(phc)
        .is_ok_and(|hash| Argon2::default().verify_password(password, &hash).is_ok())
}

pub(crate) fn valid_password(password: &[u8]) -> bool {
    (12..=1024).contains(&password.len())
        && !password
            .iter()
            .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        && std::str::from_utf8(password).is_ok()
}

pub(super) fn normalized_username(username: &str) -> Option<String> {
    (crate::local_auth::valid_username(username)
        || ((3..=32).contains(&username.len())
            && username.as_bytes()[0].is_ascii_alphanumeric()
            && username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))))
    .then(|| username.to_ascii_lowercase())
}
