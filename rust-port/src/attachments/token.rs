// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cryptographic envelope used by Fluxer's API-proxied attachment links.
//!
//! Opening the envelope verifies its claims. Resolve the hash in the live
//! session store, verify that it still belongs to the claimed user, and apply
//! current account policy. The wire scope is the user, channel, and attachment
//! IDs. Check the actual guild, channel, message, attachment ID, and exact
//! filename before opening stored bytes.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{aead, hmac};
use serde_json::{Value, json};
use std::io;

const KEY_LABEL: &[u8] = b"fluxer.attachment-media.v2";
const TAG_LEN: usize = 16;
const MAX_FEATURES: usize = 32;
const TTL_MS: u64 = 5 * 60 * 1000;

pub(crate) struct AttachmentTokens(aead::LessSafeKey);

pub(crate) struct IssuedAttachmentToken {
    pub(crate) token: String,
    pub(crate) expires_at_ms: u64,
}

pub(crate) struct AttachmentTokenClaims {
    user: String,
    session_hash: String,
    channel: String,
    attachment: String,
}

impl AttachmentTokens {
    pub(crate) fn new(secret: &[u8]) -> io::Result<Self> {
        if secret.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "attachment token secret is empty",
            ));
        }
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let key = hmac::sign(&hmac_key, KEY_LABEL);
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())
            .map_err(|_| io::Error::other("could not initialize attachment token encryption"))?;
        Ok(Self(aead::LessSafeKey::new(key)))
    }

    pub(crate) fn issue(
        &self,
        user_id: u64,
        session_hash: &[u8; 32],
        features: &[String],
        channel_id: u64,
        attachment_id: u64,
        now_ms: u64,
    ) -> io::Result<IssuedAttachmentToken> {
        if features.len() > MAX_FEATURES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many attachment token features",
            ));
        }
        let expires_at_ms = now_ms
            .checked_add(TTL_MS)
            .ok_or_else(|| io::Error::other("attachment token expiry is out of range"))?;
        let payload = json!({
            "u": user_id.to_string(),
            "s": URL_SAFE_NO_PAD.encode(session_hash),
            "f": features,
            "c": channel_id.to_string(),
            "a": attachment_id.to_string(),
            "expiresAt": expires_at_ms,
        });

        let mut iv = [0; aead::NONCE_LEN];
        getrandom::fill(&mut iv)
            .map_err(|_| io::Error::other("could not generate an attachment token nonce"))?;
        let mut bytes = iv.to_vec();
        serde_json::to_writer(&mut bytes, &payload)?;
        let tag = self
            .0
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::empty(),
                &mut bytes[aead::NONCE_LEN..],
            )
            .map_err(|_| io::Error::other("could not encrypt the attachment token"))?;
        bytes.extend_from_slice(tag.as_ref());
        Ok(IssuedAttachmentToken {
            token: URL_SAFE_NO_PAD.encode(bytes),
            expires_at_ms,
        })
    }

    pub(crate) fn open(&self, token: &str, now_ms: u64) -> Option<AttachmentTokenClaims> {
        // The strict engine rejects padding, other alphabets, and nonzero unused bits.
        let mut bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
        if bytes.len() <= aead::NONCE_LEN + TAG_LEN {
            return None;
        }
        let (iv, ciphertext) = bytes.split_at_mut(aead::NONCE_LEN);
        let nonce = aead::Nonce::try_assume_unique_for_key(iv).ok()?;
        let plaintext = self
            .0
            .open_in_place(nonce, aead::Aad::empty(), ciphertext)
            .ok()?;
        AttachmentTokenClaims::from_json(plaintext, now_ms)
    }
}

impl AttachmentTokenClaims {
    fn from_json(data: &[u8], now_ms: u64) -> Option<Self> {
        let payload = serde_json::from_slice::<Value>(data).ok()?;
        let expires_at = payload.get("expiresAt")?.as_f64()?;
        if !expires_at.is_finite() || now_ms as f64 > expires_at {
            return None;
        }
        let features = payload.get("f")?.as_array()?;
        if features.len() > MAX_FEATURES || !features.iter().all(Value::is_string) {
            return None;
        }
        Some(Self {
            user: snowflake(payload.get("u")?)?.to_owned(),
            session_hash: payload
                .get("s")?
                .as_str()
                .filter(|value| !value.is_empty())?
                .to_owned(),
            channel: snowflake(payload.get("c")?)?.to_owned(),
            attachment: snowflake(payload.get("a")?)?.to_owned(),
        })
    }

    /// Returns the user ID and hash for a lookup in the live session store.
    pub(crate) fn session(&self) -> Option<(u64, [u8; 32])> {
        if self.session_hash.len() != 43 {
            return None;
        }
        let user = canonical_id(&self.user)?;
        let hash = URL_SAFE_NO_PAD
            .decode(&self.session_hash)
            .ok()?
            .try_into()
            .ok()?;
        Some((user, hash))
    }

    /// Checks only the scope present in the token. Authorize the actual file separately.
    pub(crate) fn matches_attachment(&self, channel_id: u64, attachment_id: u64) -> bool {
        canonical_id(&self.channel) == Some(channel_id)
            && canonical_id(&self.attachment) == Some(attachment_id)
    }
}

fn snowflake(value: &Value) -> Option<&str> {
    let value = value.as_str()?;
    ((1..=20).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(value)
}

fn canonical_id(value: &str) -> Option<u64> {
    if value.len() > 1 && value.starts_with('0') {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"public token format test vector";
    const EXPIRY: u64 = 1_700_000_300_000;
    // Public fixture created by Node's HMAC/AES-GCM implementation using synthetic
    // account, file, and session IDs and IV bytes from 0 to 11.
    const NODE_FIXTURE: &str = concat!(
        "AAECAwQFBgcICQoLkup61KylMvaK76aSg9xvAx93T6E5eF9Fg_uzRGxRu9nVHjbwtPPbIjYFYyyHZGcD",
        "f6DFRl72M0ENPDaYcvAqQ5LN50g8Va1j-56qyRVCnFXk1lYGayMCmmf67sKoouKMPcEbEA2uCnfbODxM",
        "4TizcjUPh-6SoGGUjd4LP03y1EkUugL4jlsr1GBApEtv0RXV",
    );

    #[test]
    fn reads_upstream_ciphertext_and_expires_after_the_exact_deadline() {
        let tokens = AttachmentTokens::new(SECRET).unwrap();
        let claims = tokens.open(NODE_FIXTURE, EXPIRY).unwrap();
        assert_eq!(claims.session(), Some((12, [5; 32])));
        assert!(claims.matches_attachment(24, 36));
        assert!(!claims.matches_attachment(25, 36));
        assert!(!claims.matches_attachment(24, 37));
        assert!(tokens.open(NODE_FIXTURE, EXPIRY + 1).is_none());
        assert!(tokens.open(&format!("{NODE_FIXTURE}="), EXPIRY).is_none());
        let wrong_key = AttachmentTokens::new(b"a different public test key").unwrap();
        assert!(wrong_key.open(NODE_FIXTURE, EXPIRY).is_none());
    }

    #[test]
    fn issues_five_minute_tokens_with_independent_nonces() {
        let tokens = AttachmentTokens::new(SECRET).unwrap();
        let now = EXPIRY - TTL_MS;
        let first = tokens.issue(12, &[5; 32], &[], 24, 36, now).unwrap();
        let second = tokens.issue(12, &[5; 32], &[], 24, 36, now).unwrap();
        assert_eq!(first.expires_at_ms, EXPIRY);
        assert_ne!(first.token, second.token);
        let claims = tokens.open(&first.token, now).unwrap();
        assert_eq!(claims.session(), Some((12, [5; 32])));
        assert!(claims.matches_attachment(24, 36));
    }
}
