// SPDX-License-Identifier: AGPL-3.0-or-later

pub(crate) mod storage;

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::STANDARD},
};
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, prost::Message};
use serde_json::Value;
use std::{borrow::Cow, sync::LazyLock};

const MAX_SNAPSHOT_BYTES: usize = 512 * 1024;
const MAX_ENCODED_LENGTH: usize = MAX_SNAPSHOT_BYTES.div_ceil(3) * 4;
// Allow the full encoded snapshot and a bounded JSON envelope for the settings route.
pub(crate) const MAX_REQUEST_BYTES: usize = MAX_ENCODED_LENGTH + 16 * 1024;
const DECODE_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);
static DESCRIPTOR: LazyLock<MessageDescriptor> = LazyLock::new(|| {
    DescriptorPool::decode(
        include_bytes!(concat!(env!("OUT_DIR"), "/synced_preferences.bin")).as_slice(),
    )
    .expect("the pinned preference schemas were compiled at build time")
    .get_message_by_name("fluxer.user.preferences.v1.SyncedPreferences")
    .expect("the pinned preference descriptor contains SyncedPreferences")
});

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SnapshotError {
    EncodedLength,
    TooLarge,
    InvalidFormat,
}

pub(crate) fn validate_encoding(encoded: &str) -> Result<(), SnapshotError> {
    if encoded.len() > MAX_ENCODED_LENGTH {
        return Err(SnapshotError::EncodedLength);
    }
    let unpadded = encoded.trim_end_matches('=');
    let padding = encoded.len() - unpadded.len();
    if padding > 2
        || !unpadded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_'))
    {
        return Err(SnapshotError::InvalidFormat);
    }
    Ok(())
}

pub(crate) fn canonical_snapshot(encoded: &str) -> Result<Vec<u8>, SnapshotError> {
    let padding = encoded.len() - encoded.trim_end_matches('=').len();
    if (encoded.len() * 3 / 4).saturating_sub(padding) > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::TooLarge);
    }
    let encoded = if encoded.contains(['-', '_']) {
        Cow::Owned(encoded.replace('-', "+").replace('_', "/"))
    } else {
        Cow::Borrowed(encoded)
    };
    let bytes = DECODE_BASE64
        .decode(encoded.as_ref())
        .map_err(|_| SnapshotError::InvalidFormat)?;
    let snapshot = DynamicMessage::decode(DESCRIPTOR.clone(), bytes.as_slice())
        .map_err(|_| SnapshotError::InvalidFormat)?
        .encode_to_vec();
    if snapshot.len() > MAX_SNAPSHOT_BYTES {
        return Err(SnapshotError::TooLarge);
    }
    Ok(snapshot)
}

pub(crate) fn parse_base_hash(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut hash = [0; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..][..2], 16).ok()?;
    }
    Some(hash)
}

pub(crate) fn project(wire: &mut Value, preferences: &storage::Preferences) {
    wire["friend_source_flags"] = preferences.friend_flags.into();
    wire["time_format"] = preferences.time_format.into();
    wire["synced_preferences"] = STANDARD
        .encode(preferences.snapshot.as_deref().unwrap_or_default())
        .into();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_canonical_and_preserves_future_fields() {
        // Field 82 (sanitize_urls) appears after the undeclared field 126.
        let input = STANDARD.encode([0xf0, 0x07, 0x01, 0x90, 0x05, 0x01]);
        let canonical = canonical_snapshot(&input).unwrap();
        let decoded = DynamicMessage::decode(DESCRIPTOR.clone(), canonical.as_slice()).unwrap();
        assert!(
            decoded
                .get_field_by_name("sanitize_urls")
                .unwrap()
                .as_bool()
                .unwrap()
        );
        assert_eq!(decoded.unknown_fields().next().unwrap().number(), 126);
        assert_eq!(
            canonical_snapshot(&STANDARD.encode(&canonical)),
            Ok(canonical)
        );
        assert_eq!(canonical_snapshot(""), Ok(Vec::new()));
    }

    #[test]
    fn size_and_hash_validation_have_distinct_outcomes() {
        assert_eq!(
            validate_encoding(&"A".repeat(MAX_ENCODED_LENGTH + 1)),
            Err(SnapshotError::EncodedLength)
        );
        assert_eq!(
            canonical_snapshot(&"A".repeat(MAX_ENCODED_LENGTH)),
            Err(SnapshotError::TooLarge)
        );
        assert_eq!(
            validate_encoding("not base64"),
            Err(SnapshotError::InvalidFormat)
        );
        assert_eq!(parse_base_hash(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_base_hash(&"AB".repeat(32)), None);
    }
}
