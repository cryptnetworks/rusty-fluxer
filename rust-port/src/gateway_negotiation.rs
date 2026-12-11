// SPDX-License-Identifier: AGPL-3.0-or-later

//! Query negotiation for the Fluxer Gateway at upstream 59c8ccd2.

use std::borrow::Cow;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiVersion {
    V1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    Json,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compression {
    None,
    ZstdStream,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedGateway {
    pub version: ApiVersion,
    pub encoding: Encoding,
    pub compression: Compression,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidApiVersion;

impl InvalidApiVersion {
    pub const CLOSE_CODE: u16 = 4012;
    pub const CLOSE_REASON: &str = "Invalid API version";
}

/// Accepts the raw URI query without the leading question mark. The first value
/// for each field wins. The upstream socket always exchanges JSON payloads.
/// Send the version error as a WebSocket close after a successful HTTP upgrade.
pub fn negotiate(raw_query: Option<&str>) -> Result<NegotiatedGateway, InvalidApiVersion> {
    let mut supported_version = None;
    let mut zstd_requested = None;
    let mut stream_requested = None;
    let mut remaining = raw_query;

    while let Some(query) = remaining {
        let (key, value, next) = split_pair(query);
        remaining = next;
        // Gleam rejects the complete query when any key or value fails to decode.
        let key = form_decode(key).ok_or(InvalidApiVersion)?;
        let value = form_decode(value).ok_or(InvalidApiVersion)?;

        match key.as_ref() {
            "v" => supported_version.get_or_insert(value == "1"),
            "compress" => zstd_requested.get_or_insert(value == "zstd-stream"),
            "stream" => stream_requested.get_or_insert(matches!(value.as_ref(), "1" | "true")),
            _ => continue,
        };
    }

    if supported_version != Some(true) {
        return Err(InvalidApiVersion);
    }

    let compression = match (zstd_requested, stream_requested) {
        (Some(true), Some(true)) => Compression::ZstdStream,
        _ => Compression::None,
    };
    Ok(NegotiatedGateway {
        version: ApiVersion::V1,
        encoding: Encoding::Json,
        compression,
    })
}

fn split_pair(query: &str) -> (&str, &str, Option<&str>) {
    let mut bytes = query.bytes().enumerate().peekable();
    while let Some((index, byte)) = bytes.next() {
        match byte {
            b'=' => {
                let rest = &query[index + 1..];
                let (value, next) = rest
                    .split_once('&')
                    .map_or((rest, None), |(value, next)| (value, Some(next)));
                return (&query[..index], value, next);
            }
            // Erlang's URI form parser recognizes numeric references in keys.
            b'&' if bytes.peek().is_some_and(|&(_, next)| next == b'#') => {}
            b'&' => return (&query[..index], "", Some(&query[index + 1..])),
            _ => {}
        }
    }
    (query, "", None)
}

fn form_decode(value: &str) -> Option<Cow<'_, str>> {
    let value = if value.contains(['+', '%']) {
        Cow::Owned(decode_percent(value)?)
    } else {
        Cow::Borrowed(value)
    };

    let Some((prefix, mut remaining)) = value.split_once("&#") else {
        return Some(value);
    };

    let mut decoded = String::with_capacity(value.len());
    decoded.push_str(prefix);
    loop {
        let (digits, rest) = remaining.split_once(';')?;
        let codepoint = digits.chars().try_fold(0u32, |codepoint, digit| {
            codepoint.checked_mul(10)?.checked_add(digit.to_digit(10)?)
        })?;
        decoded.push(char::from_u32(codepoint)?);

        let Some((prefix, next)) = rest.split_once("&#") else {
            decoded.push_str(rest);
            return Some(Cow::Owned(decoded));
        };
        decoded.push_str(prefix);
        remaining = next;
    }
}

fn decode_percent(value: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut remaining = value.as_bytes();
    while let [first, rest @ ..] = remaining {
        remaining = match remaining {
            [b'%', high, low, tail @ ..] => {
                let high = char::from(*high).to_digit(16)? as u8;
                let low = char::from(*low).to_digit(16)? as u8;
                decoded.push(high * 16 + low);
                tail
            }
            _ => {
                decoded.push(if *first == b'+' { b' ' } else { *first });
                rest
            }
        };
    }

    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(compression: Compression) -> Result<NegotiatedGateway, InvalidApiVersion> {
        Ok(NegotiatedGateway {
            version: ApiVersion::V1,
            encoding: Encoding::Json,
            compression,
        })
    }

    #[test]
    fn version_must_be_present_and_equal_to_one() {
        for query in [
            None,
            Some(""),
            Some("v"),
            Some("v=9"),
            Some("v=01"),
            Some("v=+1"),
        ] {
            assert_eq!(negotiate(query), Err(InvalidApiVersion));
        }
        assert_eq!(negotiate(Some("v=1")), valid(Compression::None));
        assert_eq!(InvalidApiVersion::CLOSE_CODE, 4012);
        assert_eq!(InvalidApiVersion::CLOSE_REASON, "Invalid API version");
    }

    #[test]
    fn encoding_query_does_not_change_json_payloads() {
        for query in [
            "v=1",
            "v=1&encoding=json",
            "v=1&encoding=etf",
            "v=1&encoding=",
        ] {
            assert_eq!(negotiate(Some(query)), valid(Compression::None));
        }
    }

    #[test]
    fn zstd_stream_requires_both_fields_with_exact_spelling() {
        for query in [
            "v=1&compress=zstd-stream&stream=1",
            "v=1&stream=true&compress=zstd-stream",
        ] {
            assert_eq!(negotiate(Some(query)), valid(Compression::ZstdStream));
        }
        for query in [
            "v=1&compress=zstd-stream",
            "v=1&compress=zlib-stream&stream=1",
            "v=1&compress=zstd&stream=1",
            "v=1&compress=none&stream=1",
            "v=1&compress=zstd-stream&stream=TRUE",
        ] {
            assert_eq!(negotiate(Some(query)), valid(Compression::None));
        }
    }

    #[test]
    fn first_value_for_each_field_wins_even_if_empty_or_unsupported() {
        assert_eq!(negotiate(Some("v=1&v=9")), valid(Compression::None));
        assert_eq!(negotiate(Some("v=9&v=1")), Err(InvalidApiVersion));
        assert_eq!(negotiate(Some("v&v=1")), Err(InvalidApiVersion));
        assert_eq!(
            negotiate(Some(
                "v=1&compress=zlib-stream&compress=zstd-stream&stream=1"
            )),
            valid(Compression::None),
        );
        assert_eq!(
            negotiate(Some("v=1&compress=zstd-stream&stream=0&stream=1")),
            valid(Compression::None),
        );
    }

    #[test]
    fn form_decoding_matches_locked_otp_query_rules() {
        assert_eq!(
            negotiate(Some("%76=%31&compress=zstd%2Dstream&stream=%74rue")),
            valid(Compression::ZstdStream),
        );
        assert_eq!(
            negotiate(Some("&#118;=%26%2349%3B")),
            valid(Compression::None)
        );
        assert_eq!(negotiate(Some("v=1&unknown=%GG")), Err(InvalidApiVersion));
        assert_eq!(negotiate(Some("v=1&unknown=%FF")), Err(InvalidApiVersion));
        assert_eq!(negotiate(Some("v=1&unknown=%")), valid(Compression::None));
        assert_eq!(negotiate(Some("v=1&unknown=%G")), valid(Compression::None));
    }
}
