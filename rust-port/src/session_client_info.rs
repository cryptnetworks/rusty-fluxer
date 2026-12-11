// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session display metadata for common Fluxer native and browser user agents.
//!
//! Native and Electron formatting follows the pinned Fluxer API. The web
//! parser recognizes common desktop, phone and tablet signatures. Bowser's
//! other browsers, bots and device-specific rules remain outside this parser.

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv6Addr};

const CLIENT_PROPERTIES_MAX_LENGTH: usize = 4_096;
const CLIENT_PROPERTIES_BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

const BROWSER_SIGNATURES: &[(&[&str], &str)] = &[
    (&["opera", "opr/"], "Opera"),
    (&["samsungbrowser"], "Samsung Internet for Android"),
    (&[" edg/", "edga/", "edgios/", "edge/"], "Microsoft Edge"),
    (&["vivaldi"], "Vivaldi"),
    (&["firefox", "iceweasel", "fxios"], "Firefox"),
    (&[" ddg/"], "DuckDuckGo"),
    (&["chromium"], "Chromium"),
    (&["chrome", "crios", "crmo"], "Chrome"),
];

/// Resolves the session display object. `location` is an independently resolved
/// location and can be omitted when the deployment has no GeoIP provider.
pub fn session_client_info(
    user_agent: Option<&str>,
    reported_os: Option<&str>,
    product_name: &str,
    location: Option<Value>,
) -> Value {
    let user_agent = user_agent.map_or("", str::trim);
    let lower_user_agent = user_agent.to_ascii_lowercase();
    let detected_os = detect_os(user_agent, &lower_user_agent);

    let (platform, os, browser, mobile) = if let Some(product) = native_product(user_agent) {
        let os = reported_os
            .and_then(os_display)
            .or_else(|| os_display(product))
            .or_else(|| supported_native_os(detected_os));
        let mobile = matches!(os, Some("Android" | "iOS"));
        let platform = match os {
            Some(os) if mobile => format!("{product_name} {os}"),
            Some(os) => format!("{product_name} Lite {os}"),
            None => format!("{product_name} Lite"),
        };
        (Some(platform), os, None, mobile)
    } else if is_electron(user_agent) {
        let os = supported_native_os(detected_os);
        let platform = os.map_or_else(
            || product_name.to_owned(),
            |os| format!("{product_name} {os}"),
        );
        (
            Some(platform),
            os,
            None,
            matches!(os, Some("Android" | "iOS")),
        )
    } else {
        let browser = detect_browser(&lower_user_agent, detected_os);
        let mobile = matches!(detected_os, Some("Android" | "iOS" | "Windows Phone"))
            || (lower_user_agent.contains("tablet") && !lower_user_agent.contains("tablet pc"));
        (
            browser.or(detected_os).map(str::to_owned),
            detected_os,
            browser,
            mobile,
        )
    };

    json!({
        "platform": platform,
        "os": os,
        "browser": browser,
        "device": if mobile { "mobile" } else { "desktop" },
        "location": location,
    })
}

pub fn mask_ip(ip: IpAddr) -> String {
    let ipv4 = match ip {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(address) => address.to_ipv4_mapped(),
    };
    if let Some(ipv4) = ipv4 {
        let [first, second, third, _] = ipv4.octets();
        return format!("{first}.{second}.{third}.x");
    }
    let IpAddr::V6(ipv6) = ip else {
        unreachable!("IPv4 addresses were masked above")
    };
    let network = Ipv6Addr::from_bits(ipv6.to_bits() & (u128::MAX << 64));
    format!("{network}/64")
}

/// Reads the allowlisted operating-system token from a native client's
/// `X-Fluxer-Client-Properties` header. Web and Electron user agents use their UA.
pub fn parse_reported_client_os(user_agent: Option<&str>, header: Option<&str>) -> Option<String> {
    native_product(user_agent?.trim())?;
    let header = header?.trim();
    if header.is_empty() || header.encode_utf16().count() > CLIENT_PROPERTIES_MAX_LENGTH {
        return None;
    }

    // Node's Buffer base64 decoder accepts either alphabet, ignores other
    // characters and stops at the first padding character.
    let mut encoded: Vec<u8> = header
        .bytes()
        .take_while(|byte| *byte != b'=')
        .filter_map(|byte| match byte {
            b'-' => Some(b'+'),
            b'_' => Some(b'/'),
            b'+' | b'/' => Some(byte),
            _ if byte.is_ascii_alphanumeric() => Some(byte),
            _ => None,
        })
        .collect();
    if encoded.len() % 4 == 1 {
        encoded.pop();
    }
    let decoded = CLIENT_PROPERTIES_BASE64.decode(encoded).ok()?;
    let properties: Value = serde_json::from_str(&String::from_utf8_lossy(&decoded)).ok()?;
    let os = properties.get("os")?.as_str()?;
    os_display(os)?;
    Some(os.to_owned())
}

fn native_product(user_agent: &str) -> Option<&'static str> {
    let suffix = user_agent.strip_prefix("Fluxer ")?;
    [
        ("Android", "android"),
        ("iOS", "ios"),
        ("Linux", "linux"),
        ("Desktop", "desktop"),
        ("Client", "client"),
    ]
    .into_iter()
    .find_map(|(name, token)| {
        let tail = suffix.strip_prefix(name)?;
        (tail.is_empty() || tail.starts_with(['/', ' '])).then_some(token)
    })
}

fn is_electron(user_agent: &str) -> bool {
    let marker = "Electron/";
    user_agent.match_indices(marker).any(|(index, _)| {
        let bytes = user_agent.as_bytes();
        let word_boundary =
            index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_');
        word_boundary
            && bytes
                .get(index + marker.len())
                .is_some_and(u8::is_ascii_digit)
    })
}

fn os_display(os: &str) -> Option<&'static str> {
    match os {
        "android" => Some("Android"),
        "ios" => Some("iOS"),
        "macos" => Some("macOS"),
        "windows" => Some("Windows"),
        "linux" => Some("Linux"),
        _ => None,
    }
}

fn supported_native_os(os: Option<&'static str>) -> Option<&'static str> {
    os.filter(|os| matches!(*os, "Android" | "iOS" | "macOS" | "Windows" | "Linux"))
}

fn detect_os(user_agent: &str, lower: &str) -> Option<&'static str> {
    if lower.contains("windows ") {
        return Some(if lower.contains("windows phone") {
            "Windows Phone"
        } else {
            "Windows"
        });
    }
    if user_agent
        .split_once("Macintosh")
        .and_then(|(_, suffix)| suffix.split_once(" FxiOS"))
        .is_some_and(|(_, suffix)| suffix.contains('/'))
    {
        return Some("iOS");
    }
    let signatures: &[(&[&str], &str)] = &[
        (&["macintosh"], "macOS"),
        (&["ipod", "iphone", "ipad"], "iOS"),
        (&["openharmony"], "HarmonyOS"),
    ];
    if let Some(os) = find_signature(lower, signatures) {
        return Some(os);
    }
    if lower.contains("android") && !lower.contains("like android") {
        return Some("Android");
    }
    if lower.contains("linux") {
        return Some("Linux");
    }
    user_agent.contains("CrOS").then_some("Chrome OS")
}

fn detect_browser(lower: &str, os: Option<&str>) -> Option<&'static str> {
    find_signature(lower, BROWSER_SIGNATURES)
        .or_else(|| (os == Some("Android")).then_some("Android Browser"))
        .or_else(|| (lower.contains("safari") || lower.contains("applewebkit")).then_some("Safari"))
}

fn find_signature(lower: &str, signatures: &[(&[&str], &'static str)]) -> Option<&'static str> {
    signatures.iter().find_map(|(markers, name)| {
        markers
            .iter()
            .any(|marker| lower.contains(marker))
            .then_some(*name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";

    #[test]
    fn resolves_stock_desktop_and_mobile_browser_signatures() {
        let cases = [
            (CHROME, "Chrome", "Windows", "desktop"),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
                "Microsoft Edge",
                "Windows",
                "desktop",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/18.3 Safari/605.1.15",
                "Safari",
                "macOS",
                "desktop",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) AppleWebKit/605.1.15 FxiOS/132.0 Safari/605.1.15",
                "Firefox",
                "iOS",
                "mobile",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
                "Firefox",
                "Linux",
                "desktop",
            ),
            (
                "Mozilla/5.0 (X11; CrOS x86_64 16093.0.0) Chrome/130.0.0.0 Safari/537.36",
                "Chrome",
                "Chrome OS",
                "desktop",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) CriOS/132.0.0.0 Mobile/15E148 Safari/604.1",
                "Chrome",
                "iOS",
                "mobile",
            ),
            (
                "Mozilla/5.0 (iPad; CPU OS 18_3 like Mac OS X) Version/18.3 Mobile/15E148 Safari/604.1",
                "Safari",
                "iOS",
                "mobile",
            ),
            (
                "Mozilla/5.0 (Linux; Android 15; Pixel 8) Chrome/132.0.0.0 Mobile Safari/537.36",
                "Chrome",
                "Android",
                "mobile",
            ),
        ];
        for (ua, browser, os, device) in cases {
            assert_eq!(
                session_client_info(Some(ua), None, "Parity", None),
                json!({"platform": browser, "os": os, "browser": browser, "device": device, "location": null}),
                "{ua}",
            );
        }
    }

    #[test]
    fn applies_native_and_electron_precedence() {
        let cases = [
            (
                "Fluxer Android/1.0",
                None,
                "Parity Android",
                Some("Android"),
                "mobile",
            ),
            ("Fluxer iOS/1.0", None, "Parity iOS", Some("iOS"), "mobile"),
            (
                "Fluxer Android/1.0",
                Some("ios"),
                "Parity iOS",
                Some("iOS"),
                "mobile",
            ),
            (
                "Fluxer Linux/1.0",
                Some("unknown"),
                "Parity Lite Linux",
                Some("Linux"),
                "desktop",
            ),
            (
                "Fluxer Desktop/1.0",
                Some("windows"),
                "Parity Lite Windows",
                Some("Windows"),
                "desktop",
            ),
            ("Fluxer Client/1.0", None, "Parity Lite", None, "desktop"),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/142.0.0.0 Electron/39.0.0",
                Some("ios"),
                "Parity Windows",
                Some("Windows"),
                "desktop",
            ),
            ("Electron/39.0.0", None, "Parity", None, "desktop"),
        ];
        for (ua, reported, platform, os, device) in cases {
            assert_eq!(
                session_client_info(
                    Some(ua),
                    reported,
                    "Parity",
                    Some(json!({"country": "Sweden"}))
                ),
                json!({"platform": platform, "os": os, "browser": null, "device": device, "location": {"country":"Sweden"}}),
                "{ua}",
            );
        }
    }

    #[test]
    fn unrecognized_user_agents_have_null_display_values() {
        for ua in [None, Some("ReferenceCount/1.0"), Some("FooElectron/32.0")] {
            assert_eq!(
                session_client_info(ua, Some("ios"), "Parity", None),
                json!({"platform":null,"os":null,"browser":null,"device":"desktop","location":null})
            );
        }
        // Bowser recognizes the OS marker independently when the native prefix does not match.
        assert_eq!(
            session_client_info(
                Some("Fluxer AndroidExperimental/1.0"),
                Some("ios"),
                "Parity",
                None
            )["browser"],
            "Android Browser"
        );
    }

    #[test]
    fn checks_registered_native_os_and_header_bound() {
        let native = Some("Fluxer Client/1.0");
        let standard = "eyJvcyI6ImxpbnV4In0=";
        assert_eq!(
            parse_reported_client_os(native, Some(standard)).as_deref(),
            Some("linux")
        );
        assert_eq!(
            parse_reported_client_os(native, Some("eyJvcyI6ImxpbnV4In0")).as_deref(),
            Some("linux")
        );
        assert_eq!(parse_reported_client_os(Some(CHROME), Some(standard)), None);
        assert_eq!(
            parse_reported_client_os(native, Some("eyJvcyI6IkxpbnV4In0=")),
            None
        );
        assert_eq!(parse_reported_client_os(native, Some("eyJvcyI6")), None);
        let valid_max = format!("e{}{}", " ".repeat(4076), &standard[1..]);
        assert_eq!(
            parse_reported_client_os(native, Some(&valid_max)).as_deref(),
            Some("linux")
        );
        let invalid = format!("e{}{}", " ".repeat(4077), &standard[1..]);
        assert_eq!(parse_reported_client_os(native, Some(&invalid)), None);
    }

    #[test]
    fn masks_ipv4_mapped_addresses_and_ipv6_networks() {
        for (address, masked) in [
            ("127.0.0.1", "127.0.0.x"),
            ("203.0.113.99", "203.0.113.x"),
            ("::ffff:203.0.113.99", "203.0.113.x"),
            (
                "2001:db8:1234:5678:abcd:9876:1:2",
                "2001:db8:1234:5678::/64",
            ),
            ("::1", "::/64"),
        ] {
            assert_eq!(mask_ip(address.parse().unwrap()), masked);
        }
    }
}
