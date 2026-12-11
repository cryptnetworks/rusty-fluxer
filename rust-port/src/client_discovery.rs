// SPDX-License-Identifier: AGPL-3.0-or-later

//! Endpoint bootstrap for clients consuming a Fluxer discovery document.

use serde_json::Value;
use std::{borrow::Cow, error::Error, fmt};
use url::Url;

const MAX_ENDPOINT_BYTES: usize = 8_192;
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceGeneration {
    Legacy,
    Tungsten,
}

#[derive(Debug)]
pub enum DiscoveryError {
    Json(serde_json::Error),
    InvalidDocument(&'static str),
    UnsupportedGeneration(String),
    InvalidServingUrl,
    OriginMismatch { served_by: String, declared: String },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "Invalid discovery JSON: {error}"),
            Self::InvalidDocument(reason) => {
                write!(
                    formatter,
                    "Instance discovery document is unusable: {reason}"
                )
            }
            Self::UnsupportedGeneration(generation) => write!(
                formatter,
                "Instance speaks generation {generation:?}, which this client does not understand"
            ),
            Self::InvalidServingUrl => formatter.write_str("Invalid discovery serving URL"),
            Self::OriginMismatch {
                served_by,
                declared,
            } => write!(
                formatter,
                "Instance discovery served by {served_by} declared an API at {declared}"
            ),
        }
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstanceDiscovery {
    pub generation: InstanceGeneration,
    pub api_code_version: Option<u64>,
    pub endpoints: DiscoveryEndpoints,
    document: Value,
}

#[derive(Clone, Debug)]
pub struct DiscoveryEndpoints {
    api: String,
    api_client: Option<String>,
    api_public: Option<String>,
    api_transport: Option<String>,
    gateway: String,
}

impl InstanceDiscovery {
    /// Parses the discovery document. The caller handles HTTP transport and response size.
    pub fn parse(body: &[u8]) -> Result<Self, DiscoveryError> {
        let document = serde_json::from_slice(body).map_err(DiscoveryError::Json)?;
        Self::from_value(document)
    }

    pub fn from_value(document: Value) -> Result<Self, DiscoveryError> {
        use DiscoveryError::InvalidDocument;

        let source = document
            .as_object()
            .ok_or(InvalidDocument("the response body is not a JSON object"))?;
        let version = source.get("api_code_version").unwrap_or(&Value::Null);
        let api_code_version = version.as_f64().and_then(|number| {
            (number.fract() == 0.0 && (1.0..=MAX_SAFE_INTEGER).contains(&number))
                .then_some(number as u64)
        });
        let generation = match source.get("codename").and_then(Value::as_str) {
            Some("tungsten") => InstanceGeneration::Tungsten,
            Some(codename) if !codename.is_empty() => {
                return Err(DiscoveryError::UnsupportedGeneration(codename.to_owned()));
            }
            _ if !version.is_null() && api_code_version.is_none() => {
                return Err(InvalidDocument(
                    "api_code_version is not a positive integer",
                ));
            }
            _ => InstanceGeneration::Legacy,
        };
        let source_endpoints = source
            .get("endpoints")
            .and_then(Value::as_object)
            .ok_or(InvalidDocument("endpoints is missing or not an object"))?;
        let service =
            |key| normalize_endpoint(source_endpoints.get(key)?.as_str()?, &["http", "https"]);
        let api = service("api").ok_or(InvalidDocument(
            "endpoints.api is missing or not an absolute http(s) endpoint",
        ))?;
        let gateway = source_endpoints
            .get("gateway")
            .and_then(Value::as_str)
            .and_then(|gateway| normalize_endpoint(gateway, &["ws", "wss"]))
            .ok_or(InvalidDocument(
                "endpoints.gateway is missing or not a ws(s) endpoint",
            ))?;
        let endpoints = DiscoveryEndpoints {
            api,
            api_client: service("api_client"),
            api_public: service("api_public"),
            api_transport: service("api_transport"),
            gateway,
        };
        Ok(Self {
            generation,
            api_code_version,
            endpoints,
            document,
        })
    }

    /// Returns the original fields, including optional and unknown fields.
    pub fn document(&self) -> &Value {
        &self.document
    }

    /// Checks the document's primary and first-party API declarations before using credentials.
    pub fn require_serving_origin(&self, serving_url: &str) -> Result<(), DiscoveryError> {
        let serving_url = Url::parse(serving_url).map_err(|_| DiscoveryError::InvalidServingUrl)?;
        if !matches!(serving_url.scheme(), "http" | "https") {
            return Err(DiscoveryError::InvalidServingUrl);
        }
        let serving_origin = serving_url.origin();
        for declared in [Some(self.endpoints.api()), self.endpoints.api_client()]
            .into_iter()
            .flatten()
        {
            let declared_url = Url::parse(declared).expect("endpoint was normalized by Url");
            if declared_url.origin() != serving_origin {
                return Err(DiscoveryError::OriginMismatch {
                    served_by: serving_origin.ascii_serialization(),
                    declared: declared.to_owned(),
                });
            }
        }
        Ok(())
    }
}

impl DiscoveryEndpoints {
    pub fn api(&self) -> &str {
        &self.api
    }

    /// Returns the explicitly advertised first-party base, which the full app requires.
    pub fn api_client(&self) -> Option<&str> {
        self.api_client.as_deref()
    }

    /// Returns the public base for bots and third-party clients when advertised.
    pub fn api_public(&self) -> Option<&str> {
        self.api_public.as_deref()
    }

    pub fn gateway(&self) -> &str {
        &self.gateway
    }

    /// Resolves the first-party API for callers that support the legacy service-worker fallback.
    pub fn client_api_with_legacy_fallback(&self) -> &str {
        self.api_client().unwrap_or(&self.api)
    }

    /// Returns the desktop transport override when the advertisement matches the official pair.
    pub fn official_desktop_api_transport(&self) -> Option<&str> {
        let advertised = self.api_transport.as_deref()?;
        match (self.api_client()?, advertised) {
            ("https://web.fluxer.app/api", "https://fluxer.com/api")
            | ("https://web.canary.fluxer.app/api", "https://canary.fluxer.com/api") => {
                Some(advertised)
            }
            _ => None,
        }
    }
}

fn normalize_endpoint(input: &str, allowed_schemes: &[&str]) -> Option<String> {
    if input.len() > MAX_ENDPOINT_BYTES {
        return None;
    }
    let value = input.trim_matches(|character: char| {
        character == '\u{feff}' || (character != '\u{0085}' && character.is_whitespace())
    });
    if value.is_empty() || value.starts_with('/') {
        return None;
    }
    let candidate = with_network_scheme(value);
    let (_, remainder) = candidate.split_once("://")?;
    if remainder.split(['/', '?', '#']).next()?.is_empty() {
        return None;
    }
    let url = Url::parse(&candidate).ok()?;
    if !allowed_schemes.contains(&url.scheme())
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some_and(|password| !password.is_empty())
        || url.port() == Some(0)
        || url.query().is_some_and(|query| !query.is_empty())
        || url.fragment().is_some_and(|fragment| !fragment.is_empty())
    {
        return None;
    }
    let mut endpoint = url.origin().ascii_serialization();
    endpoint.push_str(url.path().trim_end_matches('/'));
    Some(endpoint)
}

fn with_network_scheme(value: &str) -> Cow<'_, str> {
    if value.split_once("://").is_some_and(|(prefix, _)| {
        let mut bytes = prefix.bytes();
        bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
    }) {
        return Cow::Borrowed(value);
    }

    let authority_end = value.find(['/', '?', '#']).unwrap_or(value.len());
    let (authority, suffix) = value.split_at(authority_end);
    let endpoint = if !authority.starts_with('[')
        && authority.bytes().filter(|byte| *byte == b':').count() > 1
    {
        format!("https://[{authority}]{suffix}")
    } else {
        format!("https://{value}")
    };
    Cow::Owned(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn legacy_fixture() -> Value {
        json!({
            "endpoints": {"api": "https://Chat.Example:443/api/", "gateway": "wss://Chat.Example/gateway//"},
            "future_field": [false, null, 7]
        })
    }

    #[test]
    fn parses_minimal_legacy_document_and_preserves_original_fields() {
        let fixture = legacy_fixture();
        let discovery = InstanceDiscovery::parse(fixture.to_string().as_bytes()).unwrap();
        assert_eq!(discovery.generation, InstanceGeneration::Legacy);
        assert_eq!(discovery.api_code_version, None);
        assert_eq!(discovery.endpoints.api(), "https://chat.example/api");
        assert_eq!(discovery.endpoints.gateway(), "wss://chat.example/gateway");
        assert_eq!(
            discovery.endpoints.client_api_with_legacy_fallback(),
            discovery.endpoints.api()
        );
        assert_eq!(discovery.endpoints.api_client(), None);
        assert_eq!(discovery.endpoints.api_public(), None);
        assert_eq!(discovery.document(), &fixture);
    }

    #[test]
    fn prefers_first_party_endpoint_and_keeps_public_endpoint_separate() {
        let mut fixture = legacy_fixture();
        fixture["codename"] = json!("tungsten");
        fixture["api_code_version"] = json!(1.0);
        fixture["endpoints"]["api_client"] = json!("chat.example/first-party");
        fixture["endpoints"]["api_public"] = json!("https://api.example/");
        let discovery = InstanceDiscovery::from_value(fixture).unwrap();
        assert_eq!(discovery.generation, InstanceGeneration::Tungsten);
        assert_eq!(discovery.api_code_version, Some(1));
        assert_eq!(
            discovery.endpoints.client_api_with_legacy_fallback(),
            "https://chat.example/first-party"
        );
        assert_eq!(
            discovery.endpoints.api_public(),
            Some("https://api.example")
        );
        assert!(
            discovery
                .require_serving_origin("https://chat.example:443/.well-known/fluxer")
                .is_ok()
        );
    }

    #[test]
    fn checks_both_api_origins_with_distinct_gateway_and_public_origins() {
        let mut fixture = legacy_fixture();
        fixture["endpoints"]["api_client"] = json!("http://chat.example/api");
        fixture["endpoints"]["gateway"] = json!("wss://gateway.example");
        fixture["endpoints"]["api_public"] = json!("https://public.example");
        let discovery = InstanceDiscovery::from_value(fixture).unwrap();
        assert!(matches!(
            discovery.require_serving_origin("https://chat.example/.well-known/fluxer"),
            Err(DiscoveryError::OriginMismatch { declared, .. }) if declared == "http://chat.example/api"
        ));
        assert!(matches!(
            discovery.require_serving_origin("not a URL"),
            Err(DiscoveryError::InvalidServingUrl)
        ));
    }

    #[test]
    fn restricts_desktop_transport_to_the_matching_official_pair() {
        for (client, transport, allowed) in [
            ("https://web.fluxer.app/api", "https://fluxer.com/api", true),
            (
                "https://web.canary.fluxer.app/api",
                "https://canary.fluxer.com/api",
                true,
            ),
            (
                "https://web.fluxer.app/api",
                "https://canary.fluxer.com/api",
                false,
            ),
            ("https://chat.example/api", "https://fluxer.com/api", false),
        ] {
            let mut fixture = legacy_fixture();
            fixture["endpoints"]["api_client"] = json!(client);
            fixture["endpoints"]["api_transport"] = json!(transport);
            let discovery = InstanceDiscovery::from_value(fixture).unwrap();
            assert_eq!(
                discovery.endpoints.official_desktop_api_transport(),
                allowed.then_some(transport)
            );
        }
    }

    #[test]
    fn rejects_invalid_required_endpoints_and_ignores_invalid_optional_endpoints() {
        for api in [
            "/api",
            "//chat.example/api",
            "https:///chat.example/api",
            "https://user@chat.example/api",
            "https://chat.example:0/api",
            "https://chat.example/api?query=1",
        ] {
            let mut fixture = legacy_fixture();
            fixture["endpoints"]["api"] = json!(api);
            assert!(
                matches!(
                    InstanceDiscovery::from_value(fixture),
                    Err(DiscoveryError::InvalidDocument(_))
                ),
                "{api}"
            );
        }
        let mut fixture = legacy_fixture();
        fixture["endpoints"]["api_client"] = json!("https://chat.example/api#fragment");
        let discovery = InstanceDiscovery::from_value(fixture.clone()).unwrap();
        assert_eq!(discovery.endpoints.api_client(), None);
        fixture["endpoints"]["gateway"] = json!("https://chat.example/gateway");
        assert!(matches!(
            InstanceDiscovery::from_value(fixture),
            Err(DiscoveryError::InvalidDocument(_))
        ));
        assert!(matches!(
            InstanceDiscovery::from_value(json!([])),
            Err(DiscoveryError::InvalidDocument(_))
        ));
    }

    #[test]
    fn normalizes_bare_ipv6_and_idna_with_standard_url_rules() {
        let mut fixture = legacy_fixture();
        fixture["endpoints"]["api"] = json!(" 2001:0db8:0000::0001/one/../api/// ");
        fixture["endpoints"]["gateway"] = json!("WSS://BÜCHER.example:443/gateway");
        let discovery = InstanceDiscovery::from_value(fixture).unwrap();
        assert_eq!(discovery.endpoints.api(), "https://[2001:db8::1]/api");
        assert_eq!(
            discovery.endpoints.gateway(),
            "wss://xn--bcher-kva.example/gateway"
        );
    }

    #[test]
    fn follows_generation_checks_for_optional_and_invalid_versions() {
        let mut fixture = legacy_fixture();
        fixture["api_code_version"] = json!(9007199254740992_u64);
        assert!(matches!(
            InstanceDiscovery::from_value(fixture.clone()),
            Err(DiscoveryError::InvalidDocument(_))
        ));
        fixture["codename"] = json!("future");
        assert!(
            matches!(InstanceDiscovery::from_value(fixture.clone()), Err(DiscoveryError::UnsupportedGeneration(value)) if value == "future")
        );
        fixture["codename"] = json!("tungsten");
        let discovery = InstanceDiscovery::from_value(fixture).unwrap();
        assert_eq!(discovery.generation, InstanceGeneration::Tungsten);
        assert_eq!(discovery.api_code_version, None);
    }
}
