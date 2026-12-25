//! Server and client TLS settings of a target, and certificate fingerprints.

use std::collections::BTreeSet;

use serde::Deserialize;

use super::{AlpnValue, NoneOrOne, NoneOrSome, RawTcpActionConfig, SniValue, TcpAction};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TlsMode {
    #[default]
    Terminate, // Decrypt TLS and terminate (default, current behavior)
    Passthrough, // Parse SNI but don't decrypt (transparent forwarding)
}

impl<'de> Deserialize<'de> for TlsMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.to_lowercase().as_str() {
            "terminate" => Ok(TlsMode::Terminate),
            "passthrough" => Ok(TlsMode::Passthrough),
            _ => Err(serde::de::Error::unknown_variant(
                &s,
                &["terminate", "passthrough"],
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerTlsConfig {
    #[serde(default)]
    pub mode: TlsMode,

    #[serde(default)]
    pub handshake_timeout_secs: NoneOrOne<std::num::NonZeroU64>,

    #[serde(default, alias = "sni_hostname")]
    pub sni_hostnames: NoneOrSome<SniValue>,

    // the alpn protocols to show in the serverhello response (terminate mode)
    // or to match against (passthrough mode)
    #[serde(default, alias = "alpn_protocol")]
    pub alpn_protocols: NoneOrSome<AlpnValue>,

    // Required for terminate mode, ignored for passthrough mode
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub key: Option<String>,

    // When true, also accept non-TLS connections (only valid with terminate mode for backward compat)
    #[serde(default)]
    pub optional: bool,

    // Trusted CA certificates that client certs must chain to (terminate mode only).
    // Accepts paths to PEM files containing one or more CA certificates.
    #[serde(default, alias = "client_ca_cert")]
    pub client_ca_certs: NoneOrSome<String>,

    // SHA256 fingerprints of allowed client certificates (terminate mode only).
    // When both client_ca_certs and client_fingerprints are set, a client cert
    // is accepted if it satisfies either check.
    #[serde(default, alias = "client_fingerprint")]
    pub client_fingerprints: NoneOrSome<String>,
}

impl ServerTlsConfig {
    pub fn handshake_timeout(&self) -> Option<std::num::NonZeroU64> {
        self.handshake_timeout_secs.resolve(if self.is_terminate() {
            std::num::NonZeroU64::new(10)
        } else {
            None
        })
    }

    pub fn is_passthrough(&self) -> bool {
        self.mode == TlsMode::Passthrough
    }

    pub fn is_terminate(&self) -> bool {
        self.mode == TlsMode::Terminate
    }

    pub fn validate(&self) -> Result<(), String> {
        // Loading expands an optional target into two, so the flag needs no check here.

        if self.is_passthrough() && self.handshake_timeout().is_some() {
            return Err("handshake_timeout_secs requires TLS terminate mode".into());
        }
        if self.is_terminate() {
            if self.cert.is_none() || self.key.is_none() {
                return Err("cert and key are required for TLS terminate mode".to_string());
            }
        } else if self.is_passthrough()
            && (!self.client_fingerprints.is_empty() || !self.client_ca_certs.is_empty())
        {
            // Client certificate validation requires decrypting the TLS tunnel.
            // In TLS 1.3, client certificates are sent inside the encrypted channel,
            // so passthrough mode cannot inspect them.
            return Err(
                "client_fingerprints and client_ca_certs are not valid for TLS passthrough mode"
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn validate_with_action(&self, action: &TcpAction) -> Result<(), String> {
        if !self.is_passthrough() {
            return Ok(());
        }
        let TcpAction::Raw(RawTcpActionConfig { locations }) = action else {
            return Err("HTTP actions require TLS terminate mode, not passthrough".into());
        };
        for location in locations.iter() {
            let (_, client_tls) = location.clone().into_components();
            if client_tls.is_enabled() {
                return Err(
                    "client_tls cannot be enabled in TLS passthrough mode (would cause TLS-in-TLS). Use terminate mode or disable client_tls.".to_string()
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub enum ClientTlsConfig {
    #[default]
    Disabled,
    Enabled {
        verify: bool,
        key: Option<String>,
        cert: Option<String>,
        sni_hostname: NoneOrOne<String>,
        alpn_protocols: NoneOrSome<String>,
        server_fingerprints: NoneOrSome<String>,
    },
}

impl<'de> Deserialize<'de> for ClientTlsConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        struct ClientTlsConfigVisitor;
        impl<'de> serde::de::Visitor<'de> for ClientTlsConfigVisitor {
            type Value = ClientTlsConfig;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter
                    .write_str("a boolean, the string 'no-verify', or a client TLS config object")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if v {
                    Ok(ClientTlsConfig::Enabled {
                        verify: true,
                        key: None,
                        cert: None,
                        sni_hostname: NoneOrOne::default(),
                        alpn_protocols: NoneOrSome::default(),
                        server_fingerprints: NoneOrSome::default(),
                    })
                } else {
                    Err(serde::de::Error::custom(
                        "client_tls cannot be false; omit the field or use an object",
                    ))
                }
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "no-verify" {
                    Ok(ClientTlsConfig::Enabled {
                        verify: false,
                        key: None,
                        cert: None,
                        sni_hostname: NoneOrOne::default(),
                        alpn_protocols: NoneOrSome::default(),
                        server_fingerprints: NoneOrSome::default(),
                    })
                } else {
                    Err(serde::de::Error::invalid_value(
                        serde::de::Unexpected::Str(value),
                        &"'no-verify' or a client TLS config object",
                    ))
                }
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut verify = None;
                let mut key = None;
                let mut cert = None;
                let mut sni_hostname = None;
                let mut alpn_protocols = None;
                let mut server_fingerprints = None;

                while let Some(field_key) = map.next_key::<String>()? {
                    match field_key.as_str() {
                        "verify" => {
                            if verify.is_some() {
                                return Err(serde::de::Error::duplicate_field("verify"));
                            }
                            verify = Some(map.next_value()?);
                        }
                        "key" => {
                            if key.is_some() {
                                return Err(serde::de::Error::duplicate_field("key"));
                            }
                            key = Some(map.next_value()?);
                        }
                        "cert" => {
                            if cert.is_some() {
                                return Err(serde::de::Error::duplicate_field("cert"));
                            }
                            cert = Some(map.next_value()?);
                        }
                        "sni_hostname" | "sni" => {
                            if sni_hostname.is_some() {
                                return Err(serde::de::Error::duplicate_field("sni_hostname"));
                            }
                            sni_hostname = Some(map.next_value()?);
                        }
                        "alpn_protocols" | "alpn_protocol" | "alpn" => {
                            if alpn_protocols.is_some() {
                                return Err(serde::de::Error::duplicate_field("alpn_protocols"));
                            }
                            alpn_protocols = Some(map.next_value()?);
                        }
                        "server_fingerprints" | "server_fingerprint" => {
                            if server_fingerprints.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "server_fingerprints",
                                ));
                            }
                            server_fingerprints = Some(map.next_value()?);
                        }
                        _ => {
                            // Ignore unknown fields
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(ClientTlsConfig::Enabled {
                    verify: verify.unwrap_or(true),
                    key,
                    cert,
                    sni_hostname: sni_hostname.unwrap_or_default(),
                    alpn_protocols: alpn_protocols.unwrap_or_default(),
                    server_fingerprints: server_fingerprints.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_any(ClientTlsConfigVisitor)
    }
}

impl ClientTlsConfig {
    pub fn is_enabled(&self) -> bool {
        matches!(self, ClientTlsConfig::Enabled { .. })
    }

    pub fn should_verify(&self) -> bool {
        match self {
            ClientTlsConfig::Enabled { verify, .. } => *verify,
            ClientTlsConfig::Disabled => false,
        }
    }

    pub fn has_client_cert(&self) -> bool {
        matches!(
            self,
            ClientTlsConfig::Enabled {
                key: Some(_),
                cert: Some(_),
                ..
            }
        )
    }

    pub fn key(&self) -> Option<&String> {
        match self {
            ClientTlsConfig::Enabled { key, .. } => key.as_ref(),
            ClientTlsConfig::Disabled => None,
        }
    }

    pub fn cert(&self) -> Option<&String> {
        match self {
            ClientTlsConfig::Enabled { cert, .. } => cert.as_ref(),
            ClientTlsConfig::Disabled => None,
        }
    }

    pub fn sni_hostname(&self) -> &NoneOrOne<String> {
        match self {
            ClientTlsConfig::Enabled { sni_hostname, .. } => sni_hostname,
            ClientTlsConfig::Disabled => &NoneOrOne::Unspecified,
        }
    }

    pub fn alpn_protocols(&self) -> &NoneOrSome<String> {
        match self {
            ClientTlsConfig::Enabled { alpn_protocols, .. } => alpn_protocols,
            ClientTlsConfig::Disabled => &NoneOrSome::Unspecified,
        }
    }

    pub fn server_fingerprints(&self) -> &NoneOrSome<String> {
        match self {
            ClientTlsConfig::Enabled {
                server_fingerprints,
                ..
            } => server_fingerprints,
            ClientTlsConfig::Disabled => &NoneOrSome::Unspecified,
        }
    }
}

pub(crate) fn parse_fingerprints(
    setting: &str,
    pins: &[String],
) -> std::io::Result<std::collections::BTreeSet<Vec<u8>>> {
    process_fingerprints(pins)
        .map_err(|error| std::io::Error::new(error.kind(), format!("{setting}: {error}")))
}

pub fn process_fingerprints(client_fingerprints: &[String]) -> std::io::Result<BTreeSet<Vec<u8>>> {
    let mut result = BTreeSet::new();

    for fingerprint in client_fingerprints {
        // Accept the compact and colon/space-separated SHA256 forms.
        let clean_fp = fingerprint.replace(":", "").replace(" ", "");

        if clean_fp.len() != 64 || !clean_fp.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Invalid SHA256 fingerprint: expected exactly 64 hexadecimal digits: {fingerprint}"
                ),
            ));
        }

        let bytes = (0..clean_fp.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean_fp[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid client fingerprint, could not convert to hex: {fingerprint}"),
                )
            })?;

        result.insert(bytes);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_require_a_full_sha256_digest() {
        for value in [
            "".to_owned(),
            "00".repeat(31),
            "00".repeat(33),
            "gg".repeat(32),
            "\u{20ac}".repeat(22),
        ] {
            assert_eq!(
                process_fingerprints(&[value]).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        for value in [
            "AB".repeat(32),
            vec!["ab"; 32].join(":"),
            vec!["aB"; 32].join(" "),
        ] {
            assert_eq!(
                process_fingerprints(&[value]).unwrap(),
                BTreeSet::from([vec![0xab; 32]])
            );
        }
    }
}
