//! Rustls client and server configuration and certificate helpers.

pub(crate) mod client_hello;
pub(crate) mod files;
pub(crate) mod reader;

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, LazyLock};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

#[cfg(test)]
mod tests;

/// A certificate chain and its private key.
pub type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
});

pub fn create_client_config(
    verify: bool,
    identity: Option<Identity>,
    server_fingerprints: BTreeSet<Vec<u8>>,
) -> io::Result<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if !server_fingerprints.is_empty() {
        let webpki = verify.then(|| {
            WebPkiServerVerifier::builder_with_provider(ROOTS.clone(), PROVIDER.clone())
                .build()
                .unwrap()
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerVerifier::Pinned {
                fingerprints: server_fingerprints,
                webpki,
            }))
    } else if verify {
        builder.with_root_certificates(ROOTS.clone())
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerVerifier::Disabled))
    };
    match identity {
        Some((certs, private_key)) => builder
            .with_client_auth_cert(certs, private_key)
            .map_err(io::Error::other),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Requires a client certificate if there are fingerprints or CAs to check it against.
pub fn create_server_config(
    (certs, private_key): Identity,
    client_fingerprints: BTreeSet<Vec<u8>>,
    client_cas: RootCertStore,
) -> io::Result<rustls::ServerConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let webpki = if client_cas.is_empty() {
        None
    } else {
        Some(
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_cas), PROVIDER.clone())
                .build()
                .map_err(io::Error::other)?,
        )
    };
    // Always wraps in ClientVerifier even for CA-only auth, because
    // WebPkiClientVerifier's root_hint_subjects() leaks CA names to unauthenticated clients.
    let builder = if client_fingerprints.is_empty() && webpki.is_none() {
        builder.with_no_client_auth()
    } else {
        builder.with_client_cert_verifier(Arc::new(ClientVerifier {
            fingerprints: client_fingerprints,
            webpki,
        }))
    };
    let mut config = builder
        .with_single_cert(certs, private_key)
        .map_err(io::Error::other)?;
    // The stream adapter does not consume rustls's separate early-data buffer.
    config.max_early_data_size = 0;
    config.ignore_client_order = true;
    Ok(config)
}

pub fn load_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(io::Error::other)?;
    if certs.is_empty() {
        return Err(io::Error::other("No certs found"));
    }
    Ok(certs)
}

pub fn load_private_key(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).map_err(io::Error::other)
}

/// Returns the SHA-256 fingerprint of a certificate.
pub fn fingerprint(certificate: &CertificateDer<'_>) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate)
        .as_ref()
        .to_vec()
}

fn check_fingerprint(
    certificate: &CertificateDer<'_>,
    allowed: &BTreeSet<Vec<u8>>,
    peer: &str,
) -> Result<(), rustls::Error> {
    let fingerprint = fingerprint(certificate);
    if allowed.contains(&fingerprint) {
        return Ok(());
    }
    let hex: Vec<_> = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
    Err(rustls::Error::General(format!(
        "unknown {peer} fingerprint: {}",
        hex.join(":")
    )))
}

#[derive(Debug)]
enum ServerVerifier {
    /// Accepts every certificate.
    Disabled,
    /// Accepts a listed fingerprint, with `webpki` only on a valid certificate.
    Pinned {
        fingerprints: BTreeSet<Vec<u8>>,
        webpki: Option<Arc<WebPkiServerVerifier>>,
    },
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Self::Pinned {
            fingerprints,
            webpki,
        } = self
        {
            if let Some(webpki) = webpki {
                webpki.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )?;
            }
            check_fingerprint(end_entity, fingerprints, "server")?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &PROVIDER.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &PROVIDER.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies client certificates via CA chain validation and/or SHA256 fingerprint.
/// When both methods are configured, a certificate is accepted if either check passes.
#[derive(Debug)]
struct ClientVerifier {
    fingerprints: BTreeSet<Vec<u8>>,
    webpki: Option<Arc<dyn ClientCertVerifier>>,
}

impl ClientCertVerifier for ClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // Avoids leaking trusted CA names to unauthenticated clients.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let trusted = self.webpki.as_ref().is_some_and(|webpki| {
            webpki
                .verify_client_cert(end_entity, intermediates, now)
                .is_ok()
        });
        if !trusted {
            check_fingerprint(end_entity, &self.fingerprints, "client")?;
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &PROVIDER.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &PROVIDER.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PROVIDER
            .signature_verification_algorithms
            .supported_schemes()
    }
}
