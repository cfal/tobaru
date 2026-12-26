//! Loading TLS certificates and keys with setting and path error context.

use rustls::pki_types::CertificateDer;

use super::{Identity, load_certs, load_private_key};

pub(crate) fn tls_error<'a>(
    setting: &'a str,
    path: &'a str,
) -> impl FnOnce(std::io::Error) -> std::io::Error + 'a {
    move |error| std::io::Error::new(error.kind(), format!("{setting} ({path}): {error}"))
}

pub(crate) fn read_certs(
    setting: &str,
    path: &str,
) -> std::io::Result<Vec<CertificateDer<'static>>> {
    std::fs::read(path)
        .and_then(|pem| load_certs(&pem))
        .map_err(tls_error(setting, path))
}

/// Reads the files that the settings `cert` and `key` of `block` name.
pub(crate) fn read_identity(block: &str, cert: &str, key: &str) -> std::io::Result<Identity> {
    let certs = read_certs(&format!("{block}.cert"), cert)?;
    let private_key = std::fs::read(key)
        .and_then(|pem| load_private_key(&pem))
        .map_err(tls_error(&format!("{block}.key"), key))?;
    Ok((certs, private_key))
}

pub(crate) fn tls_pair_error<'a>(
    block: &'a str,
    cert: &'a str,
    key: &'a str,
) -> impl FnOnce(std::io::Error) -> std::io::Error + 'a {
    move |error| {
        // The signing key provider reports malformed DER as General, while a mismatched pair implicates both files.
        let setting = match error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(_)) => format!("{block}.cert ({cert})"),
            Some(rustls::Error::General(_)) => format!("{block}.key ({key})"),
            _ => format!("{block}.cert ({cert}), {block}.key ({key})"),
        };
        std::io::Error::new(error.kind(), format!("{setting}: {error}"))
    }
}
