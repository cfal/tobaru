//! Loading TLS certificates and keys with setting and path error context.

pub(crate) fn tls_error<'a>(
    setting: &'a str,
    path: &'a str,
) -> impl FnOnce(std::io::Error) -> std::io::Error + 'a {
    move |error| std::io::Error::new(error.kind(), format!("{setting} ({path}): {error}"))
}

pub(crate) fn read_client_identity(cert: &str, key: &str) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let cert_bytes = std::fs::read(cert).map_err(tls_error("client_tls.cert", cert))?;
    crate::tls::load_certs(&cert_bytes).map_err(tls_error("client_tls.cert", cert))?;
    let key_bytes = std::fs::read(key).map_err(tls_error("client_tls.key", key))?;
    crate::tls::load_private_key(&key_bytes).map_err(tls_error("client_tls.key", key))?;
    Ok((cert_bytes, key_bytes))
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
