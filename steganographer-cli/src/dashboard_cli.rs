//! Dashboard launch hardening: secret-token ingestion and bind-address policy.
//!
//! The dashboard bearer token guards the WebSocket transports and every
//! mutating/OTS/WebRTC route. Prefer file or stdin over argv because argv is
//! visible to other local processes and persists in shell history.

use std::io::Read;
use zeroize::Zeroizing;

/// Routes left unauthenticated when the dashboard runs without a token.
pub(crate) const EXPOSED_ROUTES: &str = "/ws/encode, /ws/decode, /ws/audio/encode, \
/ws/audio/decode, POST /api/config, POST /api/metrics/reset, POST /api/webrtc/offer, \
POST /ots/stamp, POST /ots/verify";

/// Whether a `--host` value targets only the loopback interface.
pub(crate) fn is_loopback_bind_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|addr| addr.is_loopback())
}

/// Enforce the non-loopback bind policy before any socket is bound.
///
/// A non-loopback bind requires an auth token unless the caller explicitly
/// opts in to an unauthenticated network deployment.
pub(crate) fn validate_bind_security(
    host: &str,
    token_configured: bool,
    allow_unauthenticated_network: bool,
) -> Result<(), String> {
    if is_loopback_bind_host(host) || token_configured {
        return Ok(());
    }
    if allow_unauthenticated_network {
        log::warn!(
            "Dashboard bound to non-loopback host '{}' without an auth token: \
             --allow-unauthenticated-network exposes {} without authentication.",
            host,
            EXPOSED_ROUTES
        );
        return Ok(());
    }
    Err(format!(
        "Refusing to bind the dashboard to non-loopback host '{}' without an auth token. \
         Pass --auth-token-file <path> or --auth-token-stdin (or --auth-token, which is \
         visible in process listings), or explicitly opt in with \
         --allow-unauthenticated-network.",
        host
    ))
}

/// Resolve the dashboard auth token from argv, file, or stdin.
pub(crate) fn resolve_auth_token(
    argv: Option<String>,
    file: Option<String>,
    stdin: bool,
) -> anyhow::Result<Option<String>> {
    if stdin {
        let mut input = std::io::stdin().lock();
        return read_token_source(argv, file, Some(&mut input));
    }
    read_token_source(argv, file, None)
}

/// Shared token ingestion for the three supported sources (`stdin` wins, then
/// file, then argv) with trailing-newline trimming and empty-token rejection.
pub(crate) fn read_token_source(
    argv: Option<String>,
    file: Option<String>,
    stdin: Option<&mut dyn Read>,
) -> anyhow::Result<Option<String>> {
    let raw = if let Some(reader) = stdin {
        let mut buffer = String::new();
        reader.read_to_string(&mut buffer)?;
        Zeroizing::new(buffer)
    } else if let Some(path) = file {
        let buffer = std::fs::read_to_string(&path)
            .map_err(|error| anyhow::anyhow!("cannot read auth token file '{}': {error}", path))?;
        Zeroizing::new(buffer)
    } else if let Some(token) = argv {
        log::warn!(
            "Reading dashboard auth token from --auth-token (visible in process listings \
             and shell history). Use --auth-token-file or --auth-token-stdin instead."
        );
        Zeroizing::new(token)
    } else {
        return Ok(None);
    };
    let token = trim_trailing_newline(&raw);
    if token.is_empty() {
        anyhow::bail!("dashboard auth token is empty");
    }
    Ok(Some(token.to_string()))
}

fn trim_trailing_newline(value: &str) -> String {
    let mut trimmed = value;
    if let Some(rest) = trimmed.strip_suffix('\n') {
        trimmed = rest;
        if let Some(rest) = trimmed.strip_suffix('\r') {
            trimmed = rest;
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn loopback_bind_hosts_are_recognized() {
        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "localhost",
            "LOCALHOST",
            "::1",
            "[::1]",
        ] {
            assert!(is_loopback_bind_host(host), "{host} must be loopback");
        }
        for host in ["0.0.0.0", "192.168.1.5", "::", "example.com", ""] {
            assert!(!is_loopback_bind_host(host), "{host} must not be loopback");
        }
    }

    #[test]
    fn non_loopback_bind_without_token_is_refused_without_opt_in() {
        for host in ["0.0.0.0", "192.168.1.5", "::"] {
            let error = validate_bind_security(host, false, false).unwrap_err();
            assert!(error.contains("--auth-token-file"), "{error}");
            assert!(error.contains("--allow-unauthenticated-network"), "{error}");
        }
    }

    #[test]
    fn non_loopback_bind_allowed_with_token_or_opt_in() {
        assert!(validate_bind_security("0.0.0.0", true, false).is_ok());
        assert!(validate_bind_security("0.0.0.0", false, true).is_ok());
        assert!(validate_bind_security("127.0.0.1", false, false).is_ok());
    }

    #[test]
    fn token_file_trims_trailing_newline() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        std::fs::write(&path, "sekret-token\n").unwrap();
        let token = read_token_source(None, Some(path.to_string_lossy().into_owned()), None)
            .unwrap()
            .unwrap();
        assert_eq!(token, "sekret-token");
    }

    #[test]
    fn token_stdin_trims_crlf() {
        let mut reader = Cursor::new(b"sekret-token\r\n".to_vec());
        let token = read_token_source(None, None, Some(&mut reader))
            .unwrap()
            .unwrap();
        assert_eq!(token, "sekret-token");
    }

    #[test]
    fn token_argv_is_returned() {
        let token = read_token_source(Some("argv-token".into()), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(token, "argv-token");
    }

    #[test]
    fn empty_token_is_rejected() {
        let mut reader = Cursor::new(b"\n".to_vec());
        let error = read_token_source(None, None, Some(&mut reader)).unwrap_err();
        assert!(error.to_string().contains("empty"));

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty");
        std::fs::write(&path, "").unwrap();
        let error =
            read_token_source(None, Some(path.to_string_lossy().into_owned()), None).unwrap_err();
        assert!(error.to_string().contains("empty"));
    }

    #[test]
    fn missing_token_file_is_an_error() {
        let error =
            read_token_source(None, Some("/nonexistent/token-file".into()), None).unwrap_err();
        assert!(error.to_string().contains("cannot read auth token file"));
    }

    #[test]
    fn no_source_means_no_token() {
        assert!(read_token_source(None, None, None).unwrap().is_none());
    }
}
