use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use ureq::Agent;
use ureq::http::Uri;

use super::ExtError;

pub const MAX_API_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

pub fn validate_https_url(raw: &str, allowed_hosts: &[&str]) -> Result<Uri, ExtError> {
    let trimmed = raw.trim();
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| ExtError::blocked_url(format!("invalid URL: {e}")))?;

    if uri.scheme_str() != Some("https") {
        return Err(ExtError::blocked_url("only HTTPS URLs are allowed"));
    }
    let host = uri
        .host()
        .ok_or_else(|| ExtError::blocked_url("URL missing host"))?
        .to_ascii_lowercase();
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');

    if clean_host == "localhost" || clean_host.ends_with(".local") {
        return Err(ExtError::private_address(format!(
            "refused loopback/local host '{clean_host}'"
        )));
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err(ExtError::private_address(format!(
            "refused private or loopback IP '{clean_host}'"
        )));
    }

    if !allowed_hosts.is_empty()
        && !allowed_hosts
            .iter()
            .any(|allowed| clean_host == allowed.to_ascii_lowercase())
    {
        return Err(ExtError::blocked_url(format!(
            "host '{clean_host}' is not in the allowlist"
        )));
    }

    Ok(uri)
}

fn verify_dns_not_private(host: &str, port: u16) -> Result<(), ExtError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| ExtError::network(format!("DNS resolution failed for '{host}': {e}")))?;
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_forbidden_ip(addr.ip()) {
            return Err(ExtError::private_address(format!(
                "refused private or loopback resolved address for '{host}'"
            )));
        }
    }
    if !saw_any {
        return Err(ExtError::network(format!(
            "no addresses resolved for '{host}'"
        )));
    }
    Ok(())
}

fn build_agent() -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    Agent::new_with_config(config)
}

fn rate_limit_retry_hint(headers: &ureq::http::HeaderMap) -> String {
    if let Some(ra) = headers.get("retry-after").and_then(|v| v.to_str().ok()) {
        return format!("retry after {ra}s");
    }
    if let Some(reset) = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
    {
        return format!("rate limit resets at unix {reset}");
    }
    "please wait before retrying".to_string()
}

pub fn fetch_bytes_capped(
    url: &str,
    allowed_hosts: &[&str],
    max_bytes: usize,
    accept: Option<&str>,
) -> Result<Vec<u8>, ExtError> {
    let agent = build_agent();
    let mut current_url = url.to_string();

    for hop in 0..=MAX_REDIRECTS {
        let uri = validate_https_url(&current_url, allowed_hosts)?;
        let host = uri
            .host()
            .ok_or_else(|| ExtError::blocked_url("missing host"))?;
        let port = uri.port_u16().unwrap_or(443);
        verify_dns_not_private(host, port)?;

        let mut req = agent
            .get(&current_url)
            .header("User-Agent", "Alpha-Desktop/1.0.0");
        if let Some(acc) = accept {
            req = req.header("Accept", acc);
        }

        let resp = req
            .call()
            .map_err(|e| ExtError::network(format!("HTTPS request failed: {e}")))?;
        let status = resp.status().as_u16();

        if (300..400).contains(&status) {
            if hop == MAX_REDIRECTS {
                return Err(ExtError::blocked_url("too many redirects"));
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ExtError::blocked_url("redirect missing Location header"))?;
            current_url = loc.to_string();
            continue;
        }

        if status == 429 {
            let hint = rate_limit_retry_hint(resp.headers());
            return Err(ExtError::rate_limited(format!(
                "HTTP 429 rate limited ({hint})"
            )));
        }

        if status == 403 {
            let remaining = resp
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok());
            if remaining == Some("0") {
                let hint = rate_limit_retry_hint(resp.headers());
                return Err(ExtError::rate_limited(format!(
                    "GitHub API rate limit exceeded ({hint})"
                )));
            }
            return Err(ExtError::network("HTTP 403 forbidden"));
        }

        if !(200..300).contains(&status) {
            return Err(ExtError::network(format!("HTTP {status} error")));
        }

        let mut reader = resp.into_body().into_reader().take((max_bytes + 1) as u64);
        let mut out = Vec::new();
        reader
            .read_to_end(&mut out)
            .map_err(|e| ExtError::network(format!("failed reading response body: {e}")))?;
        if out.len() > max_bytes {
            return Err(ExtError::archive_unsafe(format!(
                "download exceeds {max_bytes} byte limit"
            )));
        }
        return Ok(out);
    }

    Err(ExtError::blocked_url("redirect loop"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_https_private_ips_and_disallowed_hosts() {
        assert_eq!(
            validate_https_url("http://github.com/a/b", &["github.com"])
                .expect_err("http")
                .code,
            "ALPHA-E-EXT-005"
        );
        assert_eq!(
            validate_https_url("https://127.0.0.1/x", &[])
                .expect_err("loopback")
                .code,
            "ALPHA-E-EXT-006"
        );
        assert_eq!(
            validate_https_url("https://10.0.0.5/x", &[])
                .expect_err("rfc1918")
                .code,
            "ALPHA-E-EXT-006"
        );
        assert_eq!(
            validate_https_url("https://169.254.169.254/latest", &[])
                .expect_err("link-local")
                .code,
            "ALPHA-E-EXT-006"
        );
        assert_eq!(
            validate_https_url("https://evil.example.com/x.zip", &["github.com"])
                .expect_err("disallowed host")
                .code,
            "ALPHA-E-EXT-005"
        );
        assert!(validate_https_url("https://github.com/a/b", &["github.com"]).is_ok());
    }
}
