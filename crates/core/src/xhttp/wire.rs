use std::io;

use base64::Engine;
use http::{HeaderMap, Method, Request, StatusCode};
use subtle::ConstantTimeEq;

use crate::config::xhttp::{
    ResolvedXhttpClientConfig, ResolvedXhttpServerConfig, XhttpMode, XpaddingMethod,
    XpaddingPlacement,
};

/// RFC 7541 Appendix B HPACK static Huffman code bit lengths (indexed by byte 0..=255).
const HPACK_HUFFMAN_BIT_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Exact RFC 7541 Appendix B HPACK Huffman encoded byte length (`ceil(sum_bits / 8)`).
pub fn hpack_huffman_encoded_len(value: &str) -> usize {
    let bits: usize = value
        .as_bytes()
        .iter()
        .map(|&b| usize::from(HPACK_HUFFMAN_BIT_LENGTHS[usize::from(b)]))
        .sum();
    bits.div_ceil(8)
}

pub fn generate_tokenish_padding(target_huffman_bytes: usize) -> String {
    if target_huffman_bytes == 0 {
        return String::new();
    }
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const TOLERANCE: isize = 2;
    let initial_len = ((target_huffman_bytes as f64) / 0.8).ceil().max(1.0) as usize;
    let mut s = String::with_capacity(initial_len + 16);
    for _ in 0..initial_len {
        let idx = rand::random_range(0..BASE62.len());
        s.push(BASE62[idx] as char);
    }
    let mut adjust = 'X';
    let max_iters = target_huffman_bytes.max(150);
    for _ in 0..max_iters {
        let cur = hpack_huffman_encoded_len(&s) as isize;
        let diff = cur - (target_huffman_bytes as isize);
        if diff.abs() <= TOLERANCE {
            return s;
        }
        if diff < 0 {
            let step = (-diff) as usize;
            if step > 16 {
                for _ in 0..step {
                    s.push(adjust);
                    adjust = if adjust == 'X' { 'Z' } else { 'X' };
                }
            } else {
                s.push(adjust);
                adjust = if adjust == 'X' { 'Z' } else { 'X' };
            }
        } else if s.len() > 1 {
            let step = (diff as usize).min(s.len() - 1);
            if step > 16 {
                s.truncate(s.len() - step);
            } else {
                s.pop();
            }
        } else {
            return s;
        }
    }
    s
}

pub fn generate_padding(config: &ResolvedXhttpServerConfig) -> String {
    let len = sample(
        config
            .x_padding_bytes
            .bounds((100, 1000), false)
            .unwrap_or((100, 1000)),
    ) as usize;
    if config.x_padding_obfs_mode && config.x_padding_method == XpaddingMethod::Tokenish {
        let p = generate_tokenish_padding(len);
        if p.is_empty() {
            "X".repeat(len)
        } else {
            p
        }
    } else {
        "X".repeat(len)
    }
}

const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub base: String,
    query: String,
}

impl Path {
    pub fn new(value: &str) -> io::Result<Self> {
        let (path, query) = value.split_once('?').unwrap_or((value, ""));
        let mut base = path.to_owned();
        if !base.starts_with('/') {
            base.insert(0, '/');
        }
        if !base.ends_with('/') {
            base.push('/');
        }
        let path = Self {
            base,
            query: query.into(),
        };
        let _: http::uri::PathAndQuery =
            path.request("", None).parse().map_err(io::Error::other)?;
        Ok(path)
    }
    pub fn request(&self, session: &str, sequence: Option<u64>) -> String {
        let mut path = format!(
            "{}{session}",
            percent_encoding::utf8_percent_encode(&self.base, PATH_ESCAPE)
        );
        if let Some(sequence) = sequence {
            path.push_str(&format!("/{sequence}"));
        }
        if !self.query.is_empty() {
            path.push('?');
            path.push_str(&self.query);
        }
        path
    }
}

pub fn sample(range: (u32, u32)) -> u32 {
    rand::random_range(range.0..=range.1)
}

pub fn request(
    config: &ResolvedXhttpClientConfig,
    path: &Path,
    authority: &str,
    secure: bool,
    session: &str,
    sequence: Option<u64>,
    upload: bool,
) -> io::Result<Request<()>> {
    let scheme = if secure { "https" } else { "http" };
    let uri = format!("{scheme}://{authority}{}", path.request(session, sequence));
    let mut request = Request::builder()
        .method(if upload { Method::POST } else { Method::GET })
        .uri(uri);
    for (name, value) in &config.headers {
        request = request.header(name, value);
    }
    let padding =
        "X".repeat(sample(config.x_padding_bytes.bounds((100, 1000), false)?).max(1) as usize);
    let base = percent_encoding::utf8_percent_encode(&path.base, PATH_ESCAPE);
    request = request.header(
        "referer",
        format!("{scheme}://{authority}{base}?x_padding={padding}"),
    );
    let mut request = request.body(()).map_err(io::Error::other)?;
    if upload && sequence.is_none() && !config.no_grpc_header {
        request.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
    }
    Ok(request)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Options,
    One,
    Download(String),
    Upload(String),
    Packet(String, u64),
}

pub fn has_matching_headers(config: &ResolvedXhttpServerConfig, headers: &HeaderMap) -> bool {
    config.matching_headers.iter().all(|(name, accepted)| {
        let mut values = headers.get_all(name.as_str()).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        accepted
            .iter()
            .any(|candidate| bool::from(value.as_bytes().ct_eq(candidate.as_bytes())))
    })
}

fn query_padding_key(query: &str, key: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn cookie_padding_key(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .find(|(name, _)| name.trim() == key)
        .map(|(_, val)| val.trim().trim_matches('"').to_string())
        .filter(|val| !val.is_empty())
}

fn extract_xpadding_obfs(config: &ResolvedXhttpServerConfig, request: &Request<()>) -> Option<String> {
    let key = config.x_padding_key.as_str();
    let check_cookie = || cookie_padding_key(request.headers(), key);
    let check_header = || {
        request
            .headers()
            .get(config.x_padding_header.as_str())
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned)
    };
    let check_query_in_header = || {
        if let Some(header_val) = request
            .headers()
            .get(config.x_padding_header.as_str())
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            && let Some(query_val) = url::Url::parse("http://localhost/")
                .ok()
                .and_then(|base| base.join(header_val).ok())
                .and_then(|u| query_padding_key(u.query().unwrap_or(""), key))
                .filter(|v| !v.is_empty())
        {
            return Some(query_val);
        }
        if let Some(referer_val) = request
            .headers()
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            && let Some(query_val) = url::Url::parse("http://localhost/")
                .ok()
                .and_then(|base| base.join(referer_val).ok())
                .and_then(|u| query_padding_key(u.query().unwrap_or(""), key))
                .filter(|v| !v.is_empty())
        {
            return Some(query_val);
        }
        None
    };
    let check_query = || {
        query_padding_key(request.uri().query().unwrap_or(""), key).filter(|v| !v.is_empty())
    };

    // Check configured placement first so unrelated headers/cookies cannot shadow it.
    let primary = match config.x_padding_placement {
        XpaddingPlacement::Cookie => check_cookie(),
        XpaddingPlacement::Header => check_header(),
        XpaddingPlacement::QueryInHeader => check_query_in_header(),
        XpaddingPlacement::Query => check_query(),
    };
    if primary.is_some() {
        return primary;
    }

    check_cookie()
        .or_else(check_query_in_header)
        .or_else(check_query)
}

pub fn classify(
    config: &ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
) -> Result<Kind, StatusCode> {
    classify_with_obfs(config, path, request).map(|(kind, _)| kind)
}

pub fn classify_with_obfs(
    config: &ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
) -> Result<(Kind, bool), StatusCode> {
    if let Some(host) = config.host.as_ref().filter(|host| !host.is_empty()) {
        let actual = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| request.headers().get("host").and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let actual: http::uri::Authority = actual.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        let host: http::uri::Authority = host.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        if !actual.host().eq_ignore_ascii_case(host.host()) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    let decoded_path = percent_encoding::percent_decode_str(request.uri().path())
        .decode_utf8()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let suffix = decoded_path
        .strip_prefix(&path.base)
        .ok_or(StatusCode::NOT_FOUND)?;
    if request
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 4)
        .sum::<usize>()
        > config.header_limit()
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if request.method() == Method::OPTIONS {
        return Ok((Kind::Options, false));
    }
    let padding = if config.x_padding_obfs_mode {
        extract_xpadding_obfs(config, request)
    } else {
        match request.headers().get("referer").filter(|v| !v.is_empty()) {
            Some(referer) => referer
                .to_str()
                .ok()
                .and_then(|v| url::Url::parse("http://localhost/").ok()?.join(v).ok())
                .and_then(|u| query_padding_key(u.query().unwrap_or(""), "x_padding")),
            None => query_padding_key(request.uri().query().unwrap_or(""), "x_padding"),
        }
    }
    .ok_or(StatusCode::BAD_REQUEST)?;
    let (min, max) = config
        .x_padding_bytes
        .bounds((100, 1000), false)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if padding.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if config.x_padding_obfs_mode && config.x_padding_method == XpaddingMethod::Tokenish {
        let enc_len = hpack_huffman_encoded_len(&padding);
        let min_tol = (min as usize).saturating_sub(2);
        let max_tol = (max as usize).saturating_add(2);
        if enc_len < min_tol || enc_len > max_tol {
            return Err(StatusCode::BAD_REQUEST);
        }
    } else if padding.len() < min as usize || padding.len() > max as usize {
        return Err(StatusCode::BAD_REQUEST);
    }
    let obfs_padding_accepted = config.x_padding_obfs_mode;
    let mut segments = suffix.split('/');
    let session = segments.next().unwrap_or("");
    let sequence = segments.next().unwrap_or("");
    if session.len() > 256
        || session
            .bytes()
            .any(|c| !c.is_ascii_alphanumeric() && c != b'-' && c != b'_')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mode = config.mode;
    let auto = mode == XhttpMode::Auto;
    if session.is_empty() {
        if request.method() != Method::POST
            || !(auto || matches!(mode, XhttpMode::StreamOne | XhttpMode::StreamUp))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok((Kind::One, obfs_padding_accepted));
    }
    if !sequence.is_empty() {
        if !(auto || mode == XhttpMode::PacketUp) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !matches!(*request.method(), Method::POST | Method::GET) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !sequence.bytes().all(|c| c.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok((
            Kind::Packet(
                session.into(),
                sequence.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
            ),
            obfs_padding_accepted,
        ));
    }
    if request.method() == Method::GET && mode != XhttpMode::StreamOne {
        return Ok((Kind::Download(session.into()), obfs_padding_accepted));
    }
    if request.method() == Method::POST && (auto || mode == XhttpMode::StreamUp) {
        return Ok((Kind::Upload(session.into()), obfs_padding_accepted));
    }
    Err(StatusCode::BAD_REQUEST)
}

pub fn header_payload(headers: &HeaderMap) -> io::Result<Vec<u8>> {
    let mut header_data = String::new();
    for i in 0..headers.len() {
        let Some(value) = headers.get(format!("x-data-{i}")) else {
            break;
        };
        let value = value.to_str().map_err(io::Error::other)?;
        if value.is_empty() {
            break;
        }
        header_data.push_str(value);
    }
    let cookies: Vec<_> = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .collect();
    let mut cookie_data = String::new();
    for i in 0..cookies.len() {
        let name = format!("X-Data_{i}");
        let Some((_, value)) = cookies.iter().find(|(key, _)| *key == name) else {
            break;
        };
        cookie_data.push_str(value.trim_matches('"'));
    }
    let mut decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_data)
        .map_err(io::Error::other)?;
    decoded.extend(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(cookie_data)
            .map_err(io::Error::other)?,
    );
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_uses_decoded_paths() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t", "host": "front.test", "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&config.path).unwrap();
        for (uri, matched) in [
            ("/wrong", false),
            ("/t", false),
            ("/tother/", false),
            ("/t/%FF", false),
            ("/t/", true),
            ("/t/session", true),
            ("/%74/session", true),
            ("/t/?next=/wrong", true),
        ] {
            let request = Request::builder()
                .method("OPTIONS")
                .uri(format!("http://front.test{uri}"))
                .body(())
                .unwrap();
            assert_eq!(classify(&config, &path, &request).is_ok(), matched);
        }
        for (uri, status) in [
            ("http://front.test/t/session", StatusCode::BAD_REQUEST),
            ("http://wrong.test/t/session", StatusCode::NOT_FOUND),
        ] {
            let request = Request::get(uri).body(()).unwrap();
            assert_eq!(classify(&config, &path, &request), Err(status));
        }
    }

    #[test]
    fn matching_headers_require_one_exact_value_per_name() {
        let mut config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        assert!(has_matching_headers(&config, &HeaderMap::new()));
        config
            .matching_headers
            .insert("X-Token".into(), "Secret".into());
        config.matching_headers.insert("X-Empty".into(), "".into());
        config.validate().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("x-token", "Secret".parse().unwrap());
        assert!(!has_matching_headers(&config, &headers));
        headers.insert("x-empty", "".parse().unwrap());
        headers.insert("x-extra", "allowed".parse().unwrap());
        assert!(has_matching_headers(&config, &headers));
        for values in [
            vec![],
            vec![""],
            vec!["secret"],
            vec!["Secret "],
            vec!["Secret, Secret"],
            vec!["Secret", "Secret"],
            vec!["Secret", "wrong"],
            vec!["wrong", "Secret"],
        ] {
            headers.remove("x-token");
            for value in values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert!(!has_matching_headers(&config, &headers));
        }
    }

    #[test]
    fn matching_headers_accept_one_of_the_configured_values() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "matching_headers": {"X-Token": ["old", "new"]}, "protocol": {"type": "socks"}
            }))
            .unwrap();
        config.validate().unwrap();
        for (values, matched) in [
            (vec!["old"], true),
            (vec!["new"], true),
            (vec![], false),
            (vec!["other"], false),
            (vec!["old, new"], false),
            (vec!["old", "new"], false),
            (vec!["new", "new"], false),
        ] {
            let mut headers = HeaderMap::new();
            for value in &values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert_eq!(
                has_matching_headers(&config, &headers),
                matched,
                "{values:?}"
            );
        }
    }

    #[test]
    fn padding_acceptance_range_does_not_override_request_header_limit() {
        let mut server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "host": "front.test", "path": "/upload", "x_padding_bytes": "100-20000",
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        server.validate().unwrap();
        let path = Path::new(&server.path).unwrap();
        for padding in [100, 20000] {
            let client: ResolvedXhttpClientConfig =
                crate::config::test_support::from_json(serde_json::json!({
                    "x_padding_bytes": padding, "protocol": {"type": "socks"}
                }))
                .unwrap();
            let request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
            server.server_max_header_bytes = 0;
            assert_eq!(
                classify(&server, &path, &request),
                if padding == 100 {
                    Ok(Kind::Download("id".into()))
                } else {
                    Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                }
            );
            server.server_max_header_bytes = 32768;
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn default_wire_classification_and_rejections() {
        let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(serde_json::json!({"path":"/a%2Fb?q=x", "host":"front.test", "protocol":{"type":"socks"}})).unwrap();
        let path = Path::new(&config.path).unwrap();
        let make = |method: &str, suffix: &str, padding: usize| {
            Request::builder()
                .method(method)
                .uri(format!("http://FRONT.test:8443/a%252Fb/{suffix}"))
                .header(
                    "referer",
                    format!("https://front.test/?x_padding={}", "X".repeat(padding)),
                )
                .body(())
                .unwrap()
        };
        for (method, suffix, expected) in [
            ("GET", "id", Kind::Download("id".into())),
            ("POST", "id", Kind::Upload("id".into())),
            ("POST", "", Kind::One),
            ("POST", "id/0/ignored", Kind::Packet("id".into(), 0)),
            ("GET", "id/1", Kind::Packet("id".into(), 1)),
        ] {
            assert_eq!(
                classify(&config, &path, &make(method, suffix, 100)),
                Ok(expected)
            );
        }
        for size in [0, 99, 1001] {
            assert_eq!(
                classify(&config, &path, &make("GET", "id", size)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        for seq in ["-1", "18446744073709551616", "abc"] {
            assert_eq!(
                classify(&config, &path, &make("POST", &format!("id/{seq}"), 100)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        let mut request = make("GET", "id", 100);
        *request.uri_mut() = "/a%252Fb/id?x_padding=short".parse().unwrap();
        request
            .headers_mut()
            .insert("host", "front.test:443".parse().unwrap());
        assert!(classify(&config, &path, &request).is_ok());
        request.headers_mut().remove("referer");
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::BAD_REQUEST)
        );
        *request.method_mut() = Method::OPTIONS;
        assert_eq!(classify(&config, &path, &request), Ok(Kind::Options));
        request
            .headers_mut()
            .insert("host", "wrong.test".parse().unwrap());
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::NOT_FOUND)
        );
    }
    #[test]
    fn path_query_and_escaping_preserved() {
        assert_eq!(
            Path::new("a%2Fb?q=a%2Bb")
                .unwrap()
                .request("session", Some(12)),
            "/a%252Fb/session/12?q=a%2Bb"
        );
    }
    #[test]
    fn referer_padding_replaces_query_and_accepts_relative_references() {
        let client: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t?q=a%2Bb&x_padding=short",
                "x_padding_bytes": 100,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": client.path,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&client.path).unwrap();
        let mut request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
        assert_eq!(request.uri().query(), Some("q=a%2Bb&x_padding=short"));
        assert_eq!(
            request.headers()["referer"],
            format!("https://front.test/t/?x_padding={}", "X".repeat(100))
        );
        for referer in [
            format!("/t/?x_padding={}", "X".repeat(100)),
            format!("?x_padding={}", "X".repeat(100)),
        ] {
            request
                .headers_mut()
                .insert("referer", referer.parse().unwrap());
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn streaming_content_type_overrides_custom_header_unless_disabled() {
        let mut config: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "headers":{"Content-Type":"application/octet-stream"},
                "protocol":{"type":"socks"}
            }))
            .unwrap();
        let path = Path::new("").unwrap();
        for disabled in [false, true] {
            config.no_grpc_header = disabled;
            let request =
                request(&config, &path, "localhost", true, "session", None, true).unwrap();
            assert_eq!(request.headers().get_all("content-type").iter().count(), 1);
            assert_eq!(
                request.headers()["content-type"],
                if disabled {
                    "application/octet-stream"
                } else {
                    "application/grpc"
                }
            );
        }
    }
    #[test]
    fn default_payload_concatenates_header_and_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert("x-data-0", "YWJj".parse().unwrap());
        headers.insert("cookie", "X-Data_0=ZGVm".parse().unwrap());
        assert_eq!(header_payload(&headers).unwrap(), b"abcdef");
        headers.insert("x-data-0", "**".parse().unwrap());
        assert!(header_payload(&headers).is_err());
    }

    #[test]
    fn xpadding_obfs_mode_tokenish_huffman_and_four_placements() {
        use super::{XpaddingMethod, XpaddingPlacement};

        // Exact RFC 7541 Huffman length check: '0' is 5 bits, 4x '0' = 20 bits -> ceil(20/8) = 3 bytes
        assert_eq!(hpack_huffman_encoded_len("0000"), 3);
        let tok = generate_tokenish_padding(64);
        let h_len = hpack_huffman_encoded_len(&tok);
        assert!((62..=66).contains(&h_len), "tokenish Huffman len {h_len}");

        for placement in [
            XpaddingPlacement::QueryInHeader,
            XpaddingPlacement::Header,
            XpaddingPlacement::Cookie,
            XpaddingPlacement::Query,
        ] {
            let mut server: ResolvedXhttpServerConfig = crate::config::test_support::from_json(
                serde_json::json!({"path": "/x", "protocol": {"type": "socks"}}),
            )
            .unwrap();
            server.x_padding_obfs_mode = true;
            server.x_padding_placement = placement;
            server.x_padding_key = "x_pad".to_string();
            server.x_padding_header = "X-Pad".to_string();
            server.x_padding_method = XpaddingMethod::Tokenish;
            server.x_padding_bytes = crate::config::xhttp::XhttpRange::Range("40-80".to_string());

            let path = Path::new(&server.path).unwrap();
            let valid_pad = generate_tokenish_padding(60);
            let mut builder = Request::builder().method("GET").uri("/x/sess");
            match placement {
                XpaddingPlacement::QueryInHeader => {
                    builder = builder.header("referer", format!("https://example.com/?x_pad={valid_pad}"));
                }
                XpaddingPlacement::Header => {
                    builder = builder.header("x-pad", valid_pad.as_str());
                }
                XpaddingPlacement::Cookie => {
                    builder = builder.header("cookie", format!("a=1; x_pad={valid_pad}"));
                }
                XpaddingPlacement::Query => {
                    builder = builder.uri(format!("/x/sess?x_pad={valid_pad}"));
                }
            }
            let req = builder.body(()).unwrap();
            let (kind, obfs_accepted) = classify_with_obfs(&server, &path, &req).unwrap();
            assert_eq!(kind, Kind::Download("sess".into()));
            assert!(obfs_accepted);

            // Too-short Huffman length (beyond ±2 tolerance) rejected cleanly
            let bad_req = match placement {
                XpaddingPlacement::QueryInHeader => Request::builder()
                    .method("GET")
                    .uri("/x/sess")
                    .header("referer", "https://example.com/?x_pad=0000")
                    .body(())
                    .unwrap(),
                XpaddingPlacement::Header => Request::builder()
                    .method("GET")
                    .uri("/x/sess")
                    .header("x-pad", "0000")
                    .body(())
                    .unwrap(),
                XpaddingPlacement::Cookie => Request::builder()
                    .method("GET")
                    .uri("/x/sess")
                    .header("cookie", "x_pad=0000")
                    .body(())
                    .unwrap(),
                XpaddingPlacement::Query => Request::builder()
                    .method("GET")
                    .uri("/x/sess?x_pad=0000")
                    .body(())
                    .unwrap(),
            };
            assert_eq!(
                classify_with_obfs(&server, &path, &bad_req),
                Err(StatusCode::BAD_REQUEST)
            );
        }

        // Large tokenish target (>8KB) converges within ±2 bytes
        let large_tok = generate_tokenish_padding(10_000);
        let large_len = hpack_huffman_encoded_len(&large_tok);
        assert!(
            (9998..=10_002).contains(&large_len),
            "large tokenish Huffman len {large_len}"
        );

        // Configured placement takes precedence over unrelated cookie with same key name
        let mut hdr_server: ResolvedXhttpServerConfig = crate::config::test_support::from_json(
            serde_json::json!({"path": "/x", "protocol": {"type": "socks"}}),
        )
        .unwrap();
        hdr_server.x_padding_obfs_mode = true;
        hdr_server.x_padding_placement = XpaddingPlacement::Header;
        hdr_server.x_padding_key = "x_pad".to_string();
        hdr_server.x_padding_header = "X-Pad".to_string();
        hdr_server.x_padding_method = XpaddingMethod::Tokenish;
        hdr_server.x_padding_bytes = crate::config::xhttp::XhttpRange::Range("40-80".to_string());
        let valid_pad = generate_tokenish_padding(60);
        let req_both = Request::builder()
            .method("GET")
            .uri("/x/sess")
            .header("cookie", "x_pad=0000")
            .header("x-pad", valid_pad.as_str())
            .body(())
            .unwrap();
        assert_eq!(
            classify_with_obfs(&hdr_server, &Path::new("/x").unwrap(), &req_both),
            Ok((Kind::Download("sess".into()), true))
        );
    }
}
