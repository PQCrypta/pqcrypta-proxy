// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A route's `strip_response_json_fields`: fields removed from the top-level
//! object of a JSON response before it leaves the proxy, on every listener.
//!
//! The backend is asked for the whole document, unencoded: no
//! `Accept-Encoding` but `identity`, no `Range`. A backend that encodes it
//! anyway has it decoded before the fields are removed, and a body that
//! cannot be decoded is not sent: a route that strips fields from its
//! responses does not let one leave with them.

use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue};

use crate::config::RouteConfig;

/// Largest body held whole for stripping.
pub const MAX_BYTES: usize = 100 * 1024 * 1024;

/// Whether a response with `headers` on `route` has its fields stripped: the
/// route names some, and the body is JSON (`application/json`, or a
/// structured `+json` type such as `application/problem+json`).
pub fn applies(route: &RouteConfig, headers: &HeaderMap) -> bool {
    !route.strip_response_json_fields.is_empty()
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_json)
}

fn is_json(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || (essence.starts_with("application/") && essence.ends_with("+json"))
}

/// The backend request of a route that strips fields asks for the whole
/// document, unencoded.
pub fn prepare_backend_request(route: &RouteConfig, headers: &mut HeaderMap) {
    if route.strip_response_json_fields.is_empty() {
        return;
    }
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    headers.remove(header::RANGE);
    headers.remove(header::IF_RANGE);
}

/// A body that could not be read as the document it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// `body` without `fields`, its `headers` corrected.
///
/// Decoded from the codings its `Content-Encoding` lists first (the field removed), the length set to
/// what is sent, and a digest of the backend's body, which no longer
/// describes it, removed. Anything that is not a JSON object goes on as it
/// is, decoded. `Err` where the body's codings cannot be decoded within
/// [`MAX_BYTES`].
pub fn strip(body: Bytes, fields: &[String], headers: &mut HeaderMap) -> Result<Bytes, Unreadable> {
    let body = match crate::request_encoding::content_encoding(headers) {
        Some(codings) => {
            let mut budget = crate::body_budget::Reservation::new();
            match crate::request_encoding::decode(Some(&codings), &body, MAX_BYTES, &mut budget) {
                Ok(Some(decoded)) => {
                    headers.remove(header::CONTENT_ENCODING);
                    Bytes::from(decoded)
                }
                Ok(None) => {
                    headers.remove(header::CONTENT_ENCODING);
                    body
                }
                Err(_) => return Err(Unreadable),
            }
        }
        None => body,
    };
    let body = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(serde_json::Value::Object(mut object)) => {
            for field in fields {
                object.remove(field.as_str());
            }
            serde_json::to_vec(&object).map_or(body, Bytes::from)
        }
        _ => body,
    };
    for digest in ["content-digest", "repr-digest", "content-md5"] {
        headers.remove(digest);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> RouteConfig {
        toml::from_str(
            "name = \"t\"\nbackend = \"b\"\nstrip_response_json_fields = [\"exc\", \"_server_messages\"]\n",
        )
        .expect("a route")
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// A compressed document has its fields removed as a plain one does
    #[test]
    fn an_encoded_document_loses_its_fields_too() {
        let fields = route().strip_response_json_fields;
        let document = br#"{"message":"ok","exc":"Traceback ..."}"#;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert("content-digest", HeaderValue::from_static("sha-256=:x:"));
        let sent = strip(Bytes::from(gzip(document)), &fields, &mut headers).unwrap();
        assert_eq!(&sent[..], br#"{"message":"ok"}"#);
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert!(headers.get("content-digest").is_none());
        assert_eq!(
            headers[header::CONTENT_LENGTH],
            sent.len().to_string().as_str()
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            strip(Bytes::from_static(b"not gzip"), &fields, &mut headers),
            Err(Unreadable),
            "not sent with its fields"
        );
    }

    #[test]
    fn json_is_json_however_it_is_named() {
        let route = route();
        for (content_type, strips) in [
            ("application/json", true),
            ("Application/JSON; charset=utf-8", true),
            ("application/problem+json", true),
            ("text/html", false),
            ("application/jsonp", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            assert_eq!(applies(&route, &headers), strips, "{content_type}");
        }
        let mut request = HeaderMap::new();
        request.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );
        request.insert(header::RANGE, HeaderValue::from_static("bytes=0-10"));
        prepare_backend_request(&route, &mut request);
        assert_eq!(request[header::ACCEPT_ENCODING], "identity");
        assert!(request.get(header::RANGE).is_none());
    }
}
