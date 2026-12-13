// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared response compression pipeline for TCP and HTTP/3 listeners.
//!
//! Supports:
//! - Compression Dictionary Transport (RFC 9842): `Use-As-Dictionary`,
//!   `Available-Dictionary` SHA-256 matching, `dcz` and `dcb` encodings, and a
//!   bounded, origin-scoped dictionary store
//! - Zstandard (RFC 8878), Brotli (RFC 7932), Gzip (RFC 1952), and Deflate/zlib
//!   (RFC 1950), negotiated by `Accept-Encoding` quality weights with equal-weight
//!   preference `dcz > dcb > zstd > br > gzip > deflate`
//! - Re-encoding of backend-encoded responses when the client accepts a stronger
//!   coding (honouring `Cache-Control: no-transform` and byte ranges)
//! - Streaming compression with constant memory for responses that do not need
//!   dictionary hashing or dictionary coding

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http_body_util::BodyExt as _;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tracing::{debug, info, trace};

/// Compression configuration, read from `[compression]`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CompressionConfig {
    /// Enable compression
    pub enabled: bool,
    /// Minimum size to compress (bytes)
    pub min_size: usize,
    /// Brotli quality level (0-11, default 4)
    pub brotli_quality: u32,
    /// Zstd compression level (1-22, default 3)
    pub zstd_level: i32,
    /// Gzip compression level (1-9, default 6)
    pub gzip_level: u32,
    /// Content types to compress
    pub compress_types: Vec<String>,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_size: 1024, // Don't compress small responses
            brotli_quality: 4,
            zstd_level: 3,
            gzip_level: 6,
            compress_types: vec![
                "text/html".to_string(),
                "text/css".to_string(),
                "text/javascript".to_string(),
                "text/plain".to_string(),
                "text/xml".to_string(),
                "application/javascript".to_string(),
                "application/json".to_string(),
                "application/xml".to_string(),
                "application/xhtml+xml".to_string(),
                "application/rss+xml".to_string(),
                "application/atom+xml".to_string(),
                "image/svg+xml".to_string(),
                "font/ttf".to_string(),
                "font/otf".to_string(),
                "application/wasm".to_string(),
            ],
        }
    }
}

/// RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`) magic header.
pub const DCB_MAGIC: [u8; 4] = [0xff, b'D', b'C', b'B'];

/// RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`) skippable-frame header:
/// skippable frame magic `0x184D2A5E` (LE) and 32-byte payload length (LE).
pub const DCZ_MAGIC: [u8; 8] = [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00];

/// Minimum uncompressed resource size eligible for dictionary registration.
pub const MIN_DICTIONARY_BYTES: usize = 1024;

/// Maximum uncompressed size of a single stored dictionary (2 MiB).
/// Fits inside the standard 4 MiB Brotli window (`lgwin = 22`) and Zstd window.
pub const MAX_DICTIONARY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum uncompressed body size eligible for dictionary compression (`dcz`/`dcb`).
/// Larger bodies stream through standard encodings with constant memory.
const MAX_DICT_COMPRESS_BYTES: usize = 8 * 1024 * 1024;

/// Default total memory budget of the bounded dictionary store (64 MiB).
pub const DEFAULT_DICTIONARY_STORE_BYTES: usize = 64 * 1024 * 1024;

/// Default entry limit of the bounded dictionary store.
pub const DEFAULT_DICTIONARY_STORE_ENTRIES: usize = 512;

/// Standard Brotli window log (`2^22` = 4 MiB) used for `dcb` encoding.
/// Standard RFC 7932 range (`<= 24`) and large enough to address a full 2 MiB dictionary.
const DCB_LGWIN: u32 = 22;

const AVAILABLE_DICTIONARY_HEADER: HeaderName = HeaderName::from_static("available-dictionary");
const USE_AS_DICTIONARY_HEADER: HeaderName = HeaderName::from_static("use-as-dictionary");

/// Compression encoding types in equal-weight preference order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionEncoding {
    /// Dictionary-compressed Zstandard (RFC 9842 §5)
    Dcz,
    /// Dictionary-compressed Brotli (RFC 9842 §4)
    Dcb,
    /// Zstandard (RFC 8878)
    Zstd,
    /// Brotli (RFC 7932)
    Brotli,
    /// Gzip (RFC 1952)
    Gzip,
    /// Deflate / zlib (RFC 1950)
    Deflate,
    /// No compression
    Identity,
}

impl CompressionEncoding {
    /// Get the Content-Encoding header value
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Dcz => "dcz",
            Self::Dcb => "dcb",
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Identity => "identity",
        }
    }

    /// Relative preference rank used when deciding whether re-encoding a
    /// backend-compressed response improves on what the backend sent.
    const fn rank(self) -> u8 {
        match self {
            Self::Identity => 0,
            Self::Deflate => 1,
            Self::Gzip => 2,
            Self::Brotli => 3,
            Self::Zstd => 4,
            Self::Dcb => 5,
            Self::Dcz => 6,
        }
    }

    /// True for RFC 9842 dictionary-compressed encodings.
    pub const fn is_dictionary_encoding(self) -> bool {
        matches!(self, Self::Dcz | Self::Dcb)
    }
}

/// Standard codings produced by the proxy, in equal-weight preference order.
const PRODUCED: [(CompressionEncoding, &[&str]); 4] = [
    (CompressionEncoding::Zstd, &["zstd"]),
    (CompressionEncoding::Brotli, &["br"]),
    (CompressionEncoding::Gzip, &["gzip", "x-gzip"]),
    (CompressionEncoding::Deflate, &["deflate"]),
];

/// RFC 9842 dictionary codings in equal-weight preference order.
/// Per RFC 9842 §4–5, these are only negotiated when explicitly listed (never via `*`).
const DICT_PRODUCED: [(CompressionEncoding, &str); 2] = [
    (CompressionEncoding::Dcz, "dcz"),
    (CompressionEncoding::Dcb, "dcb"),
];

/// A qvalue (RFC 9110 section 12.4.2) in thousandths: `0` to `1`, with at
/// most three decimals. `None` for anything else.
fn qvalue(text: &str) -> Option<u16> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// Select the response content coding from `Accept-Encoding` (RFC 9110 §12.5.3)
/// and whether a matching RFC 9842 dictionary is available.
///
/// Picks the highest-weighted coding, breaking equal-weight ties in preference
/// order (`dcz > dcb > zstd > br > gzip > deflate`). A coding with `q=0` or
/// invalid qvalue is refused; `*` matches only standard codings, never `dcz`/`dcb`.
pub fn negotiate_encoding(
    accept_encoding: Option<&HeaderValue>,
    has_dictionary: bool,
) -> CompressionEncoding {
    let Some(value) = accept_encoding.and_then(|v| v.to_str().ok()) else {
        return CompressionEncoding::Identity;
    };
    let mut named: [Option<u16>; PRODUCED.len()] = [None; PRODUCED.len()];
    let mut dict_named: [Option<u16>; DICT_PRODUCED.len()] = [None; DICT_PRODUCED.len()];
    let mut any: Option<u16> = None;
    for member in value.split(',') {
        let mut fields = member.split(';');
        let coding = fields.next().unwrap_or_default().trim();
        if coding.is_empty() {
            continue;
        }
        let mut weight = 1000;
        for parameter in fields {
            if let Some((name, value)) = parameter.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    weight = qvalue(value.trim()).unwrap_or(0);
                }
            }
        }
        if coding == "*" {
            any = Some(weight);
        } else if let Some(slot) = DICT_PRODUCED
            .iter()
            .position(|(_, name)| name.eq_ignore_ascii_case(coding))
        {
            dict_named[slot] = Some(weight);
        } else if let Some(slot) = PRODUCED
            .iter()
            .position(|(_, names)| names.iter().any(|n| n.eq_ignore_ascii_case(coding)))
        {
            named[slot] = Some(weight);
        }
    }
    let mut best: Option<(u16, CompressionEncoding)> = None;
    if has_dictionary {
        for (slot, (encoding, _)) in DICT_PRODUCED.iter().enumerate() {
            let weight = dict_named[slot].unwrap_or(0);
            if weight > 0 && best.is_none_or(|(held, _)| weight > held) {
                best = Some((weight, *encoding));
            }
        }
    }
    for (slot, (encoding, _)) in PRODUCED.iter().enumerate() {
        let weight = named[slot].or(any).unwrap_or(0);
        if weight > 0 && best.is_none_or(|(held, _)| weight > held) {
            best = Some((weight, *encoding));
        }
    }
    best.map_or(CompressionEncoding::Identity, |(_, encoding)| encoding)
}

/// Select a standard response content coding from `Accept-Encoding` (RFC 9110 §12.5.3).
/// Equal weights follow `zstd > br > gzip > deflate`.
pub fn parse_accept_encoding(accept_encoding: Option<&HeaderValue>) -> CompressionEncoding {
    negotiate_encoding(accept_encoding, false)
}

// ============================================================================
// Compression Dictionary Transport (RFC 9842)
// ============================================================================

/// Parsed `Use-As-Dictionary` header (RFC 9842 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseAsDictionary {
    pub match_pattern: String,
    pub match_dest: Vec<String>,
    pub id: Option<String>,
    pub dict_type: String,
}

/// Parse an RFC 9842 §2.2 `Available-Dictionary` Structured Fields Byte Sequence
/// (`:<base64>:`) into its 32-byte SHA-256 dictionary hash.
pub fn parse_available_dictionary(value: &HeaderValue) -> Option<[u8; 32]> {
    let s = value.to_str().ok()?.trim();
    let rest = s.strip_prefix(':')?;
    let end = rest.find(':')?;
    let b64 = &rest[..end];
    let tail = rest[end + 1..].trim_start();
    if !tail.is_empty() && !tail.starts_with(';') {
        return None;
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    <[u8; 32]>::try_from(decoded.as_slice()).ok()
}

/// Format a 32-byte SHA-256 hash as an RFC 9842 §2.2 `Available-Dictionary` value.
pub fn format_available_dictionary(hash: &[u8; 32]) -> String {
    use base64::Engine as _;
    format!(
        ":{}:",
        base64::engine::general_purpose::STANDARD.encode(hash)
    )
}

/// Parse an RFC 9651 Structured Fields String (`"..."`) at the start of `input`.
fn parse_sf_string(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &rest[idx + 1..])),
            '\\' => {
                let (_, escaped) = chars.next()?;
                if escaped != '"' && escaped != '\\' {
                    return None;
                }
                out.push(escaped);
            }
            c if !c.is_ascii() || c.is_ascii_control() => return None,
            c => out.push(c),
        }
    }
    None
}

/// Parse an RFC 9651 inner list of strings (`("a" "b")`) at the start of `input`.
fn parse_sf_string_list(input: &str) -> Option<(Vec<String>, &str)> {
    let mut rest = input.strip_prefix('(')?.trim_start();
    let mut items = Vec::new();
    while !rest.starts_with(')') {
        let (item, after) = parse_sf_string(rest)?;
        items.push(item);
        rest = after.trim_start();
        // Skip optional item parameters (`;...`) inside the inner list
        while let Some(after_semi) = rest.strip_prefix(';') {
            let end = after_semi
                .find(|c: char| c.is_ascii_whitespace() || c == ')')
                .unwrap_or(after_semi.len());
            rest = after_semi[end..].trim_start();
        }
    }
    Some((items, &rest[1..]))
}

/// Escape a string for an RFC 9651 Structured Fields String literal.
fn escape_sf_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Split an RFC 9651 dictionary header into top-level comma-separated members,
/// ignoring commas inside quoted strings or inner lists.
fn split_sf_members(input: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    for (idx, ch) in input.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.checked_sub(1)?,
            ',' if paren_depth == 0 => {
                parts.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes || paren_depth != 0 {
        return None;
    }
    parts.push(input[start..].trim());
    Some(parts)
}

/// Parse an RFC 9842 §2.1 `Use-As-Dictionary` header.
///
/// Requires a non-empty `match` string and accepts only `type=raw` (or omitted,
/// which defaults to `raw` per §2.1.4).
pub fn parse_use_as_dictionary(value: &str) -> Option<UseAsDictionary> {
    let members = split_sf_members(value)?;
    let mut match_pattern: Option<String> = None;
    let mut match_dest: Vec<String> = Vec::new();
    let mut id: Option<String> = None;
    let mut dict_type = String::from("raw");

    for member in members {
        if member.is_empty() {
            continue;
        }
        let Some((key, raw_val)) = member.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = raw_val.trim();
        match key {
            "match" => {
                let (s, tail) = parse_sf_string(val)?;
                let tail = tail.trim_start();
                if !tail.is_empty() && !tail.starts_with(';') {
                    return None;
                }
                if s.is_empty() {
                    return None;
                }
                match_pattern = Some(s);
            }
            "match-dest" => {
                let (list, tail) = parse_sf_string_list(val)?;
                let tail = tail.trim_start();
                if !tail.is_empty() && !tail.starts_with(';') {
                    return None;
                }
                match_dest = list;
            }
            "id" => {
                let (s, tail) = parse_sf_string(val)?;
                let tail = tail.trim_start();
                if !tail.is_empty() && !tail.starts_with(';') {
                    return None;
                }
                if s.len() > 1024 {
                    return None;
                }
                id = Some(s);
            }
            "type" => {
                let token = val.split(';').next().unwrap_or_default().trim();
                if token.is_empty() {
                    return None;
                }
                dict_type = token.to_string();
            }
            _ => {}
        }
    }

    if dict_type != "raw" {
        return None;
    }
    Some(UseAsDictionary {
        match_pattern: match_pattern?,
        match_dest,
        id,
        dict_type,
    })
}

/// Whether `content_type` is a script or stylesheet eligible for automatic
/// `Use-As-Dictionary` advertisement.
fn is_dictionary_asset_content_type(content_type: Option<&HeaderValue>) -> bool {
    let Some(raw) = content_type.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = raw
        .split(';')
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        mime.as_str(),
        "text/javascript" | "application/javascript" | "application/x-javascript" | "text/css"
    )
}

/// Whether a filename segment looks like a content hash or version token.
fn is_version_token(tok: &str) -> bool {
    if tok.len() >= 8 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if tok.len() >= 6
        && tok.bytes().all(|b| b.is_ascii_hexdigit())
        && tok.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some(rest) = tok.strip_prefix('v').or_else(|| tok.strip_prefix('V')) {
        if !rest.is_empty()
            && rest.as_bytes()[0].is_ascii_digit()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return true;
        }
    }
    !tok.is_empty()
        && tok.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && tok.bytes().any(|b| b.is_ascii_digit())
}

/// Derive an RFC 9842 URLPattern `match` string for a script or stylesheet path.
///
/// Content-hashed and versioned filenames normalize their version token to `*`
/// (e.g. `/assets/app.3f8a1c2d.js` -> `/assets/app.*.js`, `/css/site-v2.css` ->
/// `/css/site-*.css`). Paths without a filename version token keep their path,
/// which in URLPattern matches any query string (`?v=...`) as well as the bare path.
pub fn dictionary_match_pattern(path: &str) -> Option<String> {
    let path = path.split('?').next().unwrap_or(path);
    if !path.starts_with('/')
        || path.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || matches!(b, b'*' | b':' | b'(' | b')' | b'{' | b'}' | b'+' | b'\\')
        })
    {
        return None;
    }
    let (dir, filename) = match path.rfind('/') {
        Some(idx) => (&path[..=idx], &path[idx + 1..]),
        None => ("/", path),
    };
    if filename.is_empty() {
        return None;
    }
    let lower = filename.to_ascii_lowercase();
    let ext_len = [
        ".min.js", ".min.mjs", ".min.css", ".js", ".mjs", ".cjs", ".css",
    ]
    .iter()
    .find(|ext| lower.ends_with(*ext))
    .map(|ext| ext.len())?;
    let stem = &filename[..filename.len() - ext_len];
    let ext = &filename[filename.len() - ext_len..];
    if stem.is_empty() {
        return None;
    }
    for sep in ['-', '_'] {
        if let Some((base, suffix)) = stem.rsplit_once(sep) {
            if !base.is_empty() && is_version_token(suffix) {
                return Some(format!("{dir}{base}{sep}*{ext}"));
            }
        }
    }
    // Dotted hash or semver tokens (e.g. `app.3f8a1c2d.js`, `app.v1.2.3.js`).
    let mut prefix = stem;
    let mut matched_dot = false;
    while let Some((base, suffix)) = prefix.rsplit_once('.') {
        if !base.is_empty() && is_version_token(suffix) {
            prefix = base;
            matched_dot = true;
            if suffix.starts_with(['v', 'V']) || suffix.len() >= 6 {
                break;
            }
        } else {
            break;
        }
    }
    if matched_dot {
        return Some(format!("{dir}{prefix}.*{ext}"));
    }
    Some(format!("{dir}{filename}"))
}

/// Format a `Use-As-Dictionary` header value for `match_pattern`.
fn format_use_as_dictionary(match_pattern: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!("match=\"{}\"", escape_sf_string(match_pattern))).ok()
}

/// A stored RFC 9842 raw dictionary, keyed by the SHA-256 digest of `bytes`.
#[derive(Debug, Clone)]
pub struct StoredDictionary {
    pub hash: [u8; 32],
    pub bytes: Bytes,
    pub match_pattern: String,
    pub id: Option<String>,
}

struct DictEntry {
    dict: Arc<StoredDictionary>,
    origins: HashSet<String>,
    last_used: u64,
}

struct DictStoreInner {
    entries: HashMap<[u8; 32], DictEntry>,
    order: VecDeque<([u8; 32], u64)>,
    total_bytes: usize,
    tick: u64,
}

/// Bounded, thread-safe RFC 9842 dictionary store keyed by SHA-256 digest.
///
/// Entries are deduplicated by content hash, scoped to the origins that served
/// them (RFC 9842 §9.1), and evicted least-recently-used to enforce both byte
/// and entry caps.
pub struct DictionaryStore {
    inner: Mutex<DictStoreInner>,
    max_bytes: usize,
    max_entries: usize,
}

impl Default for DictionaryStore {
    fn default() -> Self {
        Self::new(
            DEFAULT_DICTIONARY_STORE_BYTES,
            DEFAULT_DICTIONARY_STORE_ENTRIES,
        )
    }
}

impl DictionaryStore {
    /// Create a bounded dictionary store capped at `max_bytes` total dictionary
    /// payload bytes and `max_entries` entries.
    pub fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(DictStoreInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                total_bytes: 0,
                tick: 0,
            }),
            max_bytes,
            max_entries,
        }
    }

    /// Insert uncompressed dictionary bytes, keyed by their SHA-256 hash.
    /// Returns the SHA-256 hash when stored, or `None` if memory limits reject it.
    pub fn insert(
        &self,
        bytes: Bytes,
        match_pattern: String,
        id: Option<String>,
        host: Option<&str>,
    ) -> Option<[u8; 32]> {
        if bytes.is_empty()
            || bytes.len() > self.max_bytes
            || self.max_entries == 0
            || !crate::memory_pressure::caches()
        {
            return None;
        }
        // RFC 9842 section 9.1: a dictionary is usable only by the origin that served it, so one
        // without an origin is never stored
        let origin = host
            .map(str::to_ascii_lowercase)
            .filter(|h| !h.is_empty())?;
        let hash: [u8; 32] = Sha256::digest(&bytes).into();

        let mut inner = self.inner.lock();
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;

        if let Some(existing) = inner.entries.get_mut(&hash) {
            existing.last_used = tick;
            existing.origins.insert(origin);
            inner.order.push_back((hash, tick));
            self.compact_order(&mut inner);
            return Some(hash);
        }

        let needed = bytes.len();
        while inner.total_bytes.saturating_add(needed) > self.max_bytes
            || inner.entries.len() >= self.max_entries
        {
            let Some((victim_hash, victim_tick)) = inner.order.pop_front() else {
                break;
            };
            let is_live = inner
                .entries
                .get(&victim_hash)
                .is_some_and(|e| e.last_used == victim_tick);
            if is_live {
                if let Some(removed) = inner.entries.remove(&victim_hash) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.dict.bytes.len());
                }
            }
        }

        if inner.total_bytes.saturating_add(needed) > self.max_bytes
            || inner.entries.len() >= self.max_entries
        {
            return None;
        }

        let mut origins = HashSet::new();
        origins.insert(origin);
        inner.total_bytes += needed;
        inner.entries.insert(
            hash,
            DictEntry {
                dict: Arc::new(StoredDictionary {
                    hash,
                    bytes,
                    match_pattern,
                    id,
                }),
                origins,
                last_used: tick,
            },
        );
        inner.order.push_back((hash, tick));
        self.compact_order(&mut inner);
        Some(hash)
    }

    /// Look up a dictionary by its SHA-256 hash, enforcing same-origin scoping.
    pub fn get(&self, hash: &[u8; 32], host: Option<&str>) -> Option<Arc<StoredDictionary>> {
        let mut inner = self.inner.lock();
        let origin_ok = {
            let entry = inner.entries.get(hash)?;
            host.is_some_and(|h| !h.is_empty() && entry.origins.contains(&h.to_ascii_lowercase()))
        };
        if !origin_ok {
            return None;
        }
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        let dict = {
            let entry = inner.entries.get_mut(hash)?;
            entry.last_used = tick;
            Arc::clone(&entry.dict)
        };
        inner.order.push_back((*hash, tick));
        self.compact_order(&mut inner);
        Some(dict)
    }

    /// Evict least-recently-used dictionaries until total payload bytes fit
    /// within half of the configured budget.
    pub fn shrink_to_half(&self) {
        let target = self.max_bytes / 2;
        let mut inner = self.inner.lock();
        let before = inner.total_bytes;
        if before <= target {
            return;
        }
        while inner.total_bytes > target {
            let Some((victim_hash, victim_tick)) = inner.order.pop_front() else {
                break;
            };
            let is_live = inner
                .entries
                .get(&victim_hash)
                .is_some_and(|e| e.last_used == victim_tick);
            if is_live {
                if let Some(removed) = inner.entries.remove(&victim_hash) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.dict.bytes.len());
                }
            }
        }
        let after = inner.total_bytes;
        drop(inner);
        if after < before {
            info!("Dictionary store cut for memory: {before} -> {after} bytes");
        }
    }

    /// Drop all stored dictionaries.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        let removed = inner.entries.len();
        let bytes = inner.total_bytes;
        inner.entries.clear();
        inner.order.clear();
        inner.total_bytes = 0;
        drop(inner);
        if removed > 0 {
            info!("Dictionary store cleared: {removed} entries, {bytes} bytes");
        }
    }

    /// Number of stored dictionaries.
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// True when no dictionaries are stored.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    /// Total uncompressed dictionary bytes currently stored.
    pub fn total_bytes(&self) -> usize {
        self.inner.lock().total_bytes
    }

    fn compact_order(&self, inner: &mut DictStoreInner) {
        let threshold = self.max_entries.saturating_mul(4).max(16);
        if inner.order.len() > threshold {
            let entries = &inner.entries;
            inner
                .order
                .retain(|(h, t)| entries.get(h).is_some_and(|e| e.last_used == *t));
        }
    }
}

/// Process-wide RFC 9842 dictionary store shared across TCP and HTTP/3 listeners.
static SHARED_DICTIONARIES: OnceLock<Arc<DictionaryStore>> = OnceLock::new();

/// Access the process-wide bounded dictionary store.
pub fn shared_dictionaries() -> Arc<DictionaryStore> {
    Arc::clone(SHARED_DICTIONARIES.get_or_init(|| Arc::new(DictionaryStore::default())))
}

/// Access the process-wide dictionary store if already initialized.
pub fn dictionaries_if_initialized() -> Option<Arc<DictionaryStore>> {
    SHARED_DICTIONARIES.get().cloned()
}

/// Encode `data` using RFC 9842 §5 Dictionary-Compressed Zstandard (`dcz`).
pub fn encode_dcz(data: &[u8], dict: &StoredDictionary, level: i32) -> std::io::Result<Bytes> {
    let mut out = Vec::with_capacity(40 + data.len().min(4096));
    out.extend_from_slice(&DCZ_MAGIC);
    out.extend_from_slice(&dict.hash);
    let mut encoder = zstd::stream::write::Encoder::with_dictionary(out, level, &dict.bytes)?;
    // Size the window to address dictionaries above 128 KiB while staying within
    // the 8 MiB (2^23) browser HTTP Zstd window limit.
    if dict.bytes.len() > (1 << 17) {
        let log = dict
            .bytes
            .len()
            .next_power_of_two()
            .trailing_zeros()
            .saturating_add(1)
            .clamp(18, 23);
        let _ = encoder.window_log(log);
    }
    encoder.write_all(data)?;
    let out = encoder.finish()?;
    Ok(Bytes::from(out))
}

/// Decode an RFC 9842 §5 `dcz` payload against `dict`, validating magic and SHA-256 hash.
pub fn decode_dcz(encoded: &[u8], dict: &[u8]) -> std::io::Result<Vec<u8>> {
    if encoded.len() < 40 || encoded[..8] != DCZ_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid dcz magic header",
        ));
    }
    let expected: [u8; 32] = Sha256::digest(dict).into();
    if encoded[8..40] != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "dcz dictionary hash mismatch",
        ));
    }
    let mut dec = zstd::stream::read::Decoder::with_dictionary(&encoded[40..], dict)?;
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

/// Prepared (indexed) `dcb` dictionaries by hash: preparing is the costly
/// half of a dictionary encode and one dictionary serves many responses.
/// Bounded; emptied with the dictionary store under memory pressure.
static PREPARED_DCB: std::sync::LazyLock<
    Mutex<VecDeque<([u8; 32], Arc<mbrotli::dictionary::PreparedDictionary>)>>,
> = std::sync::LazyLock::new(|| Mutex::new(VecDeque::new()));
const PREPARED_DCB_MAX: usize = 16;

fn prepared_dcb(
    dict: &StoredDictionary,
) -> std::io::Result<Arc<mbrotli::dictionary::PreparedDictionary>> {
    if let Some(found) = PREPARED_DCB.lock().iter().find(|(h, _)| *h == dict.hash) {
        return Ok(Arc::clone(&found.1));
    }
    let prepared = Arc::new(
        mbrotli::dictionary::DictionaryBuilder::new()
            .add_prefix(dict.bytes.to_vec())
            .build()
            .map_err(std::io::Error::other)?,
    );
    let mut cache = PREPARED_DCB.lock();
    if !cache.iter().any(|(h, _)| *h == dict.hash) {
        if cache.len() >= PREPARED_DCB_MAX {
            cache.pop_front();
        }
        cache.push_back((dict.hash, Arc::clone(&prepared)));
    }
    Ok(prepared)
}

/// Forget every prepared `dcb` dictionary (memory pressure).
pub(crate) fn clear_prepared_dcb() {
    PREPARED_DCB.lock().clear();
}

/// Encode `data` using RFC 9842 §4 Dictionary-Compressed Brotli (`dcb`).
pub fn encode_dcb(data: &[u8], dict: &StoredDictionary, quality: u32) -> std::io::Result<Bytes> {
    if dict.bytes.len() < 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "dcb dictionary must be at least 2 bytes",
        ));
    }
    let max_window_22 = (1usize << DCB_LGWIN) - 16;
    let max_window_24 = (1usize << 24) - 16;
    let lgwin = if dict.bytes.len().saturating_add(data.len()) <= max_window_22 {
        DCB_LGWIN
    } else if dict.bytes.len() <= max_window_24 {
        24
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "dcb dictionary exceeds standard Brotli window",
        ));
    };

    // mbrotli, whose output is the reference encoder's. The reference
    // searches a dictionary only from quality 5 (below it the dictionary is
    // ignored), so a lower configured quality is raised to 5 for dcb.
    let quality = mbrotli::Quality::try_from(u8::try_from(quality.clamp(5, 11)).unwrap_or(11))
        .map_err(std::io::Error::other)?;
    let window = mbrotli::Window::standard(u8::try_from(lgwin).unwrap_or(24))
        .map_err(std::io::Error::other)?;
    let mut encoder = mbrotli::Compressor::new(
        mbrotli::EncoderConfig::default()
            .with_quality(quality)
            .with_window(window),
    )
    .map_err(std::io::Error::other)?;
    let prepared = prepared_dcb(dict)?;

    let mut out = Vec::with_capacity(36 + data.len().min(4096));
    out.extend_from_slice(&DCB_MAGIC);
    out.extend_from_slice(&dict.hash);
    encoder
        .compress_with_dictionary_into(&prepared, data, &mut out)
        .map_err(std::io::Error::other)?;
    // A stream that does not decode to the body is never sent: the caller
    // falls back to a standard coding
    if decode_dcb(&out, &dict.bytes)? != data {
        return Err(std::io::Error::other(
            "dcb stream does not decode to the body",
        ));
    }
    Ok(Bytes::from(out))
}

/// Decode an RFC 9842 §4 `dcb` payload against `dict`, validating magic and SHA-256 hash.
pub fn decode_dcb(encoded: &[u8], dict: &[u8]) -> std::io::Result<Vec<u8>> {
    use brotli::enc::StandardAlloc;
    use brotli::{
        Allocator, CustomRead as _, DecompressorCustomIo, IntoIoReader, SliceWrapperMut as _,
    };

    if encoded.len() < 36 || encoded[..4] != DCB_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid dcb magic header",
        ));
    }
    let expected: [u8; 32] = Sha256::digest(dict).into();
    if encoded[4..36] != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "dcb dictionary hash mismatch",
        ));
    }
    let mut alloc_u8 = StandardAlloc::default();
    let buffer = <StandardAlloc as Allocator<u8>>::alloc_cell(&mut alloc_u8, 4096);
    let mut dict_buf = <StandardAlloc as Allocator<u8>>::alloc_cell(&mut alloc_u8, dict.len());
    dict_buf.slice_mut().copy_from_slice(dict);
    let mut dec = DecompressorCustomIo::new_with_custom_dictionary(
        IntoIoReader(&encoded[36..]),
        buffer,
        alloc_u8,
        StandardAlloc::default(),
        StandardAlloc::default(),
        dict_buf,
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid dcb stream"),
    );
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match dec.read(&mut chunk)? {
            0 => break,
            n => out.extend_from_slice(&chunk[..n]),
        }
    }
    if dec.read(&mut chunk)? != 0 || !dec.into_inner().0.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes after dcb stream",
        ));
    }
    Ok(out)
}

/// Whether compressing the response to this request would let a page on
/// another site learn a secret from it (BREACH).
///
/// The request carries the visitor's credentials (a cookie, an `Authorization`), and the browser
/// says another site made it (`Sec-Fetch-Site: cross-site`). Such a page
/// chooses part of what the response reflects and sees only how long it
/// is; compressed, that length tells it how much of its guess matched a
/// secret beside it. Same-origin and same-site requests, and navigations
/// the visitor made (`none`), are compressed as before.
pub fn exposes_secrets_to_compression(request: &HeaderMap) -> bool {
    let credentialed =
        request.contains_key(header::COOKIE) || request.contains_key(header::AUTHORIZATION);
    credentialed
        && request
            .get("sec-fetch-site")
            .is_some_and(|site| site.as_bytes().eq_ignore_ascii_case(b"cross-site"))
}

/// Whether the origin forbids a proxy changing the content's coding
/// (`Cache-Control: no-transform`, RFC 9111 section 5.2.2.6).
pub fn forbids_transformation(response: &HeaderMap) -> bool {
    response
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"))
}

/// Check if content type should be compressed
pub fn should_compress_content_type(
    content_type: Option<&HeaderValue>,
    config: &CompressionConfig,
) -> bool {
    let Some(value) = content_type else {
        return false;
    };

    let Ok(value_str) = value.to_str() else {
        return false;
    };

    // Extract MIME type (ignore charset and other parameters)
    let mime_type = value_str
        .split(';')
        .next()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();

    // Check against allowed types
    config.compress_types.iter().any(|t| t == &mime_type)
}

/// Check if response is already compressed
pub fn is_already_compressed(headers: &HeaderMap) -> bool {
    if let Some(encoding) = headers.get(header::CONTENT_ENCODING) {
        if let Ok(enc_str) = encoding.to_str() {
            let enc_lower = enc_str.to_lowercase();
            return enc_lower != "identity" && !enc_lower.is_empty();
        }
    }
    false
}

/// Compression middleware and shared HTTP/3 pipeline state.
#[derive(Clone)]
pub struct CompressionState {
    pub config: CompressionConfig,
    pub dictionaries: Arc<DictionaryStore>,
}

impl CompressionState {
    /// Build state backed by a dedicated dictionary store.
    pub fn new(config: CompressionConfig) -> Self {
        Self {
            config,
            dictionaries: Arc::new(DictionaryStore::default()),
        }
    }

    /// Build state sharing the process-wide dictionary store across TCP and HTTP/3.
    pub fn shared(config: CompressionConfig) -> Self {
        Self {
            config,
            dictionaries: shared_dictionaries(),
        }
    }

    /// Build state with an explicit dictionary store.
    pub fn with_dictionaries(
        config: CompressionConfig,
        dictionaries: Arc<DictionaryStore>,
    ) -> Self {
        Self {
            config,
            dictionaries,
        }
    }
}

impl Default for CompressionState {
    fn default() -> Self {
        Self::new(CompressionConfig::default())
    }
}

/// Request metadata read before response handling so TCP and HTTP/3 run the
/// exact same compression and RFC 9842 dictionary logic.
#[derive(Debug, Clone)]
pub struct CompressionRequest {
    pub is_head: bool,
    pub is_get: bool,
    pub accept_encoding: Option<HeaderValue>,
    pub available_dictionary: Option<[u8; 32]>,
    pub has_available_dictionary_header: bool,
    pub has_authorization: bool,
    pub host: Option<String>,
    pub path: String,
    pub skip_for_breach: bool,
    /// Raised by cross-layer transport steering for constrained QUIC links.
    pub boost_quality: bool,
}

/// Combine every `Accept-Encoding` header field per RFC 9110 §5.3 without
/// allocating in the single-field case.
fn combined_accept_encoding(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut values = headers.get_all(header::ACCEPT_ENCODING).iter();
    let first = values.next()?;
    let Some(second) = values.next() else {
        return Some(first.clone());
    };
    let mut joined = String::new();
    for val in [first, second].into_iter().chain(values) {
        if let Ok(s) = val.to_str() {
            if !joined.is_empty() {
                joined.push_str(", ");
            }
            joined.push_str(s);
        }
    }
    HeaderValue::from_str(&joined)
        .ok()
        .or_else(|| Some(first.clone()))
}

impl CompressionRequest {
    /// Extract compression and dictionary negotiation inputs from request parts.
    pub fn from_parts(
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        host: Option<&str>,
    ) -> Self {
        let avail = headers.get(AVAILABLE_DICTIONARY_HEADER);
        Self {
            is_head: *method == Method::HEAD,
            is_get: *method == Method::GET,
            accept_encoding: combined_accept_encoding(headers),
            available_dictionary: avail.and_then(parse_available_dictionary),
            has_available_dictionary_header: avail.is_some(),
            has_authorization: headers.contains_key(header::AUTHORIZATION),
            host: host
                .map(|h| crate::config::host_without_port(h).to_ascii_lowercase())
                .filter(|h| !h.is_empty()),
            path: path.to_string(),
            skip_for_breach: exposes_secrets_to_compression(headers),
            boost_quality: false,
        }
    }
}

/// Classification of a backend response's existing `Content-Encoding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendEncoding {
    None,
    Single(CompressionEncoding),
    Other,
}

fn parse_backend_encoding(headers: &HeaderMap) -> BackendEncoding {
    let mut found: Option<CompressionEncoding> = None;
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            return BackendEncoding::Other;
        };
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() || token.eq_ignore_ascii_case("identity") {
                continue;
            }
            if found.is_some() {
                return BackendEncoding::Other;
            }
            found = Some(
                if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                    CompressionEncoding::Gzip
                } else if token.eq_ignore_ascii_case("deflate")
                    || token.eq_ignore_ascii_case("x-deflate")
                {
                    CompressionEncoding::Deflate
                } else if token.eq_ignore_ascii_case("br") {
                    CompressionEncoding::Brotli
                } else if token.eq_ignore_ascii_case("zstd") {
                    CompressionEncoding::Zstd
                } else {
                    return BackendEncoding::Other;
                },
            );
        }
    }
    match found {
        Some(enc) => BackendEncoding::Single(enc),
        None => BackendEncoding::None,
    }
}

/// Single decodable `Content-Encoding` token on a backend response, if present.
pub(crate) fn decodable_backend_encoding(headers: &HeaderMap) -> Option<&'static str> {
    match parse_backend_encoding(headers) {
        BackendEncoding::Single(enc) => Some(enc.as_str()),
        BackendEncoding::None | BackendEncoding::Other => None,
    }
}

/// RFC 9110 §8.8.3: weaken a strong ETag when a response's representation coding changes.
pub(crate) fn weaken_etag(headers: &mut HeaderMap) {
    if let Some(etag) = headers.get(header::ETAG).cloned() {
        if let Ok(tag) = etag.to_str() {
            if !tag.starts_with("W/") {
                if let Ok(weak) = HeaderValue::from_str(&format!("W/{tag}")) {
                    headers.insert(header::ETAG, weak);
                }
            }
        }
    }
}

/// Remove digest headers whose values described the previous content coding.
fn remove_content_digests(headers: &mut HeaderMap) {
    for name in ["content-digest", "repr-digest", "content-md5"] {
        headers.remove(name);
    }
}

/// Ensure every header name in `tokens` is present in `Vary` without duplicates.
/// Leaves `Vary: *` untouched per RFC 9110 §12.5.5.
fn add_vary_tokens(headers: &mut HeaderMap, tokens: &[&str]) {
    let mut existing: Vec<String> = Vec::new();
    for value in headers.get_all(header::VARY) {
        if let Ok(raw) = value.to_str() {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed == "*" {
                    return;
                }
                if !trimmed.is_empty() {
                    existing.push(trimmed.to_string());
                }
            }
        }
    }
    for token in tokens {
        if !existing.iter().any(|e| e.eq_ignore_ascii_case(token)) {
            existing.push((*token).to_string());
        }
    }
    if let Ok(val) = HeaderValue::from_str(&existing.join(", ")) {
        headers.insert(header::VARY, val);
    }
}

/// Whether response headers permit storing the representation in the shared
/// dictionary store (no `Set-Cookie`, no `no-store`/`private`, no CSP nonce,
/// and no `Vary` on user-specific headers).
fn is_storable_for_dictionary(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::SET_COOKIE) {
        return false;
    }
    for value in headers.get_all(header::CACHE_CONTROL) {
        let Ok(raw) = value.to_str() else {
            return false;
        };
        for directive in raw.split(',') {
            let d = directive.trim().to_ascii_lowercase();
            if d == "no-store" || d == "private" || d.starts_with("private=") {
                return false;
            }
        }
    }
    for value in headers.get_all(header::VARY) {
        let Ok(raw) = value.to_str() else {
            return false;
        };
        for part in raw.split(',') {
            let token = part.trim();
            if token == "*"
                || token.eq_ignore_ascii_case("cookie")
                || token.eq_ignore_ascii_case("authorization")
            {
                return false;
            }
        }
    }
    for name in [
        "content-security-policy",
        "content-security-policy-report-only",
    ] {
        if headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.contains("'nonce-"))
        {
            return false;
        }
    }
    true
}

fn declared_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
}

/// Collect up to `limit` bytes of `body`. If the body exceeds `limit` or errors,
/// returns `Err` with a body that replays the read chunks followed by the rest.
async fn buffer_body_within(mut body: Body, limit: usize) -> Result<Bytes, Body> {
    let mut read: Vec<Bytes> = Vec::new();
    let mut total = 0usize;
    loop {
        match body.frame().await {
            None => {
                let mut whole = bytes::BytesMut::with_capacity(total);
                for chunk in read {
                    whole.extend_from_slice(&chunk);
                }
                return Ok(whole.freeze());
            }
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    total = total.saturating_add(data.len());
                    read.push(data);
                    if total > limit {
                        let head =
                            futures_util::stream::iter(read.into_iter().map(Ok::<_, axum::Error>));
                        return Err(Body::from_stream(head.chain(body.into_data_stream())));
                    }
                }
            }
            Some(Err(e)) => {
                let head = futures_util::stream::iter(read.into_iter().map(Ok::<_, axum::Error>));
                let fail = futures_util::stream::once(async move { Err::<Bytes, _>(e) });
                return Err(Body::from_stream(head.chain(fail)));
            }
        }
    }
}

/// Compression middleware for axum (TCP HTTP/1.1 & HTTP/2 listener).
/// Delegates to [`compress_response`], shared with the HTTP/3 listener.
pub async fn compression_middleware(
    State(state): State<CompressionState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // MEASUREMENT ONLY: the layer stays in the chain and pays every bit of the
    // plumbing — the boxed future, the per-request clone, the `Next` indirection —
    // but does none of its own work. Subtracting this from the full build gives
    // the work; subtracting the no-chain build from this gives the plumbing.
    #[cfg(feature = "bench-null-middleware")]
    {
        return next.run(request).await;
    }
    if !state.config.enabled {
        return next.run(request).await;
    }
    let host = crate::request_target::effective_host(request.uri(), request.headers())
        .ok()
        .flatten()
        .map(str::to_string);
    let comp_req = CompressionRequest::from_parts(
        request.method(),
        request.uri().path(),
        request.headers(),
        host.as_deref(),
    );
    let response = next.run(request).await;
    compress_response(&comp_req, response, &state).await
}

/// Apply content encoding, backend re-encoding, and RFC 9842 Compression
/// Dictionary Transport to a response. Shared by both TCP and HTTP/3 listeners.
pub async fn compress_response(
    req: &CompressionRequest,
    response: Response,
    state: &CompressionState,
) -> Response {
    let boosted;
    let config = if !state.config.enabled || req.skip_for_breach {
        return response;
    } else if req.boost_quality {
        boosted = CompressionConfig {
            brotli_quality: state.config.brotli_quality.saturating_add(2).min(6),
            zstd_level: state.config.zstd_level.saturating_add(2).min(6),
            gzip_level: state.config.gzip_level.saturating_add(1).min(7),
            ..state.config.clone()
        };
        &boosted
    } else {
        &state.config
    };

    let status = response.status();
    if req.is_head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        return response;
    }

    let headers = response.headers();
    if forbids_transformation(headers)
        || status == StatusCode::PARTIAL_CONTENT
        || headers.contains_key(header::CONTENT_RANGE)
    {
        return response;
    }

    let backend_enc = parse_backend_encoding(headers);
    if backend_enc == BackendEncoding::Other {
        trace!("Unknown or stacked backend Content-Encoding, passing through");
        return response;
    }

    let matched_dict = req
        .available_dictionary
        .and_then(|hash| state.dictionaries.get(&hash, req.host.as_deref()));
    let target = negotiate_encoding(req.accept_encoding.as_ref(), matched_dict.is_some());
    let compressible_type = should_compress_content_type(headers.get(header::CONTENT_TYPE), config);
    let content_len = declared_content_length(headers);

    // Determine RFC 9842 Use-As-Dictionary eligibility (origin-provided or proxy-generated).
    let min_dict_size = config.min_size.max(MIN_DICTIONARY_BYTES);
    let dict_offer: Option<(UseAsDictionary, bool)> = if req.is_get
        && !req.has_authorization
        && req.host.is_some()
        && status == StatusCode::OK
        && is_storable_for_dictionary(headers)
        && content_len.is_none_or(|n| {
            n <= MAX_DICTIONARY_BYTES
                && (backend_enc != BackendEncoding::None || n >= min_dict_size)
        }) {
        if let Some(origin_hdr) = headers
            .get(USE_AS_DICTIONARY_HEADER)
            .and_then(|v| v.to_str().ok())
        {
            parse_use_as_dictionary(origin_hdr).map(|parsed| (parsed, true))
        } else if is_dictionary_asset_content_type(headers.get(header::CONTENT_TYPE)) {
            dictionary_match_pattern(&req.path).map(|pattern| {
                (
                    UseAsDictionary {
                        match_pattern: pattern,
                        match_dest: Vec::new(),
                        id: None,
                        dict_type: String::from("raw"),
                    },
                    false,
                )
            })
        } else {
            None
        }
    } else {
        None
    };

    let should_encode = if !compressible_type {
        false
    } else {
        match backend_enc {
            BackendEncoding::None => {
                target != CompressionEncoding::Identity
                    && content_len.is_none_or(|n| n >= config.min_size)
            }
            BackendEncoding::Single(src) => target.rank() > src.rank(),
            BackendEncoding::Other => false,
        }
    };

    if !should_encode && dict_offer.is_none() {
        if compressible_type && req.has_available_dictionary_header {
            let mut response = response;
            add_vary_tokens(
                response.headers_mut(),
                &["Accept-Encoding", "Available-Dictionary"],
            );
            return response;
        }
        return response;
    }

    let needs_buffer = dict_offer.is_some() || (should_encode && target.is_dictionary_encoding());
    if !needs_buffer {
        let (parts, body) = response.into_parts();
        return stream_encode_response(
            parts,
            body,
            backend_enc,
            target,
            config,
            req.has_available_dictionary_header,
        );
    }

    let buf_limit = if should_encode && target.is_dictionary_encoding() {
        MAX_DICT_COMPRESS_BYTES
    } else {
        MAX_DICTIONARY_BYTES
    };

    let (mut parts, body) = response.into_parts();
    let raw_bytes = match buffer_body_within(body, buf_limit).await {
        Ok(bytes) => bytes,
        Err(replayed) => {
            // Exceeded buffering cap: fall back to streaming standard encoding.
            let fallback = negotiate_encoding(req.accept_encoding.as_ref(), false);
            let stream_fallback = compressible_type
                && match backend_enc {
                    BackendEncoding::None => fallback != CompressionEncoding::Identity,
                    BackendEncoding::Single(src) => fallback.rank() > src.rank(),
                    BackendEncoding::Other => false,
                };
            return if stream_fallback {
                stream_encode_response(
                    parts,
                    replayed,
                    backend_enc,
                    fallback,
                    config,
                    req.has_available_dictionary_header,
                )
            } else {
                if compressible_type && req.has_available_dictionary_header {
                    add_vary_tokens(
                        &mut parts.headers,
                        &["Accept-Encoding", "Available-Dictionary"],
                    );
                }
                Response::from_parts(parts, replayed)
            };
        }
    };

    // Decode backend-encoded bytes to identity when needed for hashing or re-encoding.
    let identity = match backend_enc {
        BackendEncoding::Single(src) => {
            let mut budget = crate::body_budget::Reservation::new();
            match crate::request_encoding::decode(
                Some(src.as_str()),
                &raw_bytes,
                buf_limit,
                &mut budget,
            ) {
                Ok(Some(decoded)) => Bytes::from(decoded),
                Ok(None) => raw_bytes.clone(),
                Err(
                    crate::request_encoding::Refusal::TooLarge
                    | crate::request_encoding::Refusal::NoMemory,
                ) => {
                    let fallback = negotiate_encoding(req.accept_encoding.as_ref(), false);
                    return if compressible_type && fallback.rank() > src.rank() {
                        stream_encode_response(
                            parts,
                            Body::from(raw_bytes),
                            backend_enc,
                            fallback,
                            config,
                            req.has_available_dictionary_header,
                        )
                    } else {
                        if compressible_type && req.has_available_dictionary_header {
                            add_vary_tokens(
                                &mut parts.headers,
                                &["Accept-Encoding", "Available-Dictionary"],
                            );
                        }
                        Response::from_parts(parts, Body::from(raw_bytes))
                    };
                }
                Err(_) => {
                    if compressible_type && req.has_available_dictionary_header {
                        add_vary_tokens(
                            &mut parts.headers,
                            &["Accept-Encoding", "Available-Dictionary"],
                        );
                    }
                    return Response::from_parts(parts, Body::from(raw_bytes));
                }
            }
        }
        BackendEncoding::None => raw_bytes.clone(),
        BackendEncoding::Other => return Response::from_parts(parts, Body::from(raw_bytes)),
    };

    // Register dictionary in the bounded store and advertise Use-As-Dictionary.
    let mut vary_dictionary = req.has_available_dictionary_header;
    if let Some((offer, from_origin)) = dict_offer {
        if identity.len() >= min_dict_size && identity.len() <= MAX_DICTIONARY_BYTES {
            if state
                .dictionaries
                .insert(
                    identity.clone(),
                    offer.match_pattern.clone(),
                    offer.id,
                    req.host.as_deref(),
                )
                .is_some()
            {
                if !from_origin {
                    if let Some(hdr) = format_use_as_dictionary(&offer.match_pattern) {
                        parts.headers.insert(USE_AS_DICTIONARY_HEADER, hdr);
                    }
                }
                vary_dictionary = true;
            }
        }
    }

    // Uncompressed body smaller than min_size: skip encoding.
    if !should_encode || (backend_enc == BackendEncoding::None && identity.len() < config.min_size)
    {
        if vary_dictionary {
            add_vary_tokens(
                &mut parts.headers,
                &["Accept-Encoding", "Available-Dictionary"],
            );
        }
        return Response::from_parts(parts, Body::from(raw_bytes));
    }

    // RFC 9842 dictionary encoding (dcz / dcb).
    if target.is_dictionary_encoding() {
        if let Some(dict) = matched_dict {
            let data = identity.clone();
            let zstd_level = config.zstd_level;
            let brotli_quality = config.brotli_quality;
            let encoded_res = tokio::task::spawn_blocking(move || match target {
                CompressionEncoding::Dcz => encode_dcz(&data, &dict, zstd_level),
                CompressionEncoding::Dcb => encode_dcb(&data, &dict, brotli_quality),
                _ => Err(std::io::Error::other("not a dictionary encoding")),
            })
            .await;
            if let Ok(Ok(encoded)) = encoded_res {
                debug!(
                    "Dictionary compression ({}): {} -> {} bytes",
                    target.as_str(),
                    identity.len(),
                    encoded.len()
                );
                parts.headers.insert(
                    header::CONTENT_ENCODING,
                    HeaderValue::from_static(target.as_str()),
                );
                parts
                    .headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(encoded.len()));
                parts.headers.remove(header::ACCEPT_RANGES);
                remove_content_digests(&mut parts.headers);
                weaken_etag(&mut parts.headers);
                add_vary_tokens(
                    &mut parts.headers,
                    &["Accept-Encoding", "Available-Dictionary"],
                );
                return Response::from_parts(parts, Body::from(encoded));
            }
        }
    }

    // Standard encoding over the buffered identity bytes (or fallback if dictionary coding failed).
    let final_enc = if target.is_dictionary_encoding() {
        negotiate_encoding(req.accept_encoding.as_ref(), false)
    } else {
        target
    };
    let can_encode = match backend_enc {
        BackendEncoding::None => final_enc != CompressionEncoding::Identity,
        BackendEncoding::Single(src) => final_enc.rank() > src.rank(),
        BackendEncoding::Other => false,
    };
    if !can_encode {
        if vary_dictionary {
            add_vary_tokens(
                &mut parts.headers,
                &["Accept-Encoding", "Available-Dictionary"],
            );
        }
        return Response::from_parts(parts, Body::from(raw_bytes));
    }

    let encoded = encode_stream(std::io::Cursor::new(identity), final_enc, config);
    apply_stream_encoded_headers(&mut parts.headers, final_enc, vary_dictionary);
    Response::from_parts(parts, encoded)
}

fn apply_stream_encoded_headers(
    headers: &mut HeaderMap,
    encoding: CompressionEncoding,
    vary_dictionary: bool,
) {
    headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(encoding.as_str()),
    );
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT_RANGES);
    remove_content_digests(headers);
    weaken_etag(headers);
    if vary_dictionary {
        add_vary_tokens(headers, &["Accept-Encoding", "Available-Dictionary"]);
    } else {
        add_vary_tokens(headers, &["Accept-Encoding"]);
    }
}

fn stream_encode_response(
    mut parts: axum::http::response::Parts,
    body: Body,
    backend_enc: BackendEncoding,
    target: CompressionEncoding,
    config: &CompressionConfig,
    vary_dictionary: bool,
) -> Response {
    let reader = tokio_util::io::StreamReader::new(futures_util::TryStreamExt::map_err(
        body.into_data_stream(),
        std::io::Error::other,
    ));
    let encoded = match backend_enc {
        BackendEncoding::Single(from) => {
            debug!(
                "Streaming re-encoding: {} -> {}",
                from.as_str(),
                target.as_str()
            );
            decode_then_encode_stream(reader, from, target, config)
        }
        BackendEncoding::None | BackendEncoding::Other => {
            debug!("Streaming compression: {}", target.as_str());
            encode_stream(reader, target, config)
        }
    };
    apply_stream_encoded_headers(&mut parts.headers, target, vary_dictionary);
    Response::from_parts(parts, encoded)
}

/// Stream-decode `from` and re-encode as `to` with bounded memory.
fn decode_then_encode_stream<R>(
    reader: R,
    from: CompressionEncoding,
    to: CompressionEncoding,
    config: &CompressionConfig,
) -> Body
where
    R: tokio::io::AsyncBufRead + Send + 'static,
{
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder, ZstdDecoder};
    use tokio::io::BufReader;
    match from {
        CompressionEncoding::Gzip => {
            let mut dec = GzipDecoder::new(reader);
            dec.multiple_members(true);
            encode_stream(BufReader::new(dec), to, config)
        }
        CompressionEncoding::Deflate => {
            encode_stream(BufReader::new(ZlibDecoder::new(reader)), to, config)
        }
        CompressionEncoding::Brotli => {
            encode_stream(BufReader::new(BrotliDecoder::new(reader)), to, config)
        }
        CompressionEncoding::Zstd => {
            let mut dec = ZstdDecoder::new(reader);
            dec.multiple_members(true);
            encode_stream(BufReader::new(dec), to, config)
        }
        _ => encode_stream(reader, to, config),
    }
}

/// Wrap `reader` in the streaming encoder for `encoding`, at the configured
/// level, and hand it back as a response body.
fn encode_stream<R>(reader: R, encoding: CompressionEncoding, config: &CompressionConfig) -> Body
where
    R: tokio::io::AsyncBufRead + Send + 'static,
{
    use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder, ZlibEncoder, ZstdEncoder};
    use async_compression::Level;
    use tokio_util::io::ReaderStream;
    let br_quality = i32::try_from(config.brotli_quality).unwrap_or(11);
    let gz_level = i32::try_from(config.gzip_level).unwrap_or(6);
    match encoding {
        CompressionEncoding::Brotli => Body::from_stream(ReaderStream::new(
            BrotliEncoder::with_quality(reader, Level::Precise(br_quality)),
        )),
        CompressionEncoding::Zstd => Body::from_stream(ReaderStream::new(
            ZstdEncoder::with_quality(reader, Level::Precise(config.zstd_level)),
        )),
        CompressionEncoding::Gzip => Body::from_stream(ReaderStream::new(
            GzipEncoder::with_quality(reader, Level::Precise(gz_level)),
        )),
        // HTTP's "deflate" coding is the zlib format (RFC 9110 §8.4.1.2).
        CompressionEncoding::Deflate => Body::from_stream(ReaderStream::new(
            ZlibEncoder::with_quality(reader, Level::Precise(gz_level)),
        )),
        CompressionEncoding::Identity | CompressionEncoding::Dcb | CompressionEncoding::Dcz => {
            Body::from_stream(ReaderStream::new(reader))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_accept_encoding() {
        // Test with quality values
        let header = HeaderValue::from_static("gzip;q=0.8, br;q=1.0, deflate;q=0.6");
        assert_eq!(
            parse_accept_encoding(Some(&header)),
            CompressionEncoding::Brotli
        );

        // Test simple list
        let header = HeaderValue::from_static("gzip, deflate");
        assert_eq!(
            parse_accept_encoding(Some(&header)),
            CompressionEncoding::Gzip
        );

        // Equal weights: zstd > br > gzip > deflate, independent of listing order
        let header = HeaderValue::from_static("br, gzip, zstd");
        assert_eq!(
            parse_accept_encoding(Some(&header)),
            CompressionEncoding::Zstd
        );
        let chrome = HeaderValue::from_static("gzip, deflate, br, zstd");
        assert_eq!(
            parse_accept_encoding(Some(&chrome)),
            CompressionEncoding::Zstd
        );
        let br_only = HeaderValue::from_static("gzip, deflate, br");
        assert_eq!(
            parse_accept_encoding(Some(&br_only)),
            CompressionEncoding::Brotli
        );
        // Higher explicit qvalue still overrides equal-weight preference
        let explicit = HeaderValue::from_static("zstd;q=0.8, br;q=1.0");
        assert_eq!(
            parse_accept_encoding(Some(&explicit)),
            CompressionEncoding::Brotli
        );

        // Test no compression
        assert_eq!(parse_accept_encoding(None), CompressionEncoding::Identity);
    }

    #[test]
    fn a_refused_coding_is_not_sent_however_the_weight_is_spelled() {
        let pick = |v: &'static str| parse_accept_encoding(Some(&HeaderValue::from_static(v)));
        assert_eq!(pick("br; q=0, gzip"), CompressionEncoding::Gzip);
        assert_eq!(pick("br ;Q=0 , zstd;q=0.5"), CompressionEncoding::Zstd);
        assert_eq!(pick("br;q=0.000, gzip;q=0.001"), CompressionEncoding::Gzip);
        // `*` stands for every standard coding not named
        assert_eq!(pick("*;q=0.5, zstd;q=0"), CompressionEncoding::Brotli);
        assert_eq!(pick("*;q=0.5, br;q=0"), CompressionEncoding::Zstd);
        assert_eq!(pick("*"), CompressionEncoding::Zstd);
        assert_eq!(pick("gzip;q=0, *;q=0"), CompressionEncoding::Identity);
        // A weight that is not a qvalue refuses the coding
        assert_eq!(pick("br;q=2, gzip;q=0.9"), CompressionEncoding::Gzip);
        assert_eq!(pick("br;q=0.5000, gzip;q=0.1"), CompressionEncoding::Gzip);
        assert_eq!(pick("x-gzip"), CompressionEncoding::Gzip);
        assert_eq!(pick("identity, compress"), CompressionEncoding::Identity);
        assert_eq!(qvalue("1.000"), Some(1000));
        assert_eq!(qvalue("0.25"), Some(250));
        assert_eq!(qvalue("1.5"), None);
    }

    #[test]
    fn negotiate_encoding_prefers_dictionary_codings_only_when_explicit() {
        let pick = |v: &'static str, has_dict: bool| {
            negotiate_encoding(Some(&HeaderValue::from_static(v)), has_dict)
        };
        assert_eq!(
            pick("gzip, deflate, br, zstd, dcb, dcz", true),
            CompressionEncoding::Dcz
        );
        assert_eq!(
            pick("gzip, deflate, br, zstd, dcb", true),
            CompressionEncoding::Dcb
        );
        assert_eq!(
            pick("gzip, deflate, br, zstd, dcb, dcz", false),
            CompressionEncoding::Zstd
        );
        assert_eq!(
            pick("gzip, deflate, br, zstd, dcz;q=0, dcb", true),
            CompressionEncoding::Dcb
        );
        assert_eq!(
            pick("zstd;q=1.0, dcb;q=0.5, dcz;q=0.5", true),
            CompressionEncoding::Zstd
        );
        // Wildcard must never select dcz/dcb (RFC 9842 §4–5)
        assert_eq!(pick("*", true), CompressionEncoding::Zstd);
    }

    #[test]
    fn available_dictionary_and_use_as_dictionary_parsing() {
        let hash: [u8; 32] = Sha256::digest(b"dictionary content").into();
        let formatted = format_available_dictionary(&hash);
        assert_eq!(
            parse_available_dictionary(&HeaderValue::from_str(&formatted).unwrap()),
            Some(hash)
        );
        let with_param = format!("  {formatted};sf=1 ");
        assert_eq!(
            parse_available_dictionary(&HeaderValue::from_str(&with_param).unwrap()),
            Some(hash)
        );
        for bad in ["not-colon", ":AAAA:", ":!!!:", &format!("{formatted} junk")] {
            assert_eq!(
                parse_available_dictionary(&HeaderValue::from_str(bad).unwrap()),
                None,
                "{bad}"
            );
        }

        let parsed = parse_use_as_dictionary(
            "match=\"/assets/app.*.js\", match-dest=(\"script\"), id=\"app-1\", type=raw",
        )
        .unwrap();
        assert_eq!(parsed.match_pattern, "/assets/app.*.js");
        assert_eq!(parsed.match_dest, vec!["script"]);
        assert_eq!(parsed.id.as_deref(), Some("app-1"));
        assert_eq!(parsed.dict_type, "raw");

        assert!(parse_use_as_dictionary("match=\"/x/*\", type=custom").is_none());
        assert!(parse_use_as_dictionary("id=\"no-match\"").is_none());

        assert_eq!(
            dictionary_match_pattern("/assets/app.3f8a1c2d.js").as_deref(),
            Some("/assets/app.*.js")
        );
        assert_eq!(
            dictionary_match_pattern("/assets/app.3f8a1c2d.min.js").as_deref(),
            Some("/assets/app.*.min.js")
        );
        assert_eq!(
            dictionary_match_pattern("/css/site-v3.css").as_deref(),
            Some("/css/site-*.css")
        );
        assert_eq!(
            dictionary_match_pattern("/css/site-v3.2.1.css").as_deref(),
            Some("/css/site-*.css")
        );
        assert_eq!(
            dictionary_match_pattern("/assets/app.v1.2.3.js").as_deref(),
            Some("/assets/app.*.js")
        );
        assert_eq!(
            dictionary_match_pattern("/js/chunk_deadbeef.js").as_deref(),
            Some("/js/chunk_*.js")
        );
        assert_eq!(
            dictionary_match_pattern("/js/http3-scanner.js").as_deref(),
            Some("/js/http3-scanner.js")
        );
        assert_eq!(
            dictionary_match_pattern("/node_modules/three/build/three.module.js").as_deref(),
            Some("/node_modules/three/build/three.module.js")
        );
        assert!(dictionary_match_pattern("/js/bad(pattern).js").is_none());
    }

    #[test]
    fn dictionary_store_is_bounded_and_origin_scoped() {
        let store = DictionaryStore::new(4096, 2);
        let a = Bytes::from(vec![b'a'; 1500]);
        let b = Bytes::from(vec![b'b'; 1500]);
        let c = Bytes::from(vec![b'c'; 1500]);
        let ha = store
            .insert(a, "/js/a.js".into(), None, Some("pqcrypta.com"))
            .unwrap();
        let hb = store
            .insert(b, "/js/b.js".into(), None, Some("pqcrypta.com"))
            .unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.total_bytes(), 3000);
        // Same-origin lookup succeeds; cross-origin lookup is refused
        assert!(store.get(&ha, Some("PQCRYPTA.COM")).is_some());
        assert!(store.get(&ha, Some("other.example")).is_none());
        // Inserting c evicts LRU entry (hb, since ha was touched above)
        let hc = store
            .insert(c, "/js/c.js".into(), None, Some("pqcrypta.com"))
            .unwrap();
        assert_eq!(store.len(), 2);
        assert!(store.total_bytes() <= 4096);
        assert!(store.get(&ha, Some("pqcrypta.com")).is_some());
        assert!(store.get(&hb, Some("pqcrypta.com")).is_none());
        assert!(store.get(&hc, Some("pqcrypta.com")).is_some());
        // Memory pressure relief shrinks to half and clears completely
        store.shrink_to_half();
        assert!(store.total_bytes() <= 2048);
        assert_eq!(store.len(), 1);
        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.total_bytes(), 0);
        // Oversized single entry is rejected
        assert!(store
            .insert(Bytes::from(vec![b'x'; 5000]), "/big.js".into(), None, None)
            .is_none());
    }

    #[test]
    fn dcz_and_dcb_roundtrip_and_delta_compression() {
        let mut base = String::new();
        for i in 0..200 {
            base.push_str(&format!(
                "export function handler_{i}(req, res) {{ return res.json({{ index: {i}, status: 'ok', payload: 'pqcrypta-scanner-dictionary-corpus' }}); }}\n"
            ));
        }
        let updated = base.replace("handler_199", "handler_199_v2") + "export const VERSION = 2;\n";
        let dict = StoredDictionary {
            hash: Sha256::digest(base.as_bytes()).into(),
            bytes: Bytes::from(base.clone()),
            match_pattern: "/js/app.*.js".into(),
            id: None,
        };

        let dcz = encode_dcz(updated.as_bytes(), &dict, 3).unwrap();
        assert_eq!(&dcz[..8], &DCZ_MAGIC);
        assert_eq!(&dcz[8..40], &dict.hash);
        assert_eq!(
            decode_dcz(&dcz, base.as_bytes()).unwrap(),
            updated.as_bytes()
        );
        let plain_zstd = zstd::encode_all(updated.as_bytes(), 3).unwrap();
        assert!(
            dcz.len() < plain_zstd.len(),
            "dcz ({}) should beat standalone zstd ({})",
            dcz.len(),
            plain_zstd.len()
        );

        let dcb = encode_dcb(updated.as_bytes(), &dict, 4).unwrap();
        assert_eq!(&dcb[..4], &DCB_MAGIC);
        assert_eq!(&dcb[4..36], &dict.hash);
        assert_eq!(
            decode_dcb(&dcb, base.as_bytes()).unwrap(),
            updated.as_bytes()
        );
        let mut plain_br = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut plain_br, 4096, 4, 22);
            w.write_all(updated.as_bytes()).unwrap();
        }
        assert!(
            dcb.len() < plain_br.len(),
            "dcb ({}) should beat standalone brotli ({})",
            dcb.len(),
            plain_br.len()
        );

        // Quality 0/1 clamps safely to quality 2 and empty payloads roundtrip cleanly
        let dcb_q0 = encode_dcb(updated.as_bytes(), &dict, 0).unwrap();
        assert_eq!(
            decode_dcb(&dcb_q0, base.as_bytes()).unwrap(),
            updated.as_bytes()
        );
        let dcb_empty = encode_dcb(b"", &dict, 4).unwrap();
        assert_eq!(decode_dcb(&dcb_empty, base.as_bytes()).unwrap(), b"");

        // Wrong magic, wrong dictionary hash, and trailing garbage are rejected
        assert!(decode_dcb(&dcb[1..], base.as_bytes()).is_err());
        assert!(decode_dcb(&dcb, b"wrong dictionary").is_err());
        let mut with_tail = dcb.to_vec();
        with_tail.extend_from_slice(b"junk");
        assert!(decode_dcb(&with_tail, base.as_bytes()).is_err());
        assert!(decode_dcz(&dcz[1..], base.as_bytes()).is_err());
        assert!(decode_dcz(&dcz, b"wrong dictionary").is_err());

        // Dictionaries above 128 KiB exercise explicit Zstd window_log sizing (<= 23)
        let large_base = base.repeat(10);
        let large_updated = large_base.clone() + "export const TAIL = 1;\n";
        let large_dict = StoredDictionary {
            hash: Sha256::digest(large_base.as_bytes()).into(),
            bytes: Bytes::from(large_base.clone()),
            match_pattern: "/js/large.*.js".into(),
            id: None,
        };
        let large_dcz = encode_dcz(large_updated.as_bytes(), &large_dict, 3).unwrap();
        assert_eq!(
            decode_dcz(&large_dcz, large_base.as_bytes()).unwrap(),
            large_updated.as_bytes()
        );
        let large_dcb = encode_dcb(large_updated.as_bytes(), &large_dict, 4).unwrap();
        assert_eq!(&large_dcb[..4], &DCB_MAGIC);
        assert_eq!(&large_dcb[4..36], &large_dict.hash);
        assert_eq!(
            decode_dcb(&large_dcb, large_base.as_bytes()).unwrap(),
            large_updated.as_bytes()
        );
    }

    /// Every quality, small to large dictionaries: each must decode to the body
    #[test]
    fn dcb_round_trips_at_every_quality_and_dictionary_size() {
        let mut base = String::new();
        for i in 0..200 {
            base.push_str(&format!(
                "export function handler_{i}(req, res) {{ return res.json({{ index: {i}, status: 'ok' }}); }}\n"
            ));
        }
        for reps in [1usize, 4, 15] {
            let dict_text = base.repeat(reps);
            let body =
                dict_text.replace("handler_7(", "handler_7_v2(") + "export const TAIL = 1;\n";
            let dict = StoredDictionary {
                hash: Sha256::digest(dict_text.as_bytes()).into(),
                bytes: Bytes::from(dict_text.clone()),
                match_pattern: "/js/*.js".into(),
                id: None,
            };
            for quality in [2u32, 4, 5, 9, 11] {
                let encoded = encode_dcb(body.as_bytes(), &dict, quality).unwrap();
                assert_eq!(
                    decode_dcb(&encoded, dict_text.as_bytes()).unwrap(),
                    body.as_bytes(),
                    "dictionary {} bytes, quality {quality}",
                    dict_text.len()
                );
                assert!(encoded.len() < body.len() / 20, "the dictionary is used");
            }
        }
    }

    /// A copy that starts in the dictionary and runs on into the stream's own
    /// window: what the brotli crate's encoder writes at quality 2 against a
    /// 64 KiB dictionary. Decoders before brotli-decompressor 6.4.2 refused
    /// it as invalid (dropbox/rust-brotli-decompressor#104), which made
    /// `decode_dcb` turn away valid streams.
    #[test]
    fn decode_dcb_reads_a_dictionary_copy_that_runs_into_the_window() {
        use brotli::enc::encode::{
            BrotliEncoderOperation, BrotliEncoderParameter, BrotliEncoderStateStruct,
        };
        use brotli::enc::StandardAlloc;

        // Word-like text from an xorshift: the body begins as the dictionary does
        fn text(mut seed: u64, len: usize) -> Vec<u8> {
            let words = [
                "fn ",
                "let ",
                "const ",
                "return ",
                "match ",
                "impl ",
                "pub ",
                "struct ",
                "async ",
                "await ",
                "self",
                ".map(",
                "?;\n",
                " => ",
                "{\n",
                "}\n",
                "value",
                "quic",
                "brotli",
                "dictionary",
            ];
            let mut out = Vec::with_capacity(len);
            while out.len() < len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let word = usize::try_from(seed % u64::try_from(words.len()).unwrap()).unwrap();
                out.extend_from_slice(words[word].as_bytes());
            }
            out.truncate(len);
            out
        }
        let dict = text(7, 64 << 10);
        let mut body = text(7, 64 << 10);
        body.extend_from_slice(&text(99, 25 << 10));

        let mut encoder = BrotliEncoderStateStruct::new(StandardAlloc::default());
        encoder.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_QUALITY, 2);
        encoder.set_parameter(BrotliEncoderParameter::BROTLI_PARAM_LGWIN, DCB_LGWIN);
        encoder.set_custom_dictionary(dict.len(), &dict);
        let mut stream = vec![0u8; body.len() * 2 + 1024];
        let (mut avail_in, mut next_in, mut avail_out, mut next_out) =
            (body.len(), 0usize, stream.len(), 0usize);
        while !encoder.is_finished() {
            assert!(encoder.compress_stream(
                BrotliEncoderOperation::BROTLI_OPERATION_FINISH,
                &mut avail_in,
                &body,
                &mut next_in,
                &mut avail_out,
                &mut stream,
                &mut next_out,
                &mut None,
                &mut |_, _, _, _| (),
            ));
        }
        stream.truncate(next_out);

        let mut encoded = DCB_MAGIC.to_vec();
        encoded.extend_from_slice(&Sha256::digest(&dict));
        encoded.extend_from_slice(&stream);
        assert_eq!(decode_dcb(&encoded, &dict).unwrap(), body);
    }

    #[test]
    fn compression_request_combines_multiple_accept_encoding_headers() {
        let mut h = HeaderMap::new();
        h.append(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        h.append(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, zstd, dcz"),
        );
        let req =
            CompressionRequest::from_parts(&Method::GET, "/js/app.js", &h, Some("pqcrypta.com"));
        assert_eq!(
            negotiate_encoding(req.accept_encoding.as_ref(), false),
            CompressionEncoding::Zstd
        );
        assert_eq!(
            negotiate_encoding(req.accept_encoding.as_ref(), true),
            CompressionEncoding::Dcz
        );
    }

    #[tokio::test]
    async fn compress_response_reencodes_backend_gzip_when_client_accepts_better() {
        let state = CompressionState::default();
        let raw = "<html><body>".to_string()
            + &"<p>Post-quantum HTTP/3 scanner response content.</p>".repeat(80)
            + "</body></html>";
        let gzipped = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(raw.as_bytes()).unwrap();
            e.finish().unwrap()
        };
        let make_resp = |extra: &[(&'static str, &'static str)]| {
            let mut resp = Response::new(Body::from(gzipped.clone()));
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(gzipped.len()));
            h.insert(header::ETAG, HeaderValue::from_static("\"v1\""));
            for (k, v) in extra {
                h.insert(*k, HeaderValue::from_static(v));
            }
            resp
        };
        let make_req = |ae: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(ae));
            CompressionRequest::from_parts(&Method::GET, "/http3-quic/", &h, Some("pqcrypta.com"))
        };

        // Client accepts zstd -> re-encoded from backend gzip to zstd
        let resp =
            compress_response(&make_req("gzip, deflate, br, zstd"), make_resp(&[]), &state).await;
        assert_eq!(
            resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );
        assert_eq!(resp.headers().get(header::ETAG).unwrap(), "W/\"v1\"");
        let encoded = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let decoded = zstd::decode_all(&encoded[..]).unwrap();
        assert_eq!(decoded, raw.as_bytes());

        // Client accepts br (no zstd) -> re-encoded from backend gzip to br
        let resp = compress_response(&make_req("gzip, br"), make_resp(&[]), &state).await;
        assert_eq!(resp.headers().get(header::CONTENT_ENCODING).unwrap(), "br");
        let encoded = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let mut decoded = Vec::new();
        brotli::Decompressor::new(&encoded[..], 4096)
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, raw.as_bytes());

        // Client accepts gzip only -> passed through unchanged
        let resp = compress_response(&make_req("gzip"), make_resp(&[]), &state).await;
        assert_eq!(
            resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), gzipped.as_slice());

        // Cache-Control: no-transform -> never re-encoded
        let resp = compress_response(
            &make_req("gzip, deflate, br, zstd"),
            make_resp(&[("cache-control", "no-transform")]),
            &state,
        )
        .await;
        assert_eq!(
            resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), gzipped.as_slice());
    }

    #[tokio::test]
    async fn compress_response_rfc9842_end_to_end_lifecycle() {
        let state = CompressionState::default();
        let v1 = (0..120).fold(String::new(), |mut out, i| {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "export const item_{i} = 'pqcrypta-dictionary-entry-{i}';"
            );
            out
        });
        let v2 = v1.replace("item_119", "item_119_updated") + "export const v = 2;\n";
        let v1_hash: [u8; 32] = Sha256::digest(v1.as_bytes()).into();
        let avail = format_available_dictionary(&v1_hash);

        // First fetch registers dictionary and emits Use-As-Dictionary
        let mut req1_hdrs = HeaderMap::new();
        req1_hdrs.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        let req1 = CompressionRequest::from_parts(
            &Method::GET,
            "/assets/app.3f8a1c2d.js",
            &req1_hdrs,
            Some("pqcrypta.com"),
        );
        let mut resp1 = Response::new(Body::from(v1.clone()));
        resp1.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let out1 = compress_response(&req1, resp1, &state).await;
        assert_eq!(
            out1.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );
        assert_eq!(
            out1.headers().get("use-as-dictionary").unwrap(),
            "match=\"/assets/app.*.js\""
        );
        let vary1 = out1.headers().get(header::VARY).unwrap().to_str().unwrap();
        assert!(
            vary1.contains("Accept-Encoding") && vary1.contains("Available-Dictionary"),
            "{vary1}"
        );
        assert_eq!(state.dictionaries.len(), 1);

        // Second fetch with Available-Dictionary negotiates dcz
        let mut req2_hdrs = HeaderMap::new();
        req2_hdrs.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br, zstd, dcb, dcz"),
        );
        req2_hdrs.insert(
            "available-dictionary",
            HeaderValue::from_str(&avail).unwrap(),
        );
        let req2 = CompressionRequest::from_parts(
            &Method::GET,
            "/assets/app.99887766.js",
            &req2_hdrs,
            Some("pqcrypta.com"),
        );
        let mut resp2 = Response::new(Body::from(v2.clone()));
        resp2.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let out2 = compress_response(&req2, resp2, &state).await;
        assert_eq!(out2.headers().get(header::CONTENT_ENCODING).unwrap(), "dcz");
        let vary2 = out2.headers().get(header::VARY).unwrap().to_str().unwrap();
        assert!(
            vary2.contains("Accept-Encoding") && vary2.contains("Available-Dictionary"),
            "{vary2}"
        );
        let bytes2 = axum::body::to_bytes(out2.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(decode_dcz(&bytes2, v1.as_bytes()).unwrap(), v2.as_bytes());

        // Third fetch offering dcb without dcz negotiates dcb
        let mut req3_hdrs = HeaderMap::new();
        req3_hdrs.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, br, dcb"),
        );
        req3_hdrs.insert(
            "available-dictionary",
            HeaderValue::from_str(&avail).unwrap(),
        );
        let req3 = CompressionRequest::from_parts(
            &Method::GET,
            "/assets/app.99887766.js",
            &req3_hdrs,
            Some("pqcrypta.com"),
        );
        let mut resp3 = Response::new(Body::from(v2.clone()));
        resp3.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let out3 = compress_response(&req3, resp3, &state).await;
        assert_eq!(out3.headers().get(header::CONTENT_ENCODING).unwrap(), "dcb");
        let bytes3 = axum::body::to_bytes(out3.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(decode_dcb(&bytes3, v1.as_bytes()).unwrap(), v2.as_bytes());

        // Cross-origin request with the same hash does not reuse another origin's dictionary
        let req_other = CompressionRequest::from_parts(
            &Method::GET,
            "/assets/app.99887766.js",
            &req2_hdrs,
            Some("other.example"),
        );
        let mut resp_other = Response::new(Body::from(v2));
        resp_other.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let out_other = compress_response(&req_other, resp_other, &state).await;
        assert_eq!(
            out_other.headers().get(header::CONTENT_ENCODING).unwrap(),
            "zstd"
        );

        // Authenticated or Vary: Cookie responses are never stored in the shared dictionary store
        let private_state = CompressionState::default();
        let mut auth_hdrs = HeaderMap::new();
        auth_hdrs.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("zstd"));
        auth_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        let auth_req = CompressionRequest::from_parts(
            &Method::GET,
            "/assets/private.11223344.js",
            &auth_hdrs,
            Some("pqcrypta.com"),
        );
        let mut auth_resp = Response::new(Body::from(v1.clone()));
        auth_resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        let out_auth = compress_response(&auth_req, auth_resp, &private_state).await;
        assert!(out_auth.headers().get("use-as-dictionary").is_none());
        assert!(private_state.dictionaries.is_empty());

        let mut cookie_vary_resp = Response::new(Body::from(v1));
        cookie_vary_resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript"),
        );
        cookie_vary_resp
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Cookie"));
        let out_vary = compress_response(&req1, cookie_vary_resp, &private_state).await;
        assert!(out_vary.headers().get("use-as-dictionary").is_none());
        assert!(private_state.dictionaries.is_empty());
    }

    #[test]
    fn a_cross_site_request_with_credentials_is_not_compressed() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            for (name, value) in pairs {
                h.insert(*name, HeaderValue::from_static(value));
            }
            h
        };
        assert!(exposes_secrets_to_compression(&headers(&[
            ("cookie", "session=1"),
            ("sec-fetch-site", "cross-site"),
        ])));
        assert!(exposes_secrets_to_compression(&headers(&[
            ("authorization", "Bearer x"),
            ("sec-fetch-site", "Cross-Site"),
        ])));
        assert!(!exposes_secrets_to_compression(&headers(&[
            ("cookie", "session=1"),
            ("sec-fetch-site", "same-origin"),
        ])));
        assert!(!exposes_secrets_to_compression(&headers(&[(
            "sec-fetch-site",
            "cross-site"
        )])));
        assert!(!exposes_secrets_to_compression(&headers(&[(
            "cookie",
            "session=1"
        )])));
        assert!(forbids_transformation(&headers(&[(
            "cache-control",
            "public, No-Transform"
        )])));
        assert!(!forbids_transformation(&headers(&[(
            "cache-control",
            "no-store"
        )])));
    }

    #[test]
    fn test_should_compress_content_type() {
        let config = CompressionConfig::default();

        // Should compress
        let html = HeaderValue::from_static("text/html; charset=utf-8");
        assert!(should_compress_content_type(Some(&html), &config));

        let json = HeaderValue::from_static("application/json");
        assert!(should_compress_content_type(Some(&json), &config));

        // Should not compress
        let png = HeaderValue::from_static("image/png");
        assert!(!should_compress_content_type(Some(&png), &config));

        let mp4 = HeaderValue::from_static("video/mp4");
        assert!(!should_compress_content_type(Some(&mp4), &config));
    }

    /// What the response encoder writes, the request decoder reads back
    /// whole, for every coding the proxy offers.
    #[tokio::test]
    async fn every_coding_encodes_what_decodes_back() {
        let config = CompressionConfig::default();
        let data = b"Hello, World! This is a test string that should compress well when repeated. "
            .repeat(100);
        for encoding in [
            CompressionEncoding::Brotli,
            CompressionEncoding::Zstd,
            CompressionEncoding::Gzip,
            CompressionEncoding::Deflate,
        ] {
            let body = encode_stream(std::io::Cursor::new(data.clone()), encoding, &config);
            let encoded = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            assert!(encoded.len() < data.len(), "{encoding:?} compresses");
            let decoded = crate::request_encoding::decode(
                Some(encoding.as_str()),
                &encoded,
                data.len() * 2,
                &mut crate::body_budget::Reservation::new(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(decoded, data, "{encoding:?} round trip");
        }
    }
}
