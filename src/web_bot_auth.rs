//! Web Bot Auth: a signed agent told from one that only claims a name.
//!
//! An agent that signs its requests (HTTP Message Signatures, RFC 9421, with
//! its Ed25519 keys published at
//! `<origin>/.well-known/http-message-signatures-directory`, as
//! draft-meunier-web-bot-auth-architecture describes) is checked here.
//!
//! A request carrying `Signature-Agent`, `Signature-Input` and `Signature`
//! is checked against the agent's key directory: `bot-auth:verified:<host>`
//! where the signature holds, `bot-auth:forged:<host>:<why>` where it cannot
//! have been made with the agent's key (a bad signature, a key the agent does
//! not publish, an origin that is not a public HTTPS host), and
//! `bot-auth:unverifiable:<host>:<why>` where it could not be checked (the
//! directory did not answer, the signature has expired, the input is
//! malformed). Evidence for the audit log, never a refusal: a verified agent
//! is identified, not admitted.
//!
//! The directory is fetched once per origin and kept (an hour, ten minutes
//! after a failure), at most [`FETCH_BUDGET`] fetches an hour in all, each
//! bounded in time and size, and only from a host whose every address is a
//! public one: a client names the origin, and must not be able to aim the
//! proxy at an internal address. A request that arrives before its agent's
//! directory is held (up to [`PENDING_PER_ORIGIN`] per origin) and checked
//! when it comes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tracing::debug;

const WELL_KNOWN: &str = "/.well-known/http-message-signatures-directory";
const DIRECTORY_TYPE: &str = "application/http-message-signatures-directory+json";
/// How long a directory that answered is kept.
const KEEP: Duration = Duration::from_secs(3600);
/// How long an origin whose directory did not answer is left alone.
const RETRY_AFTER: Duration = Duration::from_secs(600);
/// Fetches allowed in any hour, across all origins.
pub const FETCH_BUDGET: usize = 60;
/// Requests held per origin while its directory is fetched.
pub const PENDING_PER_ORIGIN: usize = 32;
const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DIRECTORY: usize = 64 * 1024;
/// Clock difference allowed on `created` and `expires`.
const SKEW: u64 = 300;

/// A signed request, parsed: what its signature covers and claims.
#[derive(Debug, Clone)]
pub struct SignedRequest {
    /// The agent's origin, `https://host[:port]`
    pub origin: String,
    pub host: String,
    pub keyid: String,
    pub signature: Vec<u8>,
    /// The signature base (RFC 9421 section 2.5) the signature is over
    pub base: String,
    pub created: Option<u64>,
    pub expires: Option<u64>,
    pub tag: Option<String>,
}

/// The outcome of a check, as the signal it gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    Forged(&'static str),
    Unverifiable(&'static str),
}

impl SignedRequest {
    pub fn signal(&self, outcome: &Outcome) -> String {
        match outcome {
            Outcome::Verified => format!("bot-auth:verified:{}", self.host),
            Outcome::Forged(why) => format!("bot-auth:forged:{}:{why}", self.host),
            Outcome::Unverifiable(why) => format!("bot-auth:unverifiable:{}:{why}", self.host),
        }
    }
}

// ----------------------------------------------------------------- parsing

/// One member of a structured-field Dictionary, as written.
struct Member<'a> {
    label: &'a str,
    /// The value with its parameters, exactly as serialized
    raw: &'a str,
}

/// Split a Dictionary field (RFC 9651) into its members, honouring quoted
/// strings, inner lists and byte sequences.
fn dictionary(field: &str) -> Vec<Member<'_>> {
    let mut out = Vec::new();
    let bytes = field.as_bytes();
    let (mut i, mut start) = (0, 0);
    let (mut in_string, mut in_bytes, mut depth) = (false, false, 0i32);
    while i <= bytes.len() {
        let end = i == bytes.len();
        let c = if end { b',' } else { bytes[i] };
        match c {
            b'\\' if in_string => i += 1,
            b'"' if !in_bytes => in_string = !in_string,
            b':' if !in_string => in_bytes = !in_bytes,
            b'(' if !in_string && !in_bytes => depth += 1,
            b')' if !in_string && !in_bytes => depth -= 1,
            b',' if end || (!in_string && !in_bytes && depth == 0) => {
                let member = field[start..i.min(bytes.len())].trim();
                if let Some((label, raw)) = member.split_once('=') {
                    out.push(Member {
                        label: label.trim(),
                        raw: raw.trim(),
                    });
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// A quoted string's content (RFC 9651 section 3.3.3).
fn sf_string(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?),
            '"' => return Some(out),
            c => out.push(c),
        }
    }
    None
}

/// An inner list's items (each name with its parameters, as written) and
/// the parameters after it.
fn inner_list(raw: &str) -> Option<(Vec<(String, String)>, HashMap<String, String>)> {
    let rest = raw.strip_prefix('(')?;
    let close = rest.find(')')?;
    let (items_text, params_text) = (&rest[..close], &rest[close + 1..]);
    let mut items = Vec::new();
    let mut text = items_text.trim();
    while !text.is_empty() {
        let name = sf_string(text)?;
        // Past the closing quote
        let after = 1 + text[1..].find('"')? + 1;
        let mut end = after;
        let tail = &text[after..];
        let params_len = tail.find(' ').unwrap_or(tail.len());
        end += params_len;
        items.push((name, text[after..end].to_string()));
        text = text[end..].trim_start();
    }
    let mut params = HashMap::new();
    for p in params_text
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let (k, v) = p.split_once('=').unwrap_or((p, "?1"));
        let v = sf_string(v).unwrap_or_else(|| v.to_string());
        params.insert(k.to_string(), v);
    }
    Some((items, params))
}

/// A request's Web Bot Auth headers, parsed into what can be verified: `None`
/// where it carries none, `Some(Err(..))` where they cannot be read.
pub fn parse(
    headers: &http::HeaderMap,
    method: &str,
    authority: &str,
    path: &str,
    query: &str,
) -> Option<Result<SignedRequest, (String, &'static str)>> {
    let agent_field = headers
        .get("signature-agent")?
        .to_str()
        .ok()?
        .trim()
        .to_string();
    let malformed = |host: &str| Some(Err((host.to_string(), "malformed")));
    let input_field = headers.get("signature-input").and_then(|v| v.to_str().ok());
    let sig_field = headers.get("signature").and_then(|v| v.to_str().ok());
    let (Some(input_field), Some(sig_field)) = (input_field, sig_field) else {
        return malformed(&agent_host(&agent_field).unwrap_or_default());
    };
    let inputs = dictionary(input_field);
    // The member the draft names: tag="web-bot-auth", or the only one
    let Some((member, items, params)) = inputs
        .iter()
        .filter_map(|m| inner_list(m.raw).map(|(i, p)| (m, i, p)))
        .find(|(_, _, p)| p.get("tag").map(String::as_str) == Some("web-bot-auth"))
        .or_else(|| {
            (inputs.len() == 1)
                .then(|| {
                    inputs
                        .first()
                        .and_then(|m| inner_list(m.raw).map(|(i, p)| (m, i, p)))
                })
                .flatten()
        })
    else {
        return malformed(&agent_host(&agent_field).unwrap_or_default());
    };
    // Signature-Agent: a string (earlier drafts) or a Dictionary keyed like
    // the signature
    let agent_members = dictionary(&agent_field);
    let agent_raw = if agent_field.starts_with('"') {
        agent_field.clone()
    } else {
        agent_members
            .iter()
            .find(|m| m.label == member.label)
            .or_else(|| agent_members.first())
            .map(|m| m.raw.to_string())
            .unwrap_or_default()
    };
    let Some(origin) = sf_string(&agent_raw).and_then(|o| normalize_origin(&o)) else {
        return malformed(&agent_host(&agent_field).unwrap_or_default());
    };
    let host = origin_host(&origin);
    let signature = dictionary(sig_field)
        .iter()
        .find(|m| m.label == member.label)
        .and_then(|m| {
            m.raw
                .strip_prefix(':')?
                .strip_suffix(':')
                .map(str::to_string)
        })
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok());
    let (Some(signature), Some(keyid)) = (signature, params.get("keyid").cloned()) else {
        return malformed(&host);
    };
    // The signature base: each covered component, then the parameters line
    let mut base = String::new();
    for (name, item_params) in &items {
        let value = match name.as_str() {
            "@authority" => authority.to_ascii_lowercase(),
            "@method" => method.to_string(),
            "@path" => path.to_string(),
            "@query" => format!("?{query}"),
            "signature-agent" => {
                // `;key="sig1"` names a Dictionary member: its value as
                // written; otherwise the whole field
                match item_params
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("key="))
                {
                    Some(key) => {
                        let key = sf_string(key).unwrap_or_else(|| key.to_string());
                        match agent_members.iter().find(|m| m.label == key) {
                            Some(m) => m.raw.to_string(),
                            None => return malformed(&host),
                        }
                    }
                    None => agent_field.clone(),
                }
            }
            n if n.starts_with('@') => return malformed(&host),
            header => match headers.get(header).and_then(|v| v.to_str().ok()) {
                Some(v) => v.trim().to_string(),
                None => return malformed(&host),
            },
        };
        base.push_str(&format!("\"{name}\"{item_params}: {value}\n"));
    }
    base.push_str(&format!("\"@signature-params\": {}", member.raw));
    Some(Ok(SignedRequest {
        origin,
        host,
        keyid,
        signature,
        base,
        created: params.get("created").and_then(|v| v.parse().ok()),
        expires: params.get("expires").and_then(|v| v.parse().ok()),
        tag: params.get("tag").cloned(),
    }))
}

/// `https://host[:port]` from what an agent names, or `None` where it is
/// not an HTTPS origin.
fn normalize_origin(named: &str) -> Option<String> {
    let rest = named.trim().strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!("https://{}", authority.trim_end_matches(":443")))
}

fn origin_host(origin: &str) -> String {
    origin.trim_start_matches("https://").to_string()
}

fn agent_host(field: &str) -> Option<String> {
    let raw = if field.starts_with('"') {
        field.to_string()
    } else {
        dictionary(field).first()?.raw.to_string()
    };
    sf_string(&raw)
        .and_then(|o| normalize_origin(&o))
        .map(|o| origin_host(&o))
}

// ------------------------------------------------------------ verification

/// A published key: its JWK thumbprint (RFC 7638) and its 32 bytes.
#[derive(Debug, Clone)]
pub struct Key {
    pub thumbprint: String,
    pub public: Vec<u8>,
}

/// The Ed25519 keys in a key directory (a JWK Set).
pub fn directory_keys(json: &[u8]) -> Vec<Key> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(json) else {
        return Vec::new();
    };
    doc.get("keys")
        .and_then(|k| k.as_array())
        .into_iter()
        .flatten()
        .filter(|k| k.get("kty").and_then(|v| v.as_str()) == Some("OKP"))
        .filter(|k| k.get("crv").and_then(|v| v.as_str()) == Some("Ed25519"))
        .filter_map(|k| k.get("x").and_then(|v| v.as_str()))
        .filter_map(|x| {
            let public = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(x.trim_end_matches('='))
                .ok()
                .filter(|p| p.len() == 32)?;
            Some(Key {
                thumbprint: thumbprint(x.trim_end_matches('=')),
                public,
            })
        })
        .collect()
}

/// RFC 7638's thumbprint of an Ed25519 JWK with public part `x`.
pub fn thumbprint(x: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Check `req` against an agent's published keys, at `now` (Unix seconds).
pub fn verify_with(req: &SignedRequest, keys: &[Key], now: u64) -> Outcome {
    if req.tag.as_deref().is_some_and(|t| t != "web-bot-auth") {
        return Outcome::Unverifiable("wrong-tag");
    }
    if req.expires.is_some_and(|e| e + SKEW < now) {
        return Outcome::Unverifiable("expired");
    }
    if req.created.is_some_and(|c| c > now + SKEW) {
        return Outcome::Unverifiable("not-yet-valid");
    }
    let Some(key) = keys.iter().find(|k| k.thumbprint == req.keyid) else {
        return Outcome::Forged("unknown-key");
    };
    let verifier =
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &key.public);
    match verifier.verify(req.base.as_bytes(), &req.signature) {
        Ok(()) => Outcome::Verified,
        Err(_) => Outcome::Forged("bad-signature"),
    }
}

/// Whether every address an origin's host resolves to is a public one.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0)
                || (a == 198 && (18..20).contains(&b))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || first == 0x2001 && v6.segments()[1] == 0x0db8
                || first == 0x0064 && v6.segments()[1] == 0xff9b)
        }
    }
}

enum Entry {
    Keys(Vec<Key>, Instant),
    Failed(&'static str, Instant),
    Fetching,
}

pub type Emit = Box<dyn FnOnce(String) + Send + Sync>;

/// The key directories fetched, and the requests waiting on one.
#[derive(Default)]
pub struct Verifier {
    directories: DashMap<String, Entry>,
    pending: DashMap<String, Vec<(SignedRequest, Emit)>>,
    fetches: Mutex<Vec<Instant>>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Verifier {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Check `req`: at once where its agent's directory is held, otherwise
    /// when it arrives, `emit` receiving the signal either way (or nothing,
    /// where the request could not be held).
    pub fn check(self: &Arc<Self>, req: SignedRequest, emit: Emit) {
        let origin = req.origin.clone();
        let fresh = match self.directories.get(&origin).as_deref() {
            Some(Entry::Keys(keys, at)) if at.elapsed() < KEEP => {
                let outcome = verify_with(&req, keys, now_unix());
                emit(req.signal(&outcome));
                return;
            }
            Some(Entry::Failed(why, at)) if at.elapsed() < RETRY_AFTER => {
                emit(req.signal(&Outcome::Unverifiable(why)));
                return;
            }
            Some(Entry::Fetching) => false,
            _ => true,
        };
        {
            let mut waiting = self.pending.entry(origin.clone()).or_default();
            if waiting.len() >= PENDING_PER_ORIGIN {
                return;
            }
            waiting.push((req, emit));
        }
        if fresh && self.take_budget() {
            self.directories.insert(origin.clone(), Entry::Fetching);
            let this = Arc::clone(self);
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return;
            };
            handle.spawn(async move {
                let entry = match fetch(&origin).await {
                    Ok(keys) => Entry::Keys(keys, Instant::now()),
                    Err(why) => Entry::Failed(why, Instant::now()),
                };
                this.settle(&origin, entry);
            });
        } else if fresh {
            self.settle(&origin, Entry::Failed("directory-budget", Instant::now()));
        }
    }

    fn settle(&self, origin: &str, entry: Entry) {
        let waiting = self
            .pending
            .remove(origin)
            .map(|(_, v)| v)
            .unwrap_or_default();
        let now = now_unix();
        for (req, emit) in waiting {
            let outcome = match &entry {
                Entry::Keys(keys, _) => verify_with(&req, keys, now),
                Entry::Failed(why, _) => {
                    if *why == "private-origin" {
                        Outcome::Forged(why)
                    } else {
                        Outcome::Unverifiable(why)
                    }
                }
                Entry::Fetching => continue,
            };
            emit(req.signal(&outcome));
        }
        self.directories.insert(origin.to_string(), entry);
    }

    /// One fetch from the hour's budget, if any is left.
    fn take_budget(&self) -> bool {
        let mut fetches = self.fetches.lock();
        fetches.retain(|at| at.elapsed() < Duration::from_secs(3600));
        if fetches.len() >= FETCH_BUDGET {
            return false;
        }
        fetches.push(Instant::now());
        true
    }
}

/// An origin's key directory, fetched from a public address only.
async fn fetch(origin: &str) -> Result<Vec<Key>, &'static str> {
    let uri: http::Uri = origin.parse().map_err(|_| "malformed")?;
    let host = uri
        .host()
        .ok_or("malformed")?
        .trim_matches(['[', ']'])
        .to_string();
    let port = uri.port_u16().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        FETCH_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| "directory-unavailable")?
    .map_err(|_| "directory-unavailable")?
    .collect();
    if addrs.is_empty() {
        return Err("directory-unavailable");
    }
    if !addrs.iter().all(|a| is_public(a.ip())) {
        return Err("private-origin");
    }
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&host, &addrs)
        .user_agent("pqcrypta-proxy web-bot-auth (+https://pqcrypta.com/ai-threats/)")
        .build()
        .map_err(|_| "directory-unavailable")?;
    let mut response = client
        .get(format!("{origin}{WELL_KNOWN}"))
        .header(
            http::header::ACCEPT,
            format!("{DIRECTORY_TYPE}, application/json"),
        )
        .send()
        .await
        .map_err(|_| "directory-unavailable")?;
    if !response.status().is_success() {
        return Err("directory-unavailable");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "directory-unavailable")?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DIRECTORY {
            return Err("directory-unavailable");
        }
    }
    let keys = directory_keys(&body);
    debug!("web-bot-auth: {} Ed25519 key(s) from {origin}", keys.len());
    if keys.is_empty() {
        Err("directory-unavailable")
    } else {
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    fn signed(
        pair: &Ed25519KeyPair,
        x: &str,
        created: u64,
        agent_as_dictionary: bool,
    ) -> http::HeaderMap {
        let kid = thumbprint(x);
        let (agent_field, component) = if agent_as_dictionary {
            (
                r#"sig1="https://agent.example""#.to_string(),
                r#""signature-agent";key="sig1""#,
            )
        } else {
            (
                r#""https://agent.example""#.to_string(),
                r#""signature-agent""#,
            )
        };
        let params = format!(
            r#"("@authority" {component});created={created};expires={};keyid="{kid}";alg="ed25519";tag="web-bot-auth""#,
            created + 3600
        );
        let agent_value = if agent_as_dictionary {
            r#""https://agent.example""#.to_string()
        } else {
            agent_field.clone()
        };
        let base = format!(
            "\"@authority\": pqcrypta.com\n{component}: {agent_value}\n\"@signature-params\": {params}"
        );
        let sig =
            base64::engine::general_purpose::STANDARD.encode(pair.sign(base.as_bytes()).as_ref());
        let mut h = http::HeaderMap::new();
        h.insert("signature-agent", agent_field.parse().unwrap());
        h.insert("signature-input", format!("sig1={params}").parse().unwrap());
        h.insert("signature", format!("sig1=:{sig}:").parse().unwrap());
        h
    }

    fn keypair() -> (Ed25519KeyPair, String) {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        (pair, x)
    }

    #[test]
    fn a_signature_made_with_the_published_key_verifies() {
        let (pair, x) = keypair();
        let keys = directory_keys(
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#).as_bytes(),
        );
        assert_eq!(keys.len(), 1);
        let now = now_unix();
        for dictionary_form in [false, true] {
            let h = signed(&pair, &x, now, dictionary_form);
            let req = parse(&h, "GET", "pqcrypta.com", "/", "").unwrap().unwrap();
            assert_eq!(req.origin, "https://agent.example");
            assert_eq!(
                verify_with(&req, &keys, now),
                Outcome::Verified,
                "dictionary: {dictionary_form}"
            );
            assert_eq!(
                req.signal(&Outcome::Verified),
                "bot-auth:verified:agent.example"
            );
        }
    }

    #[test]
    fn another_key_or_another_host_is_a_forgery() {
        let (pair, x) = keypair();
        let (_, other_x) = keypair();
        let now = now_unix();
        let h = signed(&pair, &x, now, false);
        // The agent publishes a different key
        let theirs = directory_keys(
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{other_x}"}}]}}"#).as_bytes(),
        );
        let req = parse(&h, "GET", "pqcrypta.com", "/", "").unwrap().unwrap();
        assert_eq!(
            verify_with(&req, &theirs, now),
            Outcome::Forged("unknown-key")
        );
        // Replayed to another host: the base no longer matches
        let ours = directory_keys(
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#).as_bytes(),
        );
        let replayed = parse(&h, "GET", "pqpdf.com", "/", "").unwrap().unwrap();
        assert_eq!(
            verify_with(&replayed, &ours, now),
            Outcome::Forged("bad-signature")
        );
        // Long expired
        let old = signed(&pair, &x, now - 100_000, false);
        let req = parse(&old, "GET", "pqcrypta.com", "/", "")
            .unwrap()
            .unwrap();
        assert_eq!(
            verify_with(&req, &ours, now),
            Outcome::Unverifiable("expired")
        );
    }

    #[test]
    fn headers_that_cannot_be_read_are_malformed() {
        let mut h = http::HeaderMap::new();
        h.insert(
            "signature-agent",
            r#""https://agent.example""#.parse().unwrap(),
        );
        assert!(
            matches!(parse(&h, "GET", "pqcrypta.com", "/", ""), Some(Err((host, "malformed"))) if host == "agent.example")
        );
        assert!(parse(&http::HeaderMap::new(), "GET", "pqcrypta.com", "/", "").is_none());
        let mut plain = http::HeaderMap::new();
        plain.insert(
            "signature-agent",
            r#""http://agent.example""#.parse().unwrap(),
        );
        plain.insert("signature-input", "sig1=();keyid=\"k\"".parse().unwrap());
        plain.insert("signature", "sig1=:AA==:".parse().unwrap());
        assert!(
            matches!(parse(&plain, "GET", "pqcrypta.com", "/", ""), Some(Err(_))),
            "only HTTPS origins"
        );
    }

    #[test]
    fn only_public_addresses_are_fetched_from() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["104.16.132.229", "2606:4700::6810:84e5", "8.8.8.8"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }
}
