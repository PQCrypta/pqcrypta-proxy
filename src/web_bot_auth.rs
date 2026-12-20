//! Web Bot Auth: a signed agent told from one that only claims a name.
//!
//! An agent that signs its requests (HTTP Message Signatures, RFC 9421, as
//! draft-ietf-webbotauth-httpsig-protocol-01 profiles them) is checked here,
//! and each signature a request carries is checked on its own (section 5.2.2
//! of the draft).
//!
//! Each `Signature-Agent` member is the URL of the agent's JWK Set (section
//! 5.5): fetched as given, over HTTPS, a 200 the only answer taken and no
//! redirect followed, and the URL, its query left out, is who the agent is
//! (section 4): `agent.example/keys.json`, not the host, which may serve
//! anyone's key set. A bare origin, as earlier deployments send, names the
//! origin's key directory at `/.well-known/http-message-signatures-directory`
//! (section 8.1), which only the host's owner serves, and the host is who the
//! agent is. Keys are looked up on the pair of that URL and the key.
//!
//! The signature base is built as RFC 9421 section 2.5 sets it out, over the
//! request as it arrived: every derived component a request has (`@method`,
//! `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path`,
//! `@query`, `@query-param`), and fields with the `sf`, `key` and `bs`
//! parameters. Structured fields (RFC 9651) are read, and written back in
//! their strict serialization, by `sfv`. `@authority` is normalized as HTTP
//! section 4.2.3 does (lowercase, the scheme's default port dropped): an
//! HTTP/1.1 client may send `Host: example.com:443` where it signed
//! `example.com`.
//!
//! `Signature-Agent` is a Dictionary of `https` URIs, each signature's
//! member keyed by its label and covered by it; a member with parameters is
//! ignored (section 5.2.1). Earlier deployments send a bare String, and the
//! draft of May 2025 an unquoted host or URL: both are read as the single
//! member of the signature that carries them.
//!
//! What a check gives (Appendix C.1): `bot-auth:verified:<host>` where the
//! signature holds; `bot-auth:forged:<host>:<why>` where it is invalid (the
//! signature, its algorithm or its freshness fails); and
//! `bot-auth:unverifiable:<host>:<why>` where there is not enough to decide
//! (the directory did not answer or does not publish the key, the headers
//! cannot be read). Each comes with what it rests on ([`Detail`]): the label,
//! the agent, the covered components, the key, the algorithm, and whether the
//! directory proved its keys (Appendix B). Evidence for the audit log, never a
//! refusal: a verified agent is identified, not admitted.
//!
//! A key set is fetched once per URL and kept as long as its answer's
//! `Cache-Control: max-age` says, within five minutes and a day (an hour
//! where it says nothing); one that did not answer is asked again after
//! five minutes (Appendix C.5), and meanwhile the keys it last gave, for up
//! to a day, still check signatures: a failed fetch does not evict them
//! (section 6.10). At most [`FETCH_BUDGET`] fetches an hour in all, each
//! bounded in time and size, and only from a host whose every address is a
//! public one: a client names the URL, and must not be able to aim the proxy
//! at an internal address. A request that arrives before its agent's key set
//! is held (up to [`PENDING_PER_ORIGIN`] per key set) and checked when it
//! comes.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;
use sfv::{BareItem, Dictionary, FieldType as _, InnerList, Item, List, ListEntry, Parser};
use sha2::{Digest, Sha256, Sha512};
use tracing::debug;

const WELL_KNOWN: &str = "/.well-known/http-message-signatures-directory";
const DIRECTORY_TYPE: &str = "application/http-message-signatures-directory+json";
/// The tag a request signature carries (section 5.2)
const REQUEST_TAG: &str = "web-bot-auth";
/// The tag of a directory's proof of its keys (Appendix B.1)
const DIRECTORY_TAG: &str = "http-message-signatures-directory";
/// How long a key set that answered is kept where its answer gives no
/// `max-age`; one that does is kept that long, within [`MIN_KEEP`] and
/// [`MAX_KEEP`].
const KEEP: Duration = Duration::from_secs(3600);
const MIN_KEEP: Duration = Duration::from_secs(300);
const MAX_KEEP: Duration = Duration::from_hours(24);
/// How long a key set that did not answer is left alone (Appendix C.5: no
/// more than five minutes).
const RETRY_AFTER: Duration = Duration::from_secs(300);
/// How long the keys a key set last gave still check signatures while it
/// does not answer (section 6.10: a failed fetch does not evict them).
const STALE_MAX: Duration = Duration::from_hours(24);
/// Fetches allowed in any hour, across all origins.
pub const FETCH_BUDGET: usize = 60;
/// Requests held per origin while its directory is fetched.
pub const PENDING_PER_ORIGIN: usize = 32;
const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DIRECTORY: usize = 64 * 1024;
/// Clock difference allowed on `created` and `expires`.
const SKEW: u64 = 300;
/// Signatures read from one request, at most
const MAX_SIGNATURES: usize = 8;
/// What of a header an audit record keeps
const DETAIL_CHARS: usize = 512;

// ------------------------------------------------------------------ types

/// The request a signature base is read from, as it arrived.
#[derive(Debug, Clone, Copy)]
pub struct RequestParts<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    /// `:authority`, or `Host`, as the client sent it
    pub authority: &'a str,
    /// The path as sent (not lowercased)
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a http::HeaderMap,
}

/// What a check rests on, for the audit record.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Detail {
    /// The signature's label in `Signature-Input`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The URL of the agent's key set, or what `Signature-Agent` held where
    /// none could be read
    pub agent: String,
    /// How `Signature-Agent` named it: dictionary, string, bare (May 2025)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub form: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// The covered components, as their identifiers are written
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub covered: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    /// `@authority` as the base has it
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// The key set's proof of its keys: bound, unbound or no-proof
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<&'static str>,
    /// Where the headers could not be read: `Signature-Input` as sent
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    /// Where a signature did not verify: the base it was checked over, so a
    /// signer's base and this one can be set side by side (all of it read
    /// from the request)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

/// A signed request, parsed: what one of its signatures covers and claims.
#[derive(Debug, Clone)]
pub struct SignedRequest {
    /// The URL of the agent's key set, fetched as named
    pub key_set: String,
    /// Who the agent is: the key set's URL without its scheme and query, or
    /// the host where it is the host's key directory
    pub identity: String,
    pub keyid: String,
    /// The `alg` parameter, where given
    pub alg: Option<String>,
    pub signature: Vec<u8>,
    /// The signature base (RFC 9421 section 2.5) the signature is over
    pub base: String,
    pub created: Option<u64>,
    pub expires: Option<u64>,
    pub tag: Option<String>,
    pub detail: Detail,
}

/// A signature whose headers cannot be read into a base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The agent's identity, where one could be read
    pub identity: String,
    pub why: &'static str,
    pub detail: Box<Detail>,
}

impl Unreadable {
    pub fn signal(&self) -> String {
        format!("bot-auth:unverifiable:{}:{}", self.identity, self.why)
    }
}

/// The outcome of a check (Appendix C.1: verified, invalid, unverified), as
/// the signal it gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    /// Invalid: the signature, algorithm or freshness fails
    Forged(&'static str),
    /// Unverified: not enough to decide
    Unverifiable(&'static str),
}

impl SignedRequest {
    pub fn signal(&self, outcome: &Outcome) -> String {
        match outcome {
            Outcome::Verified => format!("bot-auth:verified:{}", self.identity),
            Outcome::Forged(why) => format!("bot-auth:forged:{}:{why}", self.identity),
            Outcome::Unverifiable(why) => {
                format!("bot-auth:unverifiable:{}:{why}", self.identity)
            }
        }
    }
}

fn clip(s: &str) -> String {
    s.chars().take(DETAIL_CHARS).collect()
}

// ------------------------------------------------- structured field values

/// A field's value: its field lines, each trimmed, joined with ", " (RFC
/// 9421 section 2.1). `None` where it is absent; `Err` where a line is not
/// ASCII text.
fn field(headers: &http::HeaderMap, name: &str) -> Option<Result<String, &'static str>> {
    let mut lines = headers.get_all(name).iter().peekable();
    lines.peek()?;
    let mut out = Vec::new();
    for line in lines {
        match line.to_str() {
            Ok(v) => out.push(v.trim().to_string()),
            Err(_) => return Some(Err("non-ascii-field")),
        }
    }
    Some(Ok(out.join(", ")))
}

fn dictionary(value: &str) -> Option<Dictionary> {
    Parser::new(value).parse::<Dictionary>().ok()
}

fn sf_str(item: &Item) -> Option<&str> {
    item.bare_item.as_string().map(|s| s.as_str())
}

fn sf_int(item: &BareItem) -> Option<u64> {
    item.as_integer()
        .and_then(|i| u64::try_from(i64::from(i)).ok())
}

/// The strict serialization of a Dictionary member's value (RFC 9421
/// section 2.1.2): an Item or an Inner List with its parameters.
fn member_value(entry: &ListEntry) -> Option<String> {
    let list: List = vec![entry.clone()];
    list.serialize()
}

/// A field re-serialized strictly (`sf`, RFC 9421 section 2.1.1), read as
/// the type it is: a Dictionary, a List, or an Item.
fn strict(value: &str) -> Option<String> {
    if let Ok(d) = Parser::new(value).parse::<Dictionary>() {
        if !d.is_empty() {
            return d.serialize();
        }
    }
    if let Ok(l) = Parser::new(value).parse::<List>() {
        if !l.is_empty() {
            return l.serialize();
        }
    }
    Parser::new(value)
        .parse::<Item>()
        .ok()
        .map(|i| i.serialize())
}

/// `@query-param`'s encoding (RFC 9421 section 2.2.8): the WHATWG
/// form-urlencoded percent-encode set, a space as `%20`.
fn form_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One `application/x-www-form-urlencoded` name or value, decoded: `+` is a
/// space, `%XX` a byte.
fn form_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// `@authority` normalized (HTTP section 4.2.3): lowercase, without the
/// scheme's default port.
pub fn normalize_authority(authority: &str, scheme: &str) -> String {
    let a = authority.trim().to_ascii_lowercase();
    let default = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    match a.strip_suffix(default) {
        // Not a bare IPv6 literal's last group
        Some(host) if !default.is_empty() && (!host.contains(':') || host.ends_with(']')) => {
            host.to_string()
        }
        _ => a,
    }
}

// ------------------------------------------------------- component values

/// What a base's components are read from: a request, or a directory's
/// response (Appendix B).
trait Message {
    fn derived(&self, name: &str, params: &sfv::Parameters) -> Result<String, &'static str>;
    fn headers(&self) -> &http::HeaderMap;
}

impl Message for RequestParts<'_> {
    fn derived(&self, name: &str, params: &sfv::Parameters) -> Result<String, &'static str> {
        if params.contains_key(sfv::key_ref("req")) {
            // A request has no request to bind to
            return Err("req-on-request");
        }
        let path = if self.path.is_empty() { "/" } else { self.path };
        let query = self.query.filter(|q| !q.is_empty());
        let authority = normalize_authority(self.authority, self.scheme);
        Ok(match name {
            "@method" => self.method.to_string(),
            "@scheme" => self.scheme.to_ascii_lowercase(),
            "@authority" => authority,
            "@target-uri" => format!(
                "{}://{}{}{}",
                self.scheme.to_ascii_lowercase(),
                authority,
                path,
                query.map(|q| format!("?{q}")).unwrap_or_default()
            ),
            "@request-target" => {
                format!(
                    "{path}{}",
                    query.map(|q| format!("?{q}")).unwrap_or_default()
                )
            }
            "@path" => path.to_string(),
            "@query" => format!("?{}", query.unwrap_or("")),
            "@query-param" => {
                let wanted = params
                    .get(sfv::key_ref("name"))
                    .and_then(|v| v.as_string())
                    .map(|s| s.as_str().to_string())
                    .ok_or("query-param-name")?;
                let mut found = query
                    .unwrap_or("")
                    .split('&')
                    .filter(|p| !p.is_empty())
                    .map(|p| p.split_once('=').unwrap_or((p, "")))
                    .filter(|(n, _)| form_encode(&form_decode(n)) == wanted)
                    .map(|(_, v)| form_encode(&form_decode(v)));
                let first = found.next().ok_or("query-param-missing")?;
                if found.next().is_some() {
                    // Section 2.2.8: a repeated name is not to be covered
                    return Err("query-param-repeated");
                }
                first
            }
            "@status" => return Err("status-on-request"),
            _ => return Err("unknown-component"),
        })
    }
    fn headers(&self) -> &http::HeaderMap {
        self.headers
    }
}

/// A directory's response, for its proof (Appendix B.1): `@authority;req`
/// is the authority it was fetched from.
struct DirectoryResponse<'a> {
    authority: String,
    headers: &'a http::HeaderMap,
}

impl Message for DirectoryResponse<'_> {
    fn derived(&self, name: &str, params: &sfv::Parameters) -> Result<String, &'static str> {
        match name {
            "@authority" if params.contains_key(sfv::key_ref("req")) => Ok(self.authority.clone()),
            _ => Err("unknown-component"),
        }
    }
    fn headers(&self) -> &http::HeaderMap {
        self.headers
    }
}

/// One covered component's value (RFC 9421 section 2).
fn component(msg: &dyn Message, item: &Item) -> Result<String, &'static str> {
    let name = sf_str(item).ok_or("component-name")?;
    let params = &item.params;
    if name.starts_with('@') {
        return msg.derived(name, params);
    }
    if params.contains_key(sfv::key_ref("tr")) {
        // Trailers come after the head the base is built from
        return Err("trailer");
    }
    if params.contains_key(sfv::key_ref("req")) && name != name.to_ascii_lowercase() {
        return Err("component-name");
    }
    let headers = msg.headers();
    if params.contains_key(sfv::key_ref("bs")) {
        let mut wrapped: List = Vec::new();
        for line in headers.get_all(name) {
            let text = line.to_str().map_err(|_| "non-ascii-field")?.trim();
            wrapped.push(ListEntry::Item(Item::new(text.as_bytes().to_vec())));
        }
        if wrapped.is_empty() {
            return Err("missing-field");
        }
        return wrapped.serialize().ok_or("missing-field");
    }
    let value = field(headers, name).ok_or("missing-field")??;
    if let Some(key) = params.get(sfv::key_ref("key")) {
        let key = key.as_string().ok_or("key-parameter")?.as_str();
        let dict = dictionary(&value).ok_or("not-a-dictionary")?;
        let entry = dict
            .iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v)
            .ok_or("missing-member")?;
        return member_value(entry).ok_or("missing-member");
    }
    if params.contains_key(sfv::key_ref("sf")) {
        return strict(&value).ok_or("not-structured");
    }
    Ok(value)
}

/// The signature base over `covered` (RFC 9421 section 2.5).
fn signature_base(msg: &dyn Message, covered: &InnerList) -> Result<String, &'static str> {
    let mut base = String::new();
    let mut seen = std::collections::HashSet::new();
    for item in &covered.items {
        let identifier = item.serialize();
        if !seen.insert(identifier.clone()) {
            return Err("duplicate-component");
        }
        let value = component(msg, item)?;
        if value.contains(['\n', '\r']) {
            return Err("component-value");
        }
        base.push_str(&identifier);
        base.push_str(": ");
        base.push_str(&value);
        base.push('\n');
    }
    let params: List = vec![ListEntry::InnerList(covered.clone())];
    base.push_str("\"@signature-params\": ");
    base.push_str(&params.serialize().unwrap_or_else(|| "()".to_string()));
    Ok(base)
}

// ---------------------------------------------------------- Signature-Agent

/// An agent as `Signature-Agent` names it: where its keys are, and who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Agent {
    key_set: String,
    identity: String,
}

/// What `Signature-Agent` names: each label's agent, and how it named them.
struct Agents {
    members: Vec<(String, Agent)>,
    /// A bare String or an unquoted host: one agent, whichever label covers it
    single: Option<Agent>,
    form: &'static str,
}

/// The agent an `https` URI names, or `None` where it is not one: a JWK Set's
/// URL is fetched as given and, its query left out, is who the agent is
/// (draft -01 sections 4 and 5.5); a bare origin names its key directory at
/// [`WELL_KNOWN`], and the host is who the agent is. The authority is
/// lowercased and the default port dropped (RFC 3986 section 6.2.3).
fn agent_of(named: &str) -> Option<Agent> {
    let rest = named.trim().strip_prefix("https://")?;
    let rest = rest.split('#').next()?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path_query) = rest.split_at(cut);
    let authority = authority.to_ascii_lowercase();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let authority = authority.trim_end_matches(":443").to_string();
    let path = path_query.split('?').next().unwrap_or("");
    if path.is_empty() || path == "/" || path == WELL_KNOWN {
        return Some(Agent {
            key_set: format!("https://{authority}{WELL_KNOWN}"),
            identity: authority,
        });
    }
    Some(Agent {
        key_set: format!("https://{authority}{path_query}"),
        identity: format!("{authority}{path}"),
    })
}

/// A host name as the May 2025 draft sent it, unquoted (`signer.example.com`).
fn bare_host(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('/');
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    ok.then(|| {
        format!(
            "https://{}",
            s.to_ascii_lowercase().trim_end_matches(":443")
        )
    })
}

fn agents(raw: &str) -> Agents {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') {
        if let Some(dict) = dictionary(trimmed) {
            let members: Vec<(String, Agent)> = dict
                .iter()
                .filter_map(|(k, v)| match v {
                    // Section 5.2.1: a member with parameters is ignored
                    ListEntry::Item(item) if item.params.is_empty() => sf_str(item)
                        .and_then(agent_of)
                        .map(|a| (k.as_str().to_string(), a)),
                    _ => None,
                })
                .collect();
            if !members.is_empty() {
                return Agents {
                    members,
                    single: None,
                    form: "dictionary",
                };
            }
        }
    }
    if let Ok(item) = Parser::new(trimmed).parse::<Item>() {
        if let Some(agent) = sf_str(&item).and_then(agent_of) {
            return Agents {
                members: Vec::new(),
                single: Some(agent),
                form: "string",
            };
        }
    }
    // The May 2025 draft: an unquoted URL or host name
    let single = agent_of(trimmed).or_else(|| bare_host(trimmed).and_then(|h| agent_of(&h)));
    Agents {
        members: Vec::new(),
        form: if single.is_some() {
            "bare"
        } else {
            "unreadable"
        },
        single,
    }
}

// ------------------------------------------------------------------ parsing

/// Each Web Bot Auth signature on a request, parsed: what can be verified, or
/// why it cannot be.
///
/// Empty where the request carries none: no `Signature-Agent`, and no
/// `Signature-Input` tagged `web-bot-auth`.
pub fn parse(req: &RequestParts<'_>) -> Vec<Result<SignedRequest, Unreadable>> {
    let headers = req.headers;
    let agent_raw = field(headers, "signature-agent").and_then(Result::ok);
    let input_raw = field(headers, "signature-input").and_then(Result::ok);
    let sig_raw = field(headers, "signature").and_then(Result::ok);
    let inputs = input_raw
        .as_deref()
        .and_then(dictionary)
        .unwrap_or_default();
    let tagged: Vec<(String, InnerList)> = inputs
        .iter()
        .filter_map(|(k, v)| match v {
            ListEntry::InnerList(list)
                if list
                    .params
                    .get(sfv::key_ref("tag"))
                    .and_then(|t| t.as_string())
                    .is_some_and(|t| t.as_str() == REQUEST_TAG) =>
            {
                Some((k.as_str().to_string(), list.clone()))
            }
            _ => None,
        })
        .collect();
    let Some(agent_raw) = agent_raw else {
        // Tagged signatures with no agent named: the draft requires one
        return tagged
            .into_iter()
            .take(MAX_SIGNATURES)
            .map(|(label, _)| {
                Err(Unreadable {
                    identity: String::new(),
                    why: "no-signature-agent",
                    detail: Box::new(Detail {
                        label: Some(label),
                        input: input_raw.as_deref().map(clip),
                        ..Detail::default()
                    }),
                })
            })
            .collect();
    };
    let named = agents(&agent_raw);
    let fallback_identity = named
        .single
        .clone()
        .or_else(|| named.members.first().map(|(_, a)| a.clone()))
        .map(|a| a.identity)
        .unwrap_or_default();
    let unreadable = |label: Option<String>, identity: String, why: &'static str| Unreadable {
        identity,
        why,
        detail: Box::new(Detail {
            label,
            agent: clip(&agent_raw),
            form: Some(named.form),
            input: input_raw.as_deref().map(clip),
            ..Detail::default()
        }),
    };
    // The signatures to check: those tagged web-bot-auth, or, with none
    // tagged, the only one there is
    let candidates: Vec<(String, InnerList)> = if tagged.is_empty() {
        match inputs.iter().next() {
            Some((k, ListEntry::InnerList(list))) if inputs.len() == 1 => {
                vec![(k.as_str().to_string(), list.clone())]
            }
            _ => {
                return vec![Err(unreadable(None, fallback_identity, "malformed"))];
            }
        }
    } else {
        tagged
    };
    let Some(signatures) = sig_raw.as_deref().and_then(dictionary) else {
        return vec![Err(unreadable(None, fallback_identity, "malformed"))];
    };
    candidates
        .into_iter()
        .take(MAX_SIGNATURES)
        .map(|(label, covered)| {
            one_signature(req, &named, &label, &covered, &signatures)
                .map_err(|(identity, why)| unreadable(Some(label.clone()), identity, why))
        })
        .collect()
}

fn one_signature(
    req: &RequestParts<'_>,
    named: &Agents,
    label: &str,
    covered: &InnerList,
    signatures: &Dictionary,
) -> Result<SignedRequest, (String, &'static str)> {
    // The agent this signature is attributed to: the member it covers
    // (section 5.2.2); a single String or host where that is what was sent
    let agent_item = covered
        .items
        .iter()
        .find(|i| sf_str(i) == Some("signature-agent"));
    let agent = match (agent_item, named.single.as_ref()) {
        (Some(item), None) => {
            let key = item
                .params
                .get(sfv::key_ref("key"))
                .and_then(|k| k.as_string())
                .map(|k| k.as_str().to_string());
            let wanted = key.as_deref().unwrap_or(label);
            named
                .members
                .iter()
                .find(|(k, _)| k == wanted)
                .or_else(|| (key.is_none() && named.members.len() == 1).then(|| &named.members[0]))
                .map(|(_, a)| a.clone())
                .ok_or((String::new(), "agent-not-named"))?
        }
        (_, Some(single)) => single.clone(),
        // A Dictionary member the signature does not cover is not its agent
        (None, None) => {
            let identity = named
                .members
                .iter()
                .find(|(k, _)| k == label)
                .map(|(_, a)| a.identity.clone())
                .unwrap_or_default();
            return Err((identity, "agent-not-signed"));
        }
    };
    let host = agent.identity.clone();
    let signature = signatures
        .iter()
        .find(|(k, _)| k.as_str() == label)
        .and_then(|(_, v)| match v {
            ListEntry::Item(item) => item.bare_item.as_byte_sequence().map(<[u8]>::to_vec),
            ListEntry::InnerList(_) => None,
        })
        .ok_or_else(|| (host.clone(), "malformed"))?;
    let param = |name: &str| covered.params.get(sfv::key_ref(name));
    let keyid = param("keyid")
        .and_then(|v| v.as_string())
        .map(|s| s.as_str().to_string())
        .ok_or_else(|| (host.clone(), "malformed"))?;
    let base = signature_base(req, covered).map_err(|why| (host.clone(), why))?;
    let detail = Detail {
        label: Some(label.to_string()),
        agent: agent.key_set.clone(),
        form: Some(named.form),
        keyid: Some(keyid.clone()),
        alg: param("alg")
            .and_then(|v| v.as_string())
            .map(|s| s.as_str().to_string()),
        covered: covered.items.iter().map(FieldTypeExt::to_text).collect(),
        created: param("created").and_then(sf_int),
        expires: param("expires").and_then(sf_int),
        authority: Some(normalize_authority(req.authority, req.scheme)),
        directory: None,
        input: None,
        base: None,
    };
    Ok(SignedRequest {
        key_set: agent.key_set,
        identity: host,
        keyid,
        alg: detail.alg.clone(),
        signature,
        base,
        created: detail.created,
        expires: detail.expires,
        tag: param("tag")
            .and_then(|v| v.as_string())
            .map(|s| s.as_str().to_string()),
        detail,
    })
}

trait FieldTypeExt {
    fn to_text(&self) -> String;
}

impl FieldTypeExt for Item {
    fn to_text(&self) -> String {
        self.serialize()
    }
}

// -------------------------------------------------------------------- keys

/// A published key's material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519(Vec<u8>),
    /// An uncompressed point, 0x04 || x || y
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

/// A published key: its JWK thumbprint (RFC 7638), its material, and the
/// algorithm its JWK names, if any.
#[derive(Debug, Clone)]
pub struct Key {
    pub thumbprint: String,
    pub kind: KeyKind,
    pub jwk_alg: Option<String>,
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

fn sha256_b64url(canonical: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// RFC 7638's thumbprint of an Ed25519 JWK with public part `x`.
pub fn thumbprint(x: &str) -> String {
    sha256_b64url(&format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#))
}

/// The keys in a key directory (a JWK Set): Ed25519, P-256, P-384 and RSA.
pub fn directory_keys(json: &[u8]) -> Vec<Key> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let s = |k: &serde_json::Value, name: &str| {
        k.get(name)
            .and_then(|v| v.as_str())
            .map(|v| v.trim_end_matches('=').to_string())
    };
    doc.get("keys")
        .and_then(|k| k.as_array())
        .into_iter()
        .flatten()
        .filter_map(|k| {
            let jwk_alg = s(k, "alg");
            match (s(k, "kty")?.as_str(), s(k, "crv").as_deref()) {
                ("OKP", Some("Ed25519")) => {
                    let x = s(k, "x")?;
                    let public = b64url(&x).filter(|p| p.len() == 32)?;
                    Some(Key {
                        thumbprint: thumbprint(&x),
                        kind: KeyKind::Ed25519(public),
                        jwk_alg,
                    })
                }
                ("EC", Some(crv @ ("P-256" | "P-384"))) => {
                    let (x, y) = (s(k, "x")?, s(k, "y")?);
                    let size = if crv == "P-256" { 32 } else { 48 };
                    let (xb, yb) = (b64url(&x)?, b64url(&y)?);
                    if xb.len() != size || yb.len() != size {
                        return None;
                    }
                    let mut point = vec![0x04];
                    point.extend_from_slice(&xb);
                    point.extend_from_slice(&yb);
                    Some(Key {
                        thumbprint: sha256_b64url(&format!(
                            r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#
                        )),
                        kind: if crv == "P-256" {
                            KeyKind::EcP256(point)
                        } else {
                            KeyKind::EcP384(point)
                        },
                        jwk_alg,
                    })
                }
                ("RSA", _) => {
                    let (n, e) = (s(k, "n")?, s(k, "e")?);
                    let (nb, eb) = (b64url(&n)?, b64url(&e)?);
                    if nb.len() < 256 {
                        // Under 2048 bits
                        return None;
                    }
                    Some(Key {
                        thumbprint: sha256_b64url(&format!(
                            r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#
                        )),
                        kind: KeyKind::Rsa { n: nb, e: eb },
                        jwk_alg,
                    })
                }
                _ => None,
            }
        })
        .collect()
}

/// The RFC 9421 algorithm a signature is checked with: its `alg`, or the
/// key's own where it names none.
fn algorithm(alg: Option<&str>, key: &Key) -> Result<&'static str, Outcome> {
    let by_key = match (&key.kind, key.jwk_alg.as_deref()) {
        (KeyKind::Ed25519(_), _) => Some("ed25519"),
        (KeyKind::EcP256(_), _) => Some("ecdsa-p256-sha256"),
        (KeyKind::EcP384(_), _) => Some("ecdsa-p384-sha384"),
        (KeyKind::Rsa { .. }, Some("PS512")) => Some("rsa-pss-sha512"),
        (KeyKind::Rsa { .. }, Some("RS256")) => Some("rsa-v1_5-sha256"),
        (KeyKind::Rsa { .. }, _) => None,
    };
    let named = match alg {
        None => return by_key.ok_or(Outcome::Unverifiable("alg-unknown")),
        Some(a) => a,
    };
    let fits = matches!(
        (named, &key.kind),
        ("ed25519", KeyKind::Ed25519(_))
            | ("ecdsa-p256-sha256", KeyKind::EcP256(_))
            | ("ecdsa-p384-sha384", KeyKind::EcP384(_))
            | ("rsa-pss-sha512" | "rsa-v1_5-sha256", KeyKind::Rsa { .. })
    );
    match named {
        "ed25519" | "ecdsa-p256-sha256" | "ecdsa-p384-sha384" | "rsa-pss-sha512"
        | "rsa-v1_5-sha256"
            if fits =>
        {
            Ok(match named {
                "ed25519" => "ed25519",
                "ecdsa-p256-sha256" => "ecdsa-p256-sha256",
                "ecdsa-p384-sha384" => "ecdsa-p384-sha384",
                "rsa-pss-sha512" => "rsa-pss-sha512",
                _ => "rsa-v1_5-sha256",
            })
        }
        "ed25519" | "ecdsa-p256-sha256" | "ecdsa-p384-sha384" | "rsa-pss-sha512"
        | "rsa-v1_5-sha256" => Err(Outcome::Forged("alg-mismatch")),
        // A shared secret, or an algorithm this does not know
        _ => Err(Outcome::Unverifiable("alg-unsupported")),
    }
}

fn verify_bytes(alg: &str, key: &Key, message: &[u8], signature: &[u8]) -> bool {
    use aws_lc_rs::signature as s;
    match (&key.kind, alg) {
        (KeyKind::Ed25519(public), _) => s::UnparsedPublicKey::new(&s::ED25519, public)
            .verify(message, signature)
            .is_ok(),
        (KeyKind::EcP256(point), _) => {
            s::UnparsedPublicKey::new(&s::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok()
        }
        (KeyKind::EcP384(point), _) => {
            s::UnparsedPublicKey::new(&s::ECDSA_P384_SHA384_FIXED, point)
                .verify(message, signature)
                .is_ok()
        }
        (KeyKind::Rsa { n, e }, "rsa-pss-sha512") => s::RsaPublicKeyComponents { n, e }
            .verify(&s::RSA_PSS_2048_8192_SHA512, message, signature)
            .is_ok(),
        (KeyKind::Rsa { n, e }, _) => s::RsaPublicKeyComponents { n, e }
            .verify(&s::RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok(),
    }
}

/// Check `req` against an agent's published keys, at `now` (Unix seconds).
pub fn verify_with(req: &SignedRequest, keys: &[Key], now: u64) -> Outcome {
    if req.tag.as_deref().is_some_and(|t| t != REQUEST_TAG) {
        return Outcome::Unverifiable("wrong-tag");
    }
    if req.expires.is_some_and(|e| e + SKEW < now) {
        return Outcome::Forged("expired");
    }
    if req.created.is_some_and(|c| c > now + SKEW) {
        return Outcome::Forged("not-yet-valid");
    }
    // Appendix C.1: a directory that does not provide the key leaves the
    // signature unverified, not invalid
    let Some(key) = keys.iter().find(|k| k.thumbprint == req.keyid) else {
        return Outcome::Unverifiable("unknown-key");
    };
    let alg = match algorithm(req.alg.as_deref(), key) {
        Ok(alg) => alg,
        Err(outcome) => return outcome,
    };
    if verify_bytes(alg, key, req.base.as_bytes(), &req.signature) {
        Outcome::Verified
    } else {
        Outcome::Forged("bad-signature")
    }
}

/// A directory's proof that it holds its keys (Appendix B.1): `bound` where
/// a signature over `@authority;req` (and `content-digest`, checked against
/// the body, where covered) verifies with a key it publishes, `unbound`
/// where one is there and does not, `no-proof` where none is.
fn directory_proof(
    authority: &str,
    headers: &http::HeaderMap,
    body: &[u8],
    keys: &[Key],
    now: u64,
) -> &'static str {
    let inputs = field(headers, "signature-input")
        .and_then(Result::ok)
        .as_deref()
        .and_then(dictionary)
        .unwrap_or_default();
    let signatures = field(headers, "signature")
        .and_then(Result::ok)
        .as_deref()
        .and_then(dictionary)
        .unwrap_or_default();
    let response = DirectoryResponse {
        authority: authority.to_string(),
        headers,
    };
    let mut seen = false;
    for (label, entry) in &inputs {
        let ListEntry::InnerList(covered) = entry else {
            continue;
        };
        let param = |name: &str| covered.params.get(sfv::key_ref(name));
        if param("tag").and_then(|t| t.as_string()).map(|t| t.as_str()) != Some(DIRECTORY_TAG) {
            continue;
        }
        seen = true;
        let ok = (|| {
            let names: Vec<&str> = covered.items.iter().filter_map(sf_str).collect();
            if !names.contains(&"@authority") {
                return false;
            }
            if param("created")
                .and_then(sf_int)
                .is_some_and(|c| c > now + SKEW)
            {
                return false;
            }
            if names.contains(&"content-digest") && !digest_matches(headers, body) {
                return false;
            }
            let Some(keyid) = param("keyid").and_then(|v| v.as_string()) else {
                return false;
            };
            let Some(key) = keys.iter().find(|k| k.thumbprint == keyid.as_str()) else {
                return false;
            };
            let Some(signature) = signatures
                .iter()
                .find(|(k, _)| k.as_str() == label.as_str())
                .and_then(|(_, v)| match v {
                    ListEntry::Item(i) => i.bare_item.as_byte_sequence().map(<[u8]>::to_vec),
                    ListEntry::InnerList(_) => None,
                })
            else {
                return false;
            };
            let Ok(base) = signature_base(&response, covered) else {
                return false;
            };
            let alg = param("alg")
                .and_then(|v| v.as_string())
                .map(|a| a.as_str().to_string());
            algorithm(alg.as_deref(), key)
                .is_ok_and(|alg| verify_bytes(alg, key, base.as_bytes(), &signature))
        })();
        if ok {
            return "bound";
        }
    }
    if seen {
        "unbound"
    } else {
        "no-proof"
    }
}

/// Whether `Content-Digest` (RFC 9530) holds for `body`: every SHA-2 member
/// it gives matches, and it gives one.
fn digest_matches(headers: &http::HeaderMap, body: &[u8]) -> bool {
    let Some(dict) = field(headers, "content-digest")
        .and_then(Result::ok)
        .as_deref()
        .and_then(dictionary)
    else {
        return false;
    };
    let mut checked = false;
    for (alg, entry) in &dict {
        let ListEntry::Item(item) = entry else {
            continue;
        };
        let Some(given) = item.bare_item.as_byte_sequence() else {
            continue;
        };
        let actual = match alg.as_str() {
            "sha-256" => Sha256::digest(body).to_vec(),
            "sha-512" => Sha512::digest(body).to_vec(),
            _ => continue,
        };
        if actual != given {
            return false;
        }
        checked = true;
    }
    checked
}

// ----------------------------------------------------------------- fetching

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

/// A directory fetched: its keys, and whether it proved them.
struct Directory {
    keys: Vec<Key>,
    proof: &'static str,
    /// How long it is kept, from its answer's `max-age`
    keep: Duration,
}

enum Entry {
    Keys(Arc<Directory>, Instant),
    Failed(&'static str, Instant),
    Fetching,
}

/// Where a check's signal goes, with what it rests on.
pub type Emit = Box<dyn FnOnce(String, Detail) + Send + Sync>;

/// The key sets fetched, by URL, and the requests waiting on one.
#[derive(Default)]
pub struct Verifier {
    directories: DashMap<String, Entry>,
    /// Each key set's last keys and when they came: they still check
    /// signatures while it does not answer (for up to [`STALE_MAX`])
    last_good: DashMap<String, (Arc<Directory>, Instant)>,
    pending: DashMap<String, Vec<(SignedRequest, Emit)>>,
    fetches: Mutex<Vec<Instant>>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn conclude(req: &SignedRequest, directory: &Directory, now: u64, emit: Emit) {
    let outcome = verify_with(req, &directory.keys, now);
    let mut detail = req.detail.clone();
    detail.directory = Some(directory.proof);
    if outcome == Outcome::Forged("bad-signature") {
        detail.base = Some(req.base.chars().take(2 * DETAIL_CHARS).collect());
    }
    emit(req.signal(&outcome), detail);
}

impl Verifier {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Check `req`: at once where its agent's directory is held, otherwise
    /// when it arrives, `emit` receiving the signal either way (or nothing,
    /// where the request could not be held).
    pub fn check(self: &Arc<Self>, req: SignedRequest, emit: Emit) {
        let origin = req.key_set.clone();
        let fresh = match self.directories.get(&origin).as_deref() {
            Some(Entry::Keys(directory, at)) if at.elapsed() < directory.keep => {
                let directory = Arc::clone(directory);
                conclude(&req, &directory, now_unix(), emit);
                return;
            }
            Some(Entry::Failed(why, at)) if at.elapsed() < RETRY_AFTER => {
                let why = *why;
                self.fail(&origin, why, &req, emit);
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
                    Ok(directory) => Entry::Keys(Arc::new(directory), Instant::now()),
                    Err(why) => Entry::Failed(why, Instant::now()),
                };
                if let Entry::Keys(directory, at) = &entry {
                    this.last_good
                        .insert(origin.clone(), (Arc::clone(directory), *at));
                }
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
            match &entry {
                Entry::Keys(directory, _) => conclude(&req, directory, now, emit),
                Entry::Failed(why, _) => self.fail(origin, why, &req, emit),
                Entry::Fetching => {}
            }
        }
        self.directories.insert(origin.to_string(), entry);
    }

    /// A key set that did not answer: the keys it last gave check the
    /// signature where they are a day old at most (a host now at a private
    /// address is no agent's, whatever it gave before); otherwise the
    /// failure is the outcome.
    fn fail(&self, key_set: &str, why: &'static str, req: &SignedRequest, emit: Emit) {
        if why != "private-origin" {
            let stale = self
                .last_good
                .get(key_set)
                .filter(|held| held.1.elapsed() < STALE_MAX)
                .map(|held| Arc::clone(&held.0));
            if let Some(directory) = stale {
                conclude(req, &directory, now_unix(), emit);
                return;
            }
        }
        let detail = req.detail.clone();
        emit(req.signal(&failure_outcome(why)), detail);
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

/// A directory that could not be had: an origin at a private address is no
/// agent's (invalid); one that did not answer leaves the signature unverified.
fn failure_outcome(why: &'static str) -> Outcome {
    if why == "private-origin" {
        Outcome::Forged(why)
    } else {
        Outcome::Unverifiable(why)
    }
}

/// How long a key set's answer may be kept: its `Cache-Control: max-age`,
/// within [`MIN_KEEP`] and [`MAX_KEEP`]; [`KEEP`] where it gives none (or
/// says `no-store` or `no-cache`, which a key set the proxy must hold to use
/// cannot honour beyond the least).
fn keep_for(headers: &http::HeaderMap) -> Duration {
    let mut keep = None;
    for value in headers.get_all(http::header::CACHE_CONTROL) {
        for directive in value.to_str().unwrap_or("").split(',') {
            let directive = directive.trim().to_ascii_lowercase();
            if directive == "no-store" || directive == "no-cache" {
                return MIN_KEEP;
            }
            if let Some(secs) = directive.strip_prefix("max-age=") {
                keep = secs
                    .trim_matches('"')
                    .parse::<u64>()
                    .ok()
                    .map(Duration::from_secs);
            }
        }
    }
    keep.map_or(KEEP, |k| k.clamp(MIN_KEEP, MAX_KEEP))
}

/// An agent's key set, fetched from its URL, from a public address only.
async fn fetch(url: &str) -> Result<Directory, &'static str> {
    let uri: http::Uri = url.parse().map_err(|_| "malformed")?;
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
        .get(url)
        .header(
            http::header::ACCEPT,
            format!("{DIRECTORY_TYPE}, application/json"),
        )
        .send()
        .await
        .map_err(|_| "directory-unavailable")?;
    // Section 5.5: a 200 is the only answer taken, and no redirect is followed
    if response.status() != http::StatusCode::OK {
        return Err("directory-unavailable");
    }
    let headers = response.headers().clone();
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
    debug!("web-bot-auth: {} key(s) from {url}", keys.len());
    if keys.is_empty() {
        return Err("directory-unavailable");
    }
    let authority = normalize_authority(
        uri.authority().map_or(host.as_str(), |a| a.as_str()),
        "https",
    );
    let proof = directory_proof(&authority, &headers, &body, &keys, now_unix());
    Ok(Directory {
        keys,
        proof,
        keep: keep_for(&headers),
    })
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    /// RFC 9421 Appendix B.1.4's Ed25519 key, as the draft's Appendix E.2 uses it
    const TEST_ED25519_X: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    /// RFC 9421 Appendix B.1.2's RSA-PSS key, as the draft's Appendix E.1 uses it
    const TEST_RSA_N: &str = include_str!("../tests/fixtures/rfc9421-rsa-pss-n.txt");

    fn request<'a>(
        headers: &'a http::HeaderMap,
        authority: &'a str,
        path: &'a str,
    ) -> RequestParts<'a> {
        RequestParts {
            method: "GET",
            scheme: "https",
            authority,
            path,
            query: None,
            headers,
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    fn only(req: &RequestParts<'_>) -> Result<SignedRequest, Unreadable> {
        let mut all = parse(req);
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    fn signed(
        pair: &Ed25519KeyPair,
        x: &str,
        created: u64,
        agent_as_dictionary: bool,
    ) -> http::HeaderMap {
        let kid = thumbprint(x);
        let (agent_field, component) = if agent_as_dictionary {
            (
                r#"sig1="https://agent.example""#,
                r#""signature-agent";key="sig1""#,
            )
        } else {
            (r#""https://agent.example""#, r#""signature-agent""#)
        };
        let params = format!(
            r#"("@authority" {component});created={created};expires={};keyid="{kid}";alg="ed25519";tag="web-bot-auth""#,
            created + 3600
        );
        let base = format!(
            "\"@authority\": pqcrypta.com\n{component}: \"https://agent.example\"\n\"@signature-params\": {params}"
        );
        let sig =
            base64::engine::general_purpose::STANDARD.encode(pair.sign(base.as_bytes()).as_ref());
        headers(&[
            ("signature-agent", agent_field),
            ("signature-input", &format!("sig1={params}")),
            ("signature", &format!("sig1=:{sig}:")),
        ])
    }

    fn keypair() -> (Ed25519KeyPair, String) {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        (pair, x)
    }

    fn ed25519_directory(x: &str) -> Vec<Key> {
        directory_keys(
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#).as_bytes(),
        )
    }

    #[test]
    fn a_signature_made_with_the_published_key_verifies() {
        let (pair, x) = keypair();
        let keys = ed25519_directory(&x);
        assert_eq!(keys.len(), 1);
        let now = now_unix();
        for dictionary_form in [false, true] {
            let h = signed(&pair, &x, now, dictionary_form);
            let req = only(&request(&h, "pqcrypta.com", "/")).unwrap();
            assert_eq!(
                req.key_set,
                "https://agent.example/.well-known/http-message-signatures-directory"
            );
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
    fn a_host_with_its_default_port_is_the_authority_it_signed() {
        // An HTTP/1.1 client may send `Host: example.com:443`, having signed
        // `example.com` (HTTP section 4.2.3; RFC 9421 section 2.2.3)
        let (pair, x) = keypair();
        let keys = ed25519_directory(&x);
        let now = now_unix();
        let h = signed(&pair, &x, now, true);
        for authority in ["pqcrypta.com:443", "PQCrypta.com", "pqcrypta.com"] {
            let req = only(&request(&h, authority, "/")).unwrap();
            assert_eq!(
                verify_with(&req, &keys, now),
                Outcome::Verified,
                "{authority}"
            );
        }
        assert_eq!(
            normalize_authority("example.com:8443", "https"),
            "example.com:8443"
        );
        assert_eq!(
            normalize_authority("[2001:db8::1]:443", "https"),
            "[2001:db8::1]"
        );
        assert_eq!(normalize_authority("example.com:80", "http"), "example.com");
    }

    #[test]
    fn another_key_or_another_host_is_not_verified() {
        let (pair, x) = keypair();
        let (_, other_x) = keypair();
        let now = now_unix();
        let h = signed(&pair, &x, now, false);
        // The directory does not provide the key: unverified (Appendix C.1)
        let req = only(&request(&h, "pqcrypta.com", "/")).unwrap();
        assert_eq!(
            verify_with(&req, &ed25519_directory(&other_x), now),
            Outcome::Unverifiable("unknown-key")
        );
        // Replayed to another host: the base no longer matches
        let ours = ed25519_directory(&x);
        let replayed = only(&request(&h, "pqpdf.com", "/")).unwrap();
        assert_eq!(
            verify_with(&replayed, &ours, now),
            Outcome::Forged("bad-signature")
        );
        // Long expired: invalid
        let old = signed(&pair, &x, now - 100_000, false);
        let req = only(&request(&old, "pqcrypta.com", "/")).unwrap();
        assert_eq!(verify_with(&req, &ours, now), Outcome::Forged("expired"));
    }

    #[test]
    fn headers_that_cannot_be_read_are_unverifiable() {
        let h = headers(&[("signature-agent", r#""https://agent.example""#)]);
        let err = only(&request(&h, "pqcrypta.com", "/")).unwrap_err();
        assert_eq!(
            (err.identity.as_str(), err.why),
            ("agent.example", "malformed")
        );
        assert!(parse(&request(&http::HeaderMap::new(), "pqcrypta.com", "/")).is_empty());
        let plain = headers(&[
            ("signature-agent", r#""http://agent.example""#),
            ("signature-input", r#"sig1=();keyid="k""#),
            ("signature", "sig1=:AA==:"),
        ]);
        assert!(
            only(&request(&plain, "pqcrypta.com", "/")).is_err(),
            "only HTTPS origins"
        );
        // A web-bot-auth signature naming no agent
        let nameless = headers(&[
            (
                "signature-input",
                r#"sig1=("@authority");keyid="k";tag="web-bot-auth""#,
            ),
            ("signature", "sig1=:AA==:"),
        ]);
        assert_eq!(
            only(&request(&nameless, "pqcrypta.com", "/"))
                .unwrap_err()
                .why,
            "no-signature-agent"
        );
    }

    #[test]
    fn the_may_2025_draft_s_bare_agent_is_read() {
        for (sent, identity) in [
            ("signer.example.com", "signer.example.com"),
            ("https://signer.example.com", "signer.example.com"),
            ("https://signer.example.com/", "signer.example.com"),
        ] {
            let h = headers(&[
                ("signature-agent", sent),
                (
                    "signature-input",
                    r#"sig1=("@authority" "signature-agent");created=1;keyid="k";tag="web-bot-auth""#,
                ),
                ("signature", "sig1=:AA==:"),
            ]);
            let req = only(&request(&h, "pqcrypta.com", "/")).unwrap();
            assert_eq!(req.identity, identity, "{sent}");
            assert_eq!(
                req.key_set,
                format!("https://{identity}{WELL_KNOWN}"),
                "{sent}"
            );
            assert_eq!(req.detail.form, Some("bare"));
            // The covered value is the field as sent
            assert!(
                req.base.contains(&format!("\"signature-agent\": {sent}\n")),
                "{}",
                req.base
            );
        }
    }

    #[test]
    fn a_member_the_signature_does_not_cover_is_not_its_agent() {
        let h = headers(&[
            ("signature-agent", r#"sig1="https://agent.example""#),
            (
                "signature-input",
                r#"sig1=("@authority");created=1;keyid="k";tag="web-bot-auth""#,
            ),
            ("signature", "sig1=:AA==:"),
        ]);
        let err = only(&request(&h, "pqcrypta.com", "/")).unwrap_err();
        assert_eq!(
            (err.identity.as_str(), err.why),
            ("agent.example", "agent-not-signed")
        );
        // A member with parameters is ignored (section 5.2.1)
        let h = headers(&[
            ("signature-agent", r#"sig1="https://agent.example";x=1"#),
            (
                "signature-input",
                r#"sig1=("@authority" "signature-agent";key="sig1");created=1;keyid="k";tag="web-bot-auth""#,
            ),
            ("signature", "sig1=:AA==:"),
        ]);
        assert!(only(&request(&h, "pqcrypta.com", "/")).is_err());
    }

    #[test]
    fn every_web_bot_auth_signature_is_checked_on_its_own() {
        let (a, ax) = keypair();
        let (b, bx) = keypair();
        let now = now_unix();
        let sign = |pair: &Ed25519KeyPair, x: &str, label: &str| {
            let params = format!(
                r#"("@authority" "signature-agent";key="{label}");created={now};keyid="{}";tag="web-bot-auth""#,
                thumbprint(x)
            );
            let base = format!(
                "\"@authority\": pqcrypta.com\n\"signature-agent\";key=\"{label}\": \"https://{label}.example\"\n\"@signature-params\": {params}"
            );
            let sig = base64::engine::general_purpose::STANDARD
                .encode(pair.sign(base.as_bytes()).as_ref());
            (format!("{label}={params}"), format!("{label}=:{sig}:"))
        };
        let (ia, sa) = sign(&a, &ax, "one");
        let (ib, sb) = sign(&b, &bx, "two");
        let h = headers(&[
            (
                "signature-agent",
                r#"one="https://one.example", two="https://two.example""#,
            ),
            ("signature-input", &format!("{ia}, {ib}")),
            ("signature", &format!("{sa}, {sb}")),
        ]);
        let all = parse(&request(&h, "pqcrypta.com", "/"));
        assert_eq!(all.len(), 2);
        let one = all[0].as_ref().unwrap();
        let two = all[1].as_ref().unwrap();
        assert_eq!(
            (one.identity.as_str(), two.identity.as_str()),
            ("one.example", "two.example")
        );
        assert_eq!(
            verify_with(one, &ed25519_directory(&ax), now),
            Outcome::Verified
        );
        assert_eq!(
            verify_with(two, &ed25519_directory(&bx), now),
            Outcome::Verified
        );
        assert_eq!(
            verify_with(two, &ed25519_directory(&ax), now),
            Outcome::Unverifiable("unknown-key")
        );
    }

    #[test]
    fn derived_components_and_field_parameters_follow_rfc_9421() {
        let h = headers(&[
            ("example-dict", "a=1,    b=2;x=1;y=2,   c=(a   b   c)"),
            ("x-two", "first"),
            ("x-two", "second"),
            ("signature-agent", r#""https://agent.example""#),
        ]);
        let req = RequestParts {
            method: "POST",
            scheme: "https",
            authority: "WWW.Example.COM:443",
            path: "/Path",
            query: Some("param=value&foo=bar&baz=batman&qux="),
            headers: &h,
        };
        let covered: InnerList = match Parser::new(
            r#"("@method" "@target-uri" "@authority" "@scheme" "@request-target" "@path" "@query" "@query-param";name="baz" "@query-param";name="qux" "example-dict";sf "example-dict";key="b" "x-two" "x-two";bs)"#,
        )
        .parse::<List>()
        .unwrap()
        .remove(0)
        {
            ListEntry::InnerList(l) => l,
            ListEntry::Item(_) => unreachable!(),
        };
        let base = signature_base(&req, &covered).unwrap();
        let lines: Vec<&str> = base.lines().collect();
        assert_eq!(lines[0], "\"@method\": POST");
        assert_eq!(
            lines[1],
            "\"@target-uri\": https://www.example.com/Path?param=value&foo=bar&baz=batman&qux="
        );
        assert_eq!(lines[2], "\"@authority\": www.example.com");
        assert_eq!(lines[3], "\"@scheme\": https");
        assert_eq!(
            lines[4],
            "\"@request-target\": /Path?param=value&foo=bar&baz=batman&qux="
        );
        assert_eq!(lines[5], "\"@path\": /Path");
        assert_eq!(lines[6], "\"@query\": ?param=value&foo=bar&baz=batman&qux=");
        assert_eq!(lines[7], "\"@query-param\";name=\"baz\": batman");
        assert_eq!(lines[8], "\"@query-param\";name=\"qux\": ");
        assert_eq!(lines[9], "\"example-dict\";sf: a=1, b=2;x=1;y=2, c=(a b c)");
        assert_eq!(lines[10], "\"example-dict\";key=\"b\": 2;x=1;y=2");
        assert_eq!(lines[11], "\"x-two\": first, second");
        assert_eq!(lines[12], "\"x-two\";bs: :Zmlyc3Q=:, :c2Vjb25k:");
        // RFC 9421 section 2.2.8's encoding example
        let q = RequestParts {
            query: Some("var=this%20is%20a%20big%0Amultiline%20value&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something"),
            ..req
        };
        let one = |name: &str| {
            let item: Item = Parser::new(&format!(r#""@query-param";name="{name}""#))
                .parse()
                .unwrap();
            component(&q, &item)
        };
        assert_eq!(
            one("var").unwrap(),
            "this%20is%20a%20big%0Amultiline%20value"
        );
        assert_eq!(one("bar").unwrap(), "with%20plus%20whitespace");
        assert_eq!(one("fa%C3%A7ade%22%3A%20").unwrap(), "something");
        assert_eq!(one("missing"), Err("query-param-missing"));
        let repeated = RequestParts {
            query: Some("a=1&a=2"),
            ..req
        };
        let item: Item = Parser::new(r#""@query-param";name="a""#).parse().unwrap();
        assert_eq!(component(&repeated, &item), Err("query-param-repeated"));
        let status: Item = Parser::new(r#""@status""#).parse().unwrap();
        assert_eq!(component(&req, &status), Err("status-on-request"));
    }

    /// draft-ietf-webbotauth-httpsig-protocol-01 Appendix E: the signatures
    /// it publishes verify against the RFC 9421 Appendix B keys.
    #[test]
    fn the_drafts_test_vectors_verify() {
        let ed = directory_keys(
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{TEST_ED25519_X}"}}]}}"#)
                .as_bytes(),
        );
        assert_eq!(
            ed[0].thumbprint,
            "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
        );
        let rsa = directory_keys(
            format!(
                r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#,
                TEST_RSA_N.trim()
            )
            .as_bytes(),
        );
        assert_eq!(
            rsa[0].thumbprint,
            "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA"
        );
        struct Vector {
            agent: &'static str,
            input: &'static str,
            signature: &'static str,
            created: u64,
        }
        let vectors = [
            // E.1.1: rsa-pss-sha512, dictionary
            (&rsa, Vector {
                agent: r#"sig2="https://signature-agent.test""#,
                input: r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=4889289600;nonce="wcfPQPh7SzkvrIVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PPCD+J58YofY1zg==";tag="web-bot-auth""#,
                signature: "sig2=:iOCCPgZeV5D5KlfZLXIFQOZR2njqFiCMZIrb5HRRLrFZR5Wtpsn7HwbKfWYHqW3dYU7HV/RohjNg7fuyQ1Mdy2J4mya9JnQCZtCcIcOK/LM9Yc6g6ZTw0onurllrzEzuNQIFFkBTgPJZlA3rHioFrmDmn+nnN7HaC+it/PA2iGfENHYq9D3Ud7ZeDICmF1s5bsMgc+y+MxTPFQHxOEyhbCDjZbT5yeSkGP1Czczg7Cpf0Fz/wuF3mJJ7TL1mzQk3PPizXFr/EnjdUWri1/W8M/f93d389BFF+qbkISzAvOHEk5TqOoyrzzotTn3xmYN6SCGTHG42fK4rA4Ei0qCnnA==:",
                created: 1_735_689_600,
            }),
            // E.1.2: rsa-pss-sha512, legacy String
            (&rsa, Vector {
                agent: r#""https://signature-agent.test""#,
                input: r#"sig2=("@authority" "signature-agent");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=1735693200;nonce="XSHtZVCThSIAksXsH9WBs6AtxtXC0eQGiIcUGSoJstFs8lAWakjhrfwzLhyjtme5iXMZvmFWqDEs6cT3Jf+BbQ==";tag="web-bot-auth""#,
                signature: "sig2=:I1QWNzGXdP1a4dSvOHLCVOOanEYHDk+ZsVxM9MLX/p4ko69ghKwR5EOtAD96g7g4GWP7lmpM/jFAf9q8EFRDTPLjUXySwMv4YPgabv2LQihTJG2y8a2m6IGltyruwQNiqSJVUuRaG9+b17CGmAMFZh30X6GXLdQJrCARpeTqPwp2DC+a8haDE/VE5EruqzjA5/2mKwvrkzkSqeW5tOVtFwWRRHIOidquf/8Je6kM9mhgkg4arudLA5SL4wyyYE1jURIgcOl8agrfdJ5Def23DIRtiOLRa8jT9cpTLFAuFHN+mrZA/LH9h0gSIg1cPb+0cMASee5uku1KjWcFer7jWA==:",
                created: 1_735_689_600,
            }),
            // E.2.1: ed25519, dictionary
            (&ed, Vector {
                agent: r#"sig2="https://signature-agent.test""#,
                input: r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth""#,
                signature: "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:",
                created: 1_735_689_600,
            }),
            // E.2.2: ed25519, legacy String
            (&ed, Vector {
                agent: r#""https://signature-agent.test""#,
                input: r#"sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth""#,
                signature: "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:",
                created: 1_735_689_600,
            }),
        ];
        for (keys, v) in vectors {
            let h = headers(&[
                ("signature-agent", v.agent),
                ("signature-input", v.input),
                ("signature", v.signature),
            ]);
            let req = only(&request(&h, "example.com", "/")).unwrap();
            assert_eq!(req.identity, "signature-agent.test");
            assert_eq!(
                verify_with(&req, keys, v.created),
                Outcome::Verified,
                "{}",
                v.input
            );
        }
    }

    /// Appendix E.2.3: a directory's proof of its key.
    #[test]
    fn the_directory_proof_vector_binds_its_key() {
        let body = br#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}"#;
        let keys = directory_keys(body);
        let h = headers(&[
            ("content-digest", "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:"),
            ("signature-input", r#"binding=("@authority";req "content-digest");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="http-message-signatures-directory""#),
            ("signature", "binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:"),
        ]);
        assert_eq!(
            directory_proof("signature-agent.test", &h, body, &keys, 1_735_689_600),
            "bound"
        );
        assert_eq!(
            directory_proof("elsewhere.test", &h, body, &keys, 1_735_689_600),
            "unbound"
        );
        assert_eq!(
            directory_proof("signature-agent.test", &h, b"{}", &keys, 1_735_689_600),
            "unbound"
        );
        assert_eq!(
            directory_proof(
                "signature-agent.test",
                &http::HeaderMap::new(),
                body,
                &keys,
                0
            ),
            "no-proof"
        );
    }

    #[test]
    fn an_algorithm_must_fit_its_key() {
        let (pair, x) = keypair();
        let keys = ed25519_directory(&x);
        let now = now_unix();
        let mut req = only(&request(&signed(&pair, &x, now, true), "pqcrypta.com", "/")).unwrap();
        req.alg = Some("rsa-pss-sha512".into());
        assert_eq!(
            verify_with(&req, &keys, now),
            Outcome::Forged("alg-mismatch")
        );
        req.alg = Some("hmac-sha256".into());
        assert_eq!(
            verify_with(&req, &keys, now),
            Outcome::Unverifiable("alg-unsupported")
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

    #[test]
    fn a_member_names_a_key_set_fetched_as_given_and_identified_by_its_url() {
        // Draft -01 section 5.5: the member is the JWK Set's URL; its query
        // is no part of who the agent is
        assert_eq!(
            agent_of("https://Agent.Example:443/keys/jwks.json?v=2#x"),
            Some(Agent {
                key_set: "https://agent.example/keys/jwks.json?v=2".into(),
                identity: "agent.example/keys/jwks.json".into(),
            })
        );
        // A bare origin, as earlier deployments send, and the well-known
        // path itself: the host's key directory, and the host
        for named in [
            "https://agent.example",
            "https://agent.example/",
            "https://agent.example?x=1",
            "https://agent.example/.well-known/http-message-signatures-directory",
        ] {
            assert_eq!(
                agent_of(named),
                Some(Agent {
                    key_set: format!("https://agent.example{WELL_KNOWN}"),
                    identity: "agent.example".into(),
                }),
                "{named}"
            );
        }
        assert_eq!(
            agent_of("https://agent.example:8443/k.json").map(|a| a.identity),
            Some("agent.example:8443/k.json".into())
        );
        assert_eq!(agent_of("http://agent.example/k.json"), None);
        assert_eq!(agent_of("https://user@agent.example/k.json"), None);
        assert_eq!(agent_of("https:///k.json"), None);
    }

    #[test]
    fn a_key_set_is_kept_as_long_as_its_answer_says_within_bounds() {
        let with = |v: &str| {
            let mut h = http::HeaderMap::new();
            h.insert(http::header::CACHE_CONTROL, v.parse().unwrap());
            keep_for(&h)
        };
        assert_eq!(keep_for(&http::HeaderMap::new()), KEEP);
        assert_eq!(with("public, max-age=86400"), Duration::from_hours(24));
        assert_eq!(with("max-age=604800"), MAX_KEEP);
        assert_eq!(with("max-age=10"), MIN_KEEP);
        assert_eq!(with("no-store"), MIN_KEEP);
    }

    #[test]
    fn a_key_set_that_stops_answering_still_checks_with_the_keys_it_gave() {
        let (pair, x) = keypair();
        let now = now_unix();
        let h = signed(&pair, &x, now, true);
        let req = only(&request(&h, "pqcrypta.com", "/")).unwrap();
        let verifier = Verifier::new();
        let key_set = req.key_set.clone();
        verifier.last_good.insert(
            key_set.clone(),
            (
                Arc::new(Directory {
                    keys: ed25519_directory(&x),
                    proof: "no-proof",
                    keep: KEEP,
                }),
                Instant::now(),
            ),
        );
        verifier.directories.insert(
            key_set,
            Entry::Failed("directory-unavailable", Instant::now()),
        );
        let said = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&said);
        verifier.check(
            req.clone(),
            Box::new(move |signal, _| into.lock().push(signal)),
        );
        assert_eq!(
            *said.lock(),
            ["bot-auth:verified:agent.example".to_string()]
        );
        // With nothing held, the failure is the outcome
        let bare = Verifier::new();
        bare.directories.insert(
            req.key_set.clone(),
            Entry::Failed("directory-unavailable", Instant::now()),
        );
        let said = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&said);
        bare.check(req, Box::new(move |signal, _| into.lock().push(signal)));
        assert_eq!(
            *said.lock(),
            ["bot-auth:unverifiable:agent.example:directory-unavailable".to_string()]
        );
    }
}
