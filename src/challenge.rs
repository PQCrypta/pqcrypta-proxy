// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof-of-work challenge in front of a browser the proxy would otherwise
//! refuse on a heuristic (`[security.challenge]`).
//!
//! An address blocked by a rule that guesses -- too many requests, too many
//! errors, a fingerprint seen too often -- is refused on every request until
//! the block lapses, a person behind a busy NAT included. With the challenge
//! on, a page load from such an address gets an interstitial instead: the
//! browser solves a proof of work (about a second of hashing) and is handed a
//! pass, a cookie that lets that browser through the heuristic blocks for
//! `pass_ttl_secs`. Other requests from the address are refused as before,
//! and a block an operator or the database made is never lifted by a pass.
//! A route with `[routes.security] challenge = true` asks for a pass on every
//! page load, blocked or not.
//!
//! The work is [ALTCHA](https://altcha.org)'s: the page carries
//! `{algorithm, challenge, maxnumber, salt, signature}` and the browser finds
//! the `n` in `0..=maxnumber` for which `SHA-256(salt || n)` is `challenge`,
//! on average `maxnumber / 2` digests. Nothing is stored when a challenge is
//! issued: the expiry travels in the salt, which the challenge hash covers,
//! and the signature is an HMAC over the challenge and the client's network,
//! so a solution is worth nothing from another network. A solved challenge is
//! spent once. The pass is an HMAC over the network, a digest of the
//! User-Agent and the expiry, so it is not stored either.
//!
//! The page, its script and its worker are served by the proxy under
//! [`PREFIX`], each with a Content-Security-Policy that admits nothing else:
//! no inline script or style, no third party.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ChallengeConfig;

type HmacSha256 = Hmac<Sha256>;

/// Where the challenge's own resources are served, on every host.
pub const PREFIX: &str = "/.well-known/pqcrypta-challenge/";

/// The cookie that carries a pass. `__Host-`: set only over HTTPS, for the
/// whole host and no other.
pub const COOKIE: &str = "__Host-pqcrypta-pass";

/// The most solved challenges remembered as spent at once. Each is kept until
/// it expires; a solution that arrives while the set is full is refused
/// rather than accepted unrecorded.
const MAX_SPENT: usize = 100_000;

/// How long an issued challenge may be solved.
const CHALLENGE_TTL_SECS: u64 = 300;

/// The page's script: reads the challenge, hands it to the worker, and goes
/// to the pass address with the answer.
const SCRIPT: &str = include_str!("challenge/challenge.js");
/// The worker that does the hashing, off the page's thread.
const WORKER: &str = include_str!("challenge/worker.js");
/// The page's stylesheet.
const STYLE: &str = include_str!("challenge/challenge.css");
/// The page's icon: named in the page, so a browser asks for it rather than
/// for the site's `/favicon.ico`, which an address the page stands in front
/// of is refused.
const ICON: &str = include_str!("challenge/icon.svg");

/// The interstitial's Content-Security-Policy.
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; \
     style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// What a request under [`PREFIX`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Script,
    Worker,
    Style,
    Icon,
    Pass,
}

impl Endpoint {
    /// The endpoint `path` names, if it is one of the challenge's.
    pub fn of(path: &str) -> Option<Self> {
        match path.strip_prefix(PREFIX)? {
            "challenge.js" => Some(Self::Script),
            "worker.js" => Some(Self::Worker),
            "challenge.css" => Some(Self::Style),
            "icon.svg" => Some(Self::Icon),
            "pass" => Some(Self::Pass),
            _ => None,
        }
    }

    /// A static resource: its media type and body.
    pub const fn asset(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Script => Some(("text/javascript; charset=utf-8", SCRIPT)),
            Self::Worker => Some(("text/javascript; charset=utf-8", WORKER)),
            Self::Style => Some(("text/css; charset=utf-8", STYLE)),
            Self::Icon => Some(("image/svg+xml", ICON)),
            Self::Pass => None,
        }
    }
}

/// Why a solution was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("malformed solution")]
    Malformed,
    #[error("unsupported algorithm")]
    Algorithm,
    #[error("challenge expired")]
    Expired,
    #[error("not a challenge this server issued to this network")]
    Signature,
    #[error("number does not solve the challenge")]
    Unsolved,
    #[error("challenge already used")]
    Replayed,
    #[error("too many recent solutions to record this one; try again")]
    Busy,
}

/// Issues and checks challenges and passes.
pub struct Challenger {
    /// Keys used when `[security.challenge] secret` is unset: a process's
    /// own, so passes lapse when it restarts.
    process_secret: [u8; 32],
    /// Solved challenges, by challenge, with when they expire
    spent: Mutex<HashMap<[u8; 32], u64>>,
    /// Challenges issued, solutions accepted and solutions refused, for
    /// `pqcrypta_challenges_total`
    pub issued: AtomicU64,
    pub passed: AtomicU64,
    pub failed: AtomicU64,
}

impl Default for Challenger {
    fn default() -> Self {
        Self::new()
    }
}

impl Challenger {
    pub fn new() -> Self {
        Self {
            process_secret: crate::secure_random::bytes(),
            spent: Mutex::new(HashMap::new()),
            issued: AtomicU64::new(0),
            passed: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        }
    }

    /// The key for one purpose, from the configured secret or the process's.
    fn key(&self, config: &ChallengeConfig, purpose: &[u8]) -> [u8; 32] {
        let secret = config
            .secret
            .as_deref()
            .map_or(&self.process_secret[..], str::as_bytes);
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret)
            .expect("HMAC-SHA256 takes a key of any length");
        mac.update(b"pqcrypta-proxy challenge v1\0");
        mac.update(purpose);
        mac.finalize().into_bytes().into()
    }

    /// A challenge for a client on `ip`'s network, valid from `now` for
    /// [`CHALLENGE_TTL_SECS`].
    pub fn issue(&self, config: &ChallengeConfig, ip: IpAddr, now: u64) -> Issued {
        let max_number = config.max_number.max(1);
        let salt = format!(
            "{}?expires={}",
            crate::secure_random::hex::<12>(),
            now + CHALLENGE_TTL_SECS
        );
        let number = crate::secure_random::up_to(max_number);
        let challenge = hex::encode(Sha256::digest(format!("{salt}{number}")));
        let signature = self.signature(config, &challenge, &salt, ip);
        self.issued.fetch_add(1, Ordering::Relaxed);
        Issued {
            challenge,
            max_number,
            salt,
            signature,
        }
    }

    /// What vouches for an issued challenge: its hash, the salt it was
    /// issued with (and so its expiry), and the client's network. The hash is
    /// of the salt and the number run together, as the widget computes it;
    /// the salt is signed on its own so that no part of one can be read as
    /// part of the other, and an expiry is the one it was issued with.
    fn signature(
        &self,
        config: &ChallengeConfig,
        challenge: &str,
        salt: &str,
        ip: IpAddr,
    ) -> String {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.key(config, b"issue"))
            .expect("32-byte key");
        mac.update(challenge.as_bytes());
        mac.update(&u64::try_from(salt.len()).unwrap_or(u64::MAX).to_be_bytes());
        mac.update(salt.as_bytes());
        mac.update(&network_bytes(ip));
        hex::encode(mac.finalize().into_bytes())
    }

    /// Check a solution sent by a client on `ip`'s network, spending it.
    pub fn redeem(
        &self,
        config: &ChallengeConfig,
        solution: &Solution,
        ip: IpAddr,
        now: u64,
    ) -> Result<(), Refusal> {
        let outcome = self.check(config, solution, ip, now);
        match outcome {
            Ok(()) => &self.passed,
            Err(_) => &self.failed,
        }
        .fetch_add(1, Ordering::Relaxed);
        outcome
    }

    fn check(
        &self,
        config: &ChallengeConfig,
        solution: &Solution,
        ip: IpAddr,
        now: u64,
    ) -> Result<(), Refusal> {
        if !solution.algorithm.eq_ignore_ascii_case("SHA-256") {
            return Err(Refusal::Algorithm);
        }
        let expires = salt_expiry(&solution.salt).ok_or(Refusal::Malformed)?;
        if now > expires {
            return Err(Refusal::Expired);
        }
        // No challenge is issued to last longer: one that says so was not
        // issued as it is (and its spent entry would never be swept)
        if expires > now.saturating_add(CHALLENGE_TTL_SECS) {
            return Err(Refusal::Malformed);
        }
        let expected = self.signature(config, &solution.challenge, &solution.salt, ip);
        if !bool::from(
            expected
                .as_bytes()
                .ct_eq(solution.signature.to_ascii_lowercase().as_bytes()),
        ) {
            return Err(Refusal::Signature);
        }
        let digest = Sha256::digest(format!("{}{}", solution.salt, solution.number));
        let claimed: [u8; 32] = hex::decode(&solution.challenge)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Refusal::Malformed)?;
        if !bool::from(digest.as_slice().ct_eq(&claimed[..])) {
            return Err(Refusal::Unsolved);
        }
        let mut spent = self.spent.lock();
        if spent.len() >= MAX_SPENT {
            spent.retain(|_, until| *until >= now);
        }
        if spent.contains_key(&claimed) {
            return Err(Refusal::Replayed);
        }
        if spent.len() >= MAX_SPENT {
            return Err(Refusal::Busy);
        }
        spent.insert(claimed, expires);
        Ok(())
    }

    /// A pass for the browser that sent `headers` from `ip`, from `now`:
    /// the cookie's value.
    pub fn pass(
        &self,
        config: &ChallengeConfig,
        ip: IpAddr,
        headers: &HeaderMap,
        now: u64,
    ) -> String {
        let expires = now + config.pass_ttl_secs;
        format!("{expires}.{}", self.pass_mac(config, ip, headers, expires))
    }

    fn pass_mac(
        &self,
        config: &ChallengeConfig,
        ip: IpAddr,
        headers: &HeaderMap,
        expires: u64,
    ) -> String {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.key(config, b"pass"))
            .expect("32-byte key");
        mac.update(&network_bytes(ip));
        mac.update(&Sha256::digest(
            headers
                .get(http::header::USER_AGENT)
                .map_or(&b""[..], |v| v.as_bytes()),
        ));
        mac.update(&expires.to_be_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Whether the request carries a pass, unexpired, for this browser on
    /// this network.
    pub fn has_pass(
        &self,
        config: &ChallengeConfig,
        ip: IpAddr,
        headers: &HeaderMap,
        now: u64,
    ) -> bool {
        cookie_values(headers, COOKIE).any(|value| {
            let Some((expires, mac)) = value.split_once('.') else {
                return false;
            };
            let Ok(expires) = expires.parse::<u64>() else {
                return false;
            };
            if now > expires || expires > now + config.pass_ttl_secs {
                return false;
            }
            let expected = self.pass_mac(config, ip, headers, expires);
            bool::from(expected.as_bytes().ct_eq(mac.as_bytes()))
        })
    }
}

/// A challenge as issued, for the page.
#[derive(Debug, Clone)]
pub struct Issued {
    pub challenge: String,
    pub max_number: u64,
    pub salt: String,
    pub signature: String,
}

/// A solution as the browser returns it: the challenge's fields and the
/// number found.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct Solution {
    pub algorithm: String,
    pub challenge: String,
    pub number: u64,
    pub salt: String,
    pub signature: String,
}

impl Solution {
    /// The solution in a pass request's query (`solution=`, base64url JSON),
    /// with the address to return to (`return=`, a path on this host).
    pub fn from_query(query: &str) -> Option<(Self, String)> {
        let mut solution = None;
        let mut back = String::from("/");
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match &*name {
                "solution" => {
                    let json = base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        value.trim_end_matches('=').as_bytes(),
                    )
                    .ok()?;
                    solution = serde_json::from_slice(&json).ok();
                }
                "return" => back = safe_return(&value),
                _ => {}
            }
        }
        Some((solution?, back))
    }
}

/// `target` when it is a path on this host, else `/`: a pass never sends the
/// browser elsewhere.
pub fn safe_return(target: &str) -> String {
    let local = target.starts_with('/')
        && !target.starts_with("//")
        && !target.starts_with("/\\")
        && !target.bytes().any(|b| b.is_ascii_control());
    if local {
        target.to_string()
    } else {
        "/".to_string()
    }
}

/// Whether a request is a page load a person is waiting on: a navigation by
/// its `Sec-Fetch-Mode`, or, from a browser that sends none, a GET or HEAD
/// that accepts HTML.
pub fn is_navigation(method: &str, headers: &HeaderMap) -> bool {
    if !matches!(method, "GET" | "HEAD") {
        return false;
    }
    if let Some(mode) = headers.get("sec-fetch-mode") {
        return mode.as_bytes().eq_ignore_ascii_case(b"navigate");
    }
    headers
        .get_all(http::header::ACCEPT)
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.contains("text/html")))
}

/// The interstitial's text in one language,
/// `[security.challenge.translations.<tag>]`. A message left out is the
/// English one, so a translation can be partial.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Messages {
    /// The writing direction, `ltr` (left out) or `rtl`
    pub dir: Option<String>,
    /// The page's title and heading
    pub title: Option<String>,
    /// Why the browser is asked for work
    pub explanation: Option<String>,
    /// The status before the work reports progress
    pub working: Option<String>,
    /// The status as the work progresses; `{percent}` is the share done
    pub progress: Option<String>,
    /// The status once solved; `{seconds}` is how long it took
    pub done: Option<String>,
    /// Shown when JavaScript is off
    pub no_script: Option<String>,
    /// The challenge could not be read
    pub could_not_start: Option<String>,
    /// The work ended without a solution
    pub did_not_finish: Option<String>,
    /// The browser could not run the work
    pub could_not_run: Option<String>,
}

/// The page's text, resolved: a translation's messages, English's where it
/// has none
struct Text<'a> {
    lang: &'a str,
    dir: &'a str,
    title: &'a str,
    explanation: &'a str,
    working: &'a str,
    progress: &'a str,
    done: &'a str,
    no_script: &'a str,
    could_not_start: &'a str,
    did_not_finish: &'a str,
    could_not_run: &'a str,
}

impl<'a> Text<'a> {
    fn of(translation: Option<(&'a str, &'a Messages)>) -> Self {
        let m = translation.map(|(_, m)| m);
        let or = |field: Option<&'a String>, english: &'static str| {
            field.map_or(english, String::as_str)
        };
        Self {
            lang: translation.map_or("en", |(tag, _)| tag),
            dir: or(m.and_then(|m| m.dir.as_ref()), "ltr"),
            title: or(m.and_then(|m| m.title.as_ref()), "Checking your browser"),
            explanation: or(
                m.and_then(|m| m.explanation.as_ref()),
                "Traffic from your network looked automated, so this site asks your browser for \
                 about a second of work before it continues. Nothing is installed or kept.",
            ),
            working: or(m.and_then(|m| m.working.as_ref()), "Working\u{2026}"),
            progress: or(
                m.and_then(|m| m.progress.as_ref()),
                "Working\u{2026} {percent}%",
            ),
            done: or(
                m.and_then(|m| m.done.as_ref()),
                "Done in {seconds} s. Continuing\u{2026}",
            ),
            no_script: or(
                m.and_then(|m| m.no_script.as_ref()),
                "This check needs JavaScript. Turn it on and reload the page.",
            ),
            could_not_start: or(
                m.and_then(|m| m.could_not_start.as_ref()),
                "The check could not start. Reload the page to try again.",
            ),
            did_not_finish: or(
                m.and_then(|m| m.did_not_finish.as_ref()),
                "The check did not finish. Reload the page to try again.",
            ),
            could_not_run: or(
                m.and_then(|m| m.could_not_run.as_ref()),
                "The check could not run in this browser. Reload the page to try again.",
            ),
        }
    }
}

/// The most language ranges an `Accept-Language` header is read for; a
/// longer one is read that far
const MAX_LANGUAGE_RANGES: usize = 32;

/// The longest translated message, in bytes
pub const MAX_MESSAGE_BYTES: usize = 1000;

/// The translation the browser's `Accept-Language` ranks highest.
///
/// Ranges are taken by weight, then in the order the header lists them
/// (RFC 9110 §12.5.4). A range takes a translation of the same tag first,
/// then English when it asks for English, then a translation of the same
/// language (`de-AT` takes `de`, `pt` takes `pt-BR`). `None`, English, when
/// nothing configured is asked for, for `*`, and without the header.
pub fn negotiate<'a>(
    accept_language: Option<&str>,
    translations: &'a BTreeMap<String, Messages>,
) -> Option<(&'a str, &'a Messages)> {
    let header = accept_language?;
    if translations.is_empty() {
        return None;
    }
    let mut ranges: Vec<(u16, usize, &str)> = header
        .split(',')
        .take(MAX_LANGUAGE_RANGES)
        .enumerate()
        .filter_map(|(order, item)| {
            let mut parts = item.split(';');
            let range = parts.next()?.trim();
            let weight = match parts.find_map(|p| p.trim().strip_prefix("q=")) {
                Some(q) => qvalue(q)?,
                None => 1000,
            };
            (!range.is_empty() && weight > 0).then_some((weight, order, range))
        })
        .collect();
    ranges.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for (_, _, range) in ranges {
        if range == "*" {
            return None;
        }
        if let Some((tag, m)) = translations
            .iter()
            .find(|(tag, _)| tag.eq_ignore_ascii_case(range))
        {
            return Some((tag.as_str(), m));
        }
        if same_language(range, "en") {
            return None;
        }
        if let Some((tag, m)) = translations
            .iter()
            .find(|(tag, _)| same_language(range, tag))
        {
            return Some((tag.as_str(), m));
        }
    }
    None
}

/// Whether a language range and a tag name the same language: equal, or one
/// the other with subtags after it, ignoring case
fn same_language(range: &str, tag: &str) -> bool {
    let extends = |short: &str, long: &str| {
        long.len() > short.len()
            && long.as_bytes()[short.len()] == b'-'
            && long.as_bytes()[..short.len()].eq_ignore_ascii_case(short.as_bytes())
    };
    range.eq_ignore_ascii_case(tag) || extends(tag, range) || extends(range, tag)
}

/// A qvalue (`0` to `1`, up to three decimals) in thousandths
fn qvalue(text: &str) -> Option<u16> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let thousandths: u16 = format!("{fraction:0<3}").parse().ok()?;
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// Whether `tag` is a BCP 47 language tag the page can carry in its `lang`:
/// a language subtag of 2 to 8 letters, then subtags of 1 to 8 letters or
/// digits
fn is_language_tag(tag: &str) -> bool {
    let mut subtags = tag.split('-');
    subtags.next().is_some_and(|language| {
        (2..=8).contains(&language.len()) && language.bytes().all(|b| b.is_ascii_alphabetic())
    }) && subtags
        .all(|s| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The configured translations, refused when one could not be served: a tag
/// that is not a language tag, a direction other than `ltr` or `rtl`, or a
/// message longer than [`MAX_MESSAGE_BYTES`].
///
/// # Errors
///
/// The first translation that could not be served, and why.
pub fn validate_translations(translations: &BTreeMap<String, Messages>) -> anyhow::Result<()> {
    for (tag, m) in translations {
        if !is_language_tag(tag) {
            anyhow::bail!("security.challenge.translations: {tag:?} is not a BCP 47 language tag");
        }
        if let Some(dir) = m.dir.as_deref().filter(|d| !matches!(*d, "ltr" | "rtl")) {
            anyhow::bail!(
                "security.challenge.translations.{tag}.dir is {dir:?}: it is \"ltr\" or \"rtl\""
            );
        }
        for text in [
            &m.title,
            &m.explanation,
            &m.working,
            &m.progress,
            &m.done,
            &m.no_script,
            &m.could_not_start,
            &m.did_not_finish,
            &m.could_not_run,
        ]
        .into_iter()
        .flatten()
        {
            if text.len() > MAX_MESSAGE_BYTES {
                anyhow::bail!(
                    "security.challenge.translations.{tag}: a message is {} bytes, past {MAX_MESSAGE_BYTES}",
                    text.len()
                );
            }
        }
    }
    Ok(())
}

/// The interstitial for `issued`, in `translation`'s language or English's.
/// It is served at the address the browser asked for, so once solved the
/// script returns it there.
pub fn page(issued: &Issued, translation: Option<(&str, &Messages)>) -> String {
    let text = Text::of(translation);
    let challenge = serde_json::json!({
        "algorithm": "SHA-256",
        "challenge": issued.challenge,
        "maxnumber": issued.max_number,
        "salt": issued.salt,
        "signature": issued.signature,
    })
    .to_string();
    // What the script shows as the work runs, in the page's language
    let messages = serde_json::json!({
        "progress": text.progress,
        "done": text.done,
        "couldNotStart": text.could_not_start,
        "didNotFinish": text.did_not_finish,
        "couldNotRun": text.could_not_run,
    })
    .to_string();
    format!(
        "<!doctype html>\n<html lang=\"{lang}\" dir=\"{dir}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"robots\" content=\"noindex\">\n<title>{title}</title>\n\
         <link rel=\"icon\" href=\"{PREFIX}icon.svg\" type=\"image/svg+xml\">\n\
         <link rel=\"stylesheet\" href=\"{PREFIX}challenge.css\">\n\
         <script src=\"{PREFIX}challenge.js\" defer></script>\n</head>\n<body>\n\
         <main id=\"pqc-challenge\" data-challenge=\"{challenge}\" data-messages=\"{messages}\">\n\
         <h1>{title}</h1>\n\
         <p>{explanation}</p>\n\
         <p id=\"pqc-status\" role=\"status\" aria-live=\"polite\">{working}</p>\n\
         <noscript><p>{no_script}</p></noscript>\n\
         </main>\n</body>\n</html>\n",
        lang = escape_attribute(text.lang),
        dir = escape_attribute(text.dir),
        title = escape_attribute(text.title),
        challenge = escape_attribute(&challenge),
        messages = escape_attribute(&messages),
        explanation = escape_attribute(text.explanation),
        working = escape_attribute(text.working),
        no_script = escape_attribute(text.no_script),
    )
}

/// The interstitial's headers beside its media type.
pub const fn page_csp() -> &'static str {
    PAGE_CSP
}

/// The Set-Cookie value for a pass.
pub fn pass_cookie(value: &str, config: &ChallengeConfig) -> String {
    format!(
        "{COOKIE}={value}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax",
        config.pass_ttl_secs
    )
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The network a challenge and a pass are bound to: the one the fingerprint
/// corpus counts a client as (an IPv4 /24, an IPv6 /48), so a browser whose
/// address moves within its provider's pool keeps its pass.
fn network_bytes(ip: IpAddr) -> [u8; 16] {
    crate::fingerprint_corpus::client_network(ip).to_be_bytes()
}

/// The `expires=` parameter of an ALTCHA salt (`random?expires=unix`).
fn salt_expiry(salt: &str) -> Option<u64> {
    let (_, params) = salt.split_once('?')?;
    url::form_urlencoded::parse(params.as_bytes())
        .find(|(k, _)| k == "expires")
        .and_then(|(_, v)| v.parse().ok())
}

/// Every value `name` has in the request's `Cookie` fields.
fn cookie_values<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(move |pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then_some(v)
        })
}

/// Text made safe for a double-quoted HTML attribute.
fn escape_attribute(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn config() -> ChallengeConfig {
        ChallengeConfig {
            enabled: true,
            max_number: 2_000,
            ..ChallengeConfig::default()
        }
    }

    fn solve(issued: &Issued) -> Solution {
        let number = (0..=issued.max_number)
            .find(|n| {
                hex::encode(Sha256::digest(format!("{}{n}", issued.salt))) == issued.challenge
            })
            .expect("the number is in range");
        Solution {
            algorithm: "SHA-256".into(),
            challenge: issued.challenge.clone(),
            number,
            salt: issued.salt.clone(),
            signature: issued.signature.clone(),
        }
    }

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    #[test]
    fn a_solved_challenge_is_redeemed_once_on_its_own_network() {
        let c = Challenger::new();
        let cfg = config();
        let now = 1_000_000;
        let issued = c.issue(&cfg, IP, now);
        let solution = solve(&issued);
        let elsewhere = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(
            c.redeem(&cfg, &solution, elsewhere, now),
            Err(Refusal::Signature)
        );
        assert_eq!(c.redeem(&cfg, &solution, IP, now), Ok(()));
        assert_eq!(c.redeem(&cfg, &solution, IP, now), Err(Refusal::Replayed));
        // Same /24: the same network
        let neighbour = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
        let again = solve(&c.issue(&cfg, IP, now));
        assert_eq!(c.redeem(&cfg, &again, neighbour, now), Ok(()));
    }

    /// A solution is held to the salt it was issued with: one whose salt is
    /// not the one signed is refused, and so is an expiry past any a
    /// challenge is issued with
    #[test]
    fn a_salt_other_than_the_one_signed_is_refused() {
        let c = Challenger::new();
        let cfg = config();
        let now = 1_000_000;
        let solution = loop {
            let s = solve(&c.issue(&cfg, IP, now));
            // Two digits or more, the second not 0: the number left after
            // the first is moved keeps every digit it had
            if s.number >= 10 && s.number.to_string().as_bytes()[1] != b'0' {
                break s;
            }
        };
        let digits = solution.number.to_string();
        let moved = Solution {
            salt: format!("{}{}", solution.salt, &digits[..1]),
            number: digits[1..].parse().unwrap(),
            ..solution.clone()
        };
        assert_eq!(
            hex::encode(Sha256::digest(format!("{}{}", moved.salt, moved.number))),
            moved.challenge,
            "the same hash"
        );
        assert!(c.redeem(&cfg, &moved, IP, now).is_err());
        assert_eq!(
            c.redeem(&cfg, &solution, IP, now),
            Ok(()),
            "the honest one stands"
        );
    }

    #[test]
    fn a_wrong_number_or_a_late_answer_is_refused() {
        let c = Challenger::new();
        let cfg = config();
        let issued = c.issue(&cfg, IP, 1_000);
        let mut wrong = solve(&issued);
        wrong.number = wrong.number.wrapping_add(1);
        assert_eq!(c.redeem(&cfg, &wrong, IP, 1_000), Err(Refusal::Unsolved));
        let late = solve(&issued);
        assert_eq!(
            c.redeem(&cfg, &late, IP, 1_000 + CHALLENGE_TTL_SECS + 1),
            Err(Refusal::Expired)
        );
        let mut moved = solve(&issued);
        moved.salt = moved.salt.replace("expires=", "expires=9");
        assert!(
            c.redeem(&cfg, &moved, IP, 1_000).is_err(),
            "the expiry is covered by the hash"
        );
    }

    #[test]
    fn a_pass_is_for_its_browser_network_and_lifetime() {
        let c = Challenger::new();
        let cfg = config();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::USER_AGENT,
            "Mozilla/5.0 test".parse().unwrap(),
        );
        let value = c.pass(&cfg, IP, &headers, 5_000);
        headers.insert(
            http::header::COOKIE,
            format!("a=b; {COOKIE}={value}").parse().unwrap(),
        );
        assert!(c.has_pass(&cfg, IP, &headers, 5_000));
        assert!(!c.has_pass(&cfg, IP, &headers, 5_000 + cfg.pass_ttl_secs + 1));
        assert!(!c.has_pass(
            &cfg,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            &headers,
            5_000
        ));
        let mut other_ua = headers.clone();
        other_ua.insert(http::header::USER_AGENT, "curl/8".parse().unwrap());
        assert!(!c.has_pass(&cfg, IP, &other_ua, 5_000));
        // A pass from another process is not one, unless they share a secret
        assert!(!Challenger::new().has_pass(&cfg, IP, &headers, 5_000));
        let shared = ChallengeConfig {
            secret: Some("x".repeat(32)),
            ..cfg
        };
        let (a, b) = (Challenger::new(), Challenger::new());
        let value = a.pass(&shared, IP, &headers, 5_000);
        headers.insert(
            http::header::COOKIE,
            format!("{COOKIE}={value}").parse().unwrap(),
        );
        assert!(b.has_pass(&shared, IP, &headers, 5_000));
    }

    #[test]
    fn the_pass_request_round_trips_and_returns_only_home() {
        let solution = Solution {
            algorithm: "SHA-256".into(),
            challenge: "ab".into(),
            number: 7,
            salt: "s?expires=1".into(),
            signature: "cd".into(),
        };
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&solution).unwrap(),
        );
        let (parsed, back) =
            Solution::from_query(&format!("solution={encoded}&return=%2Fdocs%3Fa%3D1")).unwrap();
        assert_eq!(parsed.number, 7);
        assert_eq!(back, "/docs?a=1");
        for evil in [
            "https://evil.test/",
            "//evil.test",
            "/\\evil.test",
            "/a\r\nSet-Cookie: x",
        ] {
            assert_eq!(safe_return(evil), "/");
        }
    }

    #[test]
    fn only_page_loads_are_navigations() {
        let mut h = HeaderMap::new();
        h.insert("sec-fetch-mode", "navigate".parse().unwrap());
        assert!(is_navigation("GET", &h));
        assert!(!is_navigation("POST", &h));
        h.insert("sec-fetch-mode", "cors".parse().unwrap());
        h.insert(http::header::ACCEPT, "text/html".parse().unwrap());
        assert!(
            !is_navigation("GET", &h),
            "Sec-Fetch-Mode decides when sent"
        );
        let mut old = HeaderMap::new();
        old.insert(
            http::header::ACCEPT,
            "text/html,application/xhtml+xml".parse().unwrap(),
        );
        assert!(is_navigation("GET", &old));
        assert!(!is_navigation("GET", &HeaderMap::new()));
    }

    fn translations() -> BTreeMap<String, Messages> {
        let mut t = BTreeMap::new();
        t.insert(
            "de".to_string(),
            Messages {
                title: Some("Ihr Browser wird geprüft".into()),
                done: Some("Fertig in {seconds} s. Weiter\u{2026}".into()),
                ..Messages::default()
            },
        );
        t.insert(
            "pt-BR".to_string(),
            Messages {
                title: Some("Verificando seu navegador".into()),
                ..Messages::default()
            },
        );
        t.insert(
            "ar".to_string(),
            Messages {
                dir: Some("rtl".into()),
                title: Some("<b>&".into()),
                ..Messages::default()
            },
        );
        t
    }

    #[test]
    fn the_browser_chooses_the_language_by_weight_and_order() {
        let t = translations();
        let lang = |header: Option<&str>| negotiate(header, &t).map(|(tag, _)| tag);
        assert_eq!(lang(None), None, "no header, English");
        assert_eq!(lang(Some("de")), Some("de"));
        assert_eq!(
            lang(Some("DE-at, en;q=0.5")),
            Some("de"),
            "a region takes its language"
        );
        assert_eq!(
            lang(Some("pt")),
            Some("pt-BR"),
            "a language takes its region's"
        );
        assert_eq!(lang(Some("en, de")), None, "English asked for first");
        assert_eq!(
            lang(Some("fr;q=0.9, de;q=0.4, en;q=0.2")),
            Some("de"),
            "by weight"
        );
        assert_eq!(
            lang(Some("de;q=0.5, pt;q=0.5")),
            Some("de"),
            "equal weights, the browser's order"
        );
        assert_eq!(
            lang(Some("de;q=0, fr")),
            None,
            "q=0 is not acceptable; nothing else is configured"
        );
        assert_eq!(lang(Some("*")), None);
        assert_eq!(
            lang(Some("de;q=2, pt")),
            Some("pt-BR"),
            "an invalid weight drops its range"
        );
        assert_eq!(lang(Some("ja, ar")), Some("ar"));
        assert_eq!(negotiate(Some("de"), &BTreeMap::new()), None);
        // A header of many ranges is read for its first few
        let long = format!("{}de", "xx, ".repeat(MAX_LANGUAGE_RANGES));
        assert_eq!(lang(Some(&long)), None);
    }

    #[test]
    fn a_translated_page_carries_its_language_direction_and_messages() {
        let issued = Issued {
            challenge: "c".into(),
            max_number: 1,
            salt: "s".into(),
            signature: "x".into(),
        };
        let t = translations();
        let de = page(&issued, negotiate(Some("de"), &t));
        assert!(de.contains("<html lang=\"de\" dir=\"ltr\">"));
        assert!(de.contains("<h1>Ihr Browser wird geprüft</h1>"));
        // What the translation leaves out is English
        assert!(de.contains("This check needs JavaScript"));
        assert!(
            de.contains("Fertig in {seconds} s."),
            "the script's messages ride in data-messages"
        );
        let ar = page(&issued, negotiate(Some("ar"), &t));
        assert!(ar.contains("lang=\"ar\" dir=\"rtl\""));
        assert!(
            ar.contains("<h1>&lt;b&gt;&amp;</h1>"),
            "an operator's text is escaped"
        );
        assert!(page(&issued, None).contains("<html lang=\"en\" dir=\"ltr\">"));
    }

    /// docs/challenge-translations/en.toml is the English the page shows, key
    /// for key, and every translation beside it loads and could be served
    #[test]
    fn the_translation_template_is_the_english_text() {
        let template: Messages =
            toml::from_str(include_str!("../docs/challenge-translations/en.toml")).unwrap();
        let english = Text::of(None);
        for (key, ours, template) in [
            ("dir", english.dir, &template.dir),
            ("title", english.title, &template.title),
            ("explanation", english.explanation, &template.explanation),
            ("working", english.working, &template.working),
            ("progress", english.progress, &template.progress),
            ("done", english.done, &template.done),
            ("no_script", english.no_script, &template.no_script),
            (
                "could_not_start",
                english.could_not_start,
                &template.could_not_start,
            ),
            (
                "did_not_finish",
                english.did_not_finish,
                &template.did_not_finish,
            ),
            (
                "could_not_run",
                english.could_not_run,
                &template.could_not_run,
            ),
        ] {
            assert_eq!(template.as_deref(), Some(ours), "{key}");
        }
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/challenge-translations");
        let mut translations = BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "toml") {
                let tag = path.file_stem().unwrap().to_string_lossy().into_owned();
                let messages: Messages = toml::from_str(&std::fs::read_to_string(&path).unwrap())
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                translations.insert(tag, messages);
            }
        }
        validate_translations(&translations).unwrap();
    }

    #[test]
    fn a_translation_that_could_not_be_served_is_refused() {
        assert!(validate_translations(&translations()).is_ok());
        let one = |tag: &str, m: Messages| BTreeMap::from([(tag.to_string(), m)]);
        assert!(validate_translations(&one("de-\"x", Messages::default())).is_err());
        assert!(validate_translations(&one("d", Messages::default())).is_err());
        assert!(validate_translations(&one(
            "de",
            Messages {
                dir: Some("up".into()),
                ..Messages::default()
            }
        ))
        .is_err());
        let long = "x".repeat(MAX_MESSAGE_BYTES + 1);
        assert!(validate_translations(&one(
            "de",
            Messages {
                title: Some(long),
                ..Messages::default()
            }
        ))
        .is_err());
        assert!(validate_translations(&one("zh-Hant-TW", Messages::default())).is_ok());
    }

    #[test]
    fn the_page_escapes_what_it_carries() {
        let issued = Issued {
            challenge: "c".into(),
            max_number: 1,
            salt: "\"><script>".into(),
            signature: "x".into(),
        };
        let html = page(&issued, None);
        assert!(!html.contains("\"><script>"));
        assert!(html.contains("&gt;&lt;script&gt;"));
        assert!(!html.contains(" style="), "no inline style");
        assert_eq!(
            Endpoint::of("/.well-known/pqcrypta-challenge/pass"),
            Some(Endpoint::Pass)
        );
        assert_eq!(Endpoint::of("/.well-known/pqcrypta-challenge/x"), None);
        assert_eq!(
            Endpoint::of("/.well-known/pqcrypta-challenge/icon.svg")
                .and_then(Endpoint::asset)
                .map(|a| a.0),
            Some("image/svg+xml")
        );
        assert!(html.contains("icon.svg"), "the page names its own icon");
        assert!(page_csp().contains("img-src 'self'"));
    }
}
