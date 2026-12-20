// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified search-engine crawler detection.
//!
//! Search engines render pages by fetching the document plus every subresource
//! in a tight burst from a pool of addresses. To the rate limiter that is
//! indistinguishable from a flood: on 2026-08-19 a single Search Console live
//! test of `/` produced ~25 requests in one second from 66.249.68.1/.2/.8 and
//! tripped `connection_rate_limit`, which banned all three addresses for 300s.
//! Every URL inspected inside that window then reported "Blocked due to access
//! forbidden (403)" in Search Console, and the site's crawl budget collapsed to
//! ~110 requests/day because Google kept walking into the wall.
//!
//! A User-Agent string alone cannot justify a bypass — it is trivially spoofed,
//! and the access logs here already carry plenty of fake `Googlebot` traffic
//! from unrelated networks. This module therefore applies the verification each
//! search engine documents: reverse-resolve the client address to a PTR name,
//! require that name to sit under a domain the operator actually controls, then
//! forward-resolve that name and require it to point back at the same address.
//! Controlling the PTR record is not enough; the attacker would also have to
//! control forward DNS under `googlebot.com`.
//!
//! Lookups are blocking, so they never run on the request path. A first sighting
//! returns [`CrawlerVerdict::Pending`] and schedules the check in the
//! background; the answer is cached and every later request from that address
//! is decided from memory.
//!
//! First, though, the address ranges each operator publishes (Google, Bing,
//! DuckDuckGo, Apple, OpenAI, Perplexity, Common Crawl, Ahrefs): the method the
//! operators themselves recommend, decided at once with no lookup. Reverse DNS
//! alone could not verify DuckDuckBot at all (its addresses have no PTR, so
//! every request was "a spoofer"), and Google's documented suffixes include
//! `googleusercontent.com`, which any Google Cloud VM can name itself under.
//! The ranges are refreshed every six hours and cached on disk, where the edge
//! honeypot feed reads them too, so a restart verifies from the first request.

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use crate::error_chain::Chain;

/// Where the published ranges are cached between refreshes and restarts.
///
/// The edge honeypot feed (scripts/detect_bots_from_logs.sh) reads it to spare
/// verified crawlers its bans. In state/, the one directory under
/// /var/lib/pqcrypta-proxy the proxy writes: root writes the rest of it (the
/// blocklists, the JA3 list), and the proxy runs as its own account.
pub const RANGES_CACHE: &str = "/var/lib/pqcrypta-proxy/state/crawler-ranges.json";

/// How often the published ranges are fetched again.
const RANGES_REFRESH: Duration = Duration::from_hours(6);

/// How soon a family whose feed failed is fetched again, doubling on each
/// failure up to [`RANGES_REFRESH`]: a feed's server failing for a moment
/// should not leave its family a whole refresh period behind.
const RANGES_RETRY: Duration = Duration::from_mins(5);

/// A feed larger than this is not an address list.
const MAX_FEED_BYTES: usize = 4 << 20;

/// How long a confirmed crawler address stays trusted.
const VERIFIED_TTL: Duration = Duration::from_hours(24);

/// How long a failed verification is remembered. Kept far shorter than
/// [`VERIFIED_TTL`] so that a transient resolver failure cannot lock a genuine
/// crawler out for a day.
const REJECTED_TTL: Duration = Duration::from_mins(15);

/// Upper bound on tracked addresses. Spoofed-UA traffic is the reason this cap
/// exists: without it, a flood of forged `Googlebot` requests from random
/// addresses would grow the map without limit.
const MAX_ENTRIES: usize = 20_000;

/// Reverse-DNS lookups that may run at once. Each holds a blocking thread; a
/// claim that arrives with none free is not verified now (it is taken as an
/// ordinary client, neither exempted nor penalised) and is asked again on a
/// later request.
const MAX_LOOKUPS: usize = 64;

/// The least time between two sweeps of a full table.
const SWEEP_GAP: Duration = Duration::from_secs(1);

/// One of the MAX_LOOKUPS lookups that may run at once, given back when the
/// lookup is done (dropped).
struct LookupSlot(Arc<std::sync::atomic::AtomicUsize>);

impl LookupSlot {
    fn take(running: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        running
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_LOOKUPS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(running)))
    }
}

impl Drop for LookupSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// What is known about a client that claims to be a crawler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrawlerVerdict {
    /// The User-Agent does not claim to be any crawler this module knows.
    NotClaimed,
    /// Claims a crawler; verification has been scheduled but has not finished.
    ///
    /// Callers should treat this as "probably genuine, but unproven": worth
    /// sparing from a punitive multi-minute ban, not worth a full bypass.
    Pending,
    /// Forward-confirmed reverse DNS. Genuine crawler.
    Verified,
    /// Claims a crawler but DNS does not back it up. A spoofer.
    Rejected,
    /// Claims a crawler that cannot be checked now: its operator's published
    /// list is not loaded (or has lapsed) and it has no DNS contract, or the
    /// list it publishes is not exhaustive (SAIL) and the address is not on
    /// it. Not exempted, and not taken for a spoofer.
    Unverifiable,
}

/// One crawler family: the User-Agent tokens it identifies itself with, the
/// address ranges its operator publishes, and the DNS suffixes its addresses
/// reverse-resolve into.
struct CrawlerSpec {
    /// Names the family in the ranges cache.
    family: &'static str,
    /// Lowercase substrings; a match on any one selects this spec.
    ua_tokens: &'static [&'static str],
    /// The operator's published address ranges (`{"prefixes": [{"ipv4Prefix":
    /// ...}, {"ipv6Prefix": ...}]}`). Once loaded they decide on their own: an
    /// address inside is the crawler, outside is not, unless the family also
    /// has a DNS contract, which then gets the final say (a feed can lag a
    /// new range).
    feeds: &'static [&'static str],
    /// Lowercase PTR suffixes; the PTR name must end with one of them. Empty
    /// for operators that publish no reverse-DNS contract.
    dns_suffixes: &'static [&'static str],
    /// A service in an operator's SAIL document (draft-kelley-webbotauth-sail-00),
    /// read in place of a feed.
    sail: Option<SailSource>,
}

/// Where a service's addresses are published as SAIL: the document's URL
/// (`/.well-known/sail`) and the service's name in it.
#[derive(Clone, Copy)]
struct SailSource {
    url: &'static str,
    service: &'static str,
}

/// The crawlers worth exempting, with the verification each operator documents.
///
/// Only operators that publish ranges or a reverse-DNS contract belong here.
/// One that cannot be verified must not be listed, because listing it would
/// turn its User-Agent into a free bypass for anyone who types it.
static CRAWLERS: &[CrawlerSpec] = &[
    CrawlerSpec {
        // Googlebot, plus the Search Console live-test fetcher, Google's
        // shopping/other crawlers, the AdsBot family and its fetchers.
        family: "google",
        ua_tokens: &[
            "googlebot",
            "google-inspectiontool",
            "storebot-google",
            "googleother",
            "google-extended",
            "adsbot-google",
            "apis-google",
            "feedfetcher-google",
        ],
        feeds: &[
            "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
            "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
            "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json",
        ],
        // Not `.googleusercontent.com`: every Google Cloud VM has a PTR there
        // that resolves back, which made it a Googlebot pass for anyone.
        dns_suffixes: &[".googlebot.com", ".google.com"],
        sail: None,
    },
    CrawlerSpec {
        family: "bing",
        ua_tokens: &["bingbot", "adidxbot", "msnbot", "bingpreview"],
        feeds: &["https://www.bing.com/toolbox/bingbot.json"],
        dns_suffixes: &[".search.msn.com"],
        sail: None,
    },
    CrawlerSpec {
        // No reverse DNS: DuckDuckBot's addresses have no PTR records.
        family: "duckduckgo",
        ua_tokens: &["duckduckbot", "duckduckgo-favicons-bot"],
        feeds: &["https://duckduckgo.com/duckduckbot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "apple",
        ua_tokens: &["applebot"],
        feeds: &["https://search.developer.apple.com/applebot.json"],
        dns_suffixes: &[".applebot.apple.com"],
        sail: None,
    },
    CrawlerSpec {
        family: "openai-gptbot",
        ua_tokens: &["gptbot"],
        feeds: &["https://openai.com/gptbot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "openai-searchbot",
        ua_tokens: &["oai-searchbot"],
        feeds: &["https://openai.com/searchbot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "openai-user",
        ua_tokens: &["chatgpt-user"],
        feeds: &["https://openai.com/chatgpt-user.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "perplexity-bot",
        ua_tokens: &["perplexitybot"],
        feeds: &["https://www.perplexity.ai/perplexitybot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "perplexity-user",
        ua_tokens: &["perplexity-user"],
        feeds: &["https://www.perplexity.ai/perplexity-user.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "commoncrawl",
        ua_tokens: &["ccbot"],
        feeds: &["https://index.commoncrawl.org/ccbot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "ahrefs",
        ua_tokens: &["ahrefsbot", "ahrefssiteaudit"],
        feeds: &["https://api.ahrefs.com/v3/public/crawler-ip-ranges"],
        dns_suffixes: &[".ahrefs.com", ".ahrefs.net"],
        sail: None,
    },
    CrawlerSpec {
        // DuckDuckGo's AI answers fetcher, its list published apart from
        // DuckDuckBot's (the two were the same on 2026-12-19)
        family: "duckassistbot",
        ua_tokens: &["duckassistbot"],
        feeds: &["https://duckduckgo.com/duckassistbot.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "mistral-user",
        ua_tokens: &["mistralai-user"],
        feeds: &["https://mistral.ai/mistralai-user-ips.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        // ClaudeBot, Claude-User and Claude-SearchBot: one list for the three
        family: "anthropic",
        ua_tokens: &["claudebot", "claude-user", "claude-searchbot"],
        feeds: &["https://claude.com/crawling/bots.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        // Anthropic's hosted browser, acting for a user; its addresses in
        // Anthropic's SAIL document, the service marked exhaustive
        family: "anthropic-claude-agent",
        ua_tokens: &["claude-agent"],
        feeds: &[],
        dns_suffixes: &[],
        sail: Some(SailSource {
            url: "https://claude.com/.well-known/sail",
            service: "Claude-Agent",
        }),
    },
    CrawlerSpec {
        // Amazon's crawler, its search agent and the fetches an Amazon
        // customer asks for: each with its own published list
        family: "amazonbot",
        ua_tokens: &["amazonbot"],
        feeds: &["https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "amazon-searchbot",
        ua_tokens: &["amzn-searchbot"],
        feeds: &["https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        family: "amazon-user",
        ua_tokens: &["amzn-user"],
        feeds: &["https://amzndevresources.com/amazonbot/amznuser-ip-addresses.json"],
        dns_suffixes: &[],
        sail: None,
    },
    CrawlerSpec {
        // You.com's crawler: its addresses reverse-resolve under
        // search.you.com and forward-confirm (it signs with Web Bot Auth as
        // well, which web_bot_auth verifies on its own)
        family: "you-youbot",
        ua_tokens: &["youbot"],
        feeds: &[],
        dns_suffixes: &[".search.you.com"],
        sail: None,
    },
    CrawlerSpec {
        family: "yandex",
        ua_tokens: &["yandexbot", "yandeximages", "yandexaccessibilitybot"],
        feeds: &[],
        dns_suffixes: &[".yandex.ru", ".yandex.net", ".yandex.com"],
        sail: None,
    },
    CrawlerSpec {
        family: "baidu",
        ua_tokens: &["baiduspider"],
        feeds: &[],
        dns_suffixes: &[".baidu.com", ".baidu.jp"],
        sail: None,
    },
];

/// Each family's published ranges, as last fetched.
type PublishedRanges = HashMap<&'static str, Arc<[IpNet]>>;

/// A SAIL service as last read: its prefixes, whether the publisher says it
/// sends from nowhere else, and until when the document may be relied on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SailService {
    nets: Arc<[IpNet]>,
    exhaustive: bool,
    valid_until: std::time::SystemTime,
}

/// The SAIL services read, by family. Kept apart from [`PublishedRanges`]: a
/// SAIL document speaks to a claimed identity from an address, never to an
/// address alone (section 7), so these never make an address a crawler's
/// whatever it claims ([`CrawlerVerifier::verified_address`]).
type SailServices = HashMap<&'static str, SailService>;

/// The largest SAIL document (section 4.1).
const MAX_SAIL_BYTES: usize = 512 * 1024;
/// The longest `expires_after` honoured (section 4.3).
const MAX_SAIL_EXPIRES_AFTER: u64 = 2_592_000;

/// Match a User-Agent against the known crawler families.
/// Case-insensitive substring search that does not allocate.
///
/// `str::contains` is case-sensitive, so matching a lowercase token meant
/// lowercasing the whole User-Agent first -- a heap allocation on every request,
/// for a scan that almost always finds nothing. The tokens in `CRAWLERS` are all
/// lowercase ASCII, so comparing each window with `eq_ignore_ascii_case` gives
/// the same answer with no allocation.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    // Compare on the first byte before the full window: most windows differ
    // there, and this keeps the common miss to one comparison per position.
    let first = n[0];
    h.windows(n.len())
        .any(|w| (w[0] | 0x20) == first && w.eq_ignore_ascii_case(n))
}

/// Clients that wear a crawler's name but run on the person's own machine,
/// marked in the User-Agent: (family, the name they wear, their mark). Claude
/// Code fetches with `Claude-User (claude-code/<version>; ...)` from wherever
/// it runs, which no list Anthropic publishes covers, so such a name cannot be
/// checked by its address: [`CrawlerVerdict::Unverifiable`], never a spoofer.
const CLIENT_TOKENS: &[(&str, &str, &str)] = &[("anthropic", "claude-user", "claude-code/")];

/// Whether the User-Agent is a client on the person's own machine wearing a
/// name of `spec`'s family ([`CLIENT_TOKENS`]).
fn client_on_own_machine(spec: &CrawlerSpec, user_agent: &str) -> bool {
    CLIENT_TOKENS.iter().any(|(family, name, mark)| {
        *family == spec.family
            && contains_ignore_ascii_case(user_agent, name)
            && contains_ignore_ascii_case(user_agent, mark)
    })
}

fn spec_for_user_agent(user_agent: &str) -> Option<&'static CrawlerSpec> {
    CRAWLERS.iter().find(|spec| {
        spec.ua_tokens
            .iter()
            .any(|token| contains_ignore_ascii_case(user_agent, token))
    })
}

#[derive(Clone, Copy)]
struct CacheEntry {
    verdict: CrawlerVerdict,
    /// `None` while a background check is in flight.
    expires: Option<Instant>,
}

/// Cache of crawler verification results, keyed by client address.
pub struct CrawlerVerifier {
    cache: Arc<DashMap<IpAddr, CacheEntry>>,
    /// The operators' published ranges; empty until loaded or fetched.
    ranges: Arc<ArcSwap<PublishedRanges>>,
    /// The SAIL services read; empty until loaded or fetched.
    sail: Arc<ArcSwap<SailServices>>,
    /// Set when no async runtime is available (unit tests, startup probes), in
    /// which case verification runs inline instead of being spawned.
    inline: bool,
    /// Lookups running now (MAX_LOOKUPS)
    lookups: Arc<std::sync::atomic::AtomicUsize>,
    /// When the table was last swept (SWEEP_GAP)
    swept: Arc<parking_lot::Mutex<Option<Instant>>>,
}

impl Default for CrawlerVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl CrawlerVerifier {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(DashMap::new()),
            ranges: Arc::new(ArcSwap::from_pointee(PublishedRanges::new())),
            sail: Arc::new(ArcSwap::from_pointee(SailServices::new())),
            inline: false,
            lookups: Arc::default(),
            swept: Arc::default(),
        }
    }

    /// A verifier that also checks the operators' published ranges: loaded
    /// from `cache` now, then fetched every six hours and written back to it.
    /// Needs a Tokio runtime to refresh; without one it uses the cache alone.
    pub fn with_published_ranges(cache: &Path) -> Self {
        let verifier = Self::new();
        if let Some((loaded, sail)) = read_ranges_cache(cache) {
            info!(
                "Crawler ranges loaded from {}: {} families, {} SAIL services",
                cache.display(),
                loaded.len(),
                sail.len()
            );
            verifier.ranges.store(Arc::new(loaded));
            verifier.sail.store(Arc::new(sail));
        }
        spawn_range_refresh(
            verifier.ranges.clone(),
            verifier.sail.clone(),
            cache.to_path_buf(),
        );
        verifier
    }

    /// Build a verifier that resolves synchronously. For tests only — a
    /// blocking DNS lookup must never happen on a request path.
    #[cfg(test)]
    pub fn new_inline() -> Self {
        Self {
            cache: Arc::new(DashMap::new()),
            ranges: Arc::new(ArcSwap::from_pointee(PublishedRanges::new())),
            sail: Arc::new(ArcSwap::from_pointee(SailServices::new())),
            inline: true,
            lookups: Arc::default(),
            swept: Arc::default(),
        }
    }

    /// Classify a request. Never blocks: an unknown address schedules its own
    /// lookup and reports [`CrawlerVerdict::Pending`] until that lands.
    pub fn classify(&self, ip: IpAddr, user_agent: Option<&str>) -> CrawlerVerdict {
        let Some(spec) = user_agent.and_then(spec_for_user_agent) else {
            return CrawlerVerdict::NotClaimed;
        };

        // A client on the person's own machine: no published list covers
        // where it runs, so its address neither backs the name nor refutes it
        if user_agent.is_some_and(|ua| client_on_own_machine(spec, ua)) {
            return CrawlerVerdict::Unverifiable;
        }

        // A SAIL service (section 7): on its prefixes, confirmed; off them,
        // refuted only where the publisher says it sends from nowhere else;
        // a document lapsed past its expiry is not relied on.
        if spec.sail.is_some() {
            let verdict = match self.sail.load().get(spec.family) {
                Some(svc) if svc.valid_until > std::time::SystemTime::now() => {
                    if svc.nets.iter().any(|net| net.contains(&ip)) {
                        CrawlerVerdict::Verified
                    } else if svc.exhaustive {
                        CrawlerVerdict::Rejected
                    } else {
                        CrawlerVerdict::Unverifiable
                    }
                }
                _ => CrawlerVerdict::Unverifiable,
            };
            if verdict != CrawlerVerdict::Unverifiable {
                self.remember(ip, verdict);
            }
            return verdict;
        }

        // The operator's published ranges, when loaded, decide at once.
        if let Some(nets) = self.ranges.load().get(spec.family) {
            if nets.iter().any(|net| net.contains(&ip)) {
                self.remember(ip, CrawlerVerdict::Verified);
                return CrawlerVerdict::Verified;
            }
            if spec.dns_suffixes.is_empty() {
                self.remember(ip, CrawlerVerdict::Rejected);
                return CrawlerVerdict::Rejected;
            }
            // Outside the ranges, but this operator also has a DNS contract:
            // a feed can lag a new range, so DNS has the final say.
        } else if spec.dns_suffixes.is_empty() {
            // Verifiable only by its ranges, and they are not loaded: the
            // claim cannot be checked, which is not to say it is false
            return CrawlerVerdict::Unverifiable;
        }

        if let Some(entry) = self.cache.get(&ip) {
            match entry.expires {
                // A check is still running.
                None => return CrawlerVerdict::Pending,
                Some(deadline) if deadline > Instant::now() => return entry.verdict,
                // Expired — fall through and re-verify.
                Some(_) => {}
            }
        }

        // Room for one more address, and a lookup free to verify it: without
        // both the claim is not verified now, and the request is an ordinary
        // client's (MAX_ENTRIES, MAX_LOOKUPS)
        if !self.room_for_another() {
            return CrawlerVerdict::NotClaimed;
        }
        let Some(lookup) = LookupSlot::take(&self.lookups) else {
            return CrawlerVerdict::NotClaimed;
        };

        // Claim the slot before spawning so a burst from one address schedules
        // exactly one lookup rather than one per request.
        use dashmap::mapref::entry::Entry;
        match self.cache.entry(ip) {
            Entry::Occupied(mut occupied) => {
                let current = *occupied.get();
                match current.expires {
                    None => return CrawlerVerdict::Pending,
                    Some(deadline) if deadline > Instant::now() => return current.verdict,
                    Some(_) => occupied.insert(CacheEntry {
                        verdict: CrawlerVerdict::Pending,
                        expires: None,
                    }),
                };
            }
            Entry::Vacant(vacant) => {
                vacant.insert(CacheEntry {
                    verdict: CrawlerVerdict::Pending,
                    expires: None,
                });
            }
        }

        let cache = Arc::clone(&self.cache);
        let suffixes = spec.dns_suffixes;

        if self.inline {
            let verdict = verify_reverse_dns(ip, suffixes);
            cache.insert(ip, finished_entry(verdict));
            return verdict;
        }

        // `spawn_blocking` because getnameinfo/getaddrinfo block the thread.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    // Held until the verdict is in: a lookup counts while it runs
                    let _lookup = lookup;
                    let verdict =
                        match tokio::task::spawn_blocking(move || verify_reverse_dns(ip, suffixes))
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                warn!("Crawler verification task for {} failed: {}", ip, e);
                                CrawlerVerdict::Rejected
                            }
                        };
                    cache.insert(ip, finished_entry(verdict));
                });
            }
            Err(_) => {
                // No runtime (startup verification harness). Resolve inline
                // rather than leaving the entry pinned at Pending forever.
                let verdict = verify_reverse_dns(ip, suffixes);
                cache.insert(ip, finished_entry(verdict));
                return verdict;
            }
        }

        CrawlerVerdict::Pending
    }

    /// The family a User-Agent claims, where it claims one.
    pub fn claimed_family(user_agent: &str) -> Option<&'static str> {
        spec_for_user_agent(user_agent).map(|s| s.family)
    }

    /// Replace a SAIL service (tests).
    #[cfg(test)]
    fn set_sail(&self, family: &'static str, nets: &[&str], exhaustive: bool, valid_for: Duration) {
        let mut map = (**self.sail.load()).clone();
        map.insert(
            family,
            SailService {
                nets: nets.iter().map(|n| n.parse().unwrap()).collect(),
                exhaustive,
                valid_until: std::time::SystemTime::now() + valid_for,
            },
        );
        self.sail.store(Arc::new(map));
    }

    /// Record a verdict decided from the published ranges, so that
    /// [`Self::cached_verdict`] (callers with no User-Agent) knows it too.
    /// Writes only when the cache does not already say so.
    fn remember(&self, ip: IpAddr, verdict: CrawlerVerdict) {
        let current = self.cache.get(&ip).map(|e| *e);
        let fresh = current
            .is_some_and(|e| e.verdict == verdict && e.expires.is_some_and(|d| d > Instant::now()));
        if !fresh && (current.is_some() || self.room_for_another()) {
            self.cache.insert(ip, finished_entry(verdict));
        }
    }

    /// Replace the published ranges (tests).
    #[cfg(test)]
    pub(crate) fn set_ranges(&self, family: &'static str, nets: &[&str]) {
        let mut map = (**self.ranges.load()).clone();
        map.insert(family, nets.iter().map(|n| n.parse().unwrap()).collect());
        self.ranges.store(Arc::new(map));
    }

    /// Whether `ip` is a crawler operator's own address, whatever its
    /// User-Agent says.
    ///
    /// It is, inside a range the operator publishes, or once a request that
    /// named the crawler proved it and the verdict is still cached. A search
    /// engine renders pages in a headless browser from the same addresses:
    /// Bing's renderer sends `HeadlessChrome/...` with no bingbot token, and
    /// the beacons the rendered page fires must not be taken for a scraper's.
    /// Never schedules a lookup.
    pub fn verified_address(&self, ip: IpAddr) -> bool {
        self.ranges
            .load()
            .values()
            .any(|nets| nets.iter().any(|net| net.contains(&ip)))
            || self.cached_verdict(ip) == Some(CrawlerVerdict::Verified)
    }

    /// Read a previously established verdict without scheduling a lookup.
    ///
    /// For call sites that have an address but no User-Agent — the error-rate
    /// auto-blocker, for instance, which only sees a status code. Returns
    /// `None` when nothing is cached or the entry has expired.
    pub fn cached_verdict(&self, ip: IpAddr) -> Option<CrawlerVerdict> {
        let entry = self.cache.get(&ip)?;
        match entry.expires {
            None => Some(CrawlerVerdict::Pending),
            Some(deadline) if deadline > Instant::now() => Some(entry.verdict),
            Some(_) => None,
        }
    }

    /// Whether the table can take another address: under its cap, or under
    /// it again once swept, at most once a SWEEP_GAP. A table still full of
    /// live entries takes no more until some expire.
    fn room_for_another(&self) -> bool {
        if self.cache.len() < MAX_ENTRIES {
            return true;
        }
        {
            let mut swept = self.swept.lock();
            if swept.is_some_and(|at| at.elapsed() < SWEEP_GAP) {
                return false;
            }
            *swept = Some(Instant::now());
        }
        self.prune_if_needed();
        self.cache.len() < MAX_ENTRIES
    }

    /// Drop expired entries once the map grows past its cap.
    fn prune_if_needed(&self) {
        if self.cache.len() <= MAX_ENTRIES {
            return;
        }
        let now = Instant::now();
        self.cache
            .retain(|_, entry| entry.expires.is_none_or(|deadline| deadline > now));

        // Still oversized means the entries are live, not stale: shed the
        // rejections first, since those are the spoof traffic.
        if self.cache.len() > MAX_ENTRIES {
            self.cache
                .retain(|_, entry| entry.verdict != CrawlerVerdict::Rejected);
        }
    }
}

/// The prefixes of one published feed: `{"prefixes": [{"ipv4Prefix": "a/n"},
/// {"ipv6Prefix": "b/m"}]}`, the shape every operator here uses; a bare
/// address (Amazon's lists name hosts, not networks) is its host's network.
/// Unparseable entries are skipped; an unparseable document is None.
pub(crate) fn parse_feed(body: &[u8]) -> Option<Vec<IpNet>> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let prefixes = doc.get("prefixes")?.as_array()?;
    Some(
        prefixes
            .iter()
            .filter_map(|p| {
                p.get("ipv4Prefix")
                    .or_else(|| p.get("ipv6Prefix"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| {
                        let s = s.trim();
                        s.parse::<IpNet>()
                            .ok()
                            .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
                    })
            })
            .map(|net| net.trunc())
            .collect(),
    )
}

/// The cache file: `{"generated_at": ..., "families": {"google": ["a/n", ...]},
/// "sail": {"anthropic-claude-agent": {"prefixes": [...], "exhaustive": true,
/// "valid_until": "..."}}, "fetched": {"google": "<when its list was last
/// fetched whole>", ...}}`. Families this build does not know are ignored,
/// and a SAIL service past its validity is dropped. `fetched` says how
/// current each list a name is checked against is: a finding that rests on
/// one says so (the fleet's classifier reads this file).
fn read_ranges_cache(path: &Path) -> Option<(PublishedRanges, SailServices)> {
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let mut sail = SailServices::new();
    if let Some(services) = doc.get("sail").and_then(|v| v.as_object()) {
        for spec in CRAWLERS.iter().filter(|s| s.sail.is_some()) {
            let Some(entry) = services.get(spec.family) else {
                continue;
            };
            let valid_until = entry
                .get("valid_until")
                .and_then(|v| v.as_str())
                .and_then(|t| t.parse::<jiff::Timestamp>().ok())
                .and_then(system_time);
            let Some(valid_until) = valid_until.filter(|t| *t > std::time::SystemTime::now())
            else {
                continue;
            };
            let nets: Vec<IpNet> = entry
                .get("prefixes")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str()?.parse().ok())
                .collect();
            sail.insert(
                spec.family,
                SailService {
                    nets: nets.into(),
                    exhaustive: entry.get("exhaustive").and_then(serde_json::Value::as_bool)
                        == Some(true),
                    valid_until,
                },
            );
        }
    }
    let families = doc.get("families")?.as_object()?;
    let mut map = PublishedRanges::new();
    for spec in CRAWLERS.iter().filter(|s| !s.feeds.is_empty()) {
        let Some(list) = families.get(spec.family).and_then(|v| v.as_array()) else {
            continue;
        };
        let nets: Vec<IpNet> = list
            .iter()
            .filter_map(|v| v.as_str()?.parse().ok())
            .collect();
        if !nets.is_empty() {
            map.insert(spec.family, nets.into());
        }
    }
    (!map.is_empty() || !sail.is_empty()).then_some((map, sail))
}

/// When each family's list was last fetched whole, as the cache file has it.
fn read_fetched(path: &Path) -> std::collections::BTreeMap<String, String> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|doc| doc.get("fetched").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

fn now_utc() -> String {
    jiff::Timestamp::now()
        .display_with_offset(jiff::tz::Offset::UTC)
        .to_string()
}

fn write_ranges_cache(
    path: &Path,
    ranges: &PublishedRanges,
    sail: &SailServices,
    fetched: &std::collections::BTreeMap<String, String>,
) -> std::io::Result<()> {
    let families: serde_json::Map<String, serde_json::Value> = ranges
        .iter()
        .map(|(family, nets)| {
            let list = nets
                .iter()
                .map(|n| serde_json::Value::String(n.to_string()));
            (
                (*family).to_string(),
                serde_json::Value::Array(list.collect()),
            )
        })
        .collect();
    let services: serde_json::Map<String, serde_json::Value> = sail
        .iter()
        .map(|(family, svc)| {
            let until = jiff::Timestamp::try_from(svc.valid_until)
                .map(|t| t.display_with_offset(jiff::tz::Offset::UTC).to_string())
                .unwrap_or_default();
            (
                (*family).to_string(),
                serde_json::json!({
                    "prefixes": svc.nets.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "exhaustive": svc.exhaustive,
                    "valid_until": until,
                }),
            )
        })
        .collect();
    // Only the lists held: a family dropped is not said to be current
    let fetched: std::collections::BTreeMap<&String, &String> = fetched
        .iter()
        .filter(|(family, _)| {
            ranges.contains_key(family.as_str()) || sail.contains_key(family.as_str())
        })
        .collect();
    let doc = serde_json::json!({
        "generated_at": now_utc(),
        "families": families,
        "sail": services,
        "fetched": fetched,
    });
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Written whole and renamed, so a reader never sees half a file, and
    // readable by all whatever the umask: a fleet's classifier reads it
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&doc)?)?;
    readable_by_all(&tmp)?;
    std::fs::rename(&tmp, path)
}

/// Give `path` mode 0644 (where modes are Unix's): a state file another
/// account reads, published data and nothing secret, whose mode must not
/// be the writing process's umask.
pub(crate) fn readable_by_all(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// When the range refresh runs, and which families each pass fetches: every
/// family every [`RANGES_REFRESH`], and between those only the families whose
/// feeds failed, from [`RANGES_RETRY`] after the failure, doubling each time.
/// A retry never moves the full refresh.
struct RefreshSchedule {
    next_full: Instant,
    retry: Duration,
    failed: Vec<&'static str>,
}

impl RefreshSchedule {
    fn new(now: Instant) -> Self {
        Self {
            next_full: now,
            retry: RANGES_RETRY,
            failed: Vec::new(),
        }
    }

    /// Start a pass: whether it is the full one (and if so, when the next is).
    fn begin(&mut self, now: Instant) -> bool {
        let full = now >= self.next_full;
        if full {
            self.next_full = now + RANGES_REFRESH;
        }
        full
    }

    /// Whether a pass fetches `family`.
    fn due(&self, full: bool, family: &str) -> bool {
        full || self.failed.contains(&family)
    }

    /// End a pass with the families whose feeds failed; how long to wait.
    fn end(&mut self, failed: Vec<&'static str>, now: Instant) -> Duration {
        let until_full = self.next_full.saturating_duration_since(now);
        self.failed = failed;
        if self.failed.is_empty() {
            self.retry = RANGES_RETRY;
            until_full
        } else {
            let wait = self.retry.min(until_full);
            self.retry = (self.retry * 2).min(RANGES_REFRESH);
            wait
        }
    }
}

/// Fetch every family's feeds now and every [`RANGES_REFRESH`] after, and a
/// failed family sooner ([`RefreshSchedule`]). A family is replaced only when
/// all of its feeds were fetched and parsed: one failed feed must not drop the
/// ranges the others cover, and until it is fetched the family keeps the
/// ranges it had.
fn spawn_range_refresh(
    ranges: Arc<ArcSwap<PublishedRanges>>,
    sail: Arc<ArcSwap<SailServices>>,
    cache: PathBuf,
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("pqcrypta-proxy crawler-range refresh (+https://pqcrypta.com/pqcproxy/)")
            .build()
            .unwrap_or_default();
        let mut schedule = RefreshSchedule::new(Instant::now());
        // When each list was last fetched whole, across restarts
        let mut fetched = read_fetched(&cache);
        loop {
            let full = schedule.begin(Instant::now());
            let mut next = (**ranges.load()).clone();
            let mut next_sail = (**sail.load()).clone();
            let mut refreshed = Vec::new();
            let mut failed = Vec::new();
            // SAIL services: on every full pass, after a failure, and before a
            // document's validity runs out (section 5: a holder refreshes
            // within expires_after and does not rely on a lapsed copy)
            let now_wall = std::time::SystemTime::now();
            let due_sail: Vec<&CrawlerSpec> = CRAWLERS
                .iter()
                .filter(|s| {
                    s.sail.is_some()
                        && (schedule.due(full, s.family)
                            || next_sail.get(s.family).is_none_or(|svc| {
                                svc.valid_until
                                    .duration_since(now_wall)
                                    .is_ok_and(|left| left < SAIL_REFRESH_AHEAD)
                                    || svc.valid_until <= now_wall
                            }))
                })
                .collect();
            for spec in due_sail {
                let Some(source) = spec.sail else { continue };
                match fetch_sail(source).await {
                    Ok(svc) => {
                        refreshed.push(format!("{} {} (SAIL)", spec.family, svc.nets.len()));
                        next_sail.insert(spec.family, svc);
                        fetched.insert(spec.family.to_string(), now_utc());
                    }
                    Err(e) => {
                        warn!("Crawler ranges: {} failed: {}", source.url, e);
                        // A lapsed document is not relied on
                        if next_sail
                            .get(spec.family)
                            .is_some_and(|svc| svc.valid_until <= now_wall)
                        {
                            next_sail.remove(spec.family);
                        }
                        failed.push(spec.family);
                    }
                }
            }
            for spec in CRAWLERS
                .iter()
                .filter(|s| !s.feeds.is_empty() && schedule.due(full, s.family))
            {
                let mut nets = Vec::new();
                let mut complete = true;
                for url in spec.feeds {
                    match fetch_feed(&client, url).await {
                        Ok(feed) if !feed.is_empty() => nets.extend(feed),
                        Ok(_) => {
                            warn!("Crawler ranges: {} listed no prefixes", url);
                            complete = false;
                        }
                        Err(e) => {
                            warn!("Crawler ranges: {} failed: {}", url, e);
                            complete = false;
                        }
                    }
                }
                if complete {
                    nets.sort();
                    nets.dedup();
                    refreshed.push(format!("{} {}", spec.family, nets.len()));
                    next.insert(spec.family, nets.into());
                    fetched.insert(spec.family.to_string(), now_utc());
                } else {
                    failed.push(spec.family);
                }
            }
            if !refreshed.is_empty() {
                info!("Crawler ranges refreshed: {}", refreshed.join(", "));
                if let Err(e) = write_ranges_cache(&cache, &next, &next_sail, &fetched) {
                    warn!("Crawler ranges: could not write {}: {}", cache.display(), e);
                }
                ranges.store(Arc::new(next));
            }
            sail.store(Arc::new(next_sail.clone()));
            let wait = schedule.end(failed, Instant::now());
            // Woken in time to refresh the SAIL document that lapses first
            let wait = next_sail
                .values()
                .filter_map(|svc| {
                    svc.valid_until
                        .duration_since(std::time::SystemTime::now())
                        .ok()
                })
                .map(|left| left.saturating_sub(SAIL_REFRESH_AHEAD))
                .fold(wait, Duration::min)
                .max(Duration::from_secs(60));
            if !schedule.failed.is_empty() {
                info!(
                    "Crawler ranges: {} kept as they were; fetched again in {} s",
                    schedule.failed.join(", "),
                    wait.as_secs()
                );
            }
            tokio::time::sleep(wait).await;
        }
    });
}

/// A timestamp as the system clock's time, where it is after the epoch.
fn system_time(t: jiff::Timestamp) -> Option<std::time::SystemTime> {
    let secs = u64::try_from(t.as_second()).ok()?;
    let nanos = u32::try_from(t.subsec_nanosecond()).ok()?;
    Some(std::time::UNIX_EPOCH + Duration::new(secs, nanos))
}

/// How long before a SAIL document lapses it is fetched again.
const SAIL_REFRESH_AHEAD: Duration = Duration::from_mins(10);

async fn fetch_sail(source: SailSource) -> Result<SailService, String> {
    // Section 3: HTTPS only, at most five redirects, each to HTTPS
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("pqcrypta-proxy crawler-range refresh (+https://pqcrypta.com/pqcproxy/)")
        .build()
        .map_err(|e| Chain(&e).to_string())?;
    let resp = client
        .get(source.url)
        .send()
        .await
        .map_err(|e| Chain(&e).to_string())?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("answered {}", resp.status()));
    }
    if resp.url().scheme() != "https" {
        return Err("redirected off HTTPS".into());
    }
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_SAIL_BYTES as u64)
    {
        return Err("larger than a SAIL document".into());
    }
    let body = resp.bytes().await.map_err(|e| Chain(&e).to_string())?;
    if body.len() > MAX_SAIL_BYTES {
        return Err("larger than a SAIL document".into());
    }
    parse_sail(&body, source.service, std::time::SystemTime::now())
}

/// Whether a SAIL prefix lies in globally reachable unicast space (section
/// 4.4.2): not special-purpose, multicast, IPv4-embedding, or a
/// transition or shared-anycast block.
fn sail_prefix_permitted(net: &IpNet) -> bool {
    let reserved: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/96",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:3::/32",
        "2001:4:112::/48",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    !reserved.iter().any(|r| {
        let r: IpNet = r.parse().expect("a listed block");
        r.contains(&net.network()) || net.contains(&r.network())
    })
}

/// An identifier (section 4.3.1): an RFC 9110 token of at most 128 characters.
fn sail_identifier(v: &toml::Value) -> Option<String> {
    let s = v.as_str()?;
    let ok = !s.is_empty()
        && s.chars().count() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    ok.then(|| s.to_ascii_lowercase())
}

fn sail_prefixes(table: &toml::Table, v6: bool) -> Result<Vec<IpNet>, String> {
    let key = if v6 { "ipv6_prefixes" } else { "ipv4_prefixes" };
    let Some(list) = table.get(key) else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("{key} is not an array"))?;
    list.iter()
        .map(|v| {
            let text = v
                .as_str()
                .ok_or_else(|| format!("{key}: not a string"))?
                .trim();
            let net: IpNet = if text.contains('/') {
                text.parse()
                    .map_err(|_| format!("{key}: {text} is malformed"))?
            } else {
                let ip: IpAddr = text
                    .parse()
                    .map_err(|_| format!("{key}: {text} is malformed"))?;
                IpNet::from(ip)
            };
            if matches!(net, IpNet::V6(_)) != v6 {
                return Err(format!("{key}: {text} is in the wrong family"));
            }
            // Section 4.4.1: host bits set are cleared
            let net = net.trunc();
            if !sail_prefix_permitted(&net) {
                return Err(format!("{key}: {text} is not globally reachable unicast"));
            }
            Ok(net)
        })
        .collect()
}

/// One service of a SAIL document (draft-kelley-webbotauth-sail-00), the
/// document validated whole (section 4.2: an invalid one is ignored entire).
pub(crate) fn parse_sail(
    body: &[u8],
    service: &str,
    received: std::time::SystemTime,
) -> Result<SailService, String> {
    if body.len() > MAX_SAIL_BYTES {
        return Err("larger than a SAIL document".into());
    }
    let text = std::str::from_utf8(body).map_err(|_| "not UTF-8".to_string())?;
    let doc: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| format!("not TOML: {e}"))?;
    if doc.get("schema").and_then(toml::Value::as_str) != Some("draft-kelley-webbotauth-sail-00") {
        return Err("not a draft-kelley-webbotauth-sail-00 document".into());
    }
    let instant = |v: &toml::Value| -> Option<std::time::SystemTime> {
        match v {
            toml::Value::Datetime(d)
                if d.offset.is_some() && d.date.is_some() && d.time.is_some() =>
            {
                d.to_string()
                    .parse::<jiff::Timestamp>()
                    .ok()
                    .and_then(system_time)
            }
            _ => None,
        }
    };
    let modified = doc.get("modified").and_then(instant).ok_or("no modified")?;
    let expires = doc
        .get("expires")
        .map(|v| instant(v).ok_or("expires is not a date-time"));
    let after = doc.get("expires_after").map(|v| {
        v.as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .map(|n| received + Duration::from_secs(n.min(MAX_SAIL_EXPIRES_AFTER)))
            .ok_or("expires_after is not a count of seconds")
    });
    let valid_until = match (expires, after) {
        (None, None) => return Err("neither expires nor expires_after".into()),
        (Some(e), None) => e?,
        (None, Some(a)) => a?,
        (Some(e), Some(a)) => e?.min(a?),
    };
    if doc.get("expires").is_some() && valid_until <= modified {
        return Err("expires is not later than modified".into());
    }
    // Prefix sets, by name
    let mut sets: HashMap<String, (Vec<IpNet>, bool)> = HashMap::new();
    for entry in doc
        .get("prefix_sets")
        .map(|v| v.as_array().ok_or("prefix_sets is not an array"))
        .transpose()?
        .into_iter()
        .flatten()
    {
        let table = entry.as_table().ok_or("a prefix set is not a table")?;
        let name = table
            .get("name")
            .and_then(sail_identifier)
            .ok_or("a prefix set's name")?;
        let mut nets = sail_prefixes(table, false)?;
        nets.extend(sail_prefixes(table, true)?);
        let exclusive = table
            .get("exclusive")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        if sets.insert(name, (nets, exclusive)).is_some() {
            return Err("duplicate prefix-set name".into());
        }
    }
    let mut found = None;
    let mut names = std::collections::HashSet::new();
    for entry in doc
        .get("services")
        .map(|v| v.as_array().ok_or("services is not an array"))
        .transpose()?
        .into_iter()
        .flatten()
    {
        let table = entry.as_table().ok_or("a service is not a table")?;
        let name = table
            .get("name")
            .and_then(sail_identifier)
            .ok_or("a service's name")?;
        if !names.insert(name.clone()) {
            return Err("duplicate service name".into());
        }
        let mut nets = sail_prefixes(table, false)?;
        nets.extend(sail_prefixes(table, true)?);
        for set in table
            .get("prefix_sets")
            .map(|v| {
                v.as_array()
                    .ok_or("a service's prefix_sets is not an array")
            })
            .transpose()?
            .into_iter()
            .flatten()
        {
            let set = sail_identifier(set).ok_or("a prefix-set reference")?;
            let (set_nets, _) = sets.get(&set).ok_or("a dangling prefix-set reference")?;
            nets.extend(set_nets.iter().copied());
        }
        if name == service.to_ascii_lowercase() {
            nets.sort();
            nets.dedup();
            found = Some(SailService {
                nets: nets.into(),
                exhaustive: table
                    .get("exhaustive")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false),
                valid_until,
            });
        }
    }
    found.ok_or_else(|| format!("no service {service}"))
}

async fn fetch_feed(client: &reqwest::Client, url: &str) -> Result<Vec<IpNet>, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| Chain(&e).to_string())?;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_FEED_BYTES as u64)
    {
        return Err("larger than an address list".into());
    }
    let body = resp.bytes().await.map_err(|e| Chain(&e).to_string())?;
    if body.len() > MAX_FEED_BYTES {
        return Err("larger than an address list".into());
    }
    parse_feed(&body).ok_or_else(|| "not a prefix list".into())
}

fn finished_entry(verdict: CrawlerVerdict) -> CacheEntry {
    let ttl = match verdict {
        CrawlerVerdict::Verified => VERIFIED_TTL,
        _ => REJECTED_TTL,
    };
    CacheEntry {
        verdict,
        expires: Some(Instant::now() + ttl),
    }
}

/// The verification itself: PTR lookup, suffix check, then forward confirmation.
///
/// Blocking. Callers must keep it off the request path.
fn verify_reverse_dns(ip: IpAddr, allowed_suffixes: &[&str]) -> CrawlerVerdict {
    let hostname = match dns_lookup::lookup_addr(&ip) {
        Ok(name) => name.to_ascii_lowercase(),
        Err(e) => {
            debug!("Crawler check: no PTR for {} ({})", ip, e);
            return CrawlerVerdict::Rejected;
        }
    };

    // `lookup_addr` yields the address back as a string when no PTR exists.
    if hostname == ip.to_string() {
        debug!("Crawler check: {} has no PTR record", ip);
        return CrawlerVerdict::Rejected;
    }

    // Compare against ".googlebot.com" rather than "googlebot.com" so that a
    // lookalike registration such as "evil-googlebot.com" cannot match.
    let suffix_ok = allowed_suffixes
        .iter()
        .any(|suffix| hostname.ends_with(suffix));
    if !suffix_ok {
        warn!(
            "Crawler check: {} claims a crawler UA but PTR is {} (not an allowed domain)",
            ip, hostname
        );
        return CrawlerVerdict::Rejected;
    }

    // Forward confirmation. Without this step, anyone able to set a PTR record
    // on their own address space could name themselves *.googlebot.com.
    match dns_lookup::lookup_host(&hostname) {
        Ok(addrs) => {
            // lookup_host yields an iterator; collect so the address list can be
            // both tested and reported.
            let addrs: Vec<IpAddr> = addrs.into_iter().collect();
            if addrs.contains(&ip) {
                debug!("Crawler check: {} verified as {}", ip, hostname);
                CrawlerVerdict::Verified
            } else {
                warn!(
                    "Crawler check: {} PTR {} does not resolve back (got {:?})",
                    ip, hostname, addrs
                );
                CrawlerVerdict::Rejected
            }
        }
        Err(e) => {
            debug!(
                "Crawler check: forward lookup of {} failed ({})",
                hostname, e
            );
            CrawlerVerdict::Rejected
        }
    }
}

#[cfg(test)]
mod tests {
    /// With every lookup busy, or the table full of live verdicts, a new
    /// address that claims a crawler is an ordinary client: no lookup is
    /// scheduled and nothing is added
    #[test]
    fn a_claim_with_no_room_to_verify_it_is_an_ordinary_client() {
        let ua = Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)");
        let busy = CrawlerVerifier::new();
        busy.lookups
            .store(MAX_LOOKUPS, std::sync::atomic::Ordering::SeqCst);
        let ip: IpAddr = "2001:db8::77".parse().unwrap();
        assert_eq!(busy.classify(ip, ua), CrawlerVerdict::NotClaimed);
        assert!(busy.cache.is_empty(), "nothing pending without a lookup");

        let full = CrawlerVerifier::new();
        for n in 0..MAX_ENTRIES {
            let addr = IpAddr::V6(std::net::Ipv6Addr::from(
                0x2001_0db8_0001_u128 << 80 | n as u128,
            ));
            full.cache
                .insert(addr, finished_entry(CrawlerVerdict::Rejected));
        }
        assert_eq!(full.classify(ip, ua), CrawlerVerdict::NotClaimed);
        assert_eq!(full.cache.len(), MAX_ENTRIES, "no more than the cap");
        // A known address is still answered from the table
        let known = IpAddr::V6(std::net::Ipv6Addr::from(0x2001_0db8_0001_u128 << 80));
        assert_eq!(full.classify(known, ua), CrawlerVerdict::Rejected);
    }

    #[test]
    fn user_agent_matching_is_case_insensitive_without_allocating() {
        // The lowercase path this replaced used `to_ascii_lowercase()` on every
        // request; these assert the hand-rolled search agrees with it.
        assert!(spec_for_user_agent("Mozilla/5.0 (compatible; Googlebot/2.1)").is_some());
        assert!(spec_for_user_agent("mozilla/5.0 (compatible; googlebot/2.1)").is_some());
        assert!(spec_for_user_agent("MOZILLA/5.0 (COMPATIBLE; GOOGLEBOT/2.1)").is_some());
        assert!(spec_for_user_agent("BingBot/2.0").is_some());
        assert!(spec_for_user_agent("bInGbOt/2.0").is_some());

        assert!(spec_for_user_agent("").is_none());
        assert!(spec_for_user_agent("curl/8.5.0").is_none());
        assert!(spec_for_user_agent("h2load nghttp2/1.64.0").is_none());
        // A token that is a prefix of nothing present must not match.
        assert!(spec_for_user_agent("googlebo").is_none());
    }

    #[test]
    fn contains_ignore_ascii_case_matches_the_lowercasing_it_replaced() {
        for (hay, needle) in [
            ("Googlebot", "googlebot"),
            ("xxGOOGLEBOTxx", "googlebot"),
            ("aaa", "aaa"),
            ("aab", "aaa"),
            ("", "x"),
            ("short", "muchlongerneedle"),
            ("AbC", ""),
        ] {
            assert_eq!(
                contains_ignore_ascii_case(hay, needle),
                hay.to_ascii_lowercase().contains(needle),
                "{hay:?} contains {needle:?}"
            );
        }
    }

    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn matches_googlebot_user_agents() {
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; Google-InspectionTool/1.0)",
            "Mozilla/5.0 (compatible; GoogleOther)",
        ] {
            let spec = spec_for_user_agent(ua).expect("should match google");
            assert_eq!(spec.family, "google");
            assert!(spec.dns_suffixes.contains(&".googlebot.com"));
        }
    }

    #[test]
    fn matches_other_engines() {
        assert!(spec_for_user_agent("compatible; bingbot/2.0").is_some());
        assert!(spec_for_user_agent("DuckDuckBot/1.1").is_some());
        assert!(spec_for_user_agent("Applebot/0.1").is_some());
    }

    #[test]
    fn ignores_ordinary_browsers() {
        assert!(spec_for_user_agent(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36"
        )
        .is_none());
        assert!(spec_for_user_agent("curl/8.5.0").is_none());
    }

    #[test]
    fn no_user_agent_is_not_a_crawler() {
        let verifier = CrawlerVerifier::new_inline();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(verifier.classify(ip, None), CrawlerVerdict::NotClaimed);
        assert_eq!(
            verifier.classify(ip, Some("Mozilla/5.0")),
            CrawlerVerdict::NotClaimed
        );
    }

    #[test]
    fn spoofed_googlebot_from_unrelated_address_is_rejected() {
        let verifier = CrawlerVerifier::new_inline();
        // TEST-NET-1: reserved, guaranteed to have no googlebot.com PTR.
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        assert_eq!(
            verifier.classify(ip, Some("Mozilla/5.0 (compatible; Googlebot/2.1)")),
            CrawlerVerdict::Rejected
        );
    }

    #[test]
    fn lookalike_domain_does_not_satisfy_the_suffix_check() {
        // The suffix list is matched with a leading dot precisely so that a
        // registered lookalike cannot pass.
        let suffixes = &[".googlebot.com"];
        let hostname = "crawl-66-249-68-1.evil-googlebot.com";
        assert!(!suffixes.iter().any(|s| hostname.ends_with(s)));
    }

    #[test]
    fn published_ranges_verify_without_dns() {
        let verifier = CrawlerVerifier::new_inline();
        // DuckDuckBot's real address: no PTR, so DNS alone rejected it
        verifier.set_ranges("duckduckgo", &["20.191.45.212/32", "40.88.21.235/32"]);
        let ua = Some("DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)");
        let ip: IpAddr = "20.191.45.212".parse().unwrap();
        assert_eq!(verifier.classify(ip, ua), CrawlerVerdict::Verified);
        // Known to callers without a User-Agent too
        assert_eq!(verifier.cached_verdict(ip), Some(CrawlerVerdict::Verified));

        // Outside the ranges, and no DNS contract to fall back on
        let other: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(verifier.classify(other, ua), CrawlerVerdict::Rejected);
    }

    #[test]
    fn a_family_without_dns_is_unverifiable_until_its_ranges_load() {
        // Not a spoofer: nothing to check the claim against yet
        let verifier = CrawlerVerifier::new_inline();
        let ip: IpAddr = "20.191.45.212".parse().unwrap();
        assert_eq!(
            verifier.classify(ip, Some("DuckDuckBot/1.1")),
            CrawlerVerdict::Unverifiable
        );
        verifier.set_ranges("duckduckgo", &["20.191.45.212/32"]);
        assert_eq!(
            verifier.classify(ip, Some("DuckDuckBot/1.1")),
            CrawlerVerdict::Verified
        );
    }

    /// Anthropic's SAIL document as served on 2026-12-19 (its prefixes cut)
    const ANTHROPIC_SAIL: &str = r#"schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "agentic-browser-use"
exclusive     = true
ipv4_prefixes = [
  "136.71.21.147",
  "34.31.25.14",
  "153.61.208.16",
]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
exhaustive  = true
prefix_sets = ["agentic-browser-use"]
"#;

    #[test]
    fn a_sail_service_is_read_with_its_prefixes_and_expiry() {
        let now = std::time::SystemTime::now();
        let svc = parse_sail(ANTHROPIC_SAIL.as_bytes(), "claude-agent", now).unwrap();
        assert_eq!(svc.nets.len(), 3);
        assert!(svc.exhaustive);
        assert_eq!(svc.valid_until, now + Duration::from_secs(3600));
        assert!(parse_sail(ANTHROPIC_SAIL.as_bytes(), "Claude-Robot", now).is_err());
    }

    #[test]
    fn an_invalid_sail_document_is_ignored_entire() {
        let now = std::time::SystemTime::now();
        for (what, broken) in [
            (
                "private prefix",
                ANTHROPIC_SAIL.replace("34.31.25.14", "10.0.0.1"),
            ),
            (
                "wrong family",
                ANTHROPIC_SAIL.replace("\"34.31.25.14\"", "\"2001:4860::1\""),
            ),
            (
                "no expiry",
                ANTHROPIC_SAIL.replace("expires_after = 3600  # seconds", ""),
            ),
            (
                "dangling set",
                ANTHROPIC_SAIL.replace(
                    "prefix_sets = [\"agentic-browser-use\"]",
                    "prefix_sets = [\"other\"]",
                ),
            ),
            ("schema", ANTHROPIC_SAIL.replace("sail-00", "sail-99")),
            ("not toml", "schema = ".to_string()),
        ] {
            assert!(
                parse_sail(broken.as_bytes(), "Claude-Agent", now).is_err(),
                "{what}"
            );
        }
        // expires_after is capped at 30 days
        let long = ANTHROPIC_SAIL.replace("3600", "99999999");
        let svc = parse_sail(long.as_bytes(), "Claude-Agent", now).unwrap();
        assert_eq!(svc.valid_until, now + Duration::from_hours(720));
    }

    #[test]
    fn a_sail_claim_is_confirmed_on_its_prefixes_and_refuted_only_where_exhaustive() {
        let verifier = CrawlerVerifier::new_inline();
        let ua = Some("Mozilla/5.0 (compatible; Claude-Agent/1.0) Chrome/141.0");
        let on: IpAddr = "34.31.25.14".parse().unwrap();
        let off: IpAddr = "198.51.100.9".parse().unwrap();
        assert_eq!(
            verifier.classify(off, ua),
            CrawlerVerdict::Unverifiable,
            "nothing read yet"
        );
        verifier.set_sail(
            "anthropic-claude-agent",
            &["34.31.25.14/32"],
            true,
            Duration::from_secs(3600),
        );
        assert_eq!(verifier.classify(on, ua), CrawlerVerdict::Verified);
        assert_eq!(verifier.classify(off, ua), CrawlerVerdict::Rejected);
        // Not exhaustive: off the list is no refutation
        verifier.set_sail(
            "anthropic-claude-agent",
            &["34.31.25.14/32"],
            false,
            Duration::from_secs(3600),
        );
        assert_eq!(verifier.classify(off, ua), CrawlerVerdict::Unverifiable);
        // A lapsed document is not relied on
        verifier.set_sail(
            "anthropic-claude-agent",
            &["34.31.25.14/32"],
            true,
            Duration::ZERO,
        );
        assert_eq!(verifier.classify(off, ua), CrawlerVerdict::Unverifiable);
        // An address is never a SAIL service's on its own
        verifier.set_sail(
            "anthropic-claude-agent",
            &["34.31.25.14/32"],
            true,
            Duration::from_secs(3600),
        );
        let fresh = CrawlerVerifier::new_inline();
        fresh.set_sail(
            "anthropic-claude-agent",
            &["34.31.25.14/32"],
            true,
            Duration::from_secs(3600),
        );
        assert!(!fresh.verified_address(on));
    }

    #[test]
    fn anthropics_crawlers_are_checked_against_one_list() {
        let verifier = CrawlerVerifier::new_inline();
        verifier.set_ranges("anthropic", &["216.73.216.0/22"]);
        let theirs: IpAddr = "216.73.216.10".parse().unwrap();
        let other: IpAddr = "198.51.100.9".parse().unwrap();
        for ua in [
            "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            "Claude-User/1.0",
            "Claude-SearchBot/1.0",
        ] {
            assert_eq!(
                verifier.classify(theirs, Some(ua)),
                CrawlerVerdict::Verified,
                "{ua}"
            );
        }
        let fresh = CrawlerVerifier::new_inline();
        fresh.set_ranges("anthropic", &["216.73.216.0/22"]);
        assert_eq!(
            fresh.classify(other, Some("ClaudeBot/1.0")),
            CrawlerVerdict::Rejected
        );
        assert_eq!(
            CrawlerVerifier::claimed_family("Mozilla/5.0 (compatible; DuckAssistBot/1.2)"),
            Some("duckassistbot")
        );
    }

    #[test]
    fn claude_code_is_a_client_on_the_persons_own_machine() {
        // Claude Code fetches from the machine it runs on: off Anthropic's
        // list, and no spoofer for it; the same name without the mark, or
        // the mark on another of Anthropic's names, is checked as before
        let verifier = CrawlerVerifier::new_inline();
        verifier.set_ranges("anthropic", &["216.73.216.0/22"]);
        let home: IpAddr = "198.51.100.9".parse().unwrap();
        let code = "Claude-User (claude-code/2.1.287; +https://support.anthropic.com/)";
        assert_eq!(
            verifier.classify(home, Some(code)),
            CrawlerVerdict::Unverifiable
        );
        let fresh = CrawlerVerifier::new_inline();
        fresh.set_ranges("anthropic", &["216.73.216.0/22"]);
        assert_eq!(
            fresh.classify(home, Some("Claude-User/1.0; +Claude-User@anthropic.com")),
            CrawlerVerdict::Rejected
        );
        let other = CrawlerVerifier::new_inline();
        other.set_ranges("anthropic", &["216.73.216.0/22"]);
        assert_eq!(
            other.classify(home, Some("ClaudeBot/1.0 (claude-code/2.1.287)")),
            CrawlerVerdict::Rejected
        );
    }

    #[test]
    fn amazons_lists_name_hosts_and_are_read_as_their_networks() {
        // Amazon's lists give bare addresses under "ipv4Prefix": each is its
        // host's network, not an entry to skip (all skipped, every Amazonbot
        // request would be off an empty list)
        let body = br#"{"creationTime":"2026-12-16T19:00:32+00:00","prefixes":[
            {"ipv4Prefix":"100.24.149.244"},{"ipv4Prefix":"52.70.240.0/24"},
            {"ipv6Prefix":"2600:1f18::1"},{"ipv4Prefix":"not an address"}]}"#;
        let nets = parse_feed(body).unwrap();
        assert_eq!(nets.len(), 3);
        let host: IpAddr = "100.24.149.244".parse().unwrap();
        let beside: IpAddr = "100.24.149.245".parse().unwrap();
        assert!(nets[0].contains(&host) && !nets[0].contains(&beside));
        assert!(nets[2].contains(&"2600:1f18::1".parse::<IpAddr>().unwrap()));

        let ua = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1) Chrome/119.0 Safari/537.36";
        let verifier = CrawlerVerifier::new_inline();
        verifier.set_ranges("amazonbot", &["100.24.149.244/32"]);
        assert_eq!(verifier.classify(host, Some(ua)), CrawlerVerdict::Verified);
        let fresh = CrawlerVerifier::new_inline();
        fresh.set_ranges("amazonbot", &["100.24.149.244/32"]);
        assert_eq!(fresh.classify(beside, Some(ua)), CrawlerVerdict::Rejected);
        assert_eq!(
            CrawlerVerifier::claimed_family("Amzn-SearchBot/0.1"),
            Some("amazon-searchbot")
        );
        assert_eq!(
            CrawlerVerifier::claimed_family("Amzn-User/0.1"),
            Some("amazon-user")
        );
        assert_eq!(
            CrawlerVerifier::claimed_family(
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; YouBot/1.0; +https://docs.you.com/youbot; env:prod)"
            ),
            Some("you-youbot")
        );
    }

    #[test]
    fn google_cloud_vms_are_not_googlebot() {
        // Every GCP VM resolves under googleusercontent.com, forward-confirmed
        for spec in CRAWLERS {
            assert!(
                !spec
                    .dns_suffixes
                    .iter()
                    .any(|s| s.ends_with("googleusercontent.com")),
                "{} accepts googleusercontent.com",
                spec.family
            );
        }
    }

    #[test]
    fn feeds_parse_both_address_families() {
        let body = br#"{"creationTime":"2026-10-05T14:47:00","prefixes":[
            {"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"},
            {"ipv4Prefix":"not a prefix"},{"other":"x"}]}"#;
        let nets = parse_feed(body).unwrap();
        assert_eq!(nets.len(), 2);
        assert!(nets[0].contains(&"66.249.64.9".parse::<IpAddr>().unwrap()));
        assert!(parse_feed(b"<html>").is_none());
        assert!(parse_feed(br#"{"no":"prefixes"}"#).is_none());
    }

    #[test]
    fn the_cache_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crawler-ranges.json");
        let mut map = PublishedRanges::new();
        map.insert("bing", vec!["157.55.39.0/24".parse().unwrap()].into());
        map.insert("not-a-family", vec!["192.0.2.0/24".parse().unwrap()].into());
        let mut sail = SailServices::new();
        let svc = |valid_for: Duration| SailService {
            nets: vec!["34.31.25.14/32".parse().unwrap()].into(),
            exhaustive: true,
            valid_until: std::time::SystemTime::now() + valid_for,
        };
        sail.insert("anthropic-claude-agent", svc(Duration::from_secs(3600)));
        let fetched: std::collections::BTreeMap<String, String> = [
            ("bing", "2026-12-20T06:37:00Z"),
            ("anthropic-claude-agent", "2026-12-20T06:30:00Z"),
            ("openai-user", "2026-12-19T00:00:00Z"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        write_ranges_cache(&path, &map, &sail, &fetched).unwrap();
        // When each list held was fetched; not one this file does not hold
        let back_fetched = read_fetched(&path);
        assert_eq!(
            back_fetched.get("bing").map(String::as_str),
            Some("2026-12-20T06:37:00Z")
        );
        assert!(back_fetched.contains_key("anthropic-claude-agent"));
        assert!(!back_fetched.contains_key("openai-user"));
        let (back, back_sail) = read_ranges_cache(&path).unwrap();
        assert_eq!(back.len(), 1, "unknown families are dropped");
        assert!(back["bing"][0].contains(&"157.55.39.59".parse::<IpAddr>().unwrap()));
        let claude = &back_sail["anthropic-claude-agent"];
        assert!(claude.exhaustive && claude.nets.len() == 1);
        // A lapsed document is not read back
        sail.insert("anthropic-claude-agent", svc(Duration::ZERO));
        write_ranges_cache(&path, &map, &sail, &fetched).unwrap();
        assert!(read_ranges_cache(&path).unwrap().1.is_empty());
    }

    #[test]
    fn an_operators_address_is_verified_whatever_its_user_agent() {
        let verifier = CrawlerVerifier::new_inline();
        verifier.set_ranges("bing", &["40.77.177.0/24"]);
        let renderer: IpAddr = "40.77.177.38".parse().unwrap();
        // Bing's renderer names no crawler, so classify cannot verify it
        assert_eq!(
            verifier.classify(
                renderer,
                Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/146.0.7680.165 Safari/537.36")
            ),
            CrawlerVerdict::NotClaimed
        );
        assert!(verifier.verified_address(renderer));
        assert!(!verifier.verified_address("192.0.2.7".parse().unwrap()));
        // An address proven by a request that named the crawler counts too,
        // while its verdict is cached
        let proven: IpAddr = "198.51.100.4".parse().unwrap();
        verifier.remember(proven, CrawlerVerdict::Verified);
        assert!(verifier.verified_address(proven));
        let refused: IpAddr = "198.51.100.5".parse().unwrap();
        verifier.remember(refused, CrawlerVerdict::Rejected);
        assert!(!verifier.verified_address(refused));
    }

    /// A state file another account reads is made readable by all,
    /// whatever mode the writing process's umask gave it.
    #[cfg(unix)]
    #[test]
    fn a_state_file_others_read_is_readable_by_all() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crawler-ranges.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        readable_by_all(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn every_family_has_a_way_to_verify() {
        for spec in CRAWLERS {
            assert!(
                !spec.feeds.is_empty() || !spec.dns_suffixes.is_empty() || spec.sail.is_some(),
                "{} cannot be verified",
                spec.family
            );
        }
    }

    #[test]
    fn verdict_is_cached_after_first_lookup() {
        let verifier = CrawlerVerifier::new_inline();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 43));
        let ua = Some("Mozilla/5.0 (compatible; Googlebot/2.1)");
        assert_eq!(verifier.classify(ip, ua), CrawlerVerdict::Rejected);
        assert!(verifier.cache.get(&ip).is_some());
        // Second call is served from cache and must agree.
        assert_eq!(verifier.classify(ip, ua), CrawlerVerdict::Rejected);
    }

    #[test]
    fn a_failed_family_is_fetched_again_sooner_and_the_full_refresh_stays_put() {
        let start = Instant::now();
        let mut schedule = RefreshSchedule::new(start);

        // The first pass is the full one; every family is due
        assert!(schedule.begin(start));
        assert!(schedule.due(true, "bing"));
        assert!(schedule.due(true, "duckduckbot"));
        // One feed failed: retried in RANGES_RETRY, then twice that, and so on
        assert_eq!(schedule.end(vec!["duckduckbot"], start), RANGES_RETRY);
        let t1 = start + RANGES_RETRY;
        assert!(!schedule.begin(t1));
        assert!(schedule.due(false, "duckduckbot"));
        assert!(!schedule.due(false, "bing"));
        assert_eq!(schedule.end(vec!["duckduckbot"], t1), RANGES_RETRY * 2);
        let t2 = t1 + RANGES_RETRY * 2;
        assert!(!schedule.begin(t2));
        assert_eq!(schedule.end(vec!["duckduckbot"], t2), RANGES_RETRY * 4);

        // Once it answers, the wait is to the full refresh, which did not move
        let t3 = t2 + RANGES_RETRY * 4;
        assert!(!schedule.begin(t3));
        assert_eq!(
            schedule.end(Vec::new(), t3),
            (start + RANGES_REFRESH).saturating_duration_since(t3)
        );
        let full = start + RANGES_REFRESH;
        assert!(schedule.begin(full));
        assert!(schedule.due(true, "bing"));
        // and a later failure starts again from RANGES_RETRY
        assert_eq!(schedule.end(vec!["bing"], full), RANGES_RETRY);
    }

    #[test]
    fn a_retry_never_waits_past_the_full_refresh() {
        let start = Instant::now();
        let mut schedule = RefreshSchedule::new(start);
        assert!(schedule.begin(start));
        let mut now = start;
        let mut waits = Vec::new();
        // A feed that keeps failing: the waits double, but each ends by the
        // full refresh, and the full refresh comes on time
        while now < start + RANGES_REFRESH {
            let wait = schedule.end(vec!["duckduckbot"], now);
            assert!(now + wait <= start + RANGES_REFRESH);
            waits.push(wait);
            now += wait;
            if now < start + RANGES_REFRESH {
                assert!(!schedule.begin(now));
            }
        }
        assert!(waits.windows(2).take(3).all(|w| w[1] == w[0] * 2));
        assert!(schedule.begin(now));
        assert_eq!(now, start + RANGES_REFRESH);
    }
}
