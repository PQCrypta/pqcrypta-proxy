// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admin HTTP API for health, metrics, config reload, and graceful shutdown
//!
//! Endpoints:
//! - GET /health - Health check
//! - GET /metrics - Prometheus metrics
//! - POST /reload - Reload configuration
//! - POST /shutdown - Graceful shutdown
//! - GET /config - Read-only config view

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use subtle::ConstantTimeEq;

use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info, warn};

use crate::acme::{AcmeService, AcmeStatusInfo};
use crate::audit_logger::{AuditEvent, AuditLogger};
use crate::config::{AdminConfig, ConfigManager};
use crate::load_balancer::LoadBalancer;
use crate::metrics::MetricsRegistry;
use crate::ocsp::{OcspService, OcspStatusInfo};
use crate::proxy::BackendPool;
use crate::rate_limiter::{AdvancedRateLimiter, RateLimiterSnapshot};
use crate::tls::{CertificateInfo, TlsProvider};

/// Admin API state
pub struct AdminState {
    /// Configuration manager
    pub config_manager: Arc<ConfigManager>,
    /// TLS provider
    pub tls_provider: Arc<TlsProvider>,
    /// Backend pool
    pub backend_pool: Arc<BackendPool>,
    /// OCSP service (optional)
    pub ocsp_service: Option<Arc<OcspService>>,
    /// ACME service (optional)
    pub acme_service: Option<Arc<RwLock<AcmeService>>>,
    /// Rate limiter (optional)
    pub rate_limiter: Option<Arc<AdvancedRateLimiter>>,
    /// Shutdown signal sender
    pub shutdown_tx: mpsc::Sender<()>,
    /// Server start time
    pub start_time: Instant,
    /// Comprehensive metrics registry — the single source of connection and
    /// request counts.  Two `RwLock<u64>` "legacy" counters used to live here
    /// and were read by three health endpoints, but nothing in the codebase
    /// ever incremented them, so every health response reported zero traffic on
    /// a busy proxy.  The registry beside them had the real numbers all along.
    pub metrics: Arc<MetricsRegistry>,
    /// Structured audit logger for security-relevant events
    pub audit_logger: Option<Arc<AuditLogger>>,
    /// Shared load balancer (provides canary control across all listeners)
    pub load_balancer: Option<Arc<LoadBalancer>>,
    /// Shared security state, for live blocklist inspection and unblocking
    pub security: Option<crate::security::SecurityState>,
}

/// Admin API server
pub struct AdminServer {
    config: AdminConfig,
    state: Arc<AdminState>,
}

impl AdminServer {
    /// Create a new admin server
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        config: AdminConfig,
        config_manager: Arc<ConfigManager>,
        tls_provider: Arc<TlsProvider>,
        backend_pool: Arc<BackendPool>,
        ocsp_service: Option<Arc<OcspService>>,
        acme_service: Option<Arc<RwLock<AcmeService>>>,
        rate_limiter: Option<Arc<AdvancedRateLimiter>>,
        shutdown_tx: mpsc::Sender<()>,
        metrics: Option<Arc<MetricsRegistry>>,
        audit_logger: Option<Arc<AuditLogger>>,
        load_balancer: Option<Arc<LoadBalancer>>,
        security: Option<crate::security::SecurityState>,
    ) -> Self {
        let metrics = metrics.unwrap_or_else(|| Arc::new(MetricsRegistry::new()));

        let state = Arc::new(AdminState {
            config_manager,
            tls_provider,
            backend_pool,
            ocsp_service,
            acme_service,
            rate_limiter,
            shutdown_tx,
            start_time: Instant::now(),
            metrics,
            audit_logger,
            load_balancer,
            security,
        });

        Self { config, state }
    }

    /// Run the admin HTTP server until `shutdown` resolves.
    ///
    /// The shutdown future is mandatory rather than optional: `axum::serve`
    /// without `with_graceful_shutdown` never returns, so a caller that awaits
    /// the server task can never make progress past it.  That is precisely the
    /// bug this signature exists to make unrepresentable — every restart used
    /// to stall in `stop-sigterm` until systemd sent SIGKILL, which killed
    /// in-flight connections and skipped the connection-drain loop entirely.
    pub async fn run(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<()> {
        if !self.config.enabled {
            info!("Admin API disabled");
            return Ok(());
        }

        // SEC-A03: require_mtls used to refuse to start because the listener
        // had no TLS at all. It serves TLS 1.3 with a required client
        // certificate now; the config is built before binding so a missing
        // certificate or CA stops startup rather than leaving the API open.
        let mtls = if self.config.require_mtls {
            let path = |p: &Option<std::path::PathBuf>, what: &str| {
                p.clone().ok_or_else(|| {
                    anyhow::anyhow!("Admin API: require_mtls = true but no {what} is configured")
                })
            };
            let config = crate::tls::admin_server_config(
                &path(&self.config.tls_cert_path, "certificate")?,
                &path(&self.config.tls_key_path, "private key")?,
                &path(&self.config.client_ca_path, "client CA")?,
            )?;
            Some(axum_server::tls_rustls::RustlsConfig::from_config(
                Arc::new(config),
            ))
        } else {
            None
        };

        let addr = self.config.socket_addr()?;

        // SEC-A02: Warn loudly when the admin API is bound to a non-loopback address
        // because all admin traffic — including the Bearer token — is transmitted as
        // plain HTTP.  Operators who need remote admin access should place the proxy
        // behind a TLS-terminating tunnel (e.g. SSH port-forward or WireGuard).
        let is_loopback = addr.ip().is_loopback();
        if !is_loopback && mtls.is_none() {
            warn!(
                "⚠️  Admin API is bound to {} (non-loopback) without TLS. \
                 All admin traffic including auth tokens is transmitted in cleartext. \
                 Consider restricting bind_address to 127.0.0.1 or using a TLS tunnel \
                 for remote admin access.",
                addr
            );
        }

        // P1-fix: Refuse to start when require_loopback = true (default) and the
        // admin bind address is not loopback.  Operators who need remote admin
        // access must set [admin] require_loopback = false and accept the risk of
        // transmitting Bearer tokens in cleartext (or place a TLS tunnel in front).
        if self.config.require_loopback && !is_loopback && mtls.is_none() {
            return Err(anyhow::anyhow!(
                "Admin API: bind address {} is not loopback and require_loopback = true. \
                 Set [admin] require_loopback = false to allow non-loopback binds, \
                 or restrict bind_address to 127.0.0.1 / ::1.",
                addr
            ));
        }

        // SR-03: If no auth_token is configured, generate a random session
        // token, so every startup has token auth active (it changes each
        // restart until the operator pins one). It is written to
        // `generated_token_path`, readable by the proxy's user alone; only
        // that path is logged.
        let effective_token: Option<String> = match &self.config.auth_token {
            Some(t) => Some(t.clone()),
            // Under mTLS the client certificate is the credential; a token is
            // checked when configured and not invented when it is not.
            None if mtls.is_some() => {
                info!("Admin API: mTLS enabled and no auth_token set; the client certificate authenticates");
                None
            }
            None => {
                // 48 letters and digits, each drawn evenly from the 62
                // (285 bits), from AWS-LC's generator
                let token = crate::secure_random::alphanumeric(48);
                // SEC-06: the token goes to a file only its owner reads, never
                // to a log or a console: a service's stderr is its journal.
                let path = &self.config.generated_token_path;
                match crate::staged_file::write_atomic(path, &format!("{token}\n"), true) {
                    Ok(()) => warn!(
                        "Admin API: no auth_token configured; generated a session token, \
                         written to {} (mode 0600). Set auth_token in [admin] to keep one \
                         across restarts.",
                        path.display()
                    ),
                    Err(e) => error!(
                        "Admin API: no auth_token configured, and the generated token could \
                         not be written to {}: {:#}. Token authentication cannot succeed \
                         until auth_token is set in [admin].",
                        path.display(),
                        e
                    ),
                }
                Some(token)
            }
        };

        // SEC-005 / AUD-10 / F-08: Build the auth state with per-IP and global
        // failed-attempt trackers plus the exponential back-off counter.
        let auth_state = Arc::new(AdminAuthState {
            allowed_ips: self.config.allowed_ips.clone(),
            auth_token: effective_token,
            hmac_secret: self.config.hmac_secret.clone(),
            metrics_token: self.config.metrics_token.clone(),
            hmac_nonce_store: Arc::new(crate::tls_acceptor::HmacNonceStore::for_timestamp_skew(
                ADMIN_HMAC_WINDOW_SECS,
            )),
            failed_attempts: Arc::new(DashMap::new()),
            global_failure_count: Arc::new(AtomicU32::new(0)),
            global_cooldown_until: Arc::new(RwLock::new(None)),
            global_cooldown_count: Arc::new(AtomicU32::new(0)),
            config_manager: Some(self.state.config_manager.clone()),
            audit_logger: self.state.audit_logger.clone(),
        });

        // F-14: Endpoint-level cooldown state to prevent ACME/OCSP quota exhaustion.
        let endpoint_cooldowns = Arc::new(EndpointCooldowns {
            acme_renew_last: Arc::new(RwLock::new(None)),
            ocsp_refresh_last: Arc::new(RwLock::new(None)),
        });

        // SEC-007: Background eviction task — removes entries whose rate-limit
        // window has long expired so the map cannot grow without bound under a
        // rotating source-IP scan.  Runs every ADMIN_AUTH_WINDOW; removes entries
        // older than 2× the window (i.e. entries that have been idle for at least
        // two full windows and therefore have no active lockout effect).
        {
            let map = Arc::clone(&auth_state.failed_attempts);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(ADMIN_AUTH_WINDOW);
                loop {
                    interval.tick().await;
                    let cutoff = Instant::now()
                        .checked_sub(ADMIN_AUTH_WINDOW * 2)
                        .unwrap_or_else(Instant::now);
                    map.retain(|_, (_, window_start)| *window_start > cutoff);
                }
            });
        }

        let state = self.state.clone();

        // F-03: Split the router into a public tier and an authenticated tier.
        //
        // Public endpoints (no auth required):
        //   GET /health   — used by load balancer and container health probes.
        //                   Liveness only, {"status":"healthy"}: the version,
        //                   traffic counters and backend states are the
        //                   authenticated /metrics, /metrics/json and /backends'.
        //
        // All other endpoints require the Bearer token and are subject to per-IP
        // and global brute-force lockout via auth_middleware.
        let public_routes = Router::new()
            .route("/health", get(health_handler))
            .with_state(state.clone());

        let protected_routes = Router::new()
            .route("/metrics", get(metrics_handler))
            .route("/metrics/json", get(metrics_json_handler))
            .route("/metrics/errors", get(metrics_errors_handler))
            .route("/metrics/paths", get(metrics_paths_handler))
            .route("/reload", post(reload_handler))
            .route("/shutdown", post(shutdown_handler))
            .route("/config", get(config_handler))
            .route("/backends", get(backends_handler))
            .route("/tls", get(tls_handler))
            .route("/ocsp", get(ocsp_handler))
            .route(
                "/ocsp/refresh",
                post({
                    let cd = Arc::clone(&endpoint_cooldowns);
                    move |s| ocsp_refresh_handler_with_cooldown(s, cd)
                }),
            )
            .route("/acme", get(acme_handler))
            .route(
                "/acme/renew",
                post({
                    let cd = Arc::clone(&endpoint_cooldowns);
                    move |s| acme_renew_handler_with_cooldown(s, cd)
                }),
            )
            .route("/ratelimit", get(ratelimit_handler))
            .route("/ratelimit/reset/{key}", post(ratelimit_reset_handler))
            .route("/blocklist/block/{ip}", post(blocklist_block_handler))
            .route("/security/status", get(security_status_handler))
            .route("/security/geoip/{ip}", get(security_geoip_handler))
            .route("/security/fingerprints", get(security_fingerprints_handler))
            .route("/security/threats", get(security_threats_handler))
            .route("/waf/explain", post(waf_explain_handler))
            .route("/health/quic", get(health_quic_handler))
            .route("/health/webtransport", get(health_webtransport_handler))
            .route("/canary", get(canary_handler))
            .route("/canary/suspend/{server_id}", post(canary_suspend_handler))
            .route("/canary/resume/{server_id}", post(canary_resume_handler))
            .route("/canary/weight/{server_id}", post(canary_weight_handler))
            .route("/pools", get(pools_handler))
            .route(
                "/pools/{pool}/servers/{server_id}/canary",
                post(pool_canary_handler),
            )
            .route(
                "/pools/{pool}/servers/{server_id}/{action}",
                post(pool_server_handler),
            )
            .route("/blocklist", get(blocklist_handler))
            .route("/blocklist/unblock/{ip}", post(blocklist_unblock_handler))
            .route("/cache", get(cache_stats_handler))
            .route("/cache/purge", post(cache_purge_handler))
            .route("/moq", get(moq_handler))
            .route("/moq/sessions", get(moq_sessions_handler))
            .route("/moq/tracks", get(moq_tracks_handler))
            .route("/moq/namespaces", get(moq_namespaces_handler))
            .route("/pqc/posture", get(pqc_posture_handler))
            .route("/pqc/shadow/reset", post(pqc_shadow_reset_handler))
            .route("/mesh/status", get(mesh_status_handler))
            .route("/mesh/sync", post(mesh_sync_handler))
            .route("/steering", get(steering_handler))
            .layer(axum::middleware::from_fn_with_state(
                auth_state,
                auth_middleware,
            ))
            .with_state(state);

        let app = public_routes
            .merge(protected_routes)
            .layer(TraceLayer::new_for_http());

        if let Some(tls) = mtls {
            info!(
                "Admin API listening on {} (TLS 1.3, client certificate required)",
                addr
            );
            let handle = axum_server::Handle::new();
            let on_shutdown = handle.clone();
            tokio::spawn(async move {
                shutdown.await;
                info!("Admin API shutting down");
                on_shutdown.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
            });
            // NoDelayAcceptor for the same reason as the plain listener below.
            // The socket systemd holds for the address where it passed one
            // (socket activation), as the plain listener takes it.
            return axum_server::from_tcp(crate::inherited::std_tcp_listener(addr)?)?
                .acceptor(
                    axum_server::tls_rustls::RustlsAcceptor::new(tls)
                        .acceptor(axum_server::accept::NoDelayAcceptor),
                )
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .map_err(|e| anyhow::anyhow!("Admin server error: {e}"));
        }

        // Start server
        info!("Admin API listening on {}", addr);
        let listener = crate::inherited::tcp_listener(addr).await?;

        // Unconditionally: the admin API returns small JSON documents, so Nagle
        // has nothing to coalesce here and can only add a delayed-ACK wait.
        let listener = axum::serve::ListenerExt::tap_io(listener, |tcp| {
            if let Err(e) = tcp.set_nodelay(true) {
                debug!("TCP_NODELAY not set on an admin connection: {}", e);
            }
        });
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.await;
            info!("Admin API shutting down");
        })
        .await
        .map_err(|e| anyhow::anyhow!("Admin server error: {e}"))
    }
}

/// SEC-005 / AUD-10 / F-03 / F-08: Shared state for the admin authentication middleware.
///
/// Tracks per-IP failed attempt counts with a sliding 1-minute window so that
/// failing callers are rate-limited. A request carrying the correct token is
/// never refused by any of these counters: the token is checked first.
///
/// AUD-10 adds a *global* failed-auth counter so that distributed attacks from
/// many IPs (each making fewer than ADMIN_AUTH_MAX_FAILURES attempts) are also
/// caught.  When the global counter reaches ADMIN_GLOBAL_MAX_FAILURES a global
/// cooldown is activated.
///
/// F-08: The cooldown doubles on each successive trigger (exponential back-off)
/// from 5 minutes up to 30 minutes.
#[derive(Clone)]
struct AdminAuthState {
    /// Startup values, the fallback when there is no live config (tests) and,
    /// for the token, when a reload leaves `auth_token` unset: removing the
    /// token from the file must never switch authentication off.
    allowed_ips: Vec<String>,
    auth_token: Option<String>,
    /// Proof-of-possession HMAC-SHA256 secret.  When set, every admin request
    /// must carry X-Admin-Signature and X-Admin-Timestamp headers in addition
    /// to the bearer token.
    hmac_secret: Option<String>,
    /// The token that reads the metrics alone, unsigned (`[admin] metrics_token`).
    metrics_token: Option<String>,
    /// Nonce store for admin API HMAC replay protection.
    hmac_nonce_store: Arc<crate::tls_acceptor::HmacNonceStore>,
    /// Map from client IP string → (failure_count, window_start).
    /// Access is lock-free via DashMap.
    failed_attempts: Arc<DashMap<String, (u32, Instant)>>,
    /// AUD-10: Total failed authentication attempts across all IPs since the
    /// last successful auth or cooldown reset.
    global_failure_count: Arc<AtomicU32>,
    /// AUD-10: Optional point in time until which the global cooldown is active.
    global_cooldown_until: Arc<RwLock<Option<Instant>>>,
    /// F-08: Consecutive global cooldown trigger count for exponential back-off.
    /// Resets to 0 on a successful authentication.
    global_cooldown_count: Arc<AtomicU32>,
    /// The live configuration, for [`AdminAuthState::credentials`].
    config_manager: Option<Arc<ConfigManager>>,
    /// Where a refused request is recorded
    audit_logger: Option<Arc<AuditLogger>>,
}

/// The admin credentials in force for one request.
struct AdminCredentials {
    allowed_ips: Vec<String>,
    auth_token: Option<String>,
    hmac_secret: Option<String>,
    metrics_token: Option<String>,
}

/// The routes `[admin] metrics_token` reads: the metrics, and nothing that
/// changes anything.
const METRICS_PATHS: [&str; 4] = [
    "/metrics",
    "/metrics/json",
    "/metrics/errors",
    "/metrics/paths",
];

/// Whether `request` reads the metrics alone (`GET` or `HEAD` of one of
/// [`METRICS_PATHS`]), the one thing the metrics token authorises.
fn reads_metrics_only(request: &axum::extract::Request) -> bool {
    matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) && METRICS_PATHS.contains(&request.uri().path())
}

impl AdminAuthState {
    /// A request refused (its token, or its signature, not accepted): it is
    /// counted against its address and the process, and answered 429 while
    /// either is past its limit, 401 otherwise. Every refusal is counted the
    /// same way, the signature's as the token's.
    fn fail(&self, client_ip: &str, reason: &str) -> axum::response::Response {
        // AUD-10: while the global cooldown is armed, a failing request is
        // refused cheaply and not counted again.
        {
            let cooldown_until = self.global_cooldown_until.read();
            if let Some(until) = *cooldown_until {
                if Instant::now() < until {
                    warn!(
                        "Admin API: global auth cooldown active — rejecting failed auth from {}",
                        client_ip
                    );
                    return StatusCode::TOO_MANY_REQUESTS.into_response();
                }
            }
        }

        // SEC-005: per-IP limit over a sliding window, then record this failure.
        {
            let now = Instant::now();
            let mut entry = self
                .failed_attempts
                .entry(client_ip.to_string())
                .or_insert((0, now));
            let (ref mut count, ref mut window_start) = *entry;
            if now.duration_since(*window_start) >= ADMIN_AUTH_WINDOW {
                *count = 0;
                *window_start = now;
            }
            if *count >= ADMIN_AUTH_MAX_FAILURES {
                warn!(
                    "Admin API: rate limit exceeded for {} ({} failures in 60s) — blocking",
                    client_ip, count
                );
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            *count += 1;
            warn!(
                "Admin API unauthorized access attempt from {} ({}/{})",
                client_ip, *count, ADMIN_AUTH_MAX_FAILURES
            );
        }
        self.refused(client_ip, reason);

        // AUD-10 / F-08: Increment global failure counter and trigger cooldown
        // if threshold hit.  The cooldown duration doubles on each successive
        // trigger (exponential back-off) up to ADMIN_GLOBAL_COOLDOWN_MAX.
        let global = self
            .global_failure_count
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if global >= ADMIN_GLOBAL_MAX_FAILURES {
            let trigger_count = self
                .global_cooldown_count
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            // Exponential back-off: base * 2^(trigger_count-1), capped at max
            let backoff_secs = ADMIN_GLOBAL_COOLDOWN_BASE.as_secs()
                * (1u64 << trigger_count.saturating_sub(1).min(5));
            let cooldown_duration =
                Duration::from_secs(backoff_secs.min(ADMIN_GLOBAL_COOLDOWN_MAX.as_secs()));
            let mut cooldown_until = self.global_cooldown_until.write();
            *cooldown_until = Some(Instant::now() + cooldown_duration);
            self.global_failure_count.store(0, Ordering::Relaxed);
            warn!(
                "Admin API: global failure threshold reached ({} total, trigger #{}) — \
             activating {}s global cooldown for failing requests (F-08 exponential back-off)",
                global,
                trigger_count,
                cooldown_duration.as_secs()
            );
        }
        StatusCode::UNAUTHORIZED.into_response()
    }

    /// A request authenticated whole (its token and, where one is asked,
    /// its signature): its address's refusals and the process's are
    /// cleared. F-08: this also resets the exponential back-off to its base
    /// duration.
    fn succeeded(&self, client_ip: &str) {
        self.failed_attempts.remove(client_ip);
        self.global_failure_count.store(0, Ordering::Relaxed);
        self.global_cooldown_count.store(0, Ordering::Relaxed);
        *self.global_cooldown_until.write() = None;
    }

    /// Record a request the admin API refused, with how many this address
    /// has had refused in the current window.
    fn refused(&self, client_ip: &str, reason: &str) {
        if let Some(audit) = &self.audit_logger {
            audit.log(AuditEvent::AuthFailure {
                ip: client_ip.to_string(),
                reason: reason.to_string(),
                attempt: self
                    .failed_attempts
                    .get(client_ip)
                    .map_or(0, |entry| entry.value().0),
            });
        }
    }

    /// The IP allowlist, token and HMAC secret from the live `[admin]`, so a
    /// reload that rotates one applies to the next request. They were copied
    /// once at startup: a token rotated by editing the config and reloading
    /// stayed valid, and the new one was refused, until the next restart.
    fn credentials(&self) -> AdminCredentials {
        match &self.config_manager {
            Some(manager) => {
                let config = manager.get();
                let admin = &config.admin;
                AdminCredentials {
                    allowed_ips: admin.allowed_ips.clone(),
                    auth_token: admin.auth_token.clone().or_else(|| self.auth_token.clone()),
                    hmac_secret: admin.hmac_secret.clone(),
                    metrics_token: admin.metrics_token.clone(),
                }
            }
            None => AdminCredentials {
                allowed_ips: self.allowed_ips.clone(),
                auth_token: self.auth_token.clone(),
                hmac_secret: self.hmac_secret.clone(),
                metrics_token: self.metrics_token.clone(),
            },
        }
    }
}

/// F-14: Per-endpoint cooldown state for operations that trigger external network
/// calls (ACME certificate renewal, OCSP refresh).  Prevents accidental quota
/// exhaustion through repeated admin API calls.
#[derive(Clone)]
struct EndpointCooldowns {
    /// Last time /acme/renew was triggered.
    acme_renew_last: Arc<RwLock<Option<Instant>>>,
    /// Last time /ocsp/refresh was triggered.
    ocsp_refresh_last: Arc<RwLock<Option<Instant>>>,
}

/// Maximum failed authentication attempts per IP per minute before lockout.
const ADMIN_AUTH_MAX_FAILURES: u32 = 10;
/// How far a signed admin request's X-Admin-Timestamp may be from this
/// server's clock, either way, and how long its nonce is remembered.
const ADMIN_HMAC_WINDOW_SECS: u64 = 300;
/// The largest admin request body read (they are small JSON objects): the
/// signature covers the body, so it is read before the request is handled.
const ADMIN_MAX_BODY: usize = 64 * 1024;
/// Length of the sliding rate-limit window.
const ADMIN_AUTH_WINDOW: Duration = Duration::from_mins(1);
/// AUD-10: Total failures across all IPs before a global cooldown is triggered.
const ADMIN_GLOBAL_MAX_FAILURES: u32 = 50;
/// AUD-10 / F-08: Base duration of the global cooldown once ADMIN_GLOBAL_MAX_FAILURES
/// is reached.  Set to 5 minutes (up from 30 s) to meaningfully deter distributed
/// brute-force attacks where each source IP stays below the per-IP threshold.
/// The cooldown doubles on each successive trigger (exponential back-off) up to
/// ADMIN_GLOBAL_COOLDOWN_MAX.
const ADMIN_GLOBAL_COOLDOWN_BASE: Duration = Duration::from_mins(5);
/// F-08: Maximum cooldown duration after repeated global threshold breaches.
const ADMIN_GLOBAL_COOLDOWN_MAX: Duration = Duration::from_mins(30); // 30 minutes
/// F-14: Minimum interval between successive /acme/renew triggers.
/// Let's Encrypt rate-limits to 50 certs/domain/week; accidental hammering
/// could exhaust that quota.  One call per hour is a safe operational limit.
const ACME_RENEW_COOLDOWN: Duration = Duration::from_hours(1);
/// F-14: Minimum interval between successive /ocsp/refresh triggers.
const OCSP_REFRESH_COOLDOWN: Duration = Duration::from_mins(5);

/// Authentication middleware for admin API
async fn auth_middleware(
    State(auth): State<Arc<AdminAuthState>>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> impl IntoResponse {
    let client_ip = remote_addr.ip().to_string();
    let credentials = auth.credentials();

    // Check IP whitelist
    if !credentials.allowed_ips.is_empty() && !credentials.allowed_ips.contains(&client_ip) {
        warn!("Admin API access denied for IP: {}", client_ip);
        auth.refused(&client_ip, "address not in admin.allowed_ips");
        return StatusCode::FORBIDDEN.into_response();
    }

    let provided_token = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v));

    // The metrics token reads the metrics, unsigned, and does nothing else:
    // on any other route it is a token not accepted, below.
    if let Some(ref metrics_token) = credentials.metrics_token {
        let provided_bytes = provided_token.unwrap_or("").as_bytes();
        let matches: bool = provided_bytes.ct_eq(metrics_token.as_bytes()).into();
        if matches && reads_metrics_only(&request) {
            auth.failed_attempts.remove(&client_ip);
            return next.run(request).await.into_response();
        }
    }

    // Check auth token if configured.
    //
    // The token is evaluated FIRST, and a correct token is never refused.
    // The per-IP limit and the global cooldown used to be checked before it,
    // so while either was armed a caller holding the right token got 429 too
    // — and anything still sending a stale token kept re-arming them. That is
    // what happened after the 2026-09-17 rotation: the metrics collector and
    // Prometheus kept the old token, held the global cooldown at its 30-minute
    // cap for six days, and every client with the new token was locked out
    // with them. The throttles cannot protect the token itself — validate()
    // refuses one shorter than 32 characters, which no request rate
    // enumerates — so what they bound is failure noise, and they now bound
    // only failures.
    if let Some(ref expected_token) = credentials.auth_token {
        // H-3: Constant-time comparison to prevent timing side-channel attacks
        let provided_bytes = provided_token.unwrap_or("").as_bytes();
        let authorized: bool = provided_bytes.ct_eq(expected_token.as_bytes()).into();

        if !authorized {
            return auth.fail(&client_ip, "bearer token not accepted");
        }
    }

    // Proof-of-possession: verify HMAC-SHA256 per-request signature if configured.
    // This runs after bearer-token authorization succeeds so an attacker cannot
    // probe the HMAC path without first holding a valid token.
    if let Some(ref secret) = credentials.hmac_secret {
        let sig = headers
            .get("x-admin-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ts = headers
            .get("x-admin-timestamp")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        // Required: without a nonce a signed request could be sent again,
        // unchanged, for as long as its timestamp is in the window.
        let Some(nonce_val) = headers
            .get("x-admin-nonce")
            .and_then(|v| v.to_str().ok())
            .filter(|n| (8..=128).contains(&n.len()))
        else {
            warn!(
                "Admin API HMAC request from {} carries no usable nonce",
                client_ip
            );
            return auth.fail(&client_ip, "request nonce missing");
        };

        // Validate timestamp freshness (±300 s replay window).
        let ts_u: u64 = ts.parse().unwrap_or(0);
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now_ts.abs_diff(ts_u) > ADMIN_HMAC_WINDOW_SECS {
            warn!(
                "Admin API HMAC timestamp out of {ADMIN_HMAC_WINDOW_SECS}s window from {}",
                client_ip
            );
            return auth.fail(&client_ip, "request signature timestamp outside its window");
        }

        // Sign path + query string, and the body: a signature over the rest
        // alone let a request's body (a canary's weight, which server to
        // promote) be changed on the way.
        let req_path_and_query = {
            let uri = request.uri();
            uri.path_and_query()
                .map(|pq| pq.as_str().to_owned())
                .unwrap_or_else(|| uri.path().to_owned())
        };
        let req_method = request.method().as_str().to_owned();
        let (parts, body) = request.into_parts();
        let Ok(body) = axum::body::to_bytes(body, ADMIN_MAX_BODY).await else {
            // Counted as a refusal, answered with why
            let _ = auth.fail(&client_ip, "request body unreadable or too large");
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };

        let expected = crate::route_gate::admin_request_signature(
            secret,
            &req_method,
            &req_path_and_query,
            ts,
            nonce_val,
            &body,
        );
        request = axum::extract::Request::from_parts(parts, axum::body::Body::from(body));

        let sig_valid: bool = sig.as_bytes().ct_eq(expected.as_bytes()).into();
        if !sig_valid {
            warn!("Admin API HMAC signature invalid from {}", client_ip);
            return auth.fail(&client_ip, "request signature not accepted");
        }

        // Nonce deduplication: reject replays within the 300s window.
        if auth.hmac_nonce_store.check_and_insert(nonce_val) {
            warn!("Admin API HMAC nonce replay detected from {}", client_ip);
            return auth.fail(&client_ip, "request nonce already used");
        }
    }

    auth.succeeded(&client_ip);
    next.run(request).await.into_response()
}

/// Health check response (public endpoint): liveness, and nothing about the
/// node. Its version, uptime, traffic and backends are what an unauthenticated
/// caller has no use for and an attacker would: a version names the advisories
/// that apply, and backend names and states map the service behind it. They
/// are on the authenticated `/metrics`, `/metrics/json` and `/backends`.
#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

/// Backend health status — full detail, used by the authenticated /backends endpoint only
#[derive(Serialize)]
struct BackendHealth {
    name: String,
    healthy: bool,
    #[serde(rename = "type")]
    backend_type: String,
    address: String,
    /// Whether a health check is configured and has been asked; without one
    /// the backend is reported up, as requests are sent to it.
    checked: bool,
    /// The last probe's answer (`HTTP 200`, `connected`) or why it failed.
    last_check: Option<String>,
    /// When the last probe ran, in seconds since the Unix epoch.
    last_check_at: Option<u64>,
}

/// Health check endpoint (public, no auth): the process is up and answering
async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse { status: "healthy" })
}

/// Prometheus metrics endpoint - uses comprehensive MetricsRegistry
#[cfg(feature = "metrics")]
async fn metrics_handler(State(state): State<Arc<AdminState>>) -> String {
    use std::fmt::Write;

    // Get comprehensive metrics from registry
    let mut output = state.metrics.export_prometheus();

    // Add backend health metrics (requires async check)
    let config = state.config_manager.get();

    output.push_str("\n# HELP pqcrypta_backend_up Backend availability (1=up, 0=down)\n");
    output.push_str("# TYPE pqcrypta_backend_up gauge\n");

    // What the background probes recorded (crate::health): a scrape asks no
    // backend anything.
    for (name, backend) in &config.backends {
        let healthy = state.backend_pool.health().healthy(name);
        let health_val = i32::from(healthy);
        let _ = writeln!(
            output,
            "pqcrypta_backend_up{{name=\"{name}\",type=\"{:?}\"}} {health_val}",
            backend.backend_type
        );
    }

    // Proof-of-work challenges (challenge.rs): issued, solved, refused
    if let Some(security) = state.security.as_ref() {
        use std::sync::atomic::Ordering::Relaxed;
        let c = &security.challenger;
        output.push_str(
            "\n# HELP pqcrypta_challenges_total Proof-of-work challenges issued, and solutions passed or failed\n",
        );
        output.push_str("# TYPE pqcrypta_challenges_total counter\n");
        for (outcome, n) in [
            ("issued", c.issued.load(Relaxed)),
            ("passed", c.passed.load(Relaxed)),
            ("failed", c.failed.load(Relaxed)),
        ] {
            let _ = writeln!(
                output,
                "pqcrypta_challenges_total{{outcome=\"{outcome}\"}} {n}"
            );
        }
    }

    // When each served certificate expires: a renewal that has not happened
    // shows here first
    let expiries = state.tls_provider.resolver.expiries();
    if !expiries.is_empty() {
        output.push_str(
            "\n# HELP pqcrypta_certificate_not_after_seconds When each served certificate expires (Unix time)\n",
        );
        output.push_str("# TYPE pqcrypta_certificate_not_after_seconds gauge\n");
        for e in expiries {
            let _ = writeln!(
                output,
                "pqcrypta_certificate_not_after_seconds{{domain=\"{}\",kind=\"{}\"}} {}",
                e.domain, e.kind, e.not_after
            );
        }
    }

    // Requests by country and declared body size (traffic_shape.rs), which
    // the deployment's collector baselines
    if let Some(security) = state.security.as_ref() {
        security.traffic.export(&mut output);
    }

    // WAF counters. The engine holds its own atomics because SecurityState is
    // built from config and has no metrics handle; this is where they surface.
    if let Some(waf) = state.security.as_ref().and_then(|s| s.waf()) {
        let stats = waf.stats();

        output.push_str("\n# HELP pqcrypta_waf_requests_total Requests inspected by the WAF\n");
        output.push_str("# TYPE pqcrypta_waf_requests_total counter\n");
        let _ = writeln!(output, "pqcrypta_waf_requests_total {}", stats.inspected);

        output.push_str("# HELP pqcrypta_waf_allowed_total Requests the WAF allowed\n");
        output.push_str("# TYPE pqcrypta_waf_allowed_total counter\n");
        let _ = writeln!(output, "pqcrypta_waf_allowed_total {}", stats.allowed);

        output.push_str("# HELP pqcrypta_waf_blocked_total Requests the WAF blocked (403)\n");
        output.push_str("# TYPE pqcrypta_waf_blocked_total counter\n");
        let _ = writeln!(output, "pqcrypta_waf_blocked_total {}", stats.blocked);

        output.push_str(
            "# HELP pqcrypta_waf_detected_total Requests that scored over threshold in detect mode\n",
        );
        output.push_str("# TYPE pqcrypta_waf_detected_total counter\n");
        let _ = writeln!(output, "pqcrypta_waf_detected_total {}", stats.detected);

        // Per-rule hits. Only rules that have matched are emitted, so the series
        // count tracks what the site actually sees rather than the ~250-rule
        // table. A rule counts here even when its request was ultimately
        // allowed — that is what makes the counters usable for tuning a
        // threshold rather than only for counting 403s.
        output.push_str("# HELP pqcrypta_waf_rule_hits_total Matches per WAF rule\n");
        output.push_str("# TYPE pqcrypta_waf_rule_hits_total counter\n");
        for rule in &stats.rules {
            let _ = writeln!(
                output,
                "pqcrypta_waf_rule_hits_total{{rule=\"{}\",category=\"{}\",severity=\"{}\"}} {}",
                rule.id, rule.category, rule.severity, rule.hits
            );
        }
    }

    output
}

#[cfg(not(feature = "metrics"))]
async fn metrics_handler() -> StatusCode {
    StatusCode::NOT_IMPLEMENTED
}

/// JSON metrics snapshot endpoint
async fn metrics_json_handler(
    State(state): State<Arc<AdminState>>,
) -> Json<crate::metrics::MetricsSnapshot> {
    let mut snapshot = state.metrics.snapshot();
    snapshot.certificates = state.tls_provider.resolver.expiries();
    if let Some(security) = state.security.as_ref() {
        use std::sync::atomic::Ordering::Relaxed;
        snapshot.traffic = Some(security.traffic.snapshot());
        let c = &security.challenger;
        snapshot.challenges = Some(crate::metrics::ChallengeCounts {
            issued: c.issued.load(Relaxed),
            passed: c.passed.load(Relaxed),
            failed: c.failed.load(Relaxed),
        });
    }
    Json(snapshot)
}

/// Query parameters for the errors endpoint
#[derive(Deserialize)]
struct ErrorsQuery {
    /// Filter by error type: "client" (4xx) or "server" (5xx). Omit for all.
    #[serde(rename = "type")]
    error_type: Option<String>,
}

/// Error details endpoint — per-endpoint error counts and recent failures
/// `GET /metrics/paths`: multipath QUIC path events since the process
/// started, and the most recent of them (crate::metrics::PathMetrics)
async fn metrics_paths_handler(
    State(state): State<Arc<AdminState>>,
) -> Json<crate::metrics::PathSnapshot> {
    Json(state.metrics.paths.snapshot())
}

async fn metrics_errors_handler(
    State(state): State<Arc<AdminState>>,
    axum::extract::Query(query): axum::extract::Query<ErrorsQuery>,
) -> Json<ErrorsSnapshot> {
    let filter = query.error_type.as_deref();
    let endpoint_errors = state
        .metrics
        .requests
        .endpoint_error_counts_filtered(filter);
    let all_failures = state.metrics.requests.recent_failures();
    let recent_failures = match filter {
        Some("client") => all_failures
            .into_iter()
            .filter(|f| f.status >= 400 && f.status < 500)
            .collect(),
        Some("server") => all_failures
            .into_iter()
            .filter(|f| f.status >= 500)
            .collect(),
        _ => all_failures,
    };
    let total_failed: u64 = endpoint_errors.iter().map(|e| e.count).sum();
    Json(ErrorsSnapshot {
        total_failed,
        endpoint_errors,
        recent_failures,
    })
}

/// Snapshot of error details
#[derive(Serialize)]
struct ErrorsSnapshot {
    total_failed: u64,
    endpoint_errors: Vec<crate::metrics::EndpointErrorEntry>,
    recent_failures: Vec<crate::metrics::FailureEntry>,
}

/// Configuration reload request
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReloadRequest {
    #[serde(default)]
    tls_only: bool,
}

/// Reload response
#[derive(Serialize)]
struct ReloadResponse {
    success: bool,
    message: String,
}

/// Configuration reload endpoint.
///
/// The body is optional: a request without one, and so without a
/// Content-Type (the admin client's `--admin POST /reload` without
/// `--admin-body`), reloads the whole configuration, and one with a JSON
/// body is a [`ReloadRequest`].
async fn reload_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
    request: Option<Json<ReloadRequest>>,
) -> Json<ReloadResponse> {
    let tls_only = request.is_some_and(|Json(r)| r.tls_only);
    reload(remote_addr, &state, tls_only).await
}

async fn reload(
    remote_addr: SocketAddr,
    state: &AdminState,
    tls_only: bool,
) -> Json<ReloadResponse> {
    let action = if tls_only {
        "tls_reload"
    } else {
        "config_reload"
    };

    if tls_only {
        // Reload TLS certificates only
        match state.tls_provider.reload_certificates() {
            Ok(()) => {
                // Every listener installs the reloaded configuration from
                // the reload watch (ech_config::reloads). A TlsCertsReloaded
                // event here as well had main reload the provider a second
                // time for each request.
                info!("TLS certificates reloaded via admin API");
                if let Some(ref logger) = state.audit_logger {
                    logger.log(AuditEvent::AdminAction {
                        ip: remote_addr.ip().to_string(),
                        action: action.to_string(),
                        success: true,
                        detail: None,
                    });
                }
                Json(ReloadResponse {
                    success: true,
                    message: "TLS certificates reloaded successfully".to_string(),
                })
            }
            Err(e) => {
                error!("TLS reload failed: {}", e);
                if let Some(ref logger) = state.audit_logger {
                    logger.log(AuditEvent::AdminAction {
                        ip: remote_addr.ip().to_string(),
                        action: action.to_string(),
                        success: false,
                        detail: Some(e.to_string()),
                    });
                }
                Json(ReloadResponse {
                    success: false,
                    message: format!("TLS reload failed: {}", e),
                })
            }
        }
    } else {
        // Full configuration reload
        match state.config_manager.reload().await {
            Ok(()) => {
                info!("Configuration reloaded via admin API");
                if let Some(ref logger) = state.audit_logger {
                    logger.log(AuditEvent::AdminAction {
                        ip: remote_addr.ip().to_string(),
                        action: action.to_string(),
                        success: true,
                        detail: None,
                    });
                }
                Json(ReloadResponse {
                    success: true,
                    message: "Configuration reloaded successfully".to_string(),
                })
            }
            Err(e) => {
                error!("Config reload failed: {}", e);
                if let Some(ref logger) = state.audit_logger {
                    logger.log(AuditEvent::AdminAction {
                        ip: remote_addr.ip().to_string(),
                        action: action.to_string(),
                        success: false,
                        detail: Some(e.to_string()),
                    });
                }
                Json(ReloadResponse {
                    success: false,
                    message: format!("Configuration reload failed: {}", e),
                })
            }
        }
    }
}

/// Shutdown response
#[derive(Serialize)]
struct ShutdownResponse {
    message: String,
}

/// Graceful shutdown endpoint
async fn shutdown_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
) -> Json<ShutdownResponse> {
    info!("Shutdown requested via admin API from {}", remote_addr);

    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "shutdown".to_string(),
            success: true,
            detail: None,
        });
    }

    // Send shutdown signal
    let _ = state.shutdown_tx.send(()).await;

    Json(ShutdownResponse {
        message: "Shutdown initiated".to_string(),
    })
}

/// Configuration view (read-only, sanitized)
#[derive(Serialize)]
struct ConfigResponse {
    server: ServerConfigView,
    tls: TlsConfigView,
    pqc: PqcConfigView,
    backends: Vec<BackendConfigView>,
    routes: Vec<RouteConfigView>,
}

#[derive(Serialize)]
struct ServerConfigView {
    bind_address: String,
    udp_port: u16,
    /// The other UDP ports QUIC is served on (`server.additional_ports`)
    additional_ports: Vec<u16>,
    /// The WebTransport server's port (`server.webtransport_port`)
    webtransport_port: u16,
    max_connections: u32,
}

#[derive(Serialize)]
struct TlsConfigView {
    cert_path: String,
    /// The QUIC listener's application protocols (`ProxyConfig::quic_applications`)
    alpn_protocols: Vec<String>,
    /// The TCP listeners' (`pqc_tls::TCP_APPLICATIONS`)
    tcp_alpn_protocols: Vec<String>,
    require_client_cert: bool,
}

#[derive(Serialize)]
struct PqcConfigView {
    enabled: bool,
    provider: crate::config::PqcProvider,
    preferred_kem: String,
}

#[derive(Serialize)]
struct BackendConfigView {
    name: String,
    #[serde(rename = "type")]
    backend_type: String,
    address: String,
    tls: bool,
}

#[derive(Serialize)]
struct RouteConfigView {
    name: Option<String>,
    host: Option<String>,
    path_prefix: Option<String>,
    webtransport: bool,
    backend: String,
}

/// Configuration endpoint (sanitized view)
async fn config_handler(State(state): State<Arc<AdminState>>) -> Json<ConfigResponse> {
    let config = state.config_manager.get();

    let backends: Vec<BackendConfigView> = config
        .backends
        .iter()
        .map(|(name, b)| BackendConfigView {
            name: name.clone(),
            backend_type: format!("{:?}", b.backend_type),
            address: b.address.clone(),
            tls: b.tls,
        })
        .collect();

    let routes: Vec<RouteConfigView> = config
        .routes
        .iter()
        .map(|r| RouteConfigView {
            name: r.name.clone(),
            host: r.host.clone(),
            path_prefix: r.path_prefix.clone(),
            webtransport: r.webtransport,
            backend: r.backend.clone(),
        })
        .collect();

    Json(ConfigResponse {
        server: ServerConfigView {
            bind_address: config.server.bind_address.clone(),
            udp_port: config.server.udp_port,
            additional_ports: config.server.additional_ports.clone(),
            webtransport_port: config.server.webtransport_port,
            max_connections: config.server.max_connections,
        },
        tls: TlsConfigView {
            cert_path: config.tls.cert_path.to_string_lossy().to_string(),
            alpn_protocols: config
                .quic_applications()
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect(),
            tcp_alpn_protocols: crate::pqc_tls::TCP_APPLICATIONS
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
            require_client_cert: config.tls.require_client_cert,
        },
        pqc: PqcConfigView {
            enabled: config.pqc.enabled,
            provider: config.pqc.provider,
            preferred_kem: config.pqc.preferred_kem.clone(),
        },
        backends,
        routes,
    })
}

/// Backends health endpoint
async fn backends_handler(State(state): State<Arc<AdminState>>) -> Json<Vec<BackendHealth>> {
    let config = state.config_manager.get();
    let mut backends = Vec::new();

    for (name, backend) in &config.backends {
        let last = state.backend_pool.health().state(name);
        backends.push(BackendHealth {
            name: name.clone(),
            healthy: last.as_ref().is_none_or(|s| s.outcome.is_up()),
            backend_type: format!("{:?}", backend.backend_type),
            address: backend.address.clone(),
            checked: last.is_some(),
            last_check: last.as_ref().map(|s| s.outcome.describe()),
            last_check_at: last.as_ref().and_then(|s| {
                s.checked_at
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs())
            }),
        });
    }

    Json(backends)
}

/// TLS information endpoint
async fn tls_handler(State(state): State<Arc<AdminState>>) -> Json<CertificateInfo> {
    Json(state.tls_provider.get_cert_info())
}

/// OCSP stapling status endpoint
async fn ocsp_handler(State(state): State<Arc<AdminState>>) -> Json<OcspStatusResponse> {
    match &state.ocsp_service {
        Some(service) => Json(OcspStatusResponse {
            enabled: true,
            status: Some(service.get_status()),
            error: None,
        }),
        None => Json(OcspStatusResponse {
            enabled: false,
            status: None,
            error: Some("OCSP service not configured".to_string()),
        }),
    }
}

/// OCSP response wrapper
#[derive(Serialize)]
struct OcspStatusResponse {
    enabled: bool,
    status: Option<OcspStatusInfo>,
    error: Option<String>,
}

/// OCSP refresh endpoint (force refresh) — F-14: rate-limited to OCSP_REFRESH_COOLDOWN.
async fn ocsp_refresh_handler_with_cooldown(
    State(state): State<Arc<AdminState>>,
    cooldowns: Arc<EndpointCooldowns>,
) -> Response {
    // F-14: Enforce cooldown to prevent hammering the OCSP responder.
    {
        let last = cooldowns.ocsp_refresh_last.read();
        if let Some(t) = *last {
            let elapsed = t.elapsed();
            if elapsed < OCSP_REFRESH_COOLDOWN {
                let retry_after = OCSP_REFRESH_COOLDOWN.as_secs() - elapsed.as_secs();
                warn!(
                    "Admin API: /ocsp/refresh rate-limited ({}s cooldown remaining)",
                    retry_after
                );
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
                    format!(
                        "Retry after {}s (F-14: OCSP refresh cooldown prevents CA flooding)",
                        retry_after
                    ),
                )
                    .into_response();
            }
        }
    }
    // Record this invocation before triggering the refresh
    *cooldowns.ocsp_refresh_last.write() = Some(Instant::now());

    match &state.ocsp_service {
        Some(service) => match service.force_refresh().await {
            Ok(()) => Json(OcspRefreshResponse {
                success: true,
                message: "OCSP response refreshed successfully".to_string(),
                status: Some(service.get_status()),
            })
            .into_response(),
            Err(e) => Json(OcspRefreshResponse {
                success: false,
                message: format!("OCSP refresh failed: {}", e),
                status: Some(service.get_status()),
            })
            .into_response(),
        },
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "OCSP service not configured".to_string(),
        )
            .into_response(),
    }
}

/// OCSP refresh response
#[derive(Serialize)]
struct OcspRefreshResponse {
    success: bool,
    message: String,
    status: Option<OcspStatusInfo>,
}

/// ACME status endpoint
async fn acme_handler(State(state): State<Arc<AdminState>>) -> Json<AcmeStatusResponse> {
    match &state.acme_service {
        Some(service) => Json(AcmeStatusResponse {
            enabled: true,
            status: Some(service.read().get_status()),
            error: None,
        }),
        None => Json(AcmeStatusResponse {
            enabled: false,
            status: None,
            error: Some("ACME service not configured".to_string()),
        }),
    }
}

/// ACME response wrapper
#[derive(Serialize)]
struct AcmeStatusResponse {
    enabled: bool,
    status: Option<AcmeStatusInfo>,
    error: Option<String>,
}

/// ACME certificate renewal endpoint — F-14: rate-limited to ACME_RENEW_COOLDOWN.
///
/// Let's Encrypt enforces a limit of 50 issued certificates per registered domain
/// per week.  A 1-hour cooldown between /acme/renew calls prevents accidental
/// exhaustion of that quota through scripted or repeated admin API invocations.
async fn acme_renew_handler_with_cooldown(
    State(state): State<Arc<AdminState>>,
    cooldowns: Arc<EndpointCooldowns>,
) -> Response {
    // F-14: Enforce per-call cooldown to protect Let's Encrypt rate limits.
    {
        let last = cooldowns.acme_renew_last.read();
        if let Some(t) = *last {
            let elapsed = t.elapsed();
            if elapsed < ACME_RENEW_COOLDOWN {
                let retry_after = ACME_RENEW_COOLDOWN.as_secs() - elapsed.as_secs();
                warn!(
                    "Admin API: /acme/renew rate-limited ({}s cooldown remaining, F-14)",
                    retry_after
                );
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
                    Json(AcmeRenewResponse {
                        success: false,
                        message: format!(
                            "Rate limited: retry after {}s. \
                             Prevents Let's Encrypt quota exhaustion (50 certs/domain/week).",
                            retry_after
                        ),
                        status: None,
                    }),
                )
                    .into_response();
            }
        }
    }
    // Record this invocation before triggering the renewal
    *cooldowns.acme_renew_last.write() = Some(Instant::now());

    match &state.acme_service {
        Some(service) => {
            // It used to answer "triggered" and only read the status: nothing
            // was checked or renewed. The check runs in the background (an
            // order takes seconds to minutes) and logs its outcome.
            let (task, status) = {
                let svc = service.read();
                (svc.renewal_task(), svc.get_status())
            };
            tokio::spawn(async move {
                match task.await {
                    Ok(()) => info!("Admin API: ACME check and renewal finished"),
                    Err(e) => error!("Admin API: ACME check and renewal failed: {}", e),
                }
            });
            Json(AcmeRenewResponse {
                success: true,
                message: "Certificate check and renewal started; the outcome is logged".to_string(),
                status: Some(status),
            })
            .into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(AcmeRenewResponse {
                success: false,
                message: "ACME service not configured".to_string(),
                status: None,
            }),
        )
            .into_response(),
    }
}

/// ACME renewal response
#[derive(Serialize)]
struct AcmeRenewResponse {
    success: bool,
    message: String,
    status: Option<AcmeStatusInfo>,
}

/// Rate limiter status endpoint
async fn ratelimit_handler(State(state): State<Arc<AdminState>>) -> Json<RateLimitStatusResponse> {
    match &state.rate_limiter {
        Some(limiter) => Json(RateLimitStatusResponse {
            enabled: true,
            stats: Some(limiter.get_stats()),
            error: None,
        }),
        None => Json(RateLimitStatusResponse {
            enabled: false,
            stats: None,
            error: Some("Rate limiter not configured".to_string()),
        }),
    }
}

/// Rate limiter response wrapper
#[derive(Serialize)]
struct RateLimitStatusResponse {
    enabled: bool,
    stats: Option<RateLimiterSnapshot>,
    error: Option<String>,
}

/// QUIC health response
#[derive(Serialize)]
struct QuicHealthResponse {
    status: String,
    port: u16,
    migration_enabled: bool,
    /// HTTP/3 connections open now
    connections: u64,
    /// HTTP/3 connections accepted since start
    http3_connections_total: u64,
    /// WebTransport sessions open now, on this listener and the WebTransport port
    webtransport_sessions: u64,
    /// CONNECT-UDP sessions open now
    connect_udp_sessions: u64,
    connect_ip_sessions: u64,
}

/// WebTransport health response
#[derive(Serialize)]
struct WebTransportHealthResponse {
    status: String,
    /// Sessions open now
    active_connections: u64,
    /// Sessions accepted since start
    sessions_total: u64,
    allowed_origins: Vec<String>,
    max_sessions_per_origin: u32,
    max_streams_per_session: u32,
}

/// QUIC protocol health endpoint (protected — requires auth)
async fn health_quic_handler(State(state): State<Arc<AdminState>>) -> Json<QuicHealthResponse> {
    let config = state.config_manager.get();
    let snapshot = state.metrics.snapshot();

    // "ok" used to be unconditional, which made this endpoint incapable of
    // reporting the one thing it exists to report.  A listener that has been up
    // long enough to be scraped and has never completed a QUIC handshake is not
    // healthy, whatever the process state says.
    let status = if snapshot.connections.http3 > 0 || state.start_time.elapsed().as_secs() < 60 {
        "ok"
    } else {
        "degraded"
    };

    Json(QuicHealthResponse {
        status: status.to_string(),
        port: config.server.udp_port,
        migration_enabled: config.server.enable_quic_migration,
        connections: snapshot.connections.open_http3,
        http3_connections_total: snapshot.connections.http3,
        webtransport_sessions: snapshot.connections.open_webtransport,
        connect_udp_sessions: snapshot.connections.open_connect_udp,
        connect_ip_sessions: snapshot.connections.open_connect_ip,
    })
}

/// WebTransport health endpoint (protected — requires auth)
async fn health_webtransport_handler(
    State(state): State<Arc<AdminState>>,
) -> Json<WebTransportHealthResponse> {
    let config = state.config_manager.get();
    let snapshot = state.metrics.snapshot();

    // WebTransport rides HTTP/3 (an extended CONNECT), so it is reachable
    // only where the QUIC listener serves h3; reporting "ok" for a listener
    // that cannot accept a session is worse than reporting nothing, because it
    // silences the alert that would catch it.
    let advertised = config.quic_applications().iter().any(|p| p == b"h3");
    let status = if advertised { "ok" } else { "unavailable" };

    Json(WebTransportHealthResponse {
        status: status.to_string(),
        active_connections: snapshot.connections.open_webtransport,
        sessions_total: snapshot.connections.webtransport,
        allowed_origins: config.server.webtransport_allowed_origins.clone(),
        max_sessions_per_origin: config.server.webtransport_max_sessions_per_origin,
        max_streams_per_session: config.server.webtransport_max_streams_per_session,
    })
}

// ═══════════════════════════════════════════════════════════════
// Canary Deployment Control Endpoints
// ═══════════════════════════════════════════════════════════════

/// Per-server canary status entry in the admin response
#[derive(Serialize)]
struct CanaryServerInfo {
    id: String,
    canary_weight_percent: u8,
    suspended: bool,
    error_rate: f64,
    window_requests: u64,
    window_errors: u64,
    auto_rollback_threshold: f64,
}

/// Response shape for GET /canary
#[derive(Serialize)]
struct CanaryStatusResponse {
    pools: Vec<CanaryPoolStatus>,
}

#[derive(Serialize)]
struct CanaryPoolStatus {
    pool: String,
    canary_enabled: bool,
    sticky: bool,
    sticky_cookie_name: String,
    auto_rollback: bool,
    rollback_error_rate: f64,
    ramp_percent: Vec<u8>,
    auto_promote: bool,
    servers: Vec<CanaryServerInfo>,
    /// The rollout under way, or the last one
    rollout: Option<crate::load_balancer::RolloutStatus>,
}

/// GET /canary — return canary status for all pools that have canary configuration
async fn canary_handler(State(state): State<Arc<AdminState>>) -> impl IntoResponse {
    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };

    let pools: Vec<CanaryPoolStatus> = lb
        .all_pools()
        .into_iter()
        .filter_map(|(name, pool)| {
            let cfg = pool.canary_config.as_ref()?;
            let servers = pool.canary_status();
            Some(CanaryPoolStatus {
                pool: name,
                canary_enabled: cfg.enabled,
                sticky: cfg.sticky,
                sticky_cookie_name: cfg.sticky_cookie_name.clone(),
                auto_rollback: cfg.auto_rollback,
                rollback_error_rate: cfg.rollback_error_rate,
                ramp_percent: cfg.ramp_percent.clone(),
                auto_promote: cfg.auto_promote,
                rollout: pool.rollout_status(),
                servers: servers
                    .into_iter()
                    .map(|s| CanaryServerInfo {
                        id: s.id,
                        canary_weight_percent: s.canary_weight_percent,
                        suspended: s.suspended,
                        error_rate: s.error_rate,
                        window_requests: s.window_requests,
                        window_errors: s.window_errors,
                        auto_rollback_threshold: cfg.rollback_error_rate,
                    })
                    .collect(),
            })
        })
        .collect();

    Json(CanaryStatusResponse { pools }).into_response()
}

/// Body of `POST /pools/{pool}/servers/{id}/canary`: a fixed share, or none
/// for the pool's ramp
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanaryStartRequest {
    weight: Option<u8>,
}

/// Request body for POST /canary/suspend/:id and /resume/:id
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanaryPoolRequest {
    pool: String,
}

/// `GET /pools`: every load-balancer pool, its algorithm, queue and members.
async fn pools_handler(State(state): State<Arc<AdminState>>) -> impl IntoResponse {
    match state.load_balancer {
        Some(ref lb) => {
            let mut pools = lb.all_stats();
            pools.sort_by(|a, b| a.name.cmp(&b.name));
            Json(pools).into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response(),
    }
}

/// `POST /pools/{pool}/servers/{server_id}/canary`: the member becomes the
/// pool's canary, taking `{"weight": n}` percent of new sessions, or, with no
/// body, stepping through the pool's ramp (`canary.ramp_percent`). Its own
/// route, matched ahead of the other actions', because it is the one action
/// with a body: read by the JSON extractor, which takes it only as
/// `application/json` and refuses a field [`CanaryStartRequest`] does not
/// name. A request without a body sends no Content-Type, as the admin
/// client's `--admin POST <path>` without `--admin-body` does.
async fn pool_canary_handler(
    State(state): State<Arc<AdminState>>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    Path((pool, server_id)): Path<(String, String)>,
    request: Result<Option<Json<CanaryStartRequest>>, JsonRejection>,
) -> impl IntoResponse {
    let weight = match canary_weight(request) {
        Ok(weight) => weight,
        Err((status, error)) => {
            return (status, Json(serde_json::json!({ "error": error }))).into_response();
        }
    };
    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };
    let started = lb.start_canary(&pool, &server_id, weight);
    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "pool-server-canary".into(),
            success: started.is_ok(),
            detail: Some(format!("{pool}/{server_id}")),
        });
    }
    match started {
        Ok(percent) => Json(serde_json::json!({
            "success": true, "pool": pool, "server": server_id, "action": "canary",
            "weight_percent": percent, "ramp": weight.is_none(),
        }))
        .into_response(),
        Err(error) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": error})),
        )
            .into_response(),
    }
}

/// The share a canary request asks for: `Some(n)` from `{"weight": n}`, and
/// `None`, the pool's ramp, from a request without a body. A body that is not
/// `application/json`, is not JSON, or names a field the request does not
/// have is refused with the extractor's status and reason.
fn canary_weight(
    request: Result<Option<Json<CanaryStartRequest>>, JsonRejection>,
) -> Result<Option<u8>, (StatusCode, String)> {
    match request {
        Ok(request) => Ok(request.and_then(|Json(r)| r.weight)),
        Err(rejection) => Err((
            rejection.status(),
            format!("body: {}", rejection.body_text()),
        )),
    }
}

/// `POST /pools/{pool}/servers/{server_id}/{action}`: `drain` (no new
/// sessions; the ones it has kept for `connection_draining.timeout_secs`),
/// `undrain`, `unhealthy` (out of rotation until marked healthy or its health
/// check finds it), `healthy` (back in, breaker closed, in slow start where
/// the pool has it), `promote` (a canary becomes a stable member and the
/// members it replaces drain). `canary` has a route of its own,
/// [`pool_canary_handler`]. None of these reads a body.
async fn pool_server_handler(
    State(state): State<Arc<AdminState>>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    Path((pool, server_id, action)): Path<(String, String, String)>,
) -> impl IntoResponse {
    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };
    let done = match action.as_str() {
        "drain" => lb.drain_server(&pool, &server_id),
        "undrain" => lb.undrain_server(&pool, &server_id),
        "healthy" => lb.mark_healthy(&pool, &server_id),
        "unhealthy" => lb.mark_unhealthy(&pool, &server_id),
        "promote" => lb.promote(&pool, &server_id),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "action is one of drain, undrain, healthy, unhealthy, canary, promote"
                })),
            )
                .into_response();
        }
    };
    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: format!("pool-server-{action}"),
            success: done,
            detail: Some(format!("{pool}/{server_id}")),
        });
    }
    if done {
        Json(serde_json::json!({"success": true, "pool": pool, "server": server_id, "action": action}))
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("no server '{server_id}' in pool '{pool}'")})),
        )
            .into_response()
    }
}

async fn canary_suspend_handler(
    State(state): State<Arc<AdminState>>,
    Path(server_id): Path<String>,
    Json(body): Json<CanaryPoolRequest>,
) -> impl IntoResponse {
    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };

    let Some(pool) = lb.get_pool(&body.pool) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("pool '{}' not found", body.pool)})),
        )
            .into_response();
    };

    if pool.suspend_canary_server(&server_id) {
        info!(
            "Canary server '{}' in pool '{}' suspended via admin API",
            server_id, body.pool
        );
        Json(serde_json::json!({
            "success": true,
            "message": format!("Canary server '{}' suspended", server_id)
        }))
        .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("canary server '{}' not found in pool '{}'", server_id, body.pool)
            })),
        )
            .into_response()
    }
}

/// POST /canary/resume/:server_id — resume a suspended canary server
async fn canary_resume_handler(
    State(state): State<Arc<AdminState>>,
    Path(server_id): Path<String>,
    Json(body): Json<CanaryPoolRequest>,
) -> impl IntoResponse {
    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };

    let Some(pool) = lb.get_pool(&body.pool) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("pool '{}' not found", body.pool)})),
        )
            .into_response();
    };

    if pool.resume_canary_server(&server_id) {
        info!(
            "Canary server '{}' in pool '{}' resumed via admin API",
            server_id, body.pool
        );
        Json(serde_json::json!({
            "success": true,
            "message": format!("Canary server '{}' resumed and window reset", server_id)
        }))
        .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("canary server '{}' not found in pool '{}'", server_id, body.pool)
            })),
        )
            .into_response()
    }
}

/// Request body for POST /canary/weight/:id
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CanaryWeightRequest {
    pool: String,
    percent: u8,
}

/// POST /canary/weight/:server_id — update canary_weight_percent at runtime
async fn canary_weight_handler(
    State(state): State<Arc<AdminState>>,
    Path(server_id): Path<String>,
    Json(body): Json<CanaryWeightRequest>,
) -> impl IntoResponse {
    if body.percent > 100 {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "percent must be 0–100"})),
        )
            .into_response();
    }

    let Some(ref lb) = state.load_balancer else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "load balancer not available"})),
        )
            .into_response();
    };

    let Some(pool) = lb.get_pool(&body.pool) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("pool '{}' not found", body.pool)})),
        )
            .into_response();
    };

    if pool.set_canary_weight(&server_id, body.percent) {
        info!(
            "Canary server '{}' in pool '{}' weight updated to {}% via admin API",
            server_id, body.pool, body.percent
        );
        Json(serde_json::json!({
            "success": true,
            "message": format!("Canary server '{}' weight set to {}%", server_id, body.percent)
        }))
        .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("canary server '{}' not found in pool '{}'", server_id, body.pool)
            })),
        )
            .into_response()
    }
}

/// One entry in the live blocklist snapshot.
#[derive(Serialize)]
struct BlocklistEntryView {
    target: String,
    reason: String,
}

/// Live blocklist response.
#[derive(Serialize)]
struct BlocklistResponse {
    enabled: bool,
    ips: Vec<BlocklistEntryView>,
    cidrs: Vec<BlocklistEntryView>,
    /// Synced fingerprint bans: a JA4, banned from an address or network,
    /// or from everywhere (`*`)
    fingerprints: Vec<FingerprintBanView>,
    error: Option<String>,
}

#[derive(Serialize)]
struct FingerprintBanView {
    ja4: String,
    from: String,
}

/// `GET /blocklist` — what the running proxy is actually enforcing.
///
/// Deliberately reads in-memory state rather than the database: the two can
/// disagree, and when they do it is the in-memory copy that decides whether a
/// request is refused.
async fn blocklist_handler(State(state): State<Arc<AdminState>>) -> Json<BlocklistResponse> {
    match &state.security {
        Some(sec) => {
            let (ips, cidrs) = sec.blocklist_snapshot();
            Json(BlocklistResponse {
                enabled: true,
                ips: ips
                    .into_iter()
                    .map(|(ip, reason)| BlocklistEntryView {
                        target: ip.to_string(),
                        reason,
                    })
                    .collect(),
                cidrs: cidrs
                    .into_iter()
                    .map(|(net, reason)| BlocklistEntryView {
                        target: net.to_string(),
                        reason,
                    })
                    .collect(),
                fingerprints: sec
                    .fingerprint_ban_snapshot()
                    .into_iter()
                    .map(|(ja4, from)| FingerprintBanView { ja4, from })
                    .collect(),
                error: None,
            })
        }
        None => Json(BlocklistResponse {
            enabled: false,
            ips: Vec::new(),
            cidrs: Vec::new(),
            fingerprints: Vec::new(),
            error: Some("Security state not available".to_string()),
        }),
    }
}

/// Result of an unblock request.
#[derive(Serialize)]
struct UnblockResponse {
    success: bool,
    ip: String,
    removed: usize,
    message: String,
}

/// `POST /blocklist/unblock/:ip` — drop an IP from the live blocklist now.
///
/// Clearing the database row only stops the entry being re-synced; it does not
/// release an IP the proxy has already admitted to its in-memory map. This is
/// what makes the dashboard's unblock button take effect without a restart.
/// What a purge removed.
#[derive(Debug, Serialize)]
struct CachePurgeResponse {
    success: bool,
    /// What was purged: "all", "host", "prefix", "host-prefix" or "url".
    scope: String,
    /// The host / prefix / URL selected, absent for a full purge.
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    removed: usize,
    /// Entries and bytes still held afterwards.
    remaining_entries: usize,
    remaining_bytes: usize,
    message: String,
}

/// Current cache occupancy.
#[derive(Debug, Serialize)]
struct CacheStatsResponse {
    enabled: bool,
    entries: usize,
    size_bytes: usize,
    max_size_bytes: usize,
}

/// `GET /cache` — how much is held.
async fn cache_stats_handler(State(state): State<Arc<AdminState>>) -> Json<CacheStatsResponse> {
    let config = state.config_manager.get();
    let cache = crate::cache::shared(&config.cache);
    let (entries, size_bytes) = cache.stats();
    Json(CacheStatsResponse {
        enabled: config.cache.enabled,
        entries,
        size_bytes,
        max_size_bytes: config.cache.max_size_mb * 1024 * 1024,
    })
}

/// `GET /moq`: the Media over QUIC relay's figures; 404 where `[moq]` is off.
async fn moq_handler() -> Result<Json<crate::moq::MoqSnapshot>, StatusCode> {
    crate::moq::running()
        .map(|m| Json(m.snapshot()))
        .ok_or(StatusCode::NOT_FOUND)
}

/// `GET /moq/sessions`: every MoQ session open now.
async fn moq_sessions_handler() -> Result<Json<Vec<crate::moq::session::SessionInfo>>, StatusCode> {
    crate::moq::running()
        .map(|m| Json(m.relay.sessions()))
        .ok_or(StatusCode::NOT_FOUND)
}

/// `GET /moq/tracks`: the tracks the relay holds.
async fn moq_tracks_handler() -> Result<Json<Vec<crate::moq::TrackView>>, StatusCode> {
    crate::moq::running()
        .map(|m| Json(m.tracks_view()))
        .ok_or(StatusCode::NOT_FOUND)
}

/// `GET /moq/namespaces`: the namespaces publishers advertise.
async fn moq_namespaces_handler() -> Result<Json<Vec<String>>, StatusCode> {
    crate::moq::running()
        .map(|m| Json(m.namespaces_view()))
        .ok_or(StatusCode::NOT_FOUND)
}

/// `POST /cache/purge` — drop cached responses.
///
/// Exists because a deploy that changes generated output — a sitemap, a
/// robots.txt, a rendered page — leaves the edge serving the old body until its
/// max-age expires, which was an hour here. Waiting an hour to see your own
/// change is a poor way to run a site, and the alternative people reach for is
/// restarting the proxy, which drops every live connection to fix a stale file.
///
/// Scope is chosen by query parameter, narrowest first:
///
/// ```text
/// POST /cache/purge                          everything
/// POST /cache/purge?host=example.com         one host
/// POST /cache/purge?prefix=/sitemaps/        one path prefix, any host
/// POST /cache/purge?host=x&prefix=/entropy/  one path prefix on one host
/// POST /cache/purge?host=x&path=/robots.txt  one exact URL
/// ```
///
/// A full purge is the blunt option and is logged as such; the narrower forms
/// exist so that fixing one file does not throw away every other host's warm
/// cache.
async fn cache_purge_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<CachePurgeResponse>, (StatusCode, Json<serde_json::Value>)> {
    let config = state.config_manager.get();
    let cache = crate::cache::shared(&config.cache);

    let host = params
        .get("host")
        .map(|h| h.trim())
        .filter(|h| !h.is_empty());
    let prefix = params
        .get("prefix")
        .map(|p| p.trim())
        .filter(|p| !p.is_empty());
    let path = params
        .get("path")
        .map(|p| p.trim())
        .filter(|p| !p.is_empty());

    // A path is meaningless without the host it belongs to; say so rather than
    // silently widening the purge to every host.
    if path.is_some() && host.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "path= selects one URL and needs host= with it; use prefix= to \
                          purge a path across every host"
            })),
        ));
    }

    // path= is one URL and prefix= many: given both, one would be ignored.
    if path.is_some() && prefix.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": "path= (one URL) and prefix= (every path under it) select different \
                          things; give one of them"
            })),
        ));
    }

    // Narrowest selector wins. host= with prefix= was purged as host= alone:
    // a request for one page's entries emptied the whole site. Written as a chain rather than a tuple match so
    // that "path without host" — already rejected above — is not a state this
    // has to invent an answer for; a purge route is the wrong place to reach
    // for unreachable!().
    let (scope, target, removed) = if let (Some(h), Some(p)) = (host, path) {
        ("url", Some(format!("{h}{p}")), cache.purge_url(h, p))
    } else if let (Some(h), Some(pre)) = (host, prefix) {
        (
            "host-prefix",
            Some(format!("{h}{pre}")),
            cache.purge_host_prefix(h, pre),
        )
    } else if let Some(h) = host {
        ("host", Some(h.to_string()), cache.purge_host(h))
    } else if let Some(pre) = prefix {
        ("prefix", Some(pre.to_string()), cache.purge_prefix(pre))
    } else {
        ("all", None, cache.purge_all())
    };

    let (remaining_entries, remaining_bytes) = cache.stats();

    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "cache_purge".to_string(),
            success: true,
            detail: Some(format!(
                "scope={scope} target={} removed={removed}",
                target.as_deref().unwrap_or("-")
            )),
        });
    }

    Ok(Json(CachePurgeResponse {
        success: true,
        scope: scope.to_string(),
        target: target.clone(),
        removed,
        remaining_entries,
        remaining_bytes,
        message: match (removed, target.as_deref()) {
            (0, Some(t)) => format!("Nothing cached for {t}"),
            (0, None) => "Cache was already empty".to_string(),
            (n, Some(t)) => format!("Purged {n} entries for {t}"),
            (n, None) => format!("Purged {n} entries"),
        },
    }))
}

async fn blocklist_unblock_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
    Path(ip): Path<String>,
) -> Result<Json<UnblockResponse>, (StatusCode, Json<serde_json::Value>)> {
    let parsed: std::net::IpAddr = ip.trim().parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "success": false, "error": "Invalid IP address" })),
        )
    })?;

    let sec = state.security.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "success": false, "error": "Security state not available" })),
        )
    })?;

    let removed = sec.unblock_ip(parsed);

    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "blocklist_unblock".to_string(),
            success: true,
            detail: Some(format!("{parsed} ({removed} entries removed)")),
        });
    }

    Ok(Json(UnblockResponse {
        success: true,
        ip: parsed.to_string(),
        removed,
        message: if removed > 0 {
            format!("Removed {removed} blocklist entry/entries")
        } else {
            "IP was not blocked in memory".to_string()
        },
    }))
}

type AdminJson = Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn admin_error(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({ "success": false, "error": msg })),
    )
}

fn security_state(
    state: &AdminState,
) -> Result<&crate::security::SecurityState, (StatusCode, Json<serde_json::Value>)> {
    state.security.as_ref().ok_or_else(|| {
        admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Security state not available",
        )
    })
}

#[derive(Debug, Deserialize)]
struct BlockParams {
    /// Seconds; absent or 0 blocks until an unblock or restart.
    duration_secs: Option<u64>,
}

/// `POST /blocklist/block/:ip[?duration_secs=N]` — block an address by hand.
async fn blocklist_block_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
    Path(ip): Path<String>,
    Query(params): Query<BlockParams>,
) -> AdminJson {
    let parsed: std::net::IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| admin_error(StatusCode::BAD_REQUEST, "Invalid IP address"))?;
    let sec = security_state(&state)?;
    let duration = params
        .duration_secs
        .filter(|s| *s > 0)
        .map(Duration::from_secs);
    sec.block_ip(parsed, crate::security::BlockReason::Manual, duration);
    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "blocklist_block".to_string(),
            success: true,
            detail: Some(format!(
                "{parsed} for {}",
                duration.map_or_else(|| "ever".to_string(), |d| format!("{}s", d.as_secs()))
            )),
        });
    }
    Ok(Json(serde_json::json!({
        "success": true,
        "ip": parsed.to_string(),
        "duration_secs": duration.map(|d| d.as_secs()),
    })))
}

/// `POST /ratelimit/reset/:key` — clear a client's rate-limit buckets. `key`
/// may be a whole key (`SourceIp:203.0.113.7`) or just its value.
async fn ratelimit_reset_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
    Path(key): Path<String>,
) -> AdminJson {
    let limiter = state.rate_limiter.as_ref().ok_or_else(|| {
        admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Rate limiter not available",
        )
    })?;
    let removed = limiter.reset_key(key.trim());
    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "ratelimit_reset".to_string(),
            success: true,
            detail: Some(format!("{key} ({removed} buckets)")),
        });
    }
    Ok(Json(
        serde_json::json!({ "success": true, "key": key, "buckets_removed": removed }),
    ))
}

/// `GET /security/status` — which protections are on and what they have loaded.
async fn security_status_handler(State(state): State<Arc<AdminState>>) -> AdminJson {
    let sec = security_state(&state)?;
    let config = state.config_manager.get();
    let (city_db, asn_db, tor_exits) = sec.geo_sources();
    let (ips, cidrs) = sec.blocklist_snapshot();
    Ok(Json(serde_json::json!({
        "waf": { "enabled": config.waf.enabled, "loaded": sec.waf().is_some() },
        "fingerprinting": config.fingerprint.enabled,
        "rate_limiting": config.rate_limiting.enabled,
        "advanced_rate_limiting": config.advanced_rate_limiting.enabled,
        "request_validation": config.security.validation.enabled,
        "geoip": {
            "city_database": city_db,
            "asn_database": asn_db,
            "blocked_countries": config.security.blocked_countries,
            "allowed_countries": config.security.allowed_countries,
            "blocked_regions": config.security.blocked_regions,
            "blocked_asns": config.security.blocked_asns,
        },
        "tor": {
            "blocking": config.security.block_tor_exit_nodes,
            "exit_addresses_loaded": tor_exits,
        },
        "blocklist": { "ips": ips.len(), "cidrs": cidrs.len() },
    })))
}

/// `GET /security/geoip/:ip` — location, AS, Tor status and verdicts for an address.
async fn security_geoip_handler(
    State(state): State<Arc<AdminState>>,
    Path(ip): Path<String>,
) -> AdminJson {
    let parsed: std::net::IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| admin_error(StatusCode::BAD_REQUEST, "Invalid IP address"))?;
    Ok(Json(security_state(&state)?.geo_report(&parsed)))
}

#[derive(Debug, Deserialize)]
struct FingerprintParams {
    /// Most recently seen first; default 100, at most 1000.
    limit: Option<usize>,
}

/// `GET /security/fingerprints[?limit=N]` — observed fingerprints, one per
/// JA4, most recently seen first.
async fn security_fingerprints_handler(
    State(state): State<Arc<AdminState>>,
    Query(params): Query<FingerprintParams>,
) -> AdminJson {
    let mut records = security_state(&state)?.corpus.entries();
    let total = records.len();
    records.truncate(params.limit.unwrap_or(100).min(1000));
    Ok(Json(
        serde_json::json!({ "total": total, "fingerprints": records }),
    ))
}

/// `GET /security/threats` — what is being refused and why.
async fn security_threats_handler(State(state): State<Arc<AdminState>>) -> AdminJson {
    let sec = security_state(&state)?;
    let (ips, cidrs) = sec.blocklist_snapshot();
    let mut by_reason: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for reason in ips
        .iter()
        .map(|(_, r)| r)
        .chain(cidrs.iter().map(|(_, r)| r))
    {
        *by_reason.entry(reason.clone()).or_default() += 1;
    }
    let waf = sec.waf().map(|w| {
        let stats = w.stats();
        let mut rules = stats.rules;
        rules.sort_by_key(|r| std::cmp::Reverse(r.hits));
        rules.truncate(20);
        serde_json::json!({
            "inspected": stats.inspected,
            "blocked": stats.blocked,
            "detected": stats.detected,
            "top_rules": rules.iter().map(|r| serde_json::json!({
                "rule": r.id, "category": r.category, "severity": r.severity, "hits": r.hits,
            })).collect::<Vec<_>>(),
        })
    });
    let mut classes: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for f in sec.corpus.entries() {
        *classes.entry(f.classification).or_default() += f.request_count;
    }
    Ok(Json(serde_json::json!({
        "blocklist": { "ips": ips.len(), "cidrs": cidrs.len(), "by_reason": by_reason },
        "waf": waf,
        "fingerprint_requests_by_class": classes,
    })))
}

/// A request to run through the WAF without serving it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WafExplainRequest {
    #[serde(default = "default_explain_method")]
    method: String,
    #[serde(default = "default_explain_path")]
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    /// The body, base64-encoded (it may be binary).
    #[serde(default)]
    body_base64: Option<String>,
}

fn default_explain_method() -> String {
    "POST".to_string()
}

fn default_explain_path() -> String {
    "/".to_string()
}

/// `POST /waf/explain` — every WAF rule a request matches and what
/// enforcement would do, without counting it in the WAF statistics. The API's
/// threat analysis runs payloads through this, so there is one rule set.
async fn waf_explain_handler(
    State(state): State<Arc<AdminState>>,
    Json(req): Json<WafExplainRequest>,
) -> AdminJson {
    use base64::Engine as _;
    let bad = |msg: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
    };
    let sec = security_state(&state)?;
    let Some(waf) = sec.waf() else {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "the WAF is not enabled on this node" })),
        ));
    };
    let mut headers = HeaderMap::new();
    for (name, value) in &req.headers {
        let name = axum::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| bad(format!("header name {name:?}: {e}")))?;
        let value = axum::http::HeaderValue::from_str(value)
            .map_err(|e| bad(format!("header {name}: {e}")))?;
        headers.insert(name, value);
    }
    let body = match &req.body_base64 {
        Some(b) => Some(
            base64::engine::general_purpose::STANDARD
                .decode(b)
                .map_err(|e| bad(format!("body_base64: {e}")))?,
        ),
        None => None,
    };
    let explanation = waf.explain(&crate::waf::WafRequest {
        method: &req.method,
        path: &req.path,
        query: &req.query,
        headers: &headers,
        body: body.as_deref(),
        skip_bot_ua_check: false,
        // No route here to say whether it lets credentialed clients through
        generic_client_allowed: false,
        mode_override: None,
        version: None,
        authority: None,
    });
    Ok(Json(serde_json::json!({
        "matches": explanation.matches,
        "score": explanation.score,
        "threshold": explanation.threshold,
        "mode": explanation.mode,
        "would_block": explanation.would_block,
        "crs": explanation.crs,
        "body_bytes_inspected": body.as_ref().map_or(0, Vec::len),
        "rules_loaded": waf.rule_count(),
    })))
}

async fn pqc_posture_handler() -> Json<crate::hndl_posture::HndlPostureReport> {
    Json(crate::hndl_posture::shared().report())
}

async fn pqc_shadow_reset_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
) -> Json<serde_json::Value> {
    crate::hndl_posture::shared().reset();
    if let Some(ref logger) = state.audit_logger {
        logger.log(AuditEvent::AdminAction {
            ip: remote_addr.ip().to_string(),
            action: "pqc_shadow_reset".to_string(),
            success: true,
            detail: None,
        });
    }
    Json(serde_json::json!({
        "success": true,
        "message": "HNDL posture & shadow PQC telemetry reset",
    }))
}

async fn mesh_status_handler() -> Json<crate::security_mesh::MeshStatusReport> {
    Json(crate::security_mesh::shared().status())
}

async fn mesh_sync_handler(
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AdminState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let active_blocks = state
        .security
        .as_ref()
        .map_or(0, |sec| sec.blocked_ips.len());
    match crate::security_mesh::shared()
        .trigger_sync(active_blocks)
        .await
    {
        Ok(peers_notified) => {
            if let Some(ref logger) = state.audit_logger {
                logger.log(AuditEvent::AdminAction {
                    ip: remote_addr.ip().to_string(),
                    action: "mesh_sync".to_string(),
                    success: true,
                    detail: Some(format!("peers_notified={peers_notified}")),
                });
            }
            Ok(Json(serde_json::json!({
                "success": true,
                "peers_notified": peers_notified,
            })))
        }
        Err(reason) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": reason,
            })),
        )),
    }
}

async fn steering_handler() -> Json<crate::transport_steering::TransportSteeringReport> {
    Json(crate::transport_steering::shared().snapshot())
}

/// The public `/health`: liveness, and nothing else about the node
#[cfg(test)]
mod health_tests {
    #[tokio::test]
    async fn the_public_health_check_says_only_that_the_node_is_up() {
        use axum::body::Body;
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let app = axum::Router::new().route("/health", axum::routing::get(super::health_handler));
        let response = app
            .oneshot(
                axum::http::Request::get("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // No version, uptime, counters or backend names and states
        assert_eq!(json, serde_json::json!({"status": "healthy"}));
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    /// A reload without a body (the CLI's `--admin POST /reload`) is a whole
    /// reload; a JSON body is the request
    #[tokio::test]
    async fn a_reload_needs_no_body() {
        let app = axum::Router::new().route(
            "/reload",
            post(|request: Option<Json<ReloadRequest>>| async move {
                format!("{}", request.is_some_and(|Json(r)| r.tls_only))
            }),
        );
        let call = |body: &'static str, json: bool| {
            let app = app.clone();
            async move {
                let mut req = axum::http::Request::builder().method("POST").uri("/reload");
                if json {
                    req = req.header("content-type", "application/json");
                }
                let resp = app
                    .oneshot(req.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let text = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
                (status, String::from_utf8(text.to_vec()).unwrap())
            }
        };
        assert_eq!(call("", false).await, (StatusCode::OK, "false".into()));
        assert_eq!(
            call(r#"{"tls_only": true}"#, true).await,
            (StatusCode::OK, "true".into())
        );
        assert!(call("tls_only", true).await.0.is_client_error());
        // A field the request does not have is refused, not ignored: a
        // misspelt `tls_only` must not become a whole reload
        assert_eq!(
            call(r#"{"tls_onyl": true}"#, true).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    use axum::body::Body;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    fn state() -> Arc<AdminAuthState> {
        Arc::new(AdminAuthState {
            allowed_ips: Vec::new(),
            auth_token: Some(TOKEN.to_string()),
            hmac_secret: None,
            metrics_token: None,
            hmac_nonce_store: Arc::new(crate::tls_acceptor::HmacNonceStore::for_timestamp_skew(
                ADMIN_HMAC_WINDOW_SECS,
            )),
            failed_attempts: Arc::new(DashMap::new()),
            global_failure_count: Arc::new(AtomicU32::new(0)),
            global_cooldown_until: Arc::new(RwLock::new(None)),
            global_cooldown_count: Arc::new(AtomicU32::new(0)),
            config_manager: None,
            audit_logger: None,
        })
    }

    async fn call(auth: &Arc<AdminAuthState>, token: &str) -> StatusCode {
        let app = axum::Router::new()
            .route("/metrics", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                auth.clone(),
                auth_middleware,
            ));
        let mut req = axum::http::Request::builder()
            .uri("/metrics")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        app.oneshot(req).await.unwrap().status()
    }

    /// A stale client re-arming the throttles must not lock out the right token:
    /// after the 2026-09-17 rotation it held the admin API shut for six days.
    #[tokio::test]
    async fn a_correct_token_passes_an_armed_cooldown_and_disarms_it() {
        let auth = state();
        *auth.global_cooldown_until.write() = Some(Instant::now() + Duration::from_secs(600));
        auth.failed_attempts.insert(
            "127.0.0.1".to_string(),
            (ADMIN_AUTH_MAX_FAILURES, Instant::now()),
        );

        assert_eq!(
            call(&auth, "stale-token").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(call(&auth, TOKEN).await, StatusCode::OK);
        assert!(
            auth.global_cooldown_until.read().is_none(),
            "success disarms the cooldown"
        );
        assert_eq!(call(&auth, "stale-token").await, StatusCode::UNAUTHORIZED);
    }

    /// `method path` with `token`, unsigned, against a router with a metrics
    /// route, a configuration route and a reload.
    async fn call_route(
        auth: &Arc<AdminAuthState>,
        method: &str,
        path: &str,
        token: &str,
    ) -> StatusCode {
        let app = axum::Router::new()
            .route("/metrics", get(|| async { "ok" }))
            .route("/metrics/json", get(|| async { "{}" }))
            .route("/config", get(|| async { "config" }))
            .route("/reload", axum::routing::post(|| async { "reloaded" }))
            .layer(axum::middleware::from_fn_with_state(
                auth.clone(),
                auth_middleware,
            ));
        let mut req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        app.oneshot(req).await.unwrap().status()
    }

    /// With requests signed, a scraper that cannot sign reads the metrics with
    /// a token of its own, which reads them and nothing else.
    #[tokio::test]
    async fn the_metrics_token_reads_the_metrics_unsigned_and_nothing_else() {
        // This run's own key and token, never values written into the tests
        let metrics_token = crate::secure_random::hex::<24>();
        let mut state = Arc::try_unwrap(state()).ok().expect("one owner");
        state.hmac_secret = Some(crate::secure_random::hex::<32>());
        state.metrics_token = Some(metrics_token.clone());
        let auth = Arc::new(state);

        assert_eq!(
            call_route(&auth, "GET", "/metrics", &metrics_token).await,
            StatusCode::OK
        );
        assert_eq!(
            call_route(&auth, "GET", "/metrics/json", &metrics_token).await,
            StatusCode::OK
        );
        for (method, path) in [
            ("GET", "/config"),
            ("POST", "/reload"),
            ("POST", "/metrics"),
        ] {
            assert_eq!(
                call_route(&auth, method, path, &metrics_token).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
        // The admin token still has to sign, the metrics included
        assert_eq!(
            call_route(&auth, "GET", "/metrics", TOKEN).await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A correct token whose request is not signed as asked is refused and
    /// counted, as a wrong token is, and clears no count; a request whose
    /// token and signature are both right is never refused
    #[tokio::test]
    async fn a_signature_refused_is_counted() {
        let signed = Arc::new(AdminAuthState {
            hmac_secret: Some("s".repeat(crate::config::MIN_SECRET_CHARS)),
            ..(*state()).clone()
        });
        for _ in 0..ADMIN_AUTH_MAX_FAILURES {
            assert_eq!(call(&signed, TOKEN).await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            call(&signed, TOKEN).await,
            StatusCode::TOO_MANY_REQUESTS,
            "past the limit: a correct token cleared nothing"
        );
    }

    #[tokio::test]
    async fn failures_still_trip_the_per_ip_limit() {
        let auth = state();
        for _ in 0..ADMIN_AUTH_MAX_FAILURES {
            assert_eq!(call(&auth, "wrong").await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(call(&auth, "wrong").await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(call(&auth, TOKEN).await, StatusCode::OK);
    }
}

/// `POST /pools/{pool}/servers/{id}/canary` is the one pool action with a
/// body, and the only one that reads it
#[cfg(test)]
mod pool_canary_tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    /// The two routes as the admin router has them, each answering with the
    /// handler it reached
    fn router() -> Router {
        Router::new()
            .route(
                "/pools/{pool}/servers/{server_id}/canary",
                post(
                    |request: Result<Option<Json<CanaryStartRequest>>, JsonRejection>| async move {
                        match canary_weight(request) {
                            Ok(weight) => (StatusCode::OK, format!("canary {weight:?}")),
                            Err((status, error)) => (status, error),
                        }
                    },
                ),
            )
            .route(
                "/pools/{pool}/servers/{server_id}/{action}",
                post(
                    |Path((_, _, action)): Path<(String, String, String)>| async move {
                        (StatusCode::OK, format!("action {action}"))
                    },
                ),
            )
    }

    async fn call(
        path: &str,
        content_type: Option<&str>,
        body: &'static str,
    ) -> (StatusCode, String) {
        let mut request = axum::http::Request::builder().method("POST").uri(path);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = router()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let text = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(text.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn canary_reaches_its_own_handler_and_the_other_actions_theirs() {
        assert_eq!(
            call("/pools/api/servers/a/canary", None, "").await,
            (StatusCode::OK, "canary None".into())
        );
        assert_eq!(
            call("/pools/api/servers/a/drain", None, "").await,
            (StatusCode::OK, "action drain".into())
        );
    }

    #[tokio::test]
    async fn a_weight_is_json_and_no_body_is_the_ramp() {
        let json = Some("application/json");
        assert_eq!(
            call("/pools/api/servers/a/canary", json, r#"{"weight": 25}"#).await,
            (StatusCode::OK, "canary Some(25)".into())
        );
        assert_eq!(
            call("/pools/api/servers/a/canary", json, "{}").await,
            (StatusCode::OK, "canary None".into())
        );
        // Not JSON, a field the request does not have, a share past a u8, and
        // a body that does not say it is JSON: each refused, none a ramp
        for (content_type, body, status) in [
            (json, "{", StatusCode::BAD_REQUEST),
            (
                json,
                r#"{"weight": 25, "ramp": false}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (json, r#"{"weight": 300}"#, StatusCode::UNPROCESSABLE_ENTITY),
            (
                Some("text/plain"),
                r#"{"weight": 25}"#,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ] {
            let (got, text) = call("/pools/api/servers/a/canary", content_type, body).await;
            assert_eq!(got, status, "{body}: {text}");
            assert!(text.starts_with("body: "), "{text}");
        }
    }
}
