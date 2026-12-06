// SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Join a Media over QUIC track on a relay as a browser does: a WebTransport
//! session that offers `moqt-23`, SETUP, and a SUBSCRIBE that joins the track
//! at its current group (draft-ietf-moq-transport-23 section 3.5:
//! `FILL_PARAMETERS` whose Location Filter is Relative Start 1). The relay
//! must answer `SUBSCRIBE_OK` and deliver the current group on a fill fetch
//! stream, with at least one object. Run it from another host: loopback skips
//! the security layers a real client meets.
//!
//! ```text
//! cargo run --release --example moq-probe -- \
//!     https://pqcrypta.com/moq pqcrypta.com/music catalog --origin https://pqcrypta.com
//! ```
//!
//! `--from-group G` joins from group G instead (an Absolute Start fill).
//!
//! Prints one JSON line. Exits non-zero if the session is refused, SETUP
//! goes unanswered, the SUBSCRIBE is refused (its code and reason are
//! printed), or no object comes on a fill stream in time.

use std::future::Future;
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::Parser;
use serde_json::json;
use tokio::io::BufReader;
use wtransport::endpoint::ConnectOptions;
use wtransport::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};

use pqcrypta_proxy::moq::codec::{read_vi64, Location, Namespace, TrackName};
use pqcrypta_proxy::moq::data::{FetchEntry, FetchState, STREAM_FETCH_HEADER};
use pqcrypta_proxy::moq::message::{
    self, allowed, read_frame, Context, GroupOrder, LocationFilter, Message, Params, Setup,
    TrackRequest,
};
use pqcrypta_proxy::moq::version::Version;

#[derive(Parser)]
struct Args {
    /// The relay's WebTransport URL.
    url: String,
    /// The track's namespace, its fields separated by `/`.
    namespace: String,
    /// The track's name.
    track: String,
    /// Origin to send; the relay's site must allow it.
    #[arg(long)]
    origin: Option<String>,
    /// Join from this group (Absolute Start) instead of the current one.
    #[arg(long)]
    from_group: Option<u64>,
    /// How long each step may take, in seconds.
    #[arg(long, default_value_t = 10)]
    timeout: u64,
}

const VERSION: Version = Version::Draft23;
const MAX_MESSAGE: u64 = 1 << 20;
const MAX_OBJECT: usize = 1 << 20;
/// The request ID of the session's first request from a client
const REQUEST_ID: u64 = 0;

/// The step that went wrong, and how
struct Failed(&'static str, String);

/// `f`, as step `step`, within `limit`
async fn within<T>(
    limit: Duration,
    step: &'static str,
    f: impl Future<Output = Result<T, String>>,
) -> Result<T, Failed> {
    tokio::time::timeout(limit, f)
        .await
        .map_err(|_| Failed(step, "timed out".into()))?
        .map_err(|e| Failed(step, e))
}

/// A WebTransport session to the relay that offers this MOQT version
async fn session(args: &Args) -> Result<Connection, String> {
    let endpoint = Endpoint::client(
        ClientConfig::builder()
            .with_bind_default()
            .with_native_certs()
            .build(),
    )
    .map_err(|e| e.to_string())?;
    let mut options = ConnectOptions::builder(&args.url)
        .add_header("wt-available-protocols", format!("\"{}\"", VERSION.alpn()));
    if let Some(origin) = &args.origin {
        options = options.add_header("origin", origin);
    }
    endpoint
        .connect(options.build())
        .await
        .map_err(|e| e.to_string())
}

/// SETUP each way, each on its own unidirectional control stream; both stay
/// open for the session
async fn setup(session: &Connection) -> Result<(SendStream, BufReader<RecvStream>), String> {
    let mut control = session
        .open_uni()
        .await
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;
    control
        .write_all(&Message::Setup(Setup::default()).encode(VERSION))
        .await
        .map_err(|e| e.to_string())?;
    let mut server = BufReader::new(session.accept_uni().await.map_err(|e| e.to_string())?);
    match read_frame(&mut server, VERSION, MAX_MESSAGE).await {
        Ok(Some((message::SETUP, _))) => Ok((control, server)),
        Ok(Some((kind, _))) => Err(format!("message {kind:#x} before SETUP")),
        Ok(None) => Err("the control stream ended".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// SUBSCRIBE to the track, joining it at its current group (or from
/// `--from-group`); the request
/// stream, kept open for the subscription's life, and the Largest Object
/// `SUBSCRIBE_OK` names
async fn subscribe(
    session: &Connection,
    args: &Args,
) -> Result<(SendStream, Option<Location>), String> {
    let request = Message::Subscribe(TrackRequest {
        request_id: REQUEST_ID,
        track: TrackName {
            namespace: Namespace(
                args.namespace
                    .split('/')
                    .map(|f| Bytes::copy_from_slice(f.as_bytes()))
                    .collect(),
            ),
            name: Bytes::copy_from_slice(args.track.as_bytes()),
        },
        params: Params {
            fill: Some(Box::new(Params {
                location_filter: Some(args.from_group.map_or(
                    LocationFilter::RelativeStart { start_group: 1 },
                    |group| LocationFilter::AbsoluteStart {
                        start: Location::new(group, 0),
                    },
                )),
                ..Params::default()
            })),
            ..Params::default()
        },
    });
    let (mut send, recv) = session
        .open_bi()
        .await
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(&request.encode(VERSION))
        .await
        .map_err(|e| e.to_string())?;
    let mut recv = BufReader::new(recv);
    let (kind, body) = read_frame(&mut recv, VERSION, MAX_MESSAGE)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the request stream ended unanswered")?;
    let ctx = Context {
        ok_allows: allowed::ok_with_largest(),
        ok_properties: true,
        ..Context::default()
    };
    match Message::decode(kind, &body, VERSION, &ctx).map_err(|e| e.to_string())? {
        Message::SubscribeOk { params, .. } => Ok((send, params.largest_object)),
        Message::RequestError(e) => Err(format!("REQUEST_ERROR {}: {}", e.code, e.reason)),
        other => Err(format!("answered {other:?}")),
    }
}

/// The fill fetch stream: `FETCH_HEADER` with the subscription's request ID,
/// then the current group's objects; how many, and their bytes
async fn fill(session: &Connection) -> Result<(u64, usize), String> {
    let mut r = BufReader::new(session.accept_uni().await.map_err(|e| e.to_string())?);
    if read_vi64(&mut r).await.map_err(|e| e.to_string())? != Some(STREAM_FETCH_HEADER) {
        return Err("the first stream is no fetch stream".into());
    }
    let id = read_vi64(&mut r).await.map_err(|e| e.to_string())?;
    if id != Some(REQUEST_ID) {
        return Err(format!("a fetch stream for request {id:?}"));
    }
    let mut state = FetchState::default();
    let (mut objects, mut bytes) = (0_u64, 0_usize);
    while let Some(entry) = state
        .read(&mut r, GroupOrder::Ascending, VERSION, MAX_OBJECT)
        .await
        .map_err(|e| e.to_string())?
    {
        if let FetchEntry::Object(o) = entry {
            objects += 1;
            bytes += o.payload.len();
        }
    }
    if objects == 0 {
        return Err("the fill stream held no object".into());
    }
    Ok((objects, bytes))
}

async fn probe(args: &Args) -> Result<serde_json::Value, Failed> {
    let limit = Duration::from_secs(args.timeout);
    let started = Instant::now();
    let session = within(limit, "session", session(args)).await?;
    let (mut control, _server_control) = within(limit, "setup", setup(&session)).await?;
    let setup_ms = started.elapsed().as_millis();
    let (_subscription, largest) = within(limit, "subscribe", subscribe(&session, args)).await?;
    let subscribed_ms = started.elapsed().as_millis();
    let (objects, bytes) = within(limit, "fill", fill(&session)).await?;
    control.finish().await.ok();
    session.close_session(0, "done");
    Ok(json!({
        "url": args.url,
        "version": VERSION.alpn(),
        "track": format!("{}/{}", args.namespace, args.track),
        "fill_from": args.from_group.map_or_else(|| json!("current group"), |g| json!(g)),
        "largest": largest.map(|l| [l.group, l.object]),
        "fill_objects": objects,
        "fill_bytes": bytes,
        "setup_ms": setup_ms,
        "subscribed_ms": subscribed_ms,
        "total_ms": started.elapsed().as_millis(),
    }))
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    match probe(&args).await {
        Ok(line) => println!("{line}"),
        Err(Failed(step, why)) => {
            println!(
                "{}",
                json!({ "url": args.url, "failed": step, "error": why })
            );
            std::process::exit(1);
        }
    }
}
