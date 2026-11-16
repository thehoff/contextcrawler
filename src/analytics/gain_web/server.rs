//! HTTP server loop for `gain --web`.
//!
//! `tiny_http` chosen for footprint: pure-Rust, no async runtime, ~300KB.
//! We deliberately avoid `hyper` + `tokio` — RTK's whole budget is single-
//! threaded blocking I/O (see `rust-patterns.md`).
//!
//! The server is loopback-only. Trust and supply-chain writes require
//! validation, explicit confirmation where needed, and an audit entry.

use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server};

use super::api;

/// Server stops accepting connections after this much zero-request idle.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// How often we wake from `recv_timeout` to check the idle clock.
const POLL_INTERVAL: Duration = Duration::from_secs(60);

pub fn run(port: Option<u16>, no_browser: bool) -> Result<()> {
    let bind = format!("127.0.0.1:{}", port.unwrap_or(0));
    let server =
        Server::http(&bind).map_err(|e| anyhow::anyhow!("Failed to bind dashboard server: {e}"))?;

    let bound_port = match server.server_addr() {
        tiny_http::ListenAddr::IP(addr) => addr.port(),
        tiny_http::ListenAddr::Unix(_) => {
            anyhow::bail!("dashboard server bound to a unix socket — expected TCP")
        }
    };
    let url = format!("http://127.0.0.1:{bound_port}/");

    eprintln!("contextcrawler dashboard: {url}");
    eprintln!(
        "  (loopback-only; trust changes are explicit and audited; auto-shutdown after 1h idle — Ctrl+C to exit)"
    );

    if !no_browser {
        if let Err(e) = open_browser(&url) {
            eprintln!("contextcrawler: could not auto-open browser ({e}); open {url} manually");
        }
    }

    // Ctrl+C handler — best-effort. tiny_http doesn't expose a graceful stop
    // hook, so on SIGINT we just exit fast.
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_signal = Arc::clone(&shutdown);
    ctrlc_handler(shutdown_signal);

    let mut last_request = Instant::now();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            eprintln!("contextcrawler: shutdown requested, exiting.");
            return Ok(());
        }
        match server
            .recv_timeout(POLL_INTERVAL)
            .context("dashboard server recv error")?
        {
            Some(request) => {
                last_request = Instant::now();
                handle(request);
            }
            None => {
                if last_request.elapsed() >= IDLE_TIMEOUT {
                    eprintln!("contextcrawler: dashboard idle for 1h, shutting down.");
                    return Ok(());
                }
            }
        }
    }
}

fn handle(mut request: tiny_http::Request) {
    let method = request.method().clone();
    if !matches!(
        method,
        Method::Get | Method::Head | Method::Post | Method::Put | Method::Delete
    ) {
        let _ = request.respond(text_response(405, "method not allowed"));
        return;
    }

    // tiny_http exposes the path as the full request-target (may include
    // a query string). Route on the bare path; handlers validate parameters.
    let target = request.url().to_string();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));

    let route = route(path);
    let response_result = match (method, route) {
        (Method::Get | Method::Head, Route::Index) => Ok(index_response()),
        (Method::Get | Method::Head, Route::Summary) => api::summary().map(json_response),
        (Method::Get | Method::Head, Route::ByDay) => api::by_day().map(json_response),
        (Method::Get | Method::Head, Route::WeakFilters) => api::weak_filters().map(json_response),
        (Method::Get | Method::Head, Route::Failures) => api::failures().map(json_response),
        (Method::Get | Method::Head, Route::Boundaries) => api::boundaries().map(json_response),
        (Method::Get | Method::Head, Route::Insights) => api::insights().map(json_response),
        (Method::Get | Method::Head, Route::SecurityGate) => {
            api::security_gate().map(json_response)
        }
        (Method::Get | Method::Head, Route::SecuritySupplyChain) => {
            api::security_supply_chain().map(json_response)
        }
        (Method::Get | Method::Head, Route::SecurityTrust) => {
            api::security_trust().map(json_response)
        }
        (Method::Get | Method::Head, Route::SupplyChainConfig) => {
            api::supply_chain_config().map(json_response)
        }
        (Method::Put, Route::SupplyChainConfig) => {
            match read_json_request::<super::supply_chain::ConfigWriteRequest>(&mut request, 65536)
            {
                Ok(Some(input)) => supply_chain_mutation_response(api::supply_chain_update(input)),
                Ok(None) => Ok(text_response(
                    413,
                    "supply-chain config request is too large",
                )),
                Err(()) => Ok(text_response(400, "invalid supply-chain config request")),
            }
        }
        (Method::Post, Route::SupplyChainConfigPreview) => {
            match read_json_request::<super::supply_chain::ConfigWriteRequest>(&mut request, 65536)
            {
                Ok(Some(input)) => supply_chain_json_response(api::supply_chain_preview(input)),
                Ok(None) => Ok(text_response(
                    413,
                    "supply-chain config request is too large",
                )),
                Err(()) => Ok(text_response(400, "invalid supply-chain config request")),
            }
        }
        (Method::Get | Method::Head, Route::SupplyChainDefaults) => {
            api::supply_chain_defaults().map(json_response)
        }
        (Method::Get | Method::Head, Route::SupplyChainSuggestions) => {
            api::supply_chain_suggestions().map(json_response)
        }
        (Method::Get | Method::Head, Route::SupplyChainActions) => {
            api::supply_chain_actions().map(json_response)
        }
        (Method::Post, Route::SupplyChainOverrides) => {
            match read_json_request::<super::supply_chain::OverrideRequest>(&mut request, 8192) {
                Ok(Some(input)) => {
                    supply_chain_mutation_response(api::supply_chain_add_override(input))
                }
                Ok(None) => Ok(text_response(413, "override request is too large")),
                Err(()) => Ok(text_response(400, "invalid override request")),
            }
        }
        (Method::Delete, Route::SupplyChainOverride(id)) => match parse_confirmed_query(query) {
            Ok(confirmed) => supply_chain_mutation_response(
                api::supply_chain_delete_override(&id, confirmed),
            ),
            Err(()) => Ok(text_response(400, "invalid override deletion query")),
        },
        (Method::Post, Route::SecurityTrust) => match read_trust_request(&mut request) {
            Ok(Some(input))
                if super::trust::validate_add(&input.host, &input.scope, &input.rule_id)
                    .is_ok() =>
            {
                api::add_security_trust(&input.host, &input.scope, &input.rule_id, input.confirmed)
                    .map(|()| json_response(r#"{"ok":true}"#.to_string()))
            }
            Ok(Some(_)) => Ok(text_response(400, "invalid trust request")),
            Ok(None) => Ok(text_response(413, "trust request is too large")),
            Err(()) => Ok(text_response(400, "invalid trust request")),
        },
        (Method::Delete, Route::TrustRevoke(id)) => {
            api::revoke_security_trust(&id).map(|()| json_response(r#"{"ok":true}"#.to_string()))
        }
        (Method::Get | Method::Head, Route::Installs) => match parse_installs_query(query) {
            Ok((project, limit)) => api::installs(project.as_deref(), limit).map(json_response),
            Err(()) => Ok(text_response(400, "invalid installs query")),
        },
        (Method::Get | Method::Head, Route::Economics) => match parse_economics_query(query) {
            Ok((tier, custom_prices)) => api::economics(&tier, custom_prices).map(json_response),
            Err(()) => Ok(text_response(400, "invalid economics query")),
        },
        (_, Route::NotFound) => Ok(text_response(404, "not found")),
        _ => Ok(text_response(405, "method not allowed")),
    };

    match response_result {
        Ok(resp) => {
            let _ = request.respond(resp);
        }
        Err(e) => {
            eprintln!("contextcrawler dashboard: API error on {path}: {e:#}");
            let body = format!("{{\"error\":{}}}", json_str_lit(&e.to_string()));
            let _ = request.respond(json_response_with_status(500, body));
        }
    }
}

/// Path → route mapping, extracted from `handle` so the wire contract is
/// unit-testable without a live socket.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Index,
    Summary,
    ByDay,
    WeakFilters,
    Failures,
    Boundaries,
    Insights,
    SecurityGate,
    SecuritySupplyChain,
    SecurityTrust,
    TrustRevoke(String),
    SupplyChainConfig,
    SupplyChainConfigPreview,
    SupplyChainDefaults,
    SupplyChainSuggestions,
    SupplyChainOverrides,
    SupplyChainOverride(String),
    SupplyChainActions,
    Installs,
    Economics,
    NotFound,
}

fn route(path: &str) -> Route {
    if let Some(id) = path.strip_prefix("/api/security/trust/") {
        if !id.is_empty()
            && !id.contains('/')
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Route::TrustRevoke(id.to_string());
        }
    }
    if let Some(id) = path.strip_prefix("/api/supply-chain/overrides/") {
        if id.len() >= 3
            && id.len() <= 513
            && id
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, 'a' | 'd'))
            && matches!(id.as_bytes().first(), Some(b'a' | b'd'))
        {
            return Route::SupplyChainOverride(id.to_string());
        }
    }
    match path {
        "/" | "/index.html" => Route::Index,
        "/api/summary" => Route::Summary,
        "/api/by-day" => Route::ByDay,
        "/api/weak-filters" => Route::WeakFilters,
        "/api/failures" => Route::Failures,
        "/api/boundaries" => Route::Boundaries,
        "/api/insights" => Route::Insights,
        "/api/security/gate" => Route::SecurityGate,
        "/api/security/supply-chain" => Route::SecuritySupplyChain,
        "/api/security/trust" => Route::SecurityTrust,
        "/api/supply-chain/config" => Route::SupplyChainConfig,
        "/api/supply-chain/config/preview" => Route::SupplyChainConfigPreview,
        "/api/supply-chain/defaults" => Route::SupplyChainDefaults,
        "/api/supply-chain/suggestions" => Route::SupplyChainSuggestions,
        "/api/supply-chain/overrides" => Route::SupplyChainOverrides,
        "/api/supply-chain/actions" => Route::SupplyChainActions,
        "/api/installs" => Route::Installs,
        "/api/economics" => Route::Economics,
        _ => Route::NotFound,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AddTrustRequest {
    host: String,
    scope: String,
    rule_id: String,
    confirmed: bool,
}

fn read_trust_request(request: &mut tiny_http::Request) -> Result<Option<AddTrustRequest>, ()> {
    read_json_request::<AddTrustRequest>(request, 8192).and_then(|input| {
        input
            .map(|parsed| {
                if parsed.confirmed {
                    Ok(parsed)
                } else {
                    Err(())
                }
            })
            .transpose()
    })
}

#[cfg(test)]
fn parse_trust_request(bytes: &[u8]) -> Result<AddTrustRequest, ()> {
    let input = serde_json::from_slice::<AddTrustRequest>(bytes).map_err(|_| ())?;
    if input.confirmed {
        Ok(input)
    } else {
        Err(())
    }
}

fn supply_chain_json_response(
    result: anyhow::Result<String>,
) -> anyhow::Result<Response<std::io::Cursor<Vec<u8>>>> {
    match result {
        Ok(body) => Ok(json_response(body)),
        Err(error) => supply_chain_client_error_response(error),
    }
}

fn supply_chain_mutation_response(
    result: anyhow::Result<()>,
) -> anyhow::Result<Response<std::io::Cursor<Vec<u8>>>> {
    match result {
        Ok(()) => Ok(json_response(r#"{"ok":true}"#.to_string())),
        Err(error) => supply_chain_client_error_response(error),
    }
}

fn supply_chain_client_error_response(
    error: anyhow::Error,
) -> anyhow::Result<Response<std::io::Cursor<Vec<u8>>>> {
    let Some(status) = super::supply_chain::client_error_status(&error) else {
        return Err(error);
    };
    let message = error
        .to_string()
        .split_once(": ")
        .map_or_else(|| error.to_string(), |(_, message)| message.to_string());
    Ok(json_response_with_status(
        status,
        format!("{{\"error\":{}}}", json_str_lit(&message)),
    ))
}

fn read_json_request<T: serde::de::DeserializeOwned>(
    request: &mut tiny_http::Request,
    max_bytes: u64,
) -> Result<Option<T>, ()> {
    use std::io::Read;

    if !request.headers().iter().any(|header| {
        header.field.equiv("Content-Type") && header.value.as_str().starts_with("application/json")
    }) {
        return Err(());
    }
    let mut bytes = Vec::new();
    request
        .as_reader()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > max_bytes {
        return Ok(None);
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| ())
}

fn parse_confirmed_query(query: &str) -> Result<bool, ()> {
    let mut confirmed = false;
    let mut seen = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "confirmed" && !seen {
            seen = true;
            match value.as_ref() {
                "true" => confirmed = true,
                "false" => confirmed = false,
                _ => return Err(()),
            }
        } else {
            return Err(());
        }
    }
    Ok(confirmed)
}

fn parse_economics_query(query: &str) -> Result<(String, Option<(f64, f64)>), ()> {
    let mut tier = "sonnet-4.6".to_string();
    let mut tier_seen = false;
    let mut period_seen = false;
    let mut input_price = None;
    let mut output_price = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "tier" if !tier_seen => {
                if !matches!(
                    value.as_ref(),
                    "sonnet-4.6" | "opus-4.7" | "haiku-4.5" | "custom"
                ) {
                    return Err(());
                }
                tier = value.into_owned();
                tier_seen = true;
            }
            "period" if !period_seen => {
                if value != "30d" {
                    return Err(());
                }
                period_seen = true;
            }
            "input_price_per_mtok" if input_price.is_none() => {
                input_price = Some(parse_custom_price(&value)?);
            }
            "output_price_per_mtok" if output_price.is_none() => {
                output_price = Some(parse_custom_price(&value)?);
            }
            _ => return Err(()),
        }
    }

    match (tier.as_str(), input_price, output_price) {
        ("custom", Some(input), Some(output)) => Ok((tier, Some((input, output)))),
        ("custom", _, _) => Err(()),
        (_, None, None) => Ok((tier, None)),
        _ => Err(()),
    }
}

fn parse_custom_price(value: &str) -> Result<f64, ()> {
    let price = value.parse::<f64>().map_err(|_| ())?;
    if price.is_finite() && (0.0..=1_000_000.0).contains(&price) {
        Ok(price)
    } else {
        Err(())
    }
}

fn parse_installs_query(query: &str) -> Result<(Option<String>, usize), ()> {
    let mut project = None;
    let mut limit = 100usize;
    let mut limit_seen = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "project" if project.is_none() => {
                if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
                    return Err(());
                }
                project = Some(value.into_owned());
            }
            "limit" if !limit_seen => {
                let parsed = value.parse::<usize>().map_err(|_| ())?;
                if parsed == 0 {
                    return Err(());
                }
                limit = parsed.min(500);
                limit_seen = true;
            }
            _ => return Err(()),
        }
    }
    Ok((project, limit))
}

fn index_response() -> Response<std::io::Cursor<Vec<u8>>> {
    let body = include_str!("assets/index.html");
    Response::from_string(body)
        .with_header(html_header())
        .with_status_code(200)
}

fn json_response(body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    json_response_with_status(200, body)
}

fn json_response_with_status(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_header(json_header())
        .with_status_code(status)
}

fn text_response(status: u16, body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body.to_string()).with_status_code(status)
}

fn html_header() -> Header {
    Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
        .expect("static header literal is valid")
}

fn json_header() -> Header {
    Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    )
    .expect("static header literal is valid")
}

/// Minimal JSON string literal escaper for our error fallback path.
/// `serde_json::to_string` is the right tool everywhere else.
fn json_str_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let (cmd, args): (&str, Vec<&str>) = ("open", vec![url]);
    #[cfg(target_os = "linux")]
    let (cmd, args): (&str, Vec<&str>) = ("xdg-open", vec![url]);
    #[cfg(target_os = "windows")]
    let (cmd, args): (&str, Vec<&str>) = ("cmd", vec!["/C", "start", "", url]);

    std::process::Command::new(cmd)
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
}

/// SIGINT-set sentinel. POSIX says a signal handler must only touch async-
/// signal-safe operations — locking a Mutex is not in that set (codex peer-
/// review MED). We use a `'static AtomicBool` directly: `store` on AtomicBool
/// is wait-free and explicitly listed as signal-safe under the POSIX
/// `<signal.h>` rules for lock-free types.
#[cfg(unix)]
static SIGINT_FIRED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn ctrlc_handler(flag: Arc<AtomicBool>) {
    // The local `flag` is what the main loop polls; the static sentinel is
    // what the signal handler can safely write to. A polling thread bridges
    // the two so the main loop's contract is unchanged.
    extern "C" fn on_sigint(_: libc::c_int) {
        SIGINT_FIRED.store(true, Ordering::Relaxed);
    }
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t);
    }
    std::thread::spawn(move || loop {
        if SIGINT_FIRED.load(Ordering::Relaxed) {
            flag.store(true, Ordering::Relaxed);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    });
}

#[cfg(not(unix))]
fn ctrlc_handler(_flag: Arc<AtomicBool>) {
    // On non-unix we rely on default ^C behaviour terminating the process.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_str_lit_escapes_quotes_backslash_newline_control() {
        assert_eq!(json_str_lit("hi"), "\"hi\"");
        assert_eq!(json_str_lit("a\"b"), "\"a\\\"b\"");
        assert_eq!(json_str_lit("a\\b"), "\"a\\\\b\"");
        assert_eq!(json_str_lit("a\nb"), "\"a\\nb\"");
        assert_eq!(json_str_lit("a\x01b"), "\"a\\u0001b\"");
    }

    /// The v1 wire contract: every path the HTML fetch calls must resolve.
    /// Adding an endpoint to the frontend without teaching `route` fails here.
    #[test]
    fn route_contract_serves_every_frontend_path() {
        for (path, expected) in [
            ("/", Route::Index),
            ("/index.html", Route::Index),
            ("/api/summary", Route::Summary),
            ("/api/by-day", Route::ByDay),
            ("/api/weak-filters", Route::WeakFilters),
            ("/api/failures", Route::Failures),
            ("/api/boundaries", Route::Boundaries),
            ("/api/insights", Route::Insights),
            ("/api/security/gate", Route::SecurityGate),
            ("/api/security/supply-chain", Route::SecuritySupplyChain),
            ("/api/security/trust", Route::SecurityTrust),
            (
                "/api/security/trust/grant_1",
                Route::TrustRevoke("grant_1".into()),
            ),
            ("/api/installs", Route::Installs),
            ("/api/supply-chain/config", Route::SupplyChainConfig),
            (
                "/api/supply-chain/config/preview",
                Route::SupplyChainConfigPreview,
            ),
            ("/api/supply-chain/defaults", Route::SupplyChainDefaults),
            (
                "/api/supply-chain/suggestions",
                Route::SupplyChainSuggestions,
            ),
            ("/api/supply-chain/overrides", Route::SupplyChainOverrides),
            (
                "/api/supply-chain/overrides/a40656d6578706c65",
                Route::SupplyChainOverride("a40656d6578706c65".into()),
            ),
            ("/api/supply-chain/actions", Route::SupplyChainActions),
            ("/api/economics", Route::Economics),
        ] {
            assert_eq!(route(path), expected, "unexpected route for {path}");
        }
    }

    #[test]
    fn economics_query_validates_tier_period_and_custom_prices() {
        assert_eq!(
            parse_economics_query("tier=opus-4.7&period=30d"),
            Ok(("opus-4.7".to_string(), None))
        );
        assert_eq!(
            parse_economics_query("tier=custom&input_price_per_mtok=2.5&output_price_per_mtok=10"),
            Ok(("custom".to_string(), Some((2.5, 10.0))))
        );
        assert_eq!(parse_economics_query("tier=unknown"), Err(()));
        assert_eq!(parse_economics_query("period=all"), Err(()));
        assert_eq!(
            parse_economics_query("tier=custom&input_price_per_mtok=1"),
            Err(())
        );
        assert_eq!(
            parse_economics_query("tier=sonnet-4.6&input_price_per_mtok=1&output_price_per_mtok=2"),
            Err(())
        );
        assert_eq!(
            parse_economics_query("tier=custom&input_price_per_mtok=NaN&output_price_per_mtok=2"),
            Err(())
        );
        assert_eq!(
            parse_economics_query("tier=sonnet-4.6&tier=haiku-4.5"),
            Err(())
        );
    }

    #[test]
    fn installs_query_decodes_project_and_bounds_limit() {
        assert_eq!(
            parse_installs_query("project=%2Frepo%2Fclient%5B1%5D&limit=999"),
            Ok((Some("/repo/client[1]".to_string()), 500))
        );
        assert_eq!(parse_installs_query("limit=0"), Err(()));
        assert_eq!(parse_installs_query("limit=10&limit=20"), Err(()));
        assert_eq!(parse_installs_query("project=x&project=y"), Err(()));
        assert_eq!(parse_installs_query("unexpected=true"), Err(()));
    }

    /// Query strings are stripped in `handle` (before this matcher); the
    /// trailing-slash behaviour is part of `route`'s contract. A slash after
    /// an exact path is NOT one of the v1 routes.
    #[test]
    fn route_rejects_trailing_slash() {
        assert_eq!(route("/api/by-day/"), Route::NotFound);
        assert_eq!(route("/api/summary/"), Route::NotFound);
        assert_eq!(route("/api/economics/"), Route::NotFound);
    }

    /// Anything outside the v1 surface is a 404, not a crash.
    #[test]
    fn route_unknown_paths_are_not_found() {
        assert_eq!(route("/api/no-such-endpoint"), Route::NotFound);
        assert_eq!(route("/api/security/not-trust"), Route::NotFound);
        assert_eq!(route("/api/security/trust/../x"), Route::NotFound);
        assert_eq!(route("/api/no-such-endpoint/"), Route::NotFound);
    }

    #[test]
    fn trust_request_requires_confirmation_and_rejects_unknown_fields() {
        let confirmed = br#"{"host":"example.com","scope":"project","rule_id":"curl_pipe_shell","confirmed":true}"#;
        let parsed = parse_trust_request(confirmed).unwrap();
        assert!(parsed.confirmed);
        assert!(parse_trust_request(
            br#"{"host":"example.com","scope":"project","rule_id":"curl_pipe_shell","confirmed":false}"#
        )
        .is_err());
        assert!(parse_trust_request(
            br#"{"host":"example.com","scope":"project","rule_id":"curl_pipe_shell","confirmed":true,"other":1}"#
        )
        .is_err());
    }
}
