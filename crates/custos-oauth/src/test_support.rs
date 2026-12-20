//! Fixtures for tests that drive the OAuth surface: everything in `custos_core::test_support`
//! (re-exported below) plus the router the tests send through ([`test_app`]).

use axum::Router;
pub use custos_core::test_support::*;
use custos_core::CoreState;

/// The OAuth router over `state`, wrapped as `pds` wraps it (see
/// [`custos_core::test_support::test_app`]).
pub fn test_app(state: CoreState) -> Router {
    custos_core::test_support::test_app(crate::router(), Router::new(), state)
}

/// `state` with `[oauth] connector_resources` set to `resources`, turning connector sign-in
/// (ADR-0042) on for them.
pub fn with_connector_resources(state: CoreState, resources: &[&str]) -> CoreState {
    let mut config = (*state.config).clone();
    config.oauth.connector_resources = resources.iter().map(|r| r.to_string()).collect();
    CoreState {
        config: std::sync::Arc::new(config),
        ..state
    }
}

/// Serve a client-metadata document on an ephemeral loopback port; returns the document's
/// URL (which doubles as the client_id). The JSON is produced by `make_json(url)` so the
/// document can reference its own URL as `client_id`, mirroring a real ATProto OAuth client
/// metadata document.
///
/// The path carries a per-call UUID: the client-resolution negative cache is process-global
/// and keyed by client_id, and the test binary runs modules in parallel, so a loopback port
/// reused within the cache TTL by a test whose resolution failed would otherwise make an
/// unrelated test see "recently failed" instead of its own error.
pub async fn serve_client_metadata(make_json: impl FnOnce(&str) -> String) -> String {
    use std::future::IntoFuture;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let path = format!("/oauth/client-metadata-{}.json", uuid::Uuid::new_v4());
    let url = format!(
        "http://127.0.0.1:{}{path}",
        listener.local_addr().unwrap().port()
    );
    let json = make_json(&url);
    let router = axum::Router::new().route(
        &path,
        axum::routing::get(move || {
            let json = json.clone();
            async move { ([("content-type", "application/json")], json) }
        }),
    );
    tokio::spawn(axum::serve(listener, router).into_future());
    url
}
