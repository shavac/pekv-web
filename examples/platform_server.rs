//! Minimal multi-tenant `pekv-web` platform HTTP/SSE server example.

use axum::Router;
#[cfg(feature = "js-sdk")]
use axum::routing::get;
use pekv::{PekvEngine, SecurityMode};
#[cfg(feature = "js-sdk")]
use pekv_web::PEKV_WEB_JS;
use pekv_web::{
    SecurityConfig, WebConfig, WebRouterState, WebStateStore, WebStoreConfig, platform_router,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default())?);

    let security = SecurityConfig::new().with_security_mode(SecurityMode::Scoped);
    let config = Arc::new(WebConfig::new().with_security(security));
    let state = Arc::new(WebRouterState::with_simple_resolver(store, config));

    let app = Router::new().nest("/api/v1", platform_router(state));
    #[cfg(feature = "js-sdk")]
    let app = app.route(
        "/sdk/pekv-web.js",
        get(|| async { ([("content-type", "application/javascript")], PEKV_WEB_JS) }),
    );

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let listener = TcpListener::bind(&bind_addr).await?;
    println!("pekv-web platform server listening on http://{bind_addr}/api/v1");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
