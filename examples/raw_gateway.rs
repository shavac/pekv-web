//! Minimal standalone raw `pekv` HTTP/SSE gateway example (`raw-api` feature).

use axum::Router;
use pekv::{PekvEngine, SecurityMode};
use pekv_web::{RawRouterState, SecurityConfig, WebConfig, raw_router};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
    // When using a persistent RedbKvBackend, restore persisted ACL snapshots on startup:
    engine.load_acl_snapshot()?;

    let admin_token = std::env::var("PEKV_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| Some("change-me-in-production".to_string()));
    let security = SecurityConfig::new()
        .with_security_mode(SecurityMode::Strict)
        .with_trust_loopback_without_token(false)
        .with_admin_token(admin_token);
    let config = Arc::new(WebConfig::new().with_security(security));

    let state = Arc::new(RawRouterState::new(engine, config).with_persist_acl_rules(true));
    let app = Router::new().nest("/raw/v1", raw_router(state));

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3001".to_string());
    let listener = TcpListener::bind(&bind_addr).await?;
    println!("pekv-web raw gateway listening on http://{bind_addr}/raw/v1");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
