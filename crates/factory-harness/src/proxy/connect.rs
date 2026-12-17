use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use std::sync::Arc;

use super::ProxyState;
use super::grant::authenticate;
use super::server::error_response;

pub(crate) async fn handle_connect(
    state: Arc<ProxyState>,
    preauth: Option<[u8; 32]>,
    req: Request<Body>,
) -> Response<Body> {
    let Some(authority) = req.uri().authority().cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
    };
    let grant = match authenticate(&state, preauth, req.headers()) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let host = authority.host();
    let port = authority.port_u16().unwrap_or(443);
    if !grant.egress_hosts.iter().any(|e| e.matches(host, port)) {
        tracing::warn!(
            task = %grant.task_label,
            egress_host = host,
            egress_port = port,
            "credential proxy refused non-allowlisted CONNECT"
        );
        return error_response(StatusCode::FORBIDDEN, "egress host not allowlisted");
    }
    let mut upstream = match tokio::net::TcpStream::connect((host, port)).await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                task = %grant.task_label,
                egress_host = host,
                error = %err,
                "credential proxy CONNECT upstream failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "egress connect failed");
        }
    };
    tracing::info!(
        task = %grant.task_label,
        egress_host = host,
        egress_port = port,
        "credential proxy CONNECT tunnel opened"
    );
    let cancel = grant.usage.cancel.clone();
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut client = hyper_util::rt::TokioIo::new(upgraded);
                tokio::select! {
                    () = cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "CONNECT upgrade failed");
            }
        }
    });
    Response::new(Body::empty())
}
