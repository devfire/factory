use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;

use super::ProxyState;
use super::egress::is_blocked_egress_ip;
use super::grant::grant_for;
use super::server::error_response;

// Cohesive CONNECT validation/resolution/tunnel sequence; splitting it would scatter the validated target across helpers.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_connect(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    req: Request<Body>,
) -> Response<Body> {
    if req.uri().scheme().is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "CONNECT requires an authority-form target",
        );
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
    };
    let grant = match grant_for(&state, &digest) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    // `Authority::host` keeps the brackets on IPv6 literals; strip them so
    // allowlist matching and resolution see the bare address.
    let host = authority
        .host()
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or_else(|| authority.host());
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
    // Tunnels draw from the same per-task connection slots as socket
    // connections: an upgraded tunnel outlives its HTTP connection, so it
    // must hold its own slot for its whole life or idle tunnels would be
    // uncapped. Acquired before resolving/dialing so refused tunnels cost
    // no upstream FDs.
    let Ok(tunnel_permit) = Arc::clone(&grant.usage.connection_slots).try_acquire_owned() else {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "connection limit exceeded for this task",
        );
    };
    // SSRF / DNS-rebinding gate: resolve once, refuse every non-public
    // address, and dial the validated SocketAddr below — never re-resolve
    // the hostname, so the address checked is the address connected to.
    let addrs = match validated_addrs(&state, host, port).await {
        Ok(addrs) => addrs,
        Err(ResolveFailure::Blocked) => {
            tracing::warn!(
                task = %grant.task_label,
                egress_host = host,
                egress_port = port,
                "credential proxy refused CONNECT resolving to a non-public address"
            );
            return error_response(
                StatusCode::FORBIDDEN,
                "egress host resolves to a non-public address",
            );
        }
        Err(ResolveFailure::Lookup) => {
            return error_response(StatusCode::BAD_GATEWAY, "egress host lookup failed");
        }
    };
    let mut upstream = None;
    for addr in &addrs {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => {
                upstream = Some((stream, *addr));
                break;
            }
            Err(err) => {
                tracing::debug!(
                    task = %grant.task_label,
                    egress_addr = %addr,
                    error = %err,
                    "credential proxy CONNECT candidate failed"
                );
            }
        }
    }
    let Some((mut upstream, dialed)) = upstream else {
        tracing::warn!(
            task = %grant.task_label,
            egress_host = host,
            egress_port = port,
            "credential proxy CONNECT upstream failed"
        );
        return error_response(StatusCode::BAD_GATEWAY, "egress connect failed");
    };
    tracing::info!(
        task = %grant.task_label,
        egress_host = host,
        egress_port = port,
        egress_addr = %dialed,
        "credential proxy CONNECT tunnel opened"
    );
    let cancel = grant.usage.cancel.clone();
    tokio::spawn(async move {
        let _tunnel_permit = tunnel_permit;
        // The upgrade wait is cancellable too: revoking the grant while
        // the client stalls the upgrade must not park this task (and its
        // upstream FD) forever.
        let upgraded = tokio::select! {
            () = cancel.cancelled() => return,
            upgraded = hyper::upgrade::on(req) => upgraded,
        };
        match upgraded {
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

enum ResolveFailure {
    /// Every resolved address is non-public (or none resolved).
    Blocked,
    /// DNS itself failed.
    Lookup,
}

/// Resolves `host:port` exactly once and keeps only publicly routable
/// addresses, deduplicated in resolver order. IP-literal hosts go through
/// the same filter, so `CONNECT 127.0.0.1` is refused even when allowlisted.
async fn validated_addrs(
    #[cfg_attr(not(test), allow(unused_variables))] state: &ProxyState,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ResolveFailure> {
    // Tests have no public interface to dial; a registered stand-in maps the
    // allowlisted host to the loopback listener playing the public endpoint.
    // The stand-in is only reachable under `cfg(test)` — production always
    // resolves and validates for real.
    #[cfg(test)]
    if let Ok(map) = state.test_egress_dial.lock()
        && let Some(addr) = map.get(&(host.to_ascii_lowercase(), port))
    {
        return Ok(vec![*addr]);
    }
    // IP literals need no DNS (and a bare IPv6 literal is not a valid
    // lookup name on every resolver): build the candidate directly and
    // let the same non-public filter judge it.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return if is_blocked_egress_ip(ip) {
            Err(ResolveFailure::Blocked)
        } else {
            Ok(vec![addr])
        };
    }
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ResolveFailure::Lookup)?;
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for addr in resolved {
        if is_blocked_egress_ip(addr.ip()) {
            tracing::debug!(egress_addr = %addr, "CONNECT candidate is non-public, dropping");
            continue;
        }
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        return Err(ResolveFailure::Blocked);
    }
    Ok(addrs)
}
