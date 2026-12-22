//! Sending to peers that cannot be connected to, e.g. because a VPN blocks
//! their incoming connections.
//!
//! Such a peer registers with an `Upgrade` header, which leaves the connection
//! open for this device to use. From then on the roles are swapped: the peer
//! serves its regular server over that connection, including TLS, so the
//! requests of a transfer are as encrypted, authenticated and confirmed as
//! over a direct connection.

use crate::crypto::cert::fingerprint_from_cert_der;
use crate::http::client::{ClientError, LsHttpClientV2};
use crate::http::dto_v2::RegisterDtoV2;
use crate::http::server::common::response::{empty_body, BoxedBody};
use crate::http::server::{create_tls_config, serve_connection, RequestClientInfo, ServerHandle};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONNECTION, UPGRADE};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{copy_bidirectional_with_sizes, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// The protocol of the connection in the `Upgrade` header.
pub(crate) const UPGRADE_PROTOCOL: &str = "localsend";

/// How long a peer may take to replace a connection that was used or lost.
const REPLACE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many peers can have a relay. Any device on the network may ask for one.
const MAX_RELAYS: usize = 16;

const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// The relays by the fingerprint of the peer they lead to. Global because the
/// HTTP clients using them are independent of the server.
static RELAYS: LazyLock<Mutex<HashMap<String, Relay>>> = LazyLock::new(Default::default);

/// A loopback port whose connections are forwarded to a peer over the
/// connections that the peer opened.
struct Relay {
    port: u16,
    connection_tx: mpsc::Sender<TokioIo<Upgraded>>,
}

/// The loopback port to dial instead of the address of the peer, if the peer
/// keeps a connection open for that.
pub(crate) fn relay_port(fingerprint: &str) -> Option<u16> {
    let relays = RELAYS.lock().unwrap();
    relays.get(fingerprint).map(|relay| relay.port)
}

/// The response to a registration that asks to keep its connection open for
/// sending to the peer. `None` for any other registration.
pub(crate) fn switch_protocols(
    req: &mut Request<Incoming>,
    client_info: &RequestClientInfo,
) -> Option<Response<BoxedBody>> {
    if req.headers().get(UPGRADE)? != UPGRADE_PROTOCOL {
        return None;
    }

    let fingerprint = fingerprint_from_cert_der(client_info.cert.as_ref()?);
    let upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        if let Err(err) = relay(fingerprint, upgrade).await {
            tracing::warn!("Could not keep a reversed connection: {err:#}");
        }
    });

    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static(UPGRADE_PROTOCOL));
    Some(response)
}

/// Makes the peer reachable through a [`Relay`] over the upgraded connection
/// and the ones that replace it. Returns when the peer stops replacing them.
async fn relay(fingerprint: String, upgrade: OnUpgrade) -> anyhow::Result<()> {
    let connection = TokioIo::new(upgrade.await?);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let (connection_tx, mut connection_rx) = mpsc::channel(1);
    {
        let mut relays = RELAYS.lock().unwrap();
        if let Some(relay) = relays.get(&fingerprint) {
            let _ = relay.connection_tx.try_send(connection);
            return Ok(());
        }
        anyhow::ensure!(relays.len() < MAX_RELAYS, "too many peers");
        let relay = Relay {
            port,
            connection_tx,
        };
        relays.insert(fingerprint.clone(), relay);
    }

    let mut next = Some(connection);
    while let Some(mut connection) = next {
        tokio::select! {
            biased;
            // The peer only holds one connection, so the previous one is lost.
            newer = connection_rx.recv() => {
                next = newer;
                continue;
            }
            // The peer never sends first, so this is the end of the connection.
            _ = connection.read_u8() => {}
            Ok((mut stream, _)) = listener.accept() => {
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let _ = copy_bidirectional_with_sizes(
                        &mut stream,
                        &mut connection,
                        RELAY_BUFFER_SIZE,
                        RELAY_BUFFER_SIZE,
                    )
                    .await;
                });
            }
        }
        next = timeout(REPLACE_TIMEOUT, connection_rx.recv())
            .await
            .ok()
            .flatten();
    }
    RELAYS.lock().unwrap().remove(&fingerprint);
    Ok(())
}

impl ServerHandle {
    /// Opens a connection to the peer at `ip` and `port` and serves the peer
    /// over it, see [`LsHttpClientV2::register_reversed`].
    ///
    /// Returns `true` once the peer uses the connection, while it continues to
    /// be served in the background, and `false` when it was closed before or
    /// this server cannot serve it.
    pub async fn serve_reversed(
        &self,
        client: &LsHttpClientV2,
        ip: &str,
        port: u16,
        info: RegisterDtoV2,
    ) -> Result<bool, ClientError> {
        // Never without TLS: it is what authenticates the peer.
        let Some(tls_config) = &self.tls_config else {
            return Ok(false);
        };
        if self.cancel.is_cancelled() {
            return Ok(false);
        }
        let tls_acceptor = create_tls_config(tls_config, true)?;

        let (connection, remote_addr) = client.register_reversed(ip, port, info).await?;
        let mut connection = BufReader::new(connection);
        let used = tokio::select! {
            data = connection.fill_buf() => data.is_ok_and(|data| !data.is_empty()),
            _ = self.cancel.cancelled() => false,
        };
        if !used {
            return Ok(false);
        }
        let limiter = &self.state.connection_limiter;
        let Ok(permit) = limiter.try_acquire(remote_addr.ip()) else {
            return Ok(false);
        };

        let state = self.state.clone();
        let cancel = self.cancel.clone();
        self.connections.spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = serve_connection(connection, remote_addr, Some(tls_acceptor), state) => {}
                _ = cancel.cancelled() => {}
            }
        });
        Ok(true)
    }
}
