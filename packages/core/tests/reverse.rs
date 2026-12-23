#![cfg(feature = "discovery")]

//! Sending to a peer whose incoming connections are blocked, over connections
//! that the peer opened. The peer is "blocked" by announcing a port that
//! nothing listens on, while its real server runs on another one.

use localsend::crypto::cert::{generate_self_signed, SelfSignedCert};
use localsend::discovery::{
    self, DeviceChannel, DeviceIdentity, DiscoveredDevice, DiscoveryConfig, DiscoveryEvent,
    DiscoveryHandle, HttpChannel,
};
use localsend::http::client::{ClientError, LsHttpClientV2};
use localsend::http::dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2};
use localsend::http::server::common::save::FileUploadTarget;
use localsend::http::server::v2::{PrepareUploadDecisionV2, ServerEventV2};
use localsend::http::server::web::WebConfig;
use localsend::http::server::{start_with_port, ServerConfigV2, ServerHandle, TlsConfig};
use localsend::http::state::ClientInfo;
use localsend::model::discovery::{ProtocolType, PROTOCOL_VERSION_V2};
use localsend::model::transfer::FileDto;
use localsend::multicast::MulticastDevice;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const HOST: &str = "127.0.0.1";
/// Nothing is reachable there.
const STALE_HOST: &str = "192.0.2.1";
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);
const PIN: &str = "123456";

/// Never bound, see the module documentation.
fn blocked_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(42551);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The fingerprint and IP of a peer.
type PeerId = (Option<String>, String);

/// A device with a running server.
struct Peer {
    cert: SelfSignedCert,
    server: Arc<ServerHandle>,
    /// The peer behind every accepted transfer and received cancellation.
    senders: Arc<Mutex<Vec<PeerId>>>,
    /// Uploaded file contents, mapped by file ID.
    received: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

async fn start_peer(port: u16, cert: SelfSignedCert) -> Peer {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let senders: Arc<Mutex<Vec<PeerId>>> = Default::default();
    let received: Arc<Mutex<HashMap<String, Vec<u8>>>> = Default::default();
    let (event_tx, mut event_rx) = mpsc::channel(16);
    let (stop_tx, stop_rx) = oneshot::channel();

    tokio::spawn({
        let senders = senders.clone();
        let received = received.clone();
        async move {
            while let Some(event) = event_rx.recv().await {
                match event {
                    ServerEventV2::PrepareUpload {
                        ip,
                        sender_fingerprint,
                        files,
                        decision_tx,
                        ..
                    } => {
                        let sender = (sender_fingerprint, ip.to_string());
                        senders.lock().await.push(sender);
                        let accepted = files.into_keys().collect();
                        let _ = decision_tx.send(PrepareUploadDecisionV2::Accept(accepted));
                    }
                    ServerEventV2::CancelReceived {
                        ip,
                        sender_fingerprint,
                        ..
                    } => {
                        let sender = (sender_fingerprint, ip.to_string());
                        senders.lock().await.push(sender);
                    }
                    ServerEventV2::FileUpload {
                        file_id, target_tx, ..
                    } => {
                        let received = received.clone();
                        let (binary_tx, mut binary_rx) = mpsc::channel(16);
                        let (result_tx, result_rx) = oneshot::channel();
                        let _ = target_tx.send(FileUploadTarget::Stream {
                            binary_tx,
                            result_rx,
                        });
                        tokio::spawn(async move {
                            let mut bytes = Vec::new();
                            while let Some(chunk) = binary_rx.recv().await {
                                bytes.extend_from_slice(&chunk);
                            }
                            received.lock().await.insert(file_id, bytes);
                            let _ = result_tx.send(Ok(()));
                        });
                    }
                    _ => {}
                }
            }
        }
    });

    let server = start_with_port(
        port,
        Some(TlsConfig {
            cert: cert.certificate_pem.clone(),
            private_key: cert.private_key_pem.clone(),
        }),
        ClientInfo {
            alias: "Peer".to_string(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: None,
            device_type: None,
            token: cert.fingerprint.clone(),
        },
        None,
        Some(ServerConfigV2 {
            pin: Some(PIN.to_string()),
            verify_checksums: true,
            event_tx,
        }),
        WebConfig::default(),
        stop_rx,
    )
    .await
    .expect("Failed to start server");

    Peer {
        cert,
        server: Arc::new(server),
        senders,
        received,
        stop_tx: Some(stop_tx),
    }
}

impl Peer {
    async fn new() -> Self {
        start_peer(0, generate_self_signed().unwrap()).await
    }

    async fn stop(&mut self) {
        let _ = self.stop_tx.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(5), self.server.wait_stopped())
            .await
            .expect("Server must stop");
    }

    fn client(&self, expected_fingerprint: &str) -> LsHttpClientV2 {
        LsHttpClientV2::try_new(
            &self.cert.private_key_pem,
            &self.cert.certificate_pem,
            Some(expected_fingerprint.to_string()),
            None,
        )
        .unwrap()
    }

    fn info(&self, port: u16) -> RegisterDtoV2 {
        RegisterDtoV2 {
            alias: "Peer".to_string(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: None,
            device_type: None,
            fingerprint: self.cert.fingerprint.clone(),
            port,
            protocol: ProtocolType::Https,
            download: false,
        }
    }

    /// Starts a discovery which claims that this device serves on `own_port`.
    async fn discovery(
        &self,
        own_port: u16,
        event_tx: Option<mpsc::Sender<DiscoveryEvent>>,
    ) -> (Arc<DiscoveryHandle>, oneshot::Sender<()>) {
        static NEXT_MULTICAST_PORT: AtomicU16 = AtomicU16::new(56317);

        let (stop_tx, stop_rx) = oneshot::channel();
        let info = self.info(own_port);
        let discovery = discovery::start(
            DiscoveryConfig {
                group: Ipv4Addr::new(224, 0, 0, 170),
                group_v6: None,
                port: NEXT_MULTICAST_PORT.fetch_add(1, Ordering::Relaxed),
                interface_filter: Default::default(),
                device: MulticastDevice {
                    alias: info.alias,
                    version: info.version,
                    device_model: None,
                    device_type: None,
                    fingerprint: info.fingerprint,
                    port: own_port,
                    protocol: ProtocolType::Https,
                    download: false,
                },
                identity: DeviceIdentity {
                    cert_pem: self.cert.certificate_pem.clone(),
                    private_key_pem: self.cert.private_key_pem.clone(),
                },
                timeout: DISCOVERY_TIMEOUT,
                event_tx,
            },
            stop_rx,
        )
        .await;
        (Arc::new(discovery), stop_tx)
    }

    /// Discovers the peer at `sender_port` and then lets it send to this
    /// device, which claims to serve on `own_port`.
    async fn accept_from(&self, sender_port: u16, own_port: u16) -> Receiving {
        let (discovery, stop_tx) = self.discovery(own_port, None).await;
        let sender = discovery
            .discover(HOST, sender_port, ProtocolType::Https)
            .await
            .unwrap()
            .unwrap();

        let task = tokio::spawn({
            let discovery = discovery.clone();
            let server = self.server.clone();
            async move {
                let server = || std::future::ready(Some(server.clone()));
                discovery
                    .serve_reversed(&sender.device.fingerprint, server)
                    .await
            }
        });
        Receiving {
            task,
            discovery,
            _stop_tx: stop_tx,
        }
    }
}

struct Receiving {
    task: JoinHandle<Result<(), ClientError>>,
    discovery: Arc<DiscoveryHandle>,
    _stop_tx: oneshot::Sender<()>,
}

impl Drop for Receiving {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn payload(sender: &Peer, files: &[(&str, Vec<u8>)]) -> PrepareUploadRequestDtoV2 {
    PrepareUploadRequestDtoV2 {
        info: sender.info(1),
        files: files
            .iter()
            .map(|(id, bytes)| {
                let file = FileDto {
                    id: id.to_string(),
                    file_name: format!("{id}.bin"),
                    size: bytes.len() as u64,
                    file_type: "application/octet-stream".to_string(),
                    sha256: None,
                    preview: None,
                    metadata: None,
                };
                (id.to_string(), file)
            })
            .collect(),
    }
}

/// Sends all files at once, like the app does with two of them.
async fn send(
    sender: &Peer,
    receiver: &Peer,
    port: u16,
    files: &[(&str, Vec<u8>)],
    pin: Option<&str>,
) -> Result<(), ClientError> {
    let client = sender.client(&receiver.cert.fingerprint);
    let session = client
        .prepare_upload(
            ProtocolType::Https,
            HOST,
            port,
            None,
            payload(sender, files),
            pin,
            CancellationToken::new(),
        )
        .await?
        .response
        .unwrap();
    futures_util::future::try_join_all(files.iter().map(|(id, bytes)| {
        client.upload(
            ProtocolType::Https,
            HOST,
            port,
            None,
            &session.session_id,
            id,
            &session.files[*id],
            bytes.clone().into(),
            CancellationToken::new(),
        )
    }))
    .await?;
    Ok(())
}

/// Sends until it works, as the connection is opened in the background.
async fn send_eventually(
    sender: &Peer,
    receiver: &Peer,
    port: u16,
    files: &[(&str, Vec<u8>)],
) -> Result<(), ClientError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match send(sender, receiver, port, files, Some(PIN)).await {
            Err(err) if err.is_unreachable() && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_sends_to_blocked_peer() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let small = [("a", vec![1])];
    let direct = send(&sender, &receiver, port, &small, Some(PIN)).await;
    assert!(direct.unwrap_err().is_unreachable());

    let receiving = receiver.accept_from(sender.server.port(), port).await;
    let files = [
        ("a", vec![1; 5_000_000]),
        ("b", vec![2; 3_000_000]),
        ("c", vec![3; 10]),
        ("d", vec![]),
    ];
    for _ in 0..3 {
        send_eventually(&sender, &receiver, port, &files)
            .await
            .unwrap();
        let expected = files
            .iter()
            .map(|(id, bytes)| (id.to_string(), bytes.clone()));
        let received = std::mem::take(&mut *receiver.received.lock().await);
        assert_eq!(received, expected.collect());
    }
    let sender_id = (Some(sender.cert.fingerprint.clone()), HOST.to_string());
    assert_eq!(*receiver.senders.lock().await, vec![sender_id; 3]);

    // How the app checks a favorite, whose saved address may be outdated.
    let client = sender.client(&receiver.cert.fingerprint);
    let response = client
        .register(ProtocolType::Https, STALE_HOST, port, sender.info(1))
        .await
        .unwrap();
    assert_eq!(response.body.fingerprint, receiver.cert.fingerprint);
    assert!(!receiving.task.is_finished());
}

/// Forwards connections to `port` like a VPN that does not pass on that a
/// client is gone, until the server sends something to it.
async fn start_vpn(port: u16) -> u16 {
    let listener = TcpListener::bind((HOST, 0)).await.unwrap();
    let vpn_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let server = TcpStream::connect((HOST, port)).await.unwrap();
                let (mut client_rx, mut client_tx) = client.into_split();
                let (mut server_rx, mut server_tx) = server.into_split();
                tokio::join!(
                    async { drop(tokio::io::copy(&mut client_rx, &mut server_tx).await) },
                    async { drop(tokio::io::copy(&mut server_rx, &mut client_tx).await) },
                );
            });
        }
    });
    vpn_port
}

/// The app clears its list before it announces itself.
#[tokio::test(flavor = "multi_thread")]
async fn test_blocked_peer_stays_listed_until_gone() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let (event_tx, mut event_rx) = mpsc::channel(16);
    let (discovery, _stop_tx) = sender.discovery(sender.server.port(), Some(event_tx)).await;
    discovery
        .observe_inbound(DiscoveredDevice {
            alias: "Peer".to_string(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: None,
            device_type: None,
            fingerprint: receiver.cert.fingerprint.clone(),
            channel: DeviceChannel::Http(HttpChannel {
                host: STALE_HOST.to_string(),
                port,
                protocol: ProtocolType::Https,
            }),
            download: false,
        })
        .await;
    let vpn_port = start_vpn(sender.server.port()).await;
    let receiving = receiver.accept_from(vpn_port, port).await;
    send_eventually(&sender, &receiver, port, &[("a", vec![1])])
        .await
        .unwrap();

    for _ in 0..2 {
        while event_rx.try_recv().is_ok() {}
        discovery.announce().await;
        assert!(
            matches!(event_rx.try_recv(), Ok(DiscoveryEvent::Updated { device })
            if device.fingerprint == receiver.cert.fingerprint)
        );
    }

    drop(receiving);
    for _ in 0..2 {
        while event_rx.try_recv().is_ok() {}
        discovery.announce().await;
        assert!(event_rx.try_recv().is_err());
    }
}

/// An address that stopped working must not hide another one that works.
#[tokio::test(flavor = "multi_thread")]
async fn test_tries_all_addresses() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let receiving = receiver.accept_from(sender.server.port(), port).await;

    let proxy = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sender_addr = (HOST, sender.server.port());
    let forward = async {
        let mut inbound = proxy.accept().await.unwrap().0;
        let mut outbound = TcpStream::connect(sender_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    };
    let discovery = &receiving.discovery;
    tokio::select! {
        _ = forward => panic!("Closed early"),
        found = discovery.discover("127.0.0.2", proxy_port, ProtocolType::Https) => {
            assert_eq!(found.unwrap().unwrap().channels.len(), 2);
        }
    }
    drop(proxy);

    send_eventually(&sender, &receiver, port, &[("a", vec![1])])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_slow_network() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();

    let proxy = TcpListener::bind((HOST, 0)).await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sender_addr = (HOST, sender.server.port());
    tokio::spawn(async move {
        let mut delay = Duration::ZERO;
        while let Ok((mut inbound, _)) = proxy.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut outbound = TcpStream::connect(sender_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
            // Only the discovery is answered within its timeout.
            delay = DISCOVERY_TIMEOUT + Duration::from_millis(500);
        }
    });

    let _receiving = receiver.accept_from(proxy_port, port).await;
    send_eventually(&sender, &receiver, port, &[("a", vec![1])])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_requires_pin_and_identity() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let _receiving = receiver.accept_from(sender.server.port(), port).await;
    let files = [("a", vec![1])];
    send_eventually(&sender, &receiver, port, &files)
        .await
        .unwrap();

    let result = send(&sender, &receiver, port, &files, Some("wrong")).await;
    assert!(matches!(result, Err(ClientError::StatusCode(err)) if err.status == 401));

    // The connection only leads to the peer that opened it.
    let other = Peer::new().await;
    let result = send(&sender, &other, port, &files, Some(PIN)).await;
    assert!(result.unwrap_err().is_unreachable());
    assert_eq!(receiver.senders.lock().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_cancels_as_sender() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let _receiving = receiver.accept_from(sender.server.port(), port).await;
    let files = [("a", vec![1])];
    send_eventually(&sender, &receiver, port, &files)
        .await
        .unwrap();

    let client = sender.client(&receiver.cert.fingerprint);
    let session = client
        .prepare_upload(
            ProtocolType::Https,
            HOST,
            port,
            None,
            payload(&sender, &files),
            Some(PIN),
            CancellationToken::new(),
        )
        .await
        .unwrap()
        .response
        .unwrap();
    let busy = send(&sender, &receiver, port, &files, Some(PIN)).await;
    assert!(matches!(busy, Err(ClientError::StatusCode(err)) if err.status == 409));

    client
        .cancel(ProtocolType::Https, HOST, port, &session.session_id)
        .await
        .unwrap();
    send(&sender, &receiver, port, &files, Some(PIN))
        .await
        .unwrap();
}

/// The sender knows its target by the fingerprint, whatever address it has.
#[tokio::test(flavor = "multi_thread")]
async fn test_cancels_as_receiver() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    receiver
        .client(&sender.cert.fingerprint)
        .cancel(ProtocolType::Https, HOST, sender.server.port(), "session")
        .await
        .unwrap();
    let receiver_id = (Some(receiver.cert.fingerprint.clone()), HOST.to_string());
    tokio::time::timeout(Duration::from_secs(5), async {
        while sender.senders.lock().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*sender.senders.lock().await, vec![receiver_id]);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_not_used_when_peer_connects() {
    let (sender, receiver) = (Peer::new().await, Peer::new().await);
    let mut receiving = receiver
        .accept_from(sender.server.port(), blocked_port())
        .await;
    let mut inbound = receiving.discovery.devices().remove(0).device;
    inbound.channel = DeviceChannel::Http(HttpChannel {
        host: STALE_HOST.to_string(),
        port: 1,
        protocol: ProtocolType::Https,
    });
    receiving.discovery.observe_inbound(inbound).await;

    let result = tokio::time::timeout(Duration::from_secs(5), &mut receiving.task).await;
    result.unwrap().unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_retries_when_sender_is_gone() {
    let (mut sender, receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let sender_port = sender.server.port();
    let _receiving = receiver.accept_from(sender_port, port).await;
    sender.stop().await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let sender = start_peer(sender_port, sender.cert).await;
    send_eventually(&sender, &receiver, port, &[("a", vec![1])])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_stops_with_receiving_server() {
    let (sender, mut receiver) = (Peer::new().await, Peer::new().await);
    let port = blocked_port();
    let _receiving = receiver.accept_from(sender.server.port(), port).await;
    let files = [("a", vec![1])];
    send_eventually(&sender, &receiver, port, &files)
        .await
        .unwrap();

    receiver.stop().await;
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        send(&sender, &receiver, port, &files, Some(PIN)),
    );
    assert!(result.await.unwrap().unwrap_err().is_unreachable());

    // A stopped server does not even connect to the peer.
    let client = receiver.client(&sender.cert.fingerprint);
    let served = receiver
        .server
        .serve_reversed(&client, STALE_HOST, 1, receiver.info(port))
        .await;
    assert!(!served.unwrap());
}
