//! QUIC v1 over the shared socket: the box's server side and the box-to-box client side.
//!
//! Server: accepts a connection only from an address a caller named in an authenticated punch offer within the last
//! ten minutes (anyone else is refused before the handshake), then pipes each bidirectional stream into the box's
//! loopback TLS server, exactly as the relay and LAN-direct do. Client (box to box): dials a sibling's candidates at
//! once, keeps the first handshake that completes, and checks the certificate's key against the SHA-256 the sibling's
//! STK-signed binding names; a mismatch fails the handshake, so not a byte of the inner TLS moves. A local TCP port
//! then turns each connection into one stream.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};

use crate::ALPN;
use crate::cert::{OuterIdentity, hex, spki_of};
use crate::socket::OverlaySocket;

/// How long an address named in a punch offer may open connections.
pub const ALLOW_FOR: Duration = Duration::from_secs(600);
pub const MAX_ALLOWED: usize = 4096;
pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_STREAMS: u32 = 64;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(MAX_STREAMS.into());
    t.max_concurrent_uni_streams(0u32.into());
    t.keep_alive_interval(Some(Duration::from_secs(10)));
    t.initial_rtt(Duration::from_millis(100));
    if let Ok(idle) = IDLE_TIMEOUT.try_into() {
        t.max_idle_timeout(Some(idle));
    }
    Arc::new(t)
}

/// # Errors
/// rustls refused the identity.
pub fn server_config(id: &OuterIdentity) -> Result<ServerConfig, String> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())
        .map_err(|e| e.to_string())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let quic = QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut sc = ServerConfig::with_crypto(Arc::new(quic));
    sc.transport_config(transport());
    sc.migration(true);
    Ok(sc)
}

/// Accepts exactly the certificate whose SubjectPublicKeyInfo hashes to the pinned value, and checks its handshake
/// signature. No name, no chain, no expiry: the STK-signed binding is what this certificate is trusted for.
#[derive(Debug)]
pub struct PinnedSpki {
    pub spki_sha256: String,
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedSpki {
    #[must_use]
    pub fn new(spki_sha256: &str) -> Self {
        Self {
            spki_sha256: spki_sha256.to_ascii_lowercase(),
            algs: provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedSpki {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = spki_of(end_entity.as_ref()).map(|s| hex(&Sha256::digest(s)));
        if got.as_deref() == Some(self.spki_sha256.as_str()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("overlay key mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }
}

/// # Errors
/// rustls refused the configuration.
pub fn client_config(spki_sha256: &str) -> Result<ClientConfig, String> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSpki::new(spki_sha256)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut cc = ClientConfig::new(Arc::new(quic));
    cc.transport_config(transport());
    Ok(cc)
}

/// Addresses a punch offer named, each until its time is up.
#[derive(Debug, Default)]
pub struct Allowed {
    until: Mutex<HashMap<IpAddr, Instant>>,
}

impl Allowed {
    pub fn allow(&self, ips: &[IpAddr], now: Instant) {
        let Ok(mut m) = self.until.lock() else { return };
        m.retain(|_, t| *t > now);
        let Some(until) = now.checked_add(ALLOW_FOR) else {
            return;
        };
        for ip in ips {
            if m.len() >= MAX_ALLOWED && !m.contains_key(ip) {
                break;
            }
            m.insert(canonical(*ip), until);
        }
    }

    #[must_use]
    pub fn allows(&self, ip: IpAddr, now: Instant) -> bool {
        self.until
            .lock()
            .ok()
            .and_then(|m| m.get(&canonical(ip)).copied())
            .is_some_and(|t| t > now)
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// The endpoint on the shared socket.
#[derive(Debug, Clone)]
pub struct Overlay {
    pub endpoint: Endpoint,
    pub socket: Arc<OverlaySocket>,
    pub allowed: Arc<Allowed>,
}

impl Overlay {
    /// # Errors
    /// quinn couldn't start on the socket.
    pub fn new(socket: Arc<OverlaySocket>, server: Option<ServerConfig>) -> std::io::Result<Self> {
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            server,
            Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            socket,
            allowed: Arc::new(Allowed::default()),
        })
    }

    /// Serve until the endpoint closes: allowed callers only, every stream into `backend`.
    pub async fn serve(&self, backend: SocketAddr) {
        let open = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        while let Some(incoming) = self.endpoint.accept().await {
            if !self
                .allowed
                .allows(incoming.remote_address().ip(), Instant::now())
            {
                incoming.refuse();
                continue;
            }
            let Ok(permit) = Arc::clone(&open).try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(conn) = incoming.await else { return };
                while let Ok((send, recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        if let Ok(tcp) = TcpStream::connect(backend).await {
                            pipe(send, recv, tcp).await;
                        }
                    });
                }
            });
        }
    }

    /// Dial every target at once with the pinned key; the first handshake to complete wins. `None` when none did
    /// within `window`.
    pub async fn dial(
        &self,
        targets: &[SocketAddr],
        spki_sha256: &str,
        window: Duration,
    ) -> Result<quinn::Connection, String> {
        let cc = client_config(spki_sha256)?;
        let mut set = tokio::task::JoinSet::new();
        for t in targets.iter().take(8) {
            let Ok(connecting) = self
                .endpoint
                .connect_with(cc.clone(), *t, "flagship-overlay")
            else {
                continue;
            };
            set.spawn(async move { connecting.await.map_err(|e| e.to_string()) });
        }
        let mut last = "no target could be dialed".to_owned();
        let deadline = tokio::time::sleep(window);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return Err(format!("no handshake within the window ({last})")),
                next = set.join_next() => match next {
                    None => return Err(last),
                    Some(Ok(Ok(conn))) => return Ok(conn),
                    Some(Ok(Err(e))) => last = e,
                    Some(Err(e)) => last = e.to_string(),
                },
            }
        }
    }
}

/// A loopback TCP port whose every connection becomes one stream on `conn`. Closes when the connection does.
///
/// # Errors
/// No loopback port could be bound.
pub async fn forward(conn: quinn::Connection) -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = conn.closed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        if let Ok((send, recv)) = conn.open_bi().await {
                            pipe(send, recv, tcp).await;
                        }
                    });
                }
            }
        }
    });
    Ok(port)
}

async fn pipe(mut send: quinn::SendStream, mut recv: quinn::RecvStream, tcp: TcpStream) {
    let (mut rd, mut wr) = tcp.into_split();
    let up = async {
        let _ = tokio::io::copy(&mut rd, &mut send).await;
        let _ = send.finish();
    };
    let down = async {
        let _ = tokio::io::copy(&mut recv, &mut wr).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut wr).await;
    };
    tokio::join!(up, down);
}
