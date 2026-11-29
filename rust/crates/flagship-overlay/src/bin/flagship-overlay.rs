//! The overlay's UDP path on the box (docs/overlay-network.md §9). Run by the daemon as a child
//! (packages/server-daemon/src/transport/overlayUdp.ts) when the release pins it:
//!
//!   flagship-overlay --listen 0.0.0.0:<port> --backend 127.0.0.1:<port>
//!
//! It exits when stdin closes (the daemon is gone).

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use flagship_overlay::cert;
use flagship_overlay::control;
use flagship_overlay::quic::{Overlay, server_config};
use flagship_overlay::socket::{OverlaySocket, Reflector};
use quinn::Runtime;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;

fn arg(name: &str) -> Option<String> {
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == name {
            return it.next();
        }
    }
    None
}

async fn emit(out: &Mutex<std::io::Stdout>, v: &serde_json::Value) {
    let mut o = out.lock().await;
    let _ = writeln!(o, "{v}");
    let _ = o.flush();
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    let listen: SocketAddr = arg("--listen")
        .unwrap_or_else(|| "0.0.0.0:0".to_owned())
        .parse()
        .map_err(|_| "bad --listen")?;
    let backend: SocketAddr = arg("--backend")
        .ok_or("--backend is required")?
        .parse()
        .map_err(|_| "bad --backend")?;
    let id = cert::generate()?;
    let std_sock = std::net::UdpSocket::bind(listen).map_err(|e| e.to_string())?;
    let inner = quinn::TokioRuntime
        .wrap_udp_socket(std_sock)
        .map_err(|e| e.to_string())?;
    let (socket, stun) = OverlaySocket::wrap(inner);
    let overlay = Overlay::new(socket, Some(server_config(&id)?)).map_err(|e| e.to_string())?;
    let reflector = Arc::new(Reflector::new(Arc::clone(&overlay.socket), stun));
    let port = overlay
        .endpoint
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    let out = Arc::new(Mutex::new(std::io::stdout()));
    emit(
        &out,
        &json!({"ev": "ready", "port": port, "spkiSha256": id.spki_sha256}),
    )
    .await;

    let server = overlay.clone();
    tokio::spawn(async move { server.serve(backend).await });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let (overlay, reflector, out) = (overlay.clone(), Arc::clone(&reflector), Arc::clone(&out));
        tokio::spawn(async move {
            let answer = control::handle(&line, &overlay, &reflector).await;
            emit(&out, &answer).await;
        });
    }
    overlay.endpoint.close(0u32.into(), b"bye");
    Ok(())
}
