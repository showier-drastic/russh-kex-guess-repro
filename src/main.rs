//! Minimal russh 0.62.1 server for reproducing a key-exchange negotiation bug.
//!
//! This is a stock russh server with default configuration. The "client" that
//! triggers the bug is `repro_client.py` — a raw socket that hand-crafts the
//! KEXINIT + optimistic guessed packet that dropbear 2025.89 sends, so neither
//! dropbear nor OpenSSH is needed.
//!
//! Run:
//!     cargo run -- 2222        # (port optional, defaults to 2222)
//! then, in another terminal:
//!     python3 repro_client.py 2222
//!
//! Expected (correct) behaviour: the server negotiates `mlkem768x25519-sha256`,
//! sees the client's guessed packet was for a different (unrecognized)
//! algorithm, silently ignores it (RFC 4253 §7), and waits for the real
//! `KEX_ECDH_INIT`.
//!
//! Actual behaviour on russh 0.62.1: the server treats the wrong guess as
//! correct, tries to parse the guessed blob as an ML-KEM client key, fails, and
//! drops the connection with `Error::Kex`.

use std::sync::Arc;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Handler, Server as _};
use russh::{MethodKind, MethodSet};

struct Srv;
struct Client;

impl russh::server::Server for Srv {
    type Handler = Client;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Client {
        Client
    }
    fn handle_session_error(&mut self, error: russh::Error) {
        // This is what fires on the bug: the server aborts KEX.
        eprintln!("[server] session ended with error: {error:?}");
    }
}

impl Handler for Client {
    type Error = russh::Error;
    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2222);

    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new(russh::server::Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        keys: vec![key],
        ..Default::default() // default preferred kex: mlkem768x25519-sha256 first
    });

    println!("[server] russh 0.62.1 listening on 127.0.0.1:{port}");
    println!("[server] run:  python3 repro_client.py {port}");
    let mut server = Srv;
    server
        .run_on_address(config, ("127.0.0.1", port))
        .await
        .unwrap();
}
