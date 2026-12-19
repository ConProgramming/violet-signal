use signal_live_link::{Environment, LinkSession};

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    // Explicit mode may open a real unauthenticated provisioning WebSocket;
    // no QR/credentials are logged and this diagnostic never registers a device.
    match std::env::args().nth(1).as_deref() {
        Some("--live-qr") => {
            let session = LinkSession::start(Environment::Production).await?;
            println!("PASS actual Signal server returned a provisioning address and native QR is ready (not printed)");
            session.cancel().await;
            Ok(())
        }
        _ => {
            signal_live_link::synthetic_self_test()?;
            signal_live_link::synthetic_transport_self_test().await?;
            signal_live_link::synthetic_messaging_self_test().await?;
            Ok(())
        }
    }
}
