// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::body::Bytes;
use fluxer_rust_port::{local_auth, router};
use std::{env, fs, io, net::SocketAddr, path::Path, time::SystemTime};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::var_os("FLUXER_DISCOVERY_FILE").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "set FLUXER_DISCOVERY_FILE to an exported discovery document",
        )
    })?;
    let address = env::var("FLUXER_RUST_LISTEN").unwrap_or_else(|_| "127.0.0.1:8088".into());
    let document = Bytes::from(fs::read(path)?);
    let mut app = router(document.clone(), SystemTime::now())?;
    match (env::var_os("FLUXER_LOCAL_ACCOUNTS_FILE"), env::var_os("FLUXER_LOCAL_SESSIONS_DB")) {
        (Some(accounts), Some(sessions)) => {
            if !address.parse::<SocketAddr>().is_ok_and(|address| address.ip().is_loopback()) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "local authentication requires a numeric loopback listen address").into());
            }
            app = app.merge(local_auth::router(
                &fs::read(accounts)?,
                &document,
                Path::new(&sessions),
                env::var("FLUXER_LOCAL_TEST_SESSION_LOCATION").ok().as_deref(),
            )?);
        }
        (None, None) => {}
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "set both FLUXER_LOCAL_ACCOUNTS_FILE and FLUXER_LOCAL_SESSIONS_DB to enable local authentication").into()),
    }
    let listener = TcpListener::bind(address).await?;
    eprintln!(
        "Rust bootstrap service listening on {}",
        listener.local_addr()?
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

async fn shutdown() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("could not register Ctrl+C handler: {error}");
        }
    };
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            () = interrupt => {}
            _ = terminate.recv() => {}
        }
        return;
    }
    interrupt.await;
}
