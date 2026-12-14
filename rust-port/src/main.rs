// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::{Router, body::Bytes, http::StatusCode, routing::get};
use fluxer_rust_port::{
    attachments::AttachmentConfig,
    browser_setup::BrowserSetup,
    local_auth, operator, ordinary_accounts,
    pg_storage::{self, PgConfig, PgStorage},
    router_with_browser_setup,
};
use std::{env, fs, io, net::SocketAddr, path::Path, sync::Arc, time::SystemTime};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = env::args_os().skip(1).collect::<Vec<_>>();
    let pg_path = env::var_os("FLUXER_POSTGRES_CONFIG_FILE");
    if !command.is_empty() {
        if command.len() == 1 && command[0] == "--migrate" {
            let path = pg_path.ok_or_else(|| {
                input_error(
                    "set FLUXER_POSTGRES_CONFIG_FILE to the mounted migration connection file",
                )
            })?;
            let config = postgres_config(Path::new(&path))?;
            let count = tokio::task::spawn_blocking(move || pg_storage::migrate(config)).await??;
            println!("Applied {count} PostgreSQL migrations.");
            return Ok(());
        }
        if command[0] == "--operator-bootstrap" {
            let path = pg_path.ok_or_else(|| input_error("set FLUXER_POSTGRES_CONFIG_FILE to the scoped operator maintenance connection file"))?;
            let config = postgres_config(Path::new(&path))?;
            tokio::task::spawn_blocking(move || {
                operator::run_cli(&mut config.connect_operator()?, &command[1..])
            })
            .await??;
            return Ok(());
        }
        if command[0] == "--stock-admin-role" {
            let path = pg_path.ok_or_else(|| {
                input_error("set FLUXER_POSTGRES_CONFIG_FILE to the scoped operator maintenance connection file")
            })?;
            let config = postgres_config(Path::new(&path))?;
            tokio::task::spawn_blocking(move || {
                operator::stock_admin::run_cli(&mut config.connect_operator()?, &command[1..])
            })
            .await??;
            return Ok(());
        }
        if command[0] == "--ordinary-account" {
            let path = pg_path.ok_or_else(|| {
                input_error("set FLUXER_POSTGRES_CONFIG_FILE to the scoped operator maintenance connection file")
            })?;
            let config = postgres_config(Path::new(&path))?;
            tokio::task::spawn_blocking(move || {
                ordinary_accounts::run_cli(&mut config.connect_operator()?, &command[1..])
            })
            .await??;
            return Ok(());
        }
        return Err(input_error("unsupported command").into());
    }
    let path = env::var_os("FLUXER_DISCOVERY_FILE").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "set FLUXER_DISCOVERY_FILE to an exported discovery document",
        )
    })?;
    let address = env::var("FLUXER_RUST_LISTEN").unwrap_or_else(|_| "127.0.0.1:8088".into());
    let document = Bytes::from(fs::read(path)?);
    let mut app = Router::new();
    let accounts_file = env::var_os("FLUXER_LOCAL_ACCOUNTS_FILE");
    let redb_path = env::var_os("FLUXER_LOCAL_SESSIONS_DB");
    let guilds_file = env::var_os("FLUXER_LOCAL_GUILDS_FILE");
    let attachment_config = match (
        env::var_os("FLUXER_ATTACHMENT_DIRECTORY"),
        env::var_os("FLUXER_ATTACHMENT_TOKEN_SECRET_FILE"),
    ) {
        (None, None) => None,
        (Some(directory), Some(token_secret_file)) if pg_path.is_some() => Some(AttachmentConfig {
            directory: directory.into(),
            token_secret_file: token_secret_file.into(),
        }),
        _ => {
            return Err(input_error(
                "configure both attachment inputs with the private PostgreSQL profile",
            )
            .into());
        }
    };
    let mut database = None;
    let mut operator_api = None;
    let stock_admin_secret = env::var_os("FLUXER_STOCK_ADMIN_SECRET_FILE");
    if stock_admin_secret.is_some() && pg_path.is_none() {
        return Err(input_error("stock admin requires provisioned PostgreSQL").into());
    }
    let mut browser_setup = None;
    match (pg_path, accounts_file, redb_path) {
        (Some(postgres), accounts, None) => {
            require_loopback(&address)?;
            if (accounts.is_some() || guilds_file.is_some())
                && env::var("FLUXER_POSTGRES_ALLOW_TEST_FIXTURES").as_deref() != Ok("1")
            {
                return Err(input_error("PostgreSQL uses an empty installation by default. Fixture imports require the disposable test profile.").into());
            }
            let account_seed = accounts.map(fs::read).transpose()?;
            let guild_seed = guilds_file.map(fs::read).transpose()?;
            let config = postgres_config(Path::new(&postgres))?;
            let storage = tokio::task::spawn_blocking(move || PgStorage::open(config)).await??;
            if account_seed.is_none() && guild_seed.is_none() {
                let setup_database = storage.clone();
                let setup_document = document.clone();
                browser_setup = Some(Arc::new(
                    tokio::task::spawn_blocking(move || {
                        BrowserSetup::open(setup_database, &setup_document)
                    })
                    .await??,
                ));
            }
            if let Ok(origin) = env::var("FLUXER_OPERATOR_ORIGIN") {
                let bind = operator_bind(&origin)?;
                let mut routes = operator::router_with_browser_setup(
                    storage.clone(),
                    &origin,
                    browser_setup.clone(),
                )?;
                if let Some(path) = stock_admin_secret {
                    if browser_setup.is_none() {
                        return Err(input_error("stock admin requires provisioned accounts").into());
                    }
                    routes = routes.merge(operator::stock_admin::router(
                        storage.clone(), &origin, Path::new(&path),
                    )?);
                }
                operator_api = Some((TcpListener::bind(bind).await?, routes));
            } else if stock_admin_secret.is_some() {
                return Err(input_error("stock admin requires the private operator listener").into());
            }
            let auth_document = browser_setup
                .as_ref()
                .map_or_else(|| Ok(document.clone()), |setup| setup.document())?;
            let auth_storage = storage.clone();
            let auth_setup = browser_setup.clone();
            let auth_routes = tokio::task::spawn_blocking(move || {
                local_auth::router_with_postgres_browser(
                    account_seed.as_deref(),
                    &auth_document,
                    auth_storage,
                    guild_seed.as_deref(),
                    attachment_config,
                    auth_setup,
                )
            })
            .await??;
            app = app.merge(auth_routes);
            let probe = storage.clone();
            app = app.route(
                "/_health/storage",
                get(move || {
                    let probe = probe.clone();
                    async move {
                        match tokio::task::spawn_blocking(move || probe.health()).await {
                            Ok(Ok(())) => StatusCode::NO_CONTENT,
                            _ => StatusCode::SERVICE_UNAVAILABLE,
                        }
                    }
                }),
            );
            database = Some(storage);
        }
        (None, Some(accounts), Some(sessions)) => {
            require_loopback(&address)?;
            let guild_seed = guilds_file.map(fs::read).transpose()?;
            app = app.merge(local_auth::router_with_guilds(
                &fs::read(accounts)?,
                &document,
                Path::new(&sessions),
                env::var("FLUXER_LOCAL_TEST_SESSION_LOCATION")
                    .ok()
                    .as_deref(),
                guild_seed.as_deref(),
            )?);
        }
        (None, None, None) if guilds_file.is_none() => {}
        _ => {
            return Err(input_error(
                "use PostgreSQL or set both the local accounts file and redb path",
            )
            .into());
        }
    }
    app = app.merge(router_with_browser_setup(
        document,
        SystemTime::now(),
        browser_setup,
    )?);
    let listener = TcpListener::bind(address).await?;
    eprintln!(
        "Rust bootstrap service listening on {}",
        listener.local_addr()?
    );
    let (exit, closing) = tokio::sync::watch::channel(false);
    let operator_task = operator_api.map(|(socket, routes)| {
        if let Ok(address) = socket.local_addr() {
            eprintln!("Private operator console listening on {address}");
        }
        tokio::spawn(async move {
            let mut closing = closing;
            axum::serve(socket, routes)
                .with_graceful_shutdown(async move {
                    let _ = closing.wait_for(|value| *value).await;
                })
                .await
        })
    });
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        if let Some(mut storage) = database {
            tokio::select! {
                () = shutdown() => {}
                () = storage.wait_for_disconnect() => {
                    eprintln!("PostgreSQL storage disconnected. Reloading requires a new process and storage lease.");
                }
            }
        } else {
            shutdown().await;
        }
    })
    .await?;
    exit.send_replace(true);
    if let Some(task) = operator_task {
        task.await??;
    }
    Ok(())
}

fn input_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn require_loopback(address: &str) -> io::Result<()> {
    if address
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback())
    {
        Ok(())
    } else {
        Err(input_error(
            "local authentication requires a numeric loopback listen address",
        ))
    }
}

fn operator_bind(origin: &str) -> io::Result<SocketAddr> {
    let bind = env::var("FLUXER_OPERATOR_LISTEN").unwrap_or_else(|_| "127.0.0.1:8089".into());
    let bind: SocketAddr = bind
        .parse()
        .map_err(|_| input_error("operator listener needs a numeric socket address"))?;
    let private_bridge = env::var("FLUXER_OPERATOR_PRIVATE_BRIDGE").as_deref() == Ok("1")
        && bind.ip().is_unspecified()
        && url::Url::parse(origin)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .is_some_and(|host| {
                host.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            });
    if bind.ip().is_loopback() || private_bridge {
        Ok(bind)
    } else {
        Err(input_error(
            "operator listener must be loopback unless a private container bridge is explicitly configured",
        ))
    }
}

fn postgres_config(path: &Path) -> io::Result<PgConfig> {
    let ca_file = env::var_os("FLUXER_POSTGRES_CA_FILE");
    PgConfig::read(
        path,
        ca_file.as_deref().map(Path::new),
        env::var("FLUXER_POSTGRES_ALLOW_INSECURE_TEST").as_deref() == Ok("1"),
    )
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
