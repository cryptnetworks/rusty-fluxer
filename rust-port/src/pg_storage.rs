// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    guild_messages::{clock_ms, next_snowflake},
    invalid_data,
};
use postgres::{
    Client, Config, NoTls, Transaction,
    config::{Host, SslMode},
};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, BufReader},
    path::Path,
    sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    thread,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tokio_postgres_rustls::MakeRustlsConnect;

const LEASE: i64 = 0x5275_7374_7946_6c78;
const TIMEOUT: Duration = Duration::from_secs(12);
const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/000_allocator.sql"),
    include_str!("../migrations/001_sessions.sql"),
    include_str!("../migrations/002_guild_catalog.sql"),
    include_str!("../migrations/003_messages.sql"),
    include_str!("../migrations/004_operator.sql"),
    include_str!("../migrations/005_ordinary_accounts.sql"),
    include_str!("../migrations/006_production_guilds.sql"),
    include_str!("../migrations/007_message_attachments.sql"),
    include_str!("../migrations/008_raster_attachments.sql"),
    include_str!("../migrations/009_channel_message_search.sql"),
    include_str!("../migrations/010_direct_messages.sql"),
    include_str!("../migrations/011_read_states.sql"),
    include_str!("../migrations/012_unicode_reactions.sql"),
    include_str!("../migrations/013_browser_setup.sql"),
    include_str!("../migrations/014_browser_recovery_kit.sql"),
    include_str!("../migrations/015_synced_preferences.sql"),
    include_str!("../migrations/016_user_connections.sql"),
    include_str!("../migrations/017_stock_admin_users.sql"),
    include_str!("../migrations/018_stock_admin_guilds.sql"),
    include_str!("../migrations/019_password_rehash.sql"),
    include_str!("../migrations/020_stock_admin_user_detail.sql"),
    include_str!("../migrations/021_stock_admin_reports.sql"),
    include_str!("../migrations/022_time_format.sql"),
    include_str!("../migrations/023_report_groups_audit.sql"),
    include_str!("../migrations/024_report_reasons_audit.sql"),
    include_str!("../migrations/025_canonical_admin_audit.sql"),
    include_str!("../migrations/016_guild_name.sql"),
    include_str!("../migrations/018_user_profile_text.sql"),
    include_str!("../migrations/028_report_detail.sql"),
    include_str!("../migrations/029_report_resolution.sql"),
    include_str!("../migrations/030_profile_report_intake.sql"),
    include_str!("../migrations/031_message_report_evidence.sql"),
    include_str!("../migrations/032_audit_resolution_search.sql"),
    include_str!("../migrations/033_user_guilds.sql"),
    include_str!("../migrations/034_membership_cursors.sql"),
    include_str!("../migrations/035_group_dms.sql"),
];

#[derive(Clone, Copy)]
pub(crate) enum Storage<'a> {
    Redb(&'a redb::Database),
    Postgres(&'a PgStorage),
}

impl<'a> From<&'a redb::Database> for Storage<'a> {
    fn from(db: &'a redb::Database) -> Self {
        Self::Redb(db)
    }
}

/// PostgreSQL connection settings from an operator-owned mounted file.
pub struct PgConfig {
    client: Config,
    tls: Option<MakeRustlsConnect>,
}

impl PgConfig {
    pub fn read(
        path: &Path,
        ca_file: Option<&Path>,
        allow_insecure_local: bool,
    ) -> io::Result<Self> {
        let mut client = fs::read_to_string(path)?
            .trim()
            .parse::<Config>()
            .map_err(|_| invalid_data("invalid PostgreSQL connection configuration"))?;
        if client.get_hosts().len() != 1
            || client.get_user().is_none()
            || client.get_dbname().is_none()
            || client.get_password().is_none()
        {
            return Err(invalid_data(
                "PostgreSQL configuration needs one host, database, user and password",
            ));
        }
        let tls = if let Some(path) = ca_file {
            let mut certificates = BufReader::new(fs::File::open(path)?);
            let mut roots = RootCertStore::empty();
            for certificate in rustls_pemfile::certs(&mut certificates) {
                roots
                    .add(certificate?)
                    .map_err(|_| invalid_data("invalid PostgreSQL CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(invalid_data("PostgreSQL CA file has no certificates"));
            }
            client.ssl_mode(SslMode::Require);
            Some(MakeRustlsConnect::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        } else {
            if !allow_insecure_local
                || !matches!(&client.get_hosts()[0], Host::Tcp(host) if matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost" | "postgres"))
            {
                return Err(invalid_data(
                    "configure FLUXER_POSTGRES_CA_FILE for PostgreSQL TLS",
                ));
            }
            client.ssl_mode(SslMode::Disable);
            None
        };
        client.connect_timeout(Duration::from_secs(5))
            .application_name("rusty-fluxer")
            .options("-c search_path=rusty,pg_catalog -c statement_timeout=3000 -c lock_timeout=1500 -c idle_in_transaction_session_timeout=5000");
        Ok(Self { client, tls })
    }

    fn connect(self) -> io::Result<Client> {
        let mut client = self.connect_operator()?;
        claim_lease(&mut client)?;
        Ok(client)
    }

    /// Open a short-lived, explicitly scoped operator maintenance connection.
    pub fn connect_operator(self) -> io::Result<Client> {
        let mut client = match self.tls {
            Some(tls) => self.client.connect(tls),
            None => self.client.connect(NoTls),
        }
        .map_err(|_| {
            io::Error::other(
                "PostgreSQL connection failed. Check service, credentials and trusted CA.",
            )
        })?;
        // Verify that this is PostgreSQL before handing the connection to the CLI.
        client
            .simple_query("SELECT 1")
            .map_err(|_| pg_disconnected())?;
        Ok(client)
    }
}

type Job = Box<dyn FnOnce(&mut Client) + Send>;

/// One bounded PostgreSQL client worker and one deployment lease.
#[derive(Clone)]
pub struct PgStorage {
    jobs: SyncSender<Job>,
    lost: watch::Receiver<bool>,
    failure: watch::Sender<bool>,
}

impl PgStorage {
    pub fn open(config: PgConfig) -> io::Result<Self> {
        let (jobs, work) = mpsc::sync_channel::<Job>(16);
        let (ready, connected) = mpsc::sync_channel(1);
        let (lost, observed) = watch::channel(false);
        let failure = lost.clone();
        thread::Builder::new().name("rusty-postgres".into()).spawn(move || {
            let mut client = match config.connect().and_then(|mut client| {
                let applied = applied_migrations(&mut client)?;
                if applied != MIGRATIONS.len() {
                    return Err(invalid_data("PostgreSQL schema is out of date. Run the migrator before starting the app."));
                }
                Ok(client)
            }) {
                Ok(client) => client,
                Err(error) => { let _ = ready.send(Err(error)); return; }
            };
            if ready.send(Ok(())).is_err() {
                return;
            }
            loop {
                match work.recv_timeout(Duration::from_secs(2)) {
                    Ok(job) => job(&mut client),
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        if client.simple_query("SELECT 1").is_err() {
                            lost.send_replace(true);
                            break;
                        }
                    }
                }
                if client.is_closed() {
                    lost.send_replace(true);
                    break;
                }
                if *lost.borrow() {
                    break;
                }
            }
        })?;
        connected
            .recv_timeout(TIMEOUT)
            .map_err(|_| pg_timeout())??;
        Ok(Self {
            jobs,
            lost: observed,
            failure,
        })
    }

    pub(crate) fn call<T, E>(
        &self,
        operation: impl FnOnce(&mut Client) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<io::Error> + Send + 'static,
    {
        if *self.lost.borrow() {
            return Err(pg_disconnected().into());
        }
        let (finish, result) = mpsc::sync_channel(1);
        let deadline = Instant::now() + TIMEOUT;
        let available = self.lost.clone();
        let job: Job = Box::new(move |client| {
            if Instant::now() < deadline && !*available.borrow() {
                let _ = finish.send(operation(client));
            }
        });
        self.jobs.try_send(job).map_err(|error| match error {
            TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "PostgreSQL work queue is full.")
            }
            TrySendError::Disconnected(_) => pg_disconnected(),
        })?;
        match result.recv_timeout(TIMEOUT) {
            Ok(result) => result,
            Err(error) => {
                // A committed permission change might have lost its reply. Reload the
                // catalog under a new lease before serving any more protected requests.
                self.failure.send_replace(true);
                Err(match error {
                    RecvTimeoutError::Timeout => pg_timeout(),
                    RecvTimeoutError::Disconnected => pg_disconnected(),
                }
                .into())
            }
        }
    }

    pub fn health(&self) -> io::Result<()> {
        self.call(|client| {
            client
                .simple_query("SELECT 1")
                .map(|_| ())
                .map_err(|_| pg_disconnected())
        })
    }

    pub async fn wait_for_disconnect(&mut self) {
        let _ = self.lost.wait_for(|lost| *lost).await;
    }

    pub(crate) fn available(&self) -> bool {
        !*self.lost.borrow()
    }
}

fn claim_lease(client: &mut Client) -> io::Result<()> {
    let leased: bool = client
        .query_one("SELECT pg_try_advisory_lock($1)", &[&LEASE])
        .map_err(|_| io::Error::other("Could not acquire the PostgreSQL application lease."))?
        .get(0);
    if leased {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Another Rusty Fluxer process holds the PostgreSQL lease.",
        ))
    }
}

fn pg_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "PostgreSQL operation timed out.")
}

fn pg_disconnected() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "PostgreSQL connection is unavailable.",
    )
}

// Slots 16 and 17 were used independently by reviewed preview branches.
// Only recognize their exact historical prefixes. Never update a ledger row.
// Moving the one earlier migration forward leaves all other dependencies ordered.
fn migration_plan(history: &[(i32, &[u8])]) -> io::Result<Vec<&'static str>> {
    if history.len() > MIGRATIONS.len() {
        return Err(invalid_data("PostgreSQL schema is newer than this binary."));
    }
    let matches = |index: usize, sql: &str| {
        history.get(index).is_some_and(|(version, digest)| {
            *version == index as i32 && *digest == Sha256::digest(sql.as_bytes()).as_slice()
        })
    };
    let mut plan = MIGRATIONS.to_vec();
    for (slot, source) in [(16, 26), (16, 27), (17, 26)] {
        if matches(slot, MIGRATIONS[source]) {
            plan[slot..=source].rotate_right(1);
            break;
        }
    }
    if !plan.iter().take(history.len()).enumerate().all(|(i, sql)| matches(i, sql)) {
        return Err(invalid_data("PostgreSQL migration history is incomplete or changed."));
    }
    Ok(plan)
}

fn verified_plan(rows: &[postgres::Row]) -> io::Result<Vec<&'static str>> {
    let history: Vec<(i32, &[u8])> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    migration_plan(&history)
}

const READ_MIGRATIONS: &str =
    "SELECT version, digest FROM rusty_migrations.schema_versions ORDER BY version";

fn applied_migrations(client: &mut Client) -> io::Result<usize> {
    let rows = client.query(READ_MIGRATIONS, &[]).map_err(|_| {
        invalid_data(
            "PostgreSQL migrations are unavailable. Run the migrator and check schema grants.",
        )
    })?;
    verified_plan(&rows)?;
    Ok(rows.len())
}

/// Apply the port's own ordered, checksummed migrations in one transaction.
pub fn migrate(config: PgConfig) -> io::Result<usize> {
    let mut client = config.connect_operator()?;
    if let Ok(rows) = client.query(READ_MIGRATIONS, &[])
        && rows.len() == MIGRATIONS.len()
    {
        verified_plan(&rows)?;
        return Ok(0);
    }
    claim_lease(&mut client)?;
    let mut transaction = client.transaction().map_err(io::Error::other)?;
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS rusty_migrations.schema_versions (
           version integer PRIMARY KEY CHECK (version >= 0),
           digest bytea NOT NULL CHECK (octet_length(digest) = 32),
           applied_at timestamptz NOT NULL DEFAULT current_timestamp
        )",
        )
        .map_err(|_| {
            invalid_data("The migrator needs CREATE on the preprovisioned rusty_migrations schema.")
        })?;
    let rows = transaction.query(READ_MIGRATIONS, &[]).map_err(io::Error::other)?;
    let previous = rows.len();
    let plan = verified_plan(&rows)?;
    for (version, sql) in plan.iter().enumerate().skip(previous) {
        transaction.batch_execute(sql).map_err(|_| {
            io::Error::other(format!(
                "PostgreSQL migration {version:03} failed and was rolled back."
            ))
        })?;
        let digest = Sha256::digest(sql.as_bytes());
        transaction
            .execute(
                "INSERT INTO rusty_migrations.schema_versions (version,digest) VALUES ($1,$2)",
                &[&(version as i32), &digest.as_slice()],
            )
            .map_err(|_| io::Error::other("Could not record the PostgreSQL migration."))?;
    }
    transaction
        .commit()
        .map_err(|_| io::Error::other("Could not commit PostgreSQL migrations."))?;
    Ok(MIGRATIONS.len() - previous)
}

pub(crate) fn allocate_snowflake(tx: &mut Transaction<'_>, minimum: u64) -> io::Result<u64> {
    let high_water: i64 = tx
        .query_one(
            "SELECT high_water FROM rusty_fluxer_snowflake_allocator WHERE singleton FOR UPDATE",
            &[],
        )
        .map_err(io::Error::other)?
        .get(0);
    let id = next_snowflake(clock_ms()?, minimum.max(high_water as u64))?;
    let database_id = i64::try_from(id).map_err(io::Error::other)?;
    tx.execute(
        "UPDATE rusty_fluxer_snowflake_allocator SET high_water=$1 WHERE singleton",
        &[&database_id],
    )
    .map_err(io::Error::other)?;
    Ok(id)
}

pub(crate) fn advance_snowflake_floor(tx: &mut Transaction<'_>, minimum: u64) -> io::Result<()> {
    let minimum = i64::try_from(minimum).map_err(io::Error::other)?;
    tx.execute(
        "UPDATE rusty_fluxer_snowflake_allocator SET high_water=GREATEST(high_water,$1) WHERE singleton",
        &[&minimum],
    ).map_err(io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod lineage_tests {
    use super::*;

    #[test]
    fn historical_ledgers_are_append_only_and_checksum_bound() {
        for (slot, source) in [(16,16), (16,26), (16,27), (17,26)] {
            let mut expected = MIGRATIONS.to_vec();
            let earlier = expected.remove(source);
            expected.insert(slot, earlier);
            let hashes: Vec<_> = expected.iter().map(|sql| Sha256::digest(sql.as_bytes())).collect();
            let mut history: Vec<_> = hashes.iter().enumerate().map(|(i, h)| (i as i32, h.as_slice())).collect();
            for len in slot+1..=history.len() {
                assert_eq!(migration_plan(&history[..len]).unwrap(), expected);
            }
            history[slot].0 += 1;
            assert!(migration_plan(&history).is_err());
            history[slot] = (slot as i32, &[0;32]);
            assert!(migration_plan(&history).is_err());
        }
    }
}
