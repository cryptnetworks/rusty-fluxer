// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::pg_storage::PgStorage;
use postgres::GenericClient;
use std::io;

use super::secrets::{SESSION_PREFIX, SecretDigest, issued_secret};

pub(super) const SESSION_TTL_SECONDS: i32 = 900;
pub(super) const LOGIN_RETRY_SECONDS: u32 = 60;

pub(super) enum SignIn {
    Established(String),
    Denied,
    Throttled,
}

pub(super) struct Panel {
    pub(super) username: String,
    pub(super) postgres_version: String,
    pub(super) database_schema: String,
    pub(super) database_tls: bool,
    pub(super) database_read_only: bool,
    pub(super) migrations: i64,
    pub(super) activity: Option<Activity>,
}

pub(super) struct Activity {
    pub(super) application_sessions: i64,
    pub(super) channel_rows: i64,
    pub(super) stored_messages: i64,
    pub(super) audit: Vec<(String, i64)>,
}

pub(super) fn sign_in(
    storage: &PgStorage,
    username: &str,
    password: &[u8],
    dummy_phc: &str,
) -> io::Result<SignIn> {
    let attempt = storage.call(|client| {
        let mut tx = client.transaction().map_err(|_| database_error())?;
        let accepted = tx.execute(
            "UPDATE rusty_fluxer_operator_login_rate SET
                attempts = CASE WHEN window_start <= statement_timestamp() - INTERVAL '60 seconds'
                    THEN 1 ELSE attempts + 1 END,
                throttle_reported = CASE WHEN window_start <= statement_timestamp() - INTERVAL '60 seconds'
                    THEN FALSE ELSE throttle_reported END,
                window_start = CASE WHEN window_start <= statement_timestamp() - INTERVAL '60 seconds'
                    THEN statement_timestamp() ELSE window_start END
             WHERE singleton AND (attempts < 5 OR window_start <= statement_timestamp() - INTERVAL '60 seconds')",
            &[],
        ).map_err(|_| database_error())?;
        if accepted == 0 {
            let report = tx.execute(
                "UPDATE rusty_fluxer_operator_login_rate SET throttle_reported = TRUE
                 WHERE singleton AND NOT throttle_reported",
                &[],
            ).map_err(|_| database_error())?;
            if report == 1 { audit(&mut tx, "sign_in_throttled")?; }
            tx.commit().map_err(|_| database_error())?;
            return Ok::<_, io::Error>(None);
        }
        let owner = tx.query_opt(
            "SELECT username, password_phc FROM rusty_fluxer_operator_owner WHERE singleton",
            &[],
        ).map_err(|_| database_error())?;
        let owner = owner.map(|row| Ok::<_, io::Error>((
            row.try_get::<_, String>(0).map_err(|_| database_error())?,
            row.try_get::<_, String>(1).map_err(|_| database_error())?,
        ))).transpose()?;
        tx.commit().map_err(|_| database_error())?;
        Ok(Some(owner))
    })?;

    let Some(owner) = attempt else {
        return Ok(SignIn::Throttled);
    };
    let phc = owner.as_ref().map_or(dummy_phc, |(_, phc)| phc.as_str());
    // Password verification belongs outside the leased PostgreSQL connection worker.
    let verified = crate::passwords::verify_and_rehash(phc, password)?;
    let Some((owner_name, verified_phc)) =
        owner.filter(|(expected, _)| verified.is_some() && expected == username)
    else {
        storage.call(|client| audit(client, "sign_in_failed"))?;
        return Ok(SignIn::Denied);
    };

    let replacement=verified.and_then(|verified|verified.replacement);
    let (token, digest) = issued_secret(SESSION_PREFIX)?;
    let issued = storage.call(move |client| {
        let mut tx = client.transaction().map_err(|_| database_error())?;
        // Password recovery uses the same leased connection. Recheck under that
        // lease before minting a cookie so a verified old password cannot race a reset.
        let unchanged: bool = if let Some(replacement)=replacement {
            tx.query_one("SELECT rusty_fluxer_rehash_operator($1,$2,$3)",
                &[&owner_name,&verified_phc,&replacement])
                .and_then(|row|row.try_get(0)).map_err(|_|database_error())?
        } else { tx.query_one(
            "SELECT EXISTS (SELECT FROM rusty_fluxer_operator_owner
             WHERE singleton AND username = $1 AND password_phc = $2)",
            &[&owner_name, &verified_phc],
        ).and_then(|row| row.try_get(0)).map_err(|_| database_error())? };
        if !unchanged {
            audit(&mut tx, "sign_in_failed")?;
            tx.commit().map_err(|_| database_error())?;
            return Ok::<_, io::Error>(false);
        }
        tx.execute(
            "DELETE FROM rusty_fluxer_operator_sessions WHERE token_digest IN (
               SELECT token_digest FROM rusty_fluxer_operator_sessions ORDER BY created_at DESC, token_digest OFFSET 15
             ) OR expires_at <= statement_timestamp()",
            &[],
        ).map_err(|_| database_error())?;
        tx.execute(
            "INSERT INTO rusty_fluxer_operator_sessions (token_digest, expires_at)
             VALUES ($1, statement_timestamp() + make_interval(secs => $2::integer))",
            &[&digest.as_slice(), &SESSION_TTL_SECONDS],
        ).map_err(|_| database_error())?;
        audit(&mut tx, "sign_in_succeeded")?;
        tx.commit().map_err(|_| database_error())?;
        Ok(true)
    })?;
    Ok(if issued {
        SignIn::Established(token)
    } else {
        SignIn::Denied
    })
}

pub(super) fn sign_out(storage: &PgStorage, digest: SecretDigest) -> io::Result<bool> {
    storage.call(move |client| {
        let mut tx = client.transaction().map_err(|_| database_error())?;
        let valid = tx.execute(
            "DELETE FROM rusty_fluxer_operator_sessions WHERE token_digest = $1 AND expires_at > statement_timestamp()",
            &[&digest.as_slice()],
        ).map_err(|_| database_error())? == 1;
        if valid { audit(&mut tx, "sign_out")?; }
        tx.commit().map_err(|_| database_error())?;
        Ok(valid)
    })
}

pub(super) fn read_panel(
    storage: &PgStorage,
    digest: SecretDigest,
    include_activity: bool,
) -> io::Result<Option<Panel>> {
    storage.call(move |client| {
        let mut tx = client.build_transaction().read_only(true).start().map_err(|_| database_error())?;
        let owner = tx.query_opt(
            "SELECT account.username FROM rusty_fluxer_operator_sessions AS operator_session
             JOIN rusty_fluxer_operator_owner AS account ON account.singleton = operator_session.owner
             WHERE operator_session.token_digest = $1 AND operator_session.expires_at > statement_timestamp()",
            &[&digest.as_slice()],
        ).map_err(|_| database_error())?;
        let Some(owner) = owner else { return Ok(None) };
        let config = tx.query_one(
            "SELECT current_setting('server_version'), current_schema()::text,
                    COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), FALSE),
                    current_setting('default_transaction_read_only') = 'on',
                    (SELECT count(*) FROM rusty_migrations.schema_versions)",
            &[],
        ).map_err(|_| database_error())?;
        let activity = if include_activity {
            let counts = tx.query_one(
                "SELECT (SELECT count(*) FROM rusty_fluxer_auth_sessions),
                        (SELECT count(*) FROM local_guild_channel_config),
                        (SELECT count(*) FROM rusty_fluxer_message_rows)",
                &[],
            ).map_err(|_| database_error())?;
            let history = tx.query(
                "SELECT event, EXTRACT(EPOCH FROM occurred_at)::bigint FROM rusty_fluxer_operator_audit
                 ORDER BY occurred_at DESC, event_id DESC LIMIT 10",
                &[],
            ).map_err(|_| database_error())?;
            let audit = history.into_iter().map(|row| {
                Ok::<_, io::Error>((row.try_get(0).map_err(|_| database_error())?, row.try_get(1).map_err(|_| database_error())?))
            }).collect::<io::Result<Vec<_>>>()?;
            Some(Activity {
                application_sessions: counts.try_get(0).map_err(|_| database_error())?,
                channel_rows: counts.try_get(1).map_err(|_| database_error())?,
                stored_messages: counts.try_get(2).map_err(|_| database_error())?,
                audit,
            })
        } else {
            None
        };
        tx.commit().map_err(|_| database_error())?;
        Ok(Some(Panel {
            username: owner.try_get(0).map_err(|_| database_error())?,
            postgres_version: config.try_get(0).map_err(|_| database_error())?,
            database_schema: config.try_get(1).map_err(|_| database_error())?,
            database_tls: config.try_get(2).map_err(|_| database_error())?,
            database_read_only: config.try_get(3).map_err(|_| database_error())?,
            migrations: config.try_get(4).map_err(|_| database_error())?,
            activity,
        }))
    })
}

pub(super) fn audit(client: &mut impl GenericClient, event: &str) -> io::Result<()> {
    client
        .execute(
            "INSERT INTO rusty_fluxer_operator_audit (event) VALUES ($1)",
            &[&event],
        )
        .map(|_| ())
        .map_err(|_| database_error())
}

fn database_error() -> io::Error {
    io::Error::other("operator database operation failed")
}
