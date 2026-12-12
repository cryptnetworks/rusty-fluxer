// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{SessionMetadata, StoredSession, TOUCH_INTERVAL_MS};
use crate::pg_storage::PgStorage;
use postgres::Row;
use std::io;

// PostgreSQL has no unsigned bigint. Bind the decimal representation as text,
// keeping the conversion on the parameter so lookups still use numeric indexes.
fn decode_u64(value: &str) -> io::Result<u64> {
    value
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub(super) fn insert(
    database: &PgStorage,
    user_id: u64,
    hash: [u8; 32],
    metadata: Option<SessionMetadata>,
) -> io::Result<bool> {
    database.call(move |client| {
        let owner = user_id.to_string();
        let last_used = metadata
            .as_ref()
            .map(|metadata| metadata.last_used_ms.to_string());
        let peer_ip = metadata
            .as_ref()
            .and_then(|metadata| metadata.peer_ip)
            .map(|ip| ip.to_string());
        let user_agent = metadata
            .as_ref()
            .and_then(|metadata| metadata.user_agent.as_deref());
        let reported_os = metadata
            .as_ref()
            .and_then(|metadata| metadata.reported_os.as_deref());

        let inserted = client
            .execute(
                "INSERT INTO rusty_fluxer_auth_sessions
                    (token_hash, user_id, last_used_ms, peer_ip, user_agent, reported_os)
                 VALUES ($1, $2::text::numeric, $3::text::numeric, $4::text::inet, $5, $6)
                 ON CONFLICT (token_hash) DO NOTHING",
                &[
                    &hash.as_slice(),
                    &owner,
                    &last_used,
                    &peer_ip,
                    &user_agent,
                    &reported_os,
                ],
            )
            .map_err(io::Error::other)?;
        Ok(inserted == 1)
    })
}

pub(super) fn resolve_hash(database: &PgStorage, hash: [u8; 32]) -> io::Result<Option<u64>> {
    database.call(move |client| {
        client
            .query_opt(
                "SELECT user_id::text FROM rusty_fluxer_auth_sessions WHERE token_hash = $1",
                &[&hash.as_slice()],
            )
            .map_err(io::Error::other)?
            .map(|row| decode_u64(row.try_get(0).map_err(io::Error::other)?))
            .transpose()
    })
}

pub(super) fn gateway_started_users(database: &PgStorage) -> io::Result<Vec<u64>> {
    database.call(|client| {
        client
            .query(
                "SELECT user_id::text FROM rusty_fluxer_gateway_started_users AS started
                 ORDER BY started.user_id",
                &[],
            )
            .map_err(io::Error::other)?
            .into_iter()
            .map(|row| decode_u64(row.try_get(0).map_err(io::Error::other)?))
            .collect()
    })
}

pub(super) fn mark_gateway_started(
    database: &PgStorage,
    user_id: u64,
    hash: [u8; 32],
) -> io::Result<bool> {
    database.call(move |client| {
        let owner = user_id.to_string();
        let mut transaction = client.transaction().map_err(io::Error::other)?;
        // The row lock makes admission and a concurrent deletion of this token
        // serialize. Recording a durable user marker never restores a token.
        let session = transaction
            .query_opt(
                "SELECT 1 FROM rusty_fluxer_auth_sessions
                 WHERE token_hash = $1 AND user_id = $2::text::numeric FOR KEY SHARE",
                &[&hash.as_slice(), &owner],
            )
            .map_err(io::Error::other)?;
        if session.is_none() {
            return Ok(false);
        }
        transaction
            .execute(
                "INSERT INTO rusty_fluxer_gateway_started_users (user_id) VALUES ($1::text::numeric)
                 ON CONFLICT (user_id) DO NOTHING",
                &[&owner],
            )
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        Ok(true)
    })
}

pub(super) fn revoke(database: &PgStorage, hash: [u8; 32]) -> io::Result<bool> {
    database.call(move |client| {
        let removed = client
            .execute(
                "DELETE FROM rusty_fluxer_auth_sessions WHERE token_hash = $1",
                &[&hash.as_slice()],
            )
            .map_err(io::Error::other)?;
        Ok(removed == 1)
    })
}

pub(super) fn revoke_selected(
    database: &PgStorage,
    user_id: u64,
    caller: [u8; 32],
    targets: Vec<[u8; 32]>,
) -> io::Result<Option<Vec<[u8; 32]>>> {
    database.call(move |client| {
        let owner = user_id.to_string();
        let mut tx = client.transaction().map_err(io::Error::other)?;
        if tx.query_opt(
            "SELECT 1 FROM rusty_fluxer_auth_sessions
             WHERE user_id = $1::text::numeric AND token_hash = $2 FOR UPDATE",
            &[&owner, &caller.as_slice()],
        ).map_err(io::Error::other)?.is_none() {
            return Ok(None);
        }
        let targets: Vec<_> = targets.iter().map(|digest| digest.as_slice()).collect();
        let removed = tx.query(
            "DELETE FROM rusty_fluxer_auth_sessions
             WHERE user_id = $1::text::numeric AND token_hash = ANY($2::bytea[])
             RETURNING token_hash",
            &[&owner, &targets],
        ).map_err(io::Error::other)?
            .into_iter()
            .map(|row| {
                let digest: &[u8] = row.try_get(0).map_err(io::Error::other)?;
                digest.try_into().map_err(io::Error::other)
            })
            .collect::<io::Result<Vec<_>>>()?;
        tx.commit().map_err(io::Error::other)?;
        Ok(Some(removed))
    })
}

pub(super) fn list(database: &PgStorage, user_id: u64) -> io::Result<Vec<StoredSession>> {
    database.call(move |client| {
        client
            .query(
                "SELECT token_hash, last_used_ms::text, host(peer_ip), user_agent, reported_os
                 FROM rusty_fluxer_auth_sessions AS sessions WHERE user_id = $1::text::numeric
                 ORDER BY sessions.last_used_ms DESC NULLS LAST, token_hash",
                &[&user_id.to_string()],
            )
            .map_err(io::Error::other)?
            .into_iter()
            .map(decode_session)
            .collect()
    })
}

fn decode_session(row: Row) -> io::Result<StoredSession> {
    let hash: &[u8] = row.try_get(0).map_err(io::Error::other)?;
    let hash = hash.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "session digest must be 32 bytes",
        )
    })?;
    let last_used: Option<&str> = row.try_get(1).map_err(io::Error::other)?;
    let metadata = last_used
        .map(|stamp| {
            SessionMetadata::from_row((
                decode_u64(stamp)?,
                row.try_get(2).map_err(io::Error::other)?,
                row.try_get(3).map_err(io::Error::other)?,
                row.try_get(4).map_err(io::Error::other)?,
            ))
        })
        .transpose()?;
    Ok(StoredSession { hash, metadata })
}

pub(super) fn touch(database: &PgStorage, hash: [u8; 32], now_ms: u64) -> io::Result<bool> {
    database.call(move |client| {
        let now = now_ms.to_string();
        let interval = TOUCH_INTERVAL_MS as i64;
        let touched = client
            .execute(
                "UPDATE rusty_fluxer_auth_sessions SET last_used_ms = $2::text::numeric
                 WHERE token_hash = $1
                   AND (last_used_ms IS NULL OR last_used_ms <= $2::text::numeric - $3::bigint)",
                &[&hash.as_slice(), &now, &interval],
            )
            .map_err(io::Error::other)?;
        Ok(touched == 1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth_sessions::{SessionStore, token_hash},
        pg_storage::PgConfig,
    };
    use std::{env, path::PathBuf, thread, time::Duration};

    #[test]
    #[ignore = "requires a dedicated migrated PostgreSQL database and its trusted CA"]
    fn tls_sessions_preserve_owner_metadata_and_gateway_admission() {
        let config = PathBuf::from(
            env::var_os("RUSTY_FLUXER_SESSION_TEST_PG_CONFIG")
                .expect("set the disposable DB config"),
        );
        let ca = PathBuf::from(
            env::var_os("RUSTY_FLUXER_SESSION_TEST_PG_CA").expect("set the disposable DB CA"),
        );
        let open = || {
            for _ in 0..50 {
                match PgStorage::open(PgConfig::read(&config, Some(&ca), false).unwrap()) {
                    Ok(database) => return SessionStore::from_postgres(database),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        thread::sleep(Duration::from_millis(30));
                    }
                    Err(error) => panic!("could not open disposable PostgreSQL storage: {error}"),
                }
            }
            panic!("the previous PostgreSQL lease did not release");
        };
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let owner = u64::from_ne_bytes(nonce) | (1_u64 << 63) | 1;
        let other_owner = owner - 1;
        let database = open();
        let metadata = SessionMetadata {
            last_used_ms: 9,
            peer_ip: Some("2001:db8::37".parse().unwrap()),
            user_agent: Some("Fluxer Desktop/1".into()),
            reported_os: Some("linux".into()),
        };
        let first = database
            .issue_with_metadata(owner, Some(&metadata))
            .unwrap();
        let newer = database
            .issue_with_metadata(
                owner,
                Some(&SessionMetadata {
                    last_used_ms: 100,
                    ..metadata.clone()
                }),
            )
            .unwrap();
        let unknown = database.issue(owner).unwrap();
        let other = database.issue(other_owner).unwrap();
        let sessions = database.list(owner).unwrap();
        assert_eq!(
            sessions
                .iter()
                .map(|session| session.hash)
                .collect::<Vec<_>>(),
            [&newer, &first, &unknown].map(|token| token_hash(token))
        );
        assert_eq!(sessions[1].metadata.as_ref(), Some(&metadata));
        assert!(sessions[2].metadata.is_none());

        let boundary = metadata.last_used_ms + TOUCH_INTERVAL_MS;
        assert!(!database.touch(&first, 0).unwrap());
        assert!(!database.touch(&first, boundary - 1).unwrap());
        assert!(database.touch(&first, boundary).unwrap());
        assert!(!database.touch(&first, boundary + 1).unwrap());
        assert_eq!(
            database.list(owner).unwrap()[0].metadata,
            Some(SessionMetadata {
                last_used_ms: boundary,
                ..metadata
            })
        );
        assert!(
            !database
                .mark_gateway_started(other_owner, &token_hash(&first))
                .unwrap()
        );
        assert!(
            database
                .mark_gateway_started(owner, &token_hash(&first))
                .unwrap()
        );
        assert!(database.revoke(&first).unwrap());
        assert!(
            !database
                .mark_gateway_started(owner, &token_hash(&first))
                .unwrap()
        );
        drop(database);

        let reopened = open();
        assert!(reopened.gateway_started_users().unwrap().contains(&owner));
        assert_eq!(reopened.resolve(&first).unwrap(), None);
        assert_eq!(reopened.resolve(&newer).unwrap(), Some(owner));
        assert_eq!(reopened.resolve(&other).unwrap(), Some(other_owner));
        for token in [newer, unknown, other] {
            assert!(reopened.revoke(&token).unwrap());
        }
    }
}
