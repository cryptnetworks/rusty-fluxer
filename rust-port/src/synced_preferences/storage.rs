// SPDX-License-Identifier: AGPL-3.0-or-later

use super::SnapshotError;
use crate::{direct_messages::DEFAULT_FRIEND_FLAGS, pg_storage::PgStorage};
use postgres::{GenericClient, Row};
use sha2::{Digest, Sha256};
use std::io;

const MAX_SNAPSHOT_BYTES: usize = 512 * 1024;
const SELECT_PREFERENCES: &str = "SELECT friend_source_flags, synced_preferences_snapshot, time_format
       FROM rusty_fluxer_dm_privacy WHERE account_id = $1";

pub(crate) struct Preferences {
    pub(crate) friend_flags: u8,
    pub(crate) time_format: u8,
    pub(crate) snapshot: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StorageError {
    Unauthorized,
    Conflict,
    Snapshot(SnapshotError),
    Database,
}

impl From<io::Error> for StorageError {
    fn from(_: io::Error) -> Self {
        Self::Database
    }
}

impl From<postgres::Error> for StorageError {
    fn from(_: postgres::Error) -> Self {
        Self::Database
    }
}

fn preferences_from_row(row: &Row) -> Result<Preferences, StorageError> {
    Ok(Preferences {
        friend_flags: u8::try_from(row.try_get::<_, i16>(0)?)
            .map_err(|_| StorageError::Database)?,
        snapshot: row.try_get(1)?,
        time_format: u8::try_from(row.try_get::<_, i16>(2)?)
            .map_err(|_| StorageError::Database)?,
    })
}

fn load_for_account(
    client: &mut impl GenericClient,
    account: i64,
) -> Result<Preferences, StorageError> {
    match client.query_opt(SELECT_PREFERENCES, &[&account])? {
        Some(row) => preferences_from_row(&row),
        None => Ok(Preferences {
            friend_flags: DEFAULT_FRIEND_FLAGS,
            snapshot: None,
            time_format: 0,
        }),
    }
}

pub(crate) fn load(db: &PgStorage, account: u64) -> Result<Preferences, StorageError> {
    let account = i64::try_from(account).map_err(|_| StorageError::Database)?;
    db.call(move |client| load_for_account(client, account))
}

pub(crate) fn update(
    db: &PgStorage,
    account: u64,
    session: [u8; 32],
    friend_flags: Option<u8>,
    snapshot: Option<Result<Vec<u8>, SnapshotError>>,
    base_sha: Option<[u8; 32]>,
    time_format: Option<u8>,
) -> Result<Preferences, StorageError> {
    let account = i64::try_from(account).map_err(|_| StorageError::Database)?;
    db.call(move |client| {
        let mut tx = client.transaction()?;
        if tx.query_opt(
            "SELECT 1 FROM rusty_fluxer_auth_sessions
               WHERE token_hash = $1 AND user_id = $2::bigint::numeric FOR KEY SHARE",
            &[&session.as_slice(), &account],
        )?.is_none() {
            return Err(StorageError::Unauthorized);
        }
        if friend_flags.is_none() && snapshot.is_none() && time_format.is_none() {
            let current = load_for_account(&mut tx, account)?;
            tx.commit()?;
            return Ok(current);
        }

        // Ensure that competing initial writes lock the same row before checking the hash.
        tx.execute(
            "INSERT INTO rusty_fluxer_dm_privacy (account_id, friend_source_flags) VALUES ($1, $2)
                ON CONFLICT (account_id) DO NOTHING",
            &[&account, &i16::from(DEFAULT_FRIEND_FLAGS)],
        )?;
        let mut current = preferences_from_row(&tx.query_one(
            "SELECT friend_source_flags, synced_preferences_snapshot, time_format
               FROM rusty_fluxer_dm_privacy WHERE account_id = $1 FOR UPDATE",
            &[&account],
        )?)?;
        let replaces_snapshot = snapshot.is_some();
        if let Some(snapshot) = snapshot {
            if let Some(expected) = base_sha {
                let existing: [u8; 32] = Sha256::digest(current.snapshot.as_deref().unwrap_or_default()).into();
                if expected != existing {
                    return Err(StorageError::Conflict);
                }
            }
            let snapshot = snapshot.map_err(StorageError::Snapshot)?;
            if snapshot.len() > MAX_SNAPSHOT_BYTES {
                return Err(StorageError::Snapshot(SnapshotError::TooLarge));
            }
            current.snapshot = (!snapshot.is_empty()).then_some(snapshot);
        }
        current.friend_flags = friend_flags.unwrap_or(current.friend_flags);
        current.time_format = time_format.unwrap_or(current.time_format);
        tx.execute(
            "UPDATE rusty_fluxer_dm_privacy
                SET friend_source_flags = $2,
                    time_format = $5,
                    synced_preferences_snapshot = CASE WHEN $3 THEN $4 ELSE synced_preferences_snapshot END
              WHERE account_id = $1",
            &[
                &account,
                &i16::from(current.friend_flags),
                &replaces_snapshot,
                &replaces_snapshot.then_some(current.snapshot.as_deref()).flatten(),
                &i16::from(current.time_format),
            ],
        )?;
        tx.commit()?;
        Ok(current)
    })
}
