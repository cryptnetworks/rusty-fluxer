// SPDX-License-Identifier: AGPL-3.0-or-later

mod postgres_sessions;

use crate::pg_storage::{PgStorage, Storage};
use redb::{
    Database, MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    TableDefinition, TableError,
};
use sha2::{Digest, Sha256};
use std::{cmp::Reverse, io, net::IpAddr, path::Path};

const SESSIONS: TableDefinition<&[u8; 32], u64> = TableDefinition::new("auth_sessions");
const SESSIONS_BY_OWNER: MultimapTableDefinition<u64, &[u8; 32]> =
    MultimapTableDefinition::new("auth_sessions_by_owner");
type MetadataRow<'a> = (u64, Option<&'a str>, Option<&'a str>, Option<&'a str>);
const SESSION_METADATA: TableDefinition<&[u8; 32], MetadataRow<'static>> =
    TableDefinition::new("auth_session_metadata");
const GATEWAY_STARTED_USERS: TableDefinition<u64, ()> =
    TableDefinition::new("auth_gateway_started_users");
const TOUCH_INTERVAL_MS: u64 = 5 * 60 * 1_000;
const TOKEN_PREFIX: &str = "flx_";
const TOKEN_SUFFIX_LEN: usize = 36;
const TOKEN_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const TOKEN_SAMPLE_LIMIT: u8 = 248;

pub(crate) struct SessionStore {
    database: SessionBackend,
}

enum SessionBackend {
    Redb(Database),
    Postgres(PgStorage),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionMetadata {
    pub(crate) last_used_ms: u64,
    pub(crate) peer_ip: Option<IpAddr>,
    pub(crate) user_agent: Option<String>,
    pub(crate) reported_os: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StoredSession {
    pub(crate) hash: [u8; 32],
    pub(crate) metadata: Option<SessionMetadata>,
}

impl SessionStore {
    pub(crate) fn backend(&self) -> Storage<'_> {
        match &self.database {
            SessionBackend::Redb(database) => Storage::Redb(database),
            SessionBackend::Postgres(database) => Storage::Postgres(database),
        }
    }

    pub(crate) fn from_postgres(database: PgStorage) -> Self {
        Self {
            database: SessionBackend::Postgres(database),
        }
    }

    #[cfg(test)]
    fn database(&self) -> &Database {
        match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(_) => panic!("the redb test requires a redb database"),
        }
    }

    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let database = Database::create(path).map_err(io::Error::other)?;
        let transaction = database.begin_write().map_err(io::Error::other)?;
        {
            let sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            let mut by_owner = transaction
                .open_multimap_table(SESSIONS_BY_OWNER)
                .map_err(io::Error::other)?;
            let mut metadata = transaction
                .open_table(SESSION_METADATA)
                .map_err(io::Error::other)?;

            // Reconcile the derived tables after any intervening use by a pre-index binary.
            let mut stale = Vec::new();
            for item in by_owner.iter().map_err(io::Error::other)? {
                let (owner, hashes) = item.map_err(io::Error::other)?;
                for hash in hashes {
                    let hash = *hash.map_err(io::Error::other)?.value();
                    let live_owner = sessions.get(&hash).map_err(io::Error::other)?;
                    if live_owner.as_ref().map(|owner| owner.value()) != Some(owner.value()) {
                        stale.push((owner.value(), hash, live_owner.is_none()));
                    }
                }
            }
            for (owner, hash, revoked) in stale {
                by_owner.remove(owner, &hash).map_err(io::Error::other)?;
                if revoked {
                    metadata.remove(&hash).map_err(io::Error::other)?;
                }
            }
            for item in sessions.iter().map_err(io::Error::other)? {
                let (hash, owner) = item.map_err(io::Error::other)?;
                by_owner
                    .insert(owner.value(), hash.value())
                    .map_err(io::Error::other)?;
            }
        }
        transaction.commit().map_err(io::Error::other)?;
        Ok(Self {
            database: SessionBackend::Redb(database),
        })
    }

    #[cfg(test)]
    pub(crate) fn issue(&self, user_id: u64) -> io::Result<String> {
        self.issue_with_metadata(user_id, None)
    }

    pub(crate) fn issue_with_metadata(
        &self,
        user_id: u64,
        metadata: Option<&SessionMetadata>,
    ) -> io::Result<String> {
        loop {
            let token = generate_token()?;
            let hash = token_hash(&token);
            let inserted = match self.backend() {
                Storage::Redb(database) => insert_redb(database, user_id, &hash, metadata)?,
                Storage::Postgres(database) => {
                    postgres_sessions::insert(database, user_id, hash, metadata.cloned())?
                }
            };
            if inserted {
                return Ok(token);
            }
        }
    }

    pub(crate) fn resolve(&self, token: &str) -> io::Result<Option<u64>> {
        self.resolve_hash(&token_hash(token))
    }

    pub(crate) fn resolve_hash(&self, hash: &[u8; 32]) -> io::Result<Option<u64>> {
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return postgres_sessions::resolve_hash(database, *hash),
        };
        let transaction = database.begin_read().map_err(io::Error::other)?;
        let sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
        Ok(sessions
            .get(hash)
            .map_err(io::Error::other)?
            .map(|user_id| user_id.value()))
    }

    pub(crate) fn gateway_started_users(&self) -> io::Result<Vec<u64>> {
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => {
                return postgres_sessions::gateway_started_users(database);
            }
        };
        let transaction = database.begin_read().map_err(io::Error::other)?;
        let users = match transaction.open_table(GATEWAY_STARTED_USERS) {
            Ok(table) => table,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(io::Error::other(error)),
        };
        users
            .iter()
            .map_err(io::Error::other)?
            .map(|entry| entry.map(|(id, _)| id.value()).map_err(io::Error::other))
            .collect()
    }

    pub(crate) fn mark_gateway_started(&self, user_id: u64, hash: &[u8; 32]) -> io::Result<bool> {
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => {
                return postgres_sessions::mark_gateway_started(database, user_id, *hash);
            }
        };
        let transaction = database.begin_write().map_err(io::Error::other)?;
        {
            let sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            if sessions
                .get(hash)
                .map_err(io::Error::other)?
                .map(|row| row.value())
                != Some(user_id)
            {
                return Ok(false);
            }
        }
        transaction
            .open_table(GATEWAY_STARTED_USERS)
            .map_err(io::Error::other)?
            .insert(user_id, ())
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        Ok(true)
    }

    pub(crate) fn revoke(&self, token: &str) -> io::Result<bool> {
        let hash = token_hash(token);
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return postgres_sessions::revoke(database, hash),
        };
        let transaction = database.begin_write().map_err(io::Error::other)?;
        let owner = {
            let mut sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            sessions
                .remove(&hash)
                .map_err(io::Error::other)?
                .map(|owner| owner.value())
        };
        if let Some(owner) = owner {
            transaction
                .open_multimap_table(SESSIONS_BY_OWNER)
                .map_err(io::Error::other)?
                .remove(owner, &hash)
                .map_err(io::Error::other)?;
            transaction
                .open_table(SESSION_METADATA)
                .map_err(io::Error::other)?
                .remove(&hash)
                .map_err(io::Error::other)?;
            transaction.commit().map_err(io::Error::other)?;
        }
        Ok(owner.is_some())
    }

    /// Return only hashes removed for the still-authenticated caller's account.
    pub(crate) fn revoke_selected(
        &self,
        user_id: u64,
        caller: [u8; 32],
        targets: Vec<[u8; 32]>,
    ) -> io::Result<Option<Vec<[u8; 32]>>> {
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => {
                return postgres_sessions::revoke_selected(database, user_id, caller, targets);
            }
        };
        let transaction = database.begin_write().map_err(io::Error::other)?;
        let mut removed = Vec::new();
        {
            let mut sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            if sessions.get(&caller).map_err(io::Error::other)?.map(|row| row.value())
                != Some(user_id)
            {
                return Ok(None);
            }
            let mut by_owner = transaction.open_multimap_table(SESSIONS_BY_OWNER)
                .map_err(io::Error::other)?;
            let mut metadata = transaction.open_table(SESSION_METADATA).map_err(io::Error::other)?;
            for hash in targets {
                if sessions.get(&hash).map_err(io::Error::other)?.map(|row| row.value())
                    == Some(user_id)
                {
                    sessions.remove(&hash).map_err(io::Error::other)?;
                    by_owner.remove(user_id, &hash).map_err(io::Error::other)?;
                    metadata.remove(&hash).map_err(io::Error::other)?;
                    removed.push(hash);
                }
            }
        }
        transaction.commit().map_err(io::Error::other)?;
        Ok(Some(removed))
    }

    pub(crate) fn list(&self, user_id: u64) -> io::Result<Vec<StoredSession>> {
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return postgres_sessions::list(database, user_id),
        };
        let transaction = database.begin_read().map_err(io::Error::other)?;
        let by_owner = transaction
            .open_multimap_table(SESSIONS_BY_OWNER)
            .map_err(io::Error::other)?;
        let metadata = transaction
            .open_table(SESSION_METADATA)
            .map_err(io::Error::other)?;
        let mut sessions = Vec::new();
        for hash in by_owner.get(user_id).map_err(io::Error::other)? {
            let hash = *hash.map_err(io::Error::other)?.value();
            let row = metadata.get(&hash).map_err(io::Error::other)?;
            sessions.push(StoredSession {
                hash,
                metadata: row
                    .map(|row| SessionMetadata::from_row(row.value()))
                    .transpose()?,
            });
        }
        sessions.sort_by_key(|session| {
            (
                Reverse(
                    session
                        .metadata
                        .as_ref()
                        .map(|metadata| metadata.last_used_ms),
                ),
                session.hash,
            )
        });
        Ok(sessions)
    }

    pub(crate) fn touch(&self, token: &str, now_ms: u64) -> io::Result<bool> {
        let hash = token_hash(token);
        let database = match self.backend() {
            Storage::Redb(database) => database,
            Storage::Postgres(database) => return postgres_sessions::touch(database, hash, now_ms),
        };
        {
            let transaction = database.begin_read().map_err(io::Error::other)?;
            let sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            let metadata = transaction
                .open_table(SESSION_METADATA)
                .map_err(io::Error::other)?;
            let previous = metadata.get(&hash).map_err(io::Error::other)?;
            if sessions.get(&hash).map_err(io::Error::other)?.is_none()
                || previous
                    .is_some_and(|row| now_ms.saturating_sub(row.value().0) < TOUCH_INTERVAL_MS)
            {
                return Ok(false);
            }
        }

        let transaction = database.begin_write().map_err(io::Error::other)?;
        {
            let sessions = transaction.open_table(SESSIONS).map_err(io::Error::other)?;
            if sessions.get(&hash).map_err(io::Error::other)?.is_none() {
                return Ok(false);
            }
            let mut records = transaction
                .open_table(SESSION_METADATA)
                .map_err(io::Error::other)?;
            let prior = records
                .get(&hash)
                .map_err(io::Error::other)?
                .map(|row| SessionMetadata::from_row(row.value()))
                .transpose()?;
            if prior.as_ref().is_some_and(|metadata| {
                now_ms.saturating_sub(metadata.last_used_ms) < TOUCH_INTERVAL_MS
            }) {
                return Ok(false);
            }
            let mut metadata = prior.unwrap_or(SessionMetadata {
                last_used_ms: now_ms,
                peer_ip: None,
                user_agent: None,
                reported_os: None,
            });
            metadata.last_used_ms = now_ms;
            let peer_ip = metadata.peer_ip.map(|ip| ip.to_string());
            records
                .insert(&hash, metadata.row(peer_ip.as_deref()))
                .map_err(io::Error::other)?;
        }
        transaction.commit().map_err(io::Error::other)?;
        Ok(true)
    }
}

fn insert_redb(
    database: &Database,
    user_id: u64,
    hash: &[u8; 32],
    metadata: Option<&SessionMetadata>,
) -> io::Result<bool> {
    let transaction = database.begin_write().map_err(io::Error::other)?;
    let inserted = transaction
        .open_table(SESSIONS)
        .map_err(io::Error::other)?
        .insert(hash, user_id)
        .map_err(io::Error::other)?
        .is_none();
    if !inserted {
        // Dropping the uncommitted transaction preserves the existing session on collision.
        return Ok(false);
    }
    transaction
        .open_multimap_table(SESSIONS_BY_OWNER)
        .map_err(io::Error::other)?
        .insert(user_id, hash)
        .map_err(io::Error::other)?;
    if let Some(metadata) = metadata {
        let peer_ip = metadata.peer_ip.map(|ip| ip.to_string());
        transaction
            .open_table(SESSION_METADATA)
            .map_err(io::Error::other)?
            .insert(hash, metadata.row(peer_ip.as_deref()))
            .map_err(io::Error::other)?;
    }
    transaction.commit().map_err(io::Error::other)?;
    Ok(true)
}

impl SessionMetadata {
    fn row<'a>(&'a self, peer_ip: Option<&'a str>) -> MetadataRow<'a> {
        (
            self.last_used_ms,
            peer_ip,
            self.user_agent.as_deref(),
            self.reported_os.as_deref(),
        )
    }

    fn from_row(row: MetadataRow<'_>) -> io::Result<Self> {
        let (last_used_ms, peer_ip, user_agent, reported_os) = row;
        Ok(Self {
            last_used_ms,
            peer_ip: peer_ip
                .map(str::parse)
                .transpose()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            user_agent: user_agent.map(str::to_owned),
            reported_os: reported_os.map(str::to_owned),
        })
    }
}

pub(crate) fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Selects the session credential forms recognized by the pinned upstream API.
pub(crate) fn session_token(value: &str) -> Option<&str> {
    // JavaScript String.trim includes BOM and excludes NEXT LINE.
    let trimmed = value.trim_matches(|character: char| {
        character == '\u{feff}' || (character != '\u{0085}' && character.is_whitespace())
    });
    if value.is_empty() || value != trimmed {
        return None;
    }
    if let Some(token) = value.strip_prefix("Bearer ") {
        return is_current_token(token).then_some(token);
    }
    (!value.contains(' ')).then_some(value)
}

fn is_current_token(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|suffix| {
        suffix.len() == TOKEN_SUFFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

pub(crate) fn generate_token() -> io::Result<String> {
    let mut token = String::with_capacity(TOKEN_PREFIX.len() + TOKEN_SUFFIX_LEN);
    token.push_str(TOKEN_PREFIX);
    let mut random_bytes = [0u8; 64];
    while token.len() < TOKEN_PREFIX.len() + TOKEN_SUFFIX_LEN {
        getrandom::fill(&mut random_bytes).map_err(|error| {
            io::Error::other(format!("could not generate a session token: {error}"))
        })?;
        let remaining = TOKEN_PREFIX.len() + TOKEN_SUFFIX_LEN - token.len();
        // 248 is the largest multiple of 62 below 256. Rejecting the tail avoids modulo bias.
        token.extend(
            random_bytes
                .iter()
                .copied()
                .filter(|&byte| byte < TOKEN_SAMPLE_LIMIT)
                .take(remaining)
                .map(|byte| char::from(TOKEN_ALPHABET[usize::from(byte) % TOKEN_ALPHABET.len()])),
        );
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let path = std::env::temp_dir().join(format!(
                "fluxer-sessions-{:032x}",
                u128::from_ne_bytes(nonce)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn database(&self) -> PathBuf {
            self.0.join("sessions.redb")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.database());
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn accepts_raw_tokens_and_the_exact_session_bearer_form() {
        let token = "flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let bearer = format!("Bearer {token}");
        assert_eq!(session_token(token), Some(token));
        assert_eq!(session_token(&bearer), Some(token));
        assert_eq!(session_token("legacy"), Some("legacy"));
        assert_eq!(session_token("legacy\tvalue"), Some("legacy\tvalue"));
        for invalid in [
            "",
            " Bearer flx_bad",
            "Bearer flx_bad",
            "Bearer flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ ",
            "bearer flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Bot flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Admin flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Bearer  flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Bearer flx_0123456789ABCDEFGHIJKLMNOPQRSTUVWXY-",
            "raw space",
            "\u{feff}legacy",
        ] {
            assert_eq!(session_token(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn persists_tokens_by_hash_and_keeps_revocation_across_reopens() {
        let folder = TestDirectory::new();
        let path = folder.database();
        let (first_token, second_token) = {
            let store = SessionStore::open(&path).unwrap();
            let first = store.issue(123).unwrap();
            let second = store.issue(123).unwrap();
            assert!(is_current_token(&first));
            assert!(is_current_token(&second));
            assert_ne!(first, second);
            (first, second)
        };
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(first_token.len())
                .any(|window| window == first_token.as_bytes())
        );
        assert!(
            bytes
                .windows(32)
                .any(|window| window == token_hash(&first_token))
        );
        {
            let store = SessionStore::open(&path).unwrap();
            assert_eq!(store.resolve(&first_token).unwrap(), Some(123));
            assert!(store.revoke(&first_token).unwrap());
            assert!(!store.revoke(&first_token).unwrap());
        }
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.resolve(&first_token).unwrap(), None);
        assert_eq!(store.resolve(&second_token).unwrap(), Some(123));
        assert_eq!(store.resolve("unknown").unwrap(), None);
    }

    #[test]
    fn records_gateway_admission_only_for_a_current_token_owner() {
        let folder = TestDirectory::new();
        let path = folder.database();
        {
            let store = SessionStore::open(&path).unwrap();
            let first = store.issue(123).unwrap();
            let revoked = store.issue(124).unwrap();
            assert!(store.revoke(&revoked).unwrap());
            assert!(
                !store
                    .mark_gateway_started(124, &token_hash(&first))
                    .unwrap()
            );
            assert!(
                !store
                    .mark_gateway_started(124, &token_hash(&revoked))
                    .unwrap()
            );
            assert!(store.gateway_started_users().unwrap().is_empty());
            let read = store.database().begin_read().unwrap();
            assert!(matches!(
                read.open_table(GATEWAY_STARTED_USERS),
                Err(TableError::TableDoesNotExist(_))
            ));
            drop(read);

            assert!(
                store
                    .mark_gateway_started(123, &token_hash(&first))
                    .unwrap()
            );
            assert!(store.revoke(&first).unwrap());
        }
        let reopened = SessionStore::open(&path).unwrap();
        assert_eq!(reopened.gateway_started_users().unwrap(), [123]);
    }

    #[test]
    fn lists_owner_sessions_newest_first_and_preserves_metadata_on_touch() {
        let folder = TestDirectory::new();
        let metadata = SessionMetadata {
            last_used_ms: 10,
            peer_ip: Some("2001:db8::37".parse().unwrap()),
            user_agent: Some("Fluxer Desktop/1".into()),
            reported_os: Some("linux".into()),
        };
        let (older, newer, outsider) = {
            let store = SessionStore::open(&folder.database()).unwrap();
            (
                store.issue_with_metadata(12, Some(&metadata)).unwrap(),
                store
                    .issue_with_metadata(
                        12,
                        Some(&SessionMetadata {
                            last_used_ms: 20,
                            ..metadata.clone()
                        }),
                    )
                    .unwrap(),
                store.issue_with_metadata(34, Some(&metadata)).unwrap(),
            )
        };
        let store = SessionStore::open(&folder.database()).unwrap();
        let listed = store.list(12).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].hash, token_hash(&newer));
        assert_eq!(listed[1].hash, token_hash(&older));
        assert_eq!(listed[1].metadata.as_ref(), Some(&metadata));
        assert_eq!(store.list(34).unwrap()[0].hash, token_hash(&outsider));
        assert!(store.list(56).unwrap().is_empty());

        let boundary = metadata.last_used_ms + TOUCH_INTERVAL_MS;
        assert!(!store.touch(&older, boundary - 1).unwrap());
        assert!(!store.touch(&older, 0).unwrap());
        assert!(store.touch(&older, boundary).unwrap());
        assert!(!store.touch(&older, boundary + 1).unwrap());
        let listed = store.list(12).unwrap();
        assert_eq!(listed[0].hash, token_hash(&older));
        assert_eq!(
            listed[0].metadata.as_ref(),
            Some(&SessionMetadata {
                last_used_ms: boundary,
                ..metadata
            })
        );
        assert!(store.revoke(&older).unwrap());
        assert!(!store.touch(&older, boundary + TOUCH_INTERVAL_MS).unwrap());
        assert_eq!(store.list(12).unwrap()[0].hash, token_hash(&newer));
    }

    #[test]
    fn indexes_existing_sessions_and_reconciles_changes_after_rollback() {
        let folder = TestDirectory::new();
        let path = folder.database();
        let legacy_hash = token_hash("legacy-token");
        let older_binary_token = "issued-during-rollback";
        {
            let database = Database::create(&path).unwrap();
            let transaction = database.begin_write().unwrap();
            transaction
                .open_table(SESSIONS)
                .unwrap()
                .insert(&legacy_hash, 12)
                .unwrap();
            transaction.commit().unwrap();
        }
        let stale_token = {
            let store = SessionStore::open(&path).unwrap();
            assert_eq!(
                store.list(12).unwrap(),
                vec![StoredSession {
                    hash: legacy_hash,
                    metadata: None
                }]
            );
            let metadata = SessionMetadata {
                last_used_ms: 50,
                peer_ip: None,
                user_agent: None,
                reported_os: None,
            };
            store.issue_with_metadata(12, Some(&metadata)).unwrap()
        };
        let stale_hash = token_hash(&stale_token);
        {
            let database = Database::create(&path).unwrap();
            let transaction = database.begin_write().unwrap();
            {
                let mut sessions = transaction.open_table(SESSIONS).unwrap();
                sessions.remove(&stale_hash).unwrap();
                sessions
                    .insert(&token_hash(older_binary_token), 34)
                    .unwrap();
            }
            transaction.commit().unwrap();
        }
        let store = SessionStore::open(&path).unwrap();
        assert_eq!(store.resolve("legacy-token").unwrap(), Some(12));
        assert_eq!(store.resolve(&stale_token).unwrap(), None);
        assert_eq!(
            store.list(12).unwrap(),
            vec![StoredSession {
                hash: legacy_hash,
                metadata: None
            }]
        );
        assert_eq!(
            store.list(34).unwrap(),
            vec![StoredSession {
                hash: token_hash(older_binary_token),
                metadata: None
            }]
        );
        let transaction = store.database().begin_read().unwrap();
        assert!(
            transaction
                .open_table(SESSION_METADATA)
                .unwrap()
                .get(&stale_hash)
                .unwrap()
                .is_none()
        );
    }
}
