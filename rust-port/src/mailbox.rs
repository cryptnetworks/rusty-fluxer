// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operator-assisted, single-host pre-enrollment. No database credentials in the sender.
use crate::{
    auth_sessions::token_hash,
    operator::bootstrap::{check_private, new_private_file},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use redb::{Database, ReadableTable, TableDefinition};
use std::{
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Key = [u8; 32];
type Pending<'a> = (&'a Key, u64, bool, u64, u64, u64);
const PENDING: TableDefinition<&Key, Pending<'static>> = TableDefinition::new("mailbox_binding");
const LINKS: TableDefinition<&Key, &Key> = TableDefinition::new("mailbox_link");
const TTL: u64 = 900;

fn failed() -> io::Error {
    io::Error::other("Mailbox proof unavailable")
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failed())?
        .as_secs())
}
fn binding(name: &str, email: &str) -> Key {
    token_hash(&format!("enroll-v1\0{name}\0{email}"))
}

pub(crate) fn folder() -> io::Result<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("FLUXER_MAILBOX_DIRECTORY").ok_or_else(failed)?);
    if !dir.is_absolute() {
        return Err(failed());
    }
    check_private(&dir, true)?;
    Ok(dir)
}
fn open(dir: &Path, create: bool) -> io::Result<Database> {
    let path = dir.join("proofs.redb");
    if create && !path.try_exists()? {
        new_private_file(&path)?;
    }
    check_private(&path, false)?;
    let mut builder = Database::builder();
    builder.set_cache_size(1024 * 1024);
    if create {
        builder.create(path)
    } else {
        builder.open(path)
    }
    .map_err(|_| failed())
}

pub(crate) fn issue(name: &str, email: &str, output: &Path) -> io::Result<()> {
    let dir = folder()?;
    check_private(output.parent().ok_or_else(failed)?, true)?;
    let mut random = [0u8; 48];
    getrandom::fill(&mut random).map_err(|_| failed())?;
    let token = URL_SAFE_NO_PAD.encode(random);
    let db = open(&dir, true)?;
    stage(&db, &binding(name, email), &token_hash(&token), now()?)?;
    let mut file = new_private_file(output)?;
    serde_json::to_writer(
        &mut file,
        &serde_json::json!({"recipient":email,"token":token}),
    )?;
    file.sync_all()
}

fn stage(db: &Database, key: &Key, digest: &Key, time: u64) -> io::Result<()> {
    let tx = db.begin_write().map_err(|_| failed())?;
    {
        let mut records = tx.open_table(PENDING).map_err(|_| failed())?;
        let mut links = tx.open_table(LINKS).map_err(|_| failed())?;
        let mut previous = (0, 0);
        if let Some(row) = records.get(key).map_err(|_| failed())? {
            let (old, expiry, confirmed, a, b, c) = row.value();
            if (confirmed && expiry > time) || a.saturating_add(TTL) > time {
                return Err(failed());
            }
            previous = (b, c);
            links.remove(old).map_err(|_| failed())?;
        }
        links.insert(digest, key).map_err(|_| failed())?;
        records
            .insert(
                key,
                (digest, time + TTL, false, previous.0, previous.1, time),
            )
            .map_err(|_| failed())?;
    }
    tx.commit().map_err(|_| failed())
}

pub(crate) fn confirm(token: &str) -> io::Result<bool> {
    if token.len() != 64
        || !token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Ok(false);
    }
    let dir = folder()?;
    if !dir.join("proofs.redb").try_exists()? {
        return Ok(false);
    }
    consume(&open(&dir, false)?, &token_hash(token), now()?)
}

fn consume(db: &Database, digest: &Key, time: u64) -> io::Result<bool> {
    let tx = db.begin_write().map_err(|_| failed())?;
    {
        let mut links = tx.open_table(LINKS).map_err(|_| failed())?;
        let Some(binding) = links.remove(digest).map_err(|_| failed())? else {
            return Ok(false);
        };
        let mut records = tx.open_table(PENDING).map_err(|_| failed())?;
        let entry = records
            .get(binding.value())
            .map_err(|_| failed())?
            .ok_or_else(failed)?;
        let (expected, expires, confirmed, a, b, c) = entry.value();
        if confirmed || expected != digest || time >= expires {
            return Ok(false);
        }
        drop(entry);
        records
            .insert(binding.value(), (&[0u8; 32], time + TTL, true, a, b, c))
            .map_err(|_| failed())?;
    }
    tx.commit().map_err(|_| failed())?;
    Ok(true)
}

pub(crate) fn take(name: &str, email: &str) -> io::Result<()> {
    redeem(&open(&folder()?, false)?, &binding(name, email), now()?)
}

fn redeem(db: &Database, key: &Key, time: u64) -> io::Result<()> {
    let tx = db.begin_write().map_err(|_| failed())?;
    {
        let mut records = tx.open_table(PENDING).map_err(|_| failed())?;
        let row = records
            .remove(key)
            .map_err(|_| failed())?
            .ok_or_else(failed)?;
        let (_, expires, confirmed, ..) = row.value();
        if !confirmed || time >= expires {
            return Err(failed());
        }
    }
    // Spend before PostgreSQL commit. A failed commit needs a new proof, never a replay.
    tx.commit().map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_binding_rotation_budget_and_single_use() -> io::Result<()> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(io::Error::other)?;
        let key = binding("member", "member@example.invalid");
        let start = 10000;
        stage(&db, &key, &[1; 32], start)?;
        assert!(redeem(&db, &key, start).is_err());
        stage(&db, &key, &[2; 32], start + 1)?;
        assert!(!consume(&db, &[1; 32], start + 2)?);
        stage(&db, &key, &[3; 32], start + 2)?;
        assert!(stage(&db, &key, &[4; 32], start + 3).is_err());
        assert!(!consume(&db, &[3; 32], start + 2 + TTL)?);
        stage(&db, &key, &[4; 32], start + TTL + 3)?;
        assert!(consume(&db, &[4; 32], start + TTL + 4)?);
        assert!(!consume(&db, &[4; 32], start + TTL + 5)?);
        assert!(
            redeem(
                &db,
                &binding("other", "member@example.invalid"),
                start + TTL + 6
            )
            .is_err()
        );
        assert!(
            redeem(
                &db,
                &binding("member", "other@example.invalid"),
                start + TTL + 6
            )
            .is_err()
        );
        redeem(&db, &key, start + TTL + 6)?;
        assert!(redeem(&db, &key, start + TTL + 7).is_err());
        Ok(())
    }
}
