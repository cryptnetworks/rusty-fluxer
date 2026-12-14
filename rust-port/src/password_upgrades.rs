// SPDX-License-Identifier: AGPL-3.0-or-later
//! Persist verified rehashes without changing passwords, sessions or input fixtures.
use crate::pg_storage::Storage;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;
const OVERRIDES: TableDefinition<u64, &[u8]> = TableDefinition::new("credential_upgrades_v1");

struct Override {
    source: [u8; 32],
    phc: String,
}
fn fingerprint(source: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"rusty-credential-source-v1\0");
    hash.update(source.as_bytes());
    hash.finalize().into()
}
fn decode(bytes: &[u8]) -> io::Result<Override> {
    let invalid = || io::Error::other("Credential upgrade metadata is invalid");
    let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let source = URL_SAFE_NO_PAD
        .decode(value["source"].as_str().ok_or_else(invalid)?)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let phc = value["phc"]
        .as_str()
        .filter(|phc| crate::passwords::supported(phc))
        .ok_or_else(invalid)?
        .to_owned();
    Ok(Override { source, phc })
}

pub(crate) fn restore(storage: Storage<'_>, id: u64, source: &str) -> io::Result<Option<String>> {
    let Storage::Redb(db) = storage else {
        return Ok(None);
    };
    let stored = {
        let tx = db.begin_read().map_err(io::Error::other)?;
        let table = match tx.open_table(OVERRIDES) {
            Ok(table) => table,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(io::Error::other(e)),
        };
        table
            .get(id)
            .map_err(io::Error::other)?
            .map(|v| decode(v.value()))
            .transpose()?
    };
    let Some(stored) = stored else {
        return Ok(None);
    };
    if stored.source == fingerprint(source) {
        return Ok(Some(stored.phc));
    }
    // An intentional change of the authoritative fixture credential supersedes
    // its old override; never overwrite or rewrite that private input file.
    let tx = db.begin_write().map_err(io::Error::other)?;
    {
        tx.open_table(OVERRIDES)
            .map_err(io::Error::other)?
            .remove(id)
            .map_err(io::Error::other)?;
    }
    tx.commit().map_err(io::Error::other)?;
    Ok(None)
}
pub(crate) fn replace(
    storage: Storage<'_>,
    id: u64,
    expected: &str,
    replacement: &str,
) -> io::Result<bool> {
    match storage {
        Storage::Postgres(db) => {
            let id = i64::try_from(id).map_err(io::Error::other)?;
            let expected = expected.to_owned();
            let replacement = replacement.to_owned();
            db.call(move |client| {
                client
                    .query_one(
                        "SELECT rusty_fluxer_rehash_account($1,$2,$3)",
                        &[&id, &expected, &replacement],
                    )
                    .map(|row| row.get(0))
                    .map_err(|_| io::Error::other("Credential rehash persistence failed"))
            })
        }
        Storage::Redb(db) => {
            let tx = db.begin_write().map_err(io::Error::other)?;
            {
                let mut table = tx.open_table(OVERRIDES).map_err(io::Error::other)?;
                let previous = table
                    .get(id)
                    .map_err(io::Error::other)?
                    .map(|v| decode(v.value()))
                    .transpose()?;
                if previous.as_ref().is_some_and(|old| old.phc != expected) {
                    return Ok(false);
                }
                let source = previous.map_or_else(|| fingerprint(expected), |old| old.source);
                let bytes = serde_json::to_vec(
                    &json!({"source":URL_SAFE_NO_PAD.encode(source),"phc":replacement}),
                )?;
                table
                    .insert(id, bytes.as_slice())
                    .map_err(io::Error::other)?;
            }
            tx.commit().map_err(io::Error::other)?;
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_upgrade_survives_restart_and_respects_authoritative_credential_changes() {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "rusty-credential-{:032x}.redb",
            u128::from_ne_bytes(random)
        ));
        let original = crate::passwords::hash(b"synthetic original passphrase").unwrap();
        let replacement = crate::passwords::hash(b"synthetic original passphrase").unwrap();
        {
            let db = redb::Database::create(&path).unwrap();
            assert!(replace(Storage::Redb(&db), 42, &original, &replacement).unwrap());
        }
        {
            let db = redb::Database::open(&path).unwrap();
            assert!(
                restore(Storage::Redb(&db), 42, &original)
                    .unwrap()
                    .is_some_and(|phc| phc == replacement)
            );
            assert!(!replace(Storage::Redb(&db), 42, &original, &replacement).unwrap());
            let changed = crate::passwords::hash(b"synthetic changed passphrase").unwrap();
            assert!(restore(Storage::Redb(&db), 42, &changed).unwrap().is_none());
            assert!(
                restore(Storage::Redb(&db), 42, &original)
                    .unwrap()
                    .is_none()
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}
