// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{invalid_data, pg_storage::PgStorage};
use postgres::{Error, Row};
use serde_json::{Value, json};
use std::io;

const MAX_CONNECTIONS: i64 = 20;

fn connection_response(row: Row) -> Result<Value, Error> {
    let kind: &str = row.try_get("connection_type")?;
    let identifier: Option<&str> = row.try_get("identifier")?;
    let url = match (kind, identifier) {
        ("domain", Some(domain)) => Some(format!("https://{domain}")),
        ("bsky", Some(did)) => Some(format!("https://bsky.app/profile/{did}")),
        // Matches the reference projection when a provider is unavailable.
        _ => None,
    };
    Ok(json!({
        "id": row.try_get::<_, &str>("connection_id")?,
        "type": kind,
        "name": row.try_get::<_, &str>("name")?,
        "verified": row.try_get::<_, bool>("verified")?,
        "visibility_flags": row.try_get::<_, i32>("visibility_flags")?,
        "sort_order": row.try_get::<_, i32>("sort_order")?,
        "provider_id": null,
        "url": url,
    }))
}

pub(crate) fn list(db: &PgStorage, owner: u64) -> io::Result<Vec<Value>> {
    let owner = i64::try_from(owner).map_err(|_| invalid_data("Invalid connection account"))?;
    db.call(move |client| {
        let rows = client
            .query(
                "SELECT connection_id, connection_type, name, verified, visibility_flags,
                        sort_order, identifier
                   FROM rusty_fluxer_user_connections
                  WHERE account_id = $1
                  ORDER BY sort_order, connection_type, connection_id
                  LIMIT $2",
                &[&owner, &(MAX_CONNECTIONS + 1)],
            )
            .map_err(io::Error::other)?;
        if rows.len() as i64 > MAX_CONNECTIONS {
            return Err(invalid_data("Connection account exceeds the reference limit"));
        }
        rows.into_iter()
            .map(|row| connection_response(row).map_err(io::Error::other))
            .collect()
    })
}
