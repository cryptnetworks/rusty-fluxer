// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only membership pages used by the stock Users → Guilds tab.
use super::{
    AdminState, Failure, access_digest, actor, audit, check_read_quota, requested_user_id,
    response, run,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use serde_json::{Value, json};

#[derive(Debug, PartialEq)]
struct Page {
    limit: i32,
    after: Option<i64>,
    before: Option<i64>,
}

fn page(query: &str) -> Option<Page> {
    if query.len() > 128 {
        return None;
    }
    let mut limit = None;
    let mut counts = false;
    let (mut after, mut before) = (None, None);
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "limit" if limit.is_none() => limit = Some(value.parse::<i32>().ok()?),
            "after" if after.is_none() => after = Some(super::requested_user_id(&value).ok()?),
            "before" if before.is_none() => before = Some(super::requested_user_id(&value).ok()?),
            "with_counts" if !counts && value == "true" => counts = true,
            _ => return None,
        }
    }
    let size = limit.unwrap_or(200);
    (counts && (1..=200).contains(&size)).then_some(Page {
        limit: size,
        after,
        before,
    })
}

pub(super) async fn list(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    uri: Uri,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let result = run(state, move |client| {
        let mut tx = client.transaction()?;
        let reader = actor(&mut tx, &digest)?;
        if reader.get::<_, Option<bool>>("user_list_guilds") != Some(true) {
            return Err(Failure::api(StatusCode::FORBIDDEN, "MISSING_ACL", "Missing required ACL"));
        }
        let who: i64 = reader.get(0);
        check_read_quota(&mut tx, who)?;
        let target = requested_user_id(&raw)?;
        let Page { limit, after, before } = page(uri.query().unwrap_or_default()).ok_or_else(|| {
            Failure::api(StatusCode::BAD_REQUEST, "INVALID_FORM_BODY", "Unsupported membership page")
        })?;
        tx.batch_execute("SET LOCAL statement_timeout='1500ms'")?;
        if tx.query_opt("SELECT 1 FROM rusty_fluxer_ordinary_accounts WHERE account_id=$1", &[&target])?.is_none() {
            return Err(Failure::api(StatusCode::NOT_FOUND, "UNKNOWN_USER", "Unknown user"));
        }
        // The reference slices after first, then finds before in the remainder.
        // A cursor absent from that membership set leaves its side unbounded.
        // No member wire, ownership profile, invites or presence data.
        let guilds: Vec<Value> = tx.query(
            "WITH lower_bound AS (
                 SELECT coalesce((SELECT guild_id FROM rusty_fluxer_guild_members
                     WHERE account_id=$1 AND guild_id=$3),0) AS low
             ), bounds AS (
                 SELECT low, (SELECT guild_id FROM rusty_fluxer_guild_members
                     WHERE account_id=$1 AND guild_id=$4 AND guild_id>low) AS high
                 FROM lower_bound
             )
             SELECT jsonb_build_object('id',g.guild_id::text,'name',g.wire->'name',
                'owner_id',g.owner_id::text,'icon',g.wire->'icon','banner',NULL,
                'owner_username',NULL,'owner_global_name',NULL,'owner_discriminator',NULL,
                'features',coalesce(g.wire->'features','[]'::jsonb),
                'member_count',(SELECT count(*) FROM rusty_fluxer_guild_members c WHERE c.guild_id=g.guild_id))
             FROM rusty_fluxer_guild_members m JOIN rusty_fluxer_guilds g USING (guild_id)
             CROSS JOIN bounds
             WHERE m.account_id=$1 AND g.guild_id>low AND (high IS NULL OR g.guild_id<high)
             ORDER BY g.guild_id LIMIT $2",
            &[&target, &i64::from(limit), &after, &before],
        )?.iter().map(|row| row.get(0)).collect();
        let count = guilds.len() as i32;
        let log = audit::next(&mut tx)?;
        tx.execute(
            "INSERT INTO rusty_fluxer_canonical_admin_audit(log_id,actor_id,target_type,target_id,action,page_limit,result_count,after_guild_id,before_guild_id)
             VALUES ($1,$2,'user',$3,'list_user_guilds',$4,$5,$6,$7)",
            &[&log, &who, &target, &limit, &count, &after, &before],
        )?;
        tx.execute(
            "INSERT INTO rusty_fluxer_stock_admin_audit(actor_id,action,metadata) VALUES($1,'list_user_guilds',$2)",
            &[&who,&json!({"limit":limit,"guild_count":count,"with_counts":true})],
        )?;
        tx.commit()?;
        Ok(json!({"guilds":guilds}))
    }).await?;
    Ok(response(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_pages_keep_both_cursors_and_bound_the_limit() {
        assert_eq!(page("limit=200&with_counts=true").unwrap().limit, 200);
        assert_eq!(
            page("with_counts=true&limit=1&after=41&before=43"),
            Some(Page {
                limit: 1,
                after: Some(41),
                before: Some(43)
            })
        );
        for query in [
            "with_counts=true&limit=201",
            "limit=0&with_counts=true",
            "with_counts=true&before=42&before=43",
            "with_counts=true&after=0",
            "with_counts=true&limit=10&limit=20",
            "with_counts=false",
        ] {
            assert_eq!(page(query), None);
        }
    }
}
