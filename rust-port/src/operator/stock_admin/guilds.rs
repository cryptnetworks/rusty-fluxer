// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private scoped admin reads; bounded name/vanity prefix search and exact IDs.
use super::{AdminState, Failure, Search, access_digest, actor, check_read_quota, response, run};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use postgres::{GenericClient, Row};
use serde_json::{Value, json};

fn invalid_id() -> Failure {
    Failure::api(
        StatusCode::BAD_REQUEST,
        "INVALID_FORM_BODY",
        "Expected an exact guild ID",
    )
}

fn guild_id(value: &str) -> Result<i64, Failure> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_id());
    }
    value
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(invalid_id)
}

fn authorized(client: &mut impl GenericClient, digest: &[u8; 32]) -> Result<i64, Failure> {
    let requester = actor(client, digest)?;
    if requester.get::<_, Option<bool>>(5) != Some(true) {
        return Err(Failure::api(
            StatusCode::FORBIDDEN,
            "MISSING_ACL",
            "Missing required ACL",
        ));
    }
    let id = requester.get(0);
    check_read_quota(client, id)?;
    Ok(id)
}

pub(super) async fn search(
    State(state): State<AdminState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let fields = uri.query().unwrap_or_default().to_owned();
    let result = run(state, move |client| {
        let mut tx = client.transaction()?;
        let actor_id = authorized(&mut tx, &digest)?;
        let query = Search::parse(&fields)?;
        if query.offset != 0 {
            return Err(invalid_id());
        }
        let (guilds, total) = if !query.q.is_empty() && query.q.bytes().all(|b| b.is_ascii_digit())
        {
            let guild = read(&mut tx, guild_id(&query.q)?)?;
            let guilds: Vec<Value> = guild.iter().map(summary).collect();
            let total = guilds.len() as i64;
            (guilds, total)
        } else {
            search_text(&mut tx, &query)?
        };
        let metadata = json!({"selector":"search","has_query":(!query.q.is_empty()).to_string(),
            "limit":query.limit.to_string(),"offset":"0",
            "result_count":guilds.len().to_string(),"total":total.to_string()});
        audit(&mut tx, actor_id, "search_guilds", &metadata)?;
        tx.commit()?;
        Ok(json!({"total":total,"guilds":guilds}))
    })
    .await?;
    Ok(response(result))
}

// ponytail: bounded native scan; use an indexed provider before lifting these ceilings.
// The pinned index relaxes trailing query words. Keep at most sixteen variants,
// each using PostgreSQL's parser; only the original final lexeme is a prefix.
fn query_variants(query: &str) -> Result<Vec<String>, Failure> {
    let words: Vec<_> = query.split_whitespace().collect();
    if words.len() > 16 {
        return Err(Failure::api(
            StatusCode::BAD_REQUEST,
            "INVALID_FORM_BODY",
            "At most 16 search words are supported",
        ));
    }
    if words.is_empty() {
        return Ok(vec![String::new()]);
    }
    Ok((1..=words.len())
        .rev()
        .map(|end| words[..end].join(" "))
        .collect())
}

fn search_text(
    client: &mut impl GenericClient,
    query: &Search,
) -> Result<(Vec<Value>, i64), Failure> {
    let variants = query_variants(&query.q)?;
    let row = client.query_one(
        "WITH catalog AS MATERIALIZED (
             SELECT guild_id, wire,
                 to_tsvector('simple', coalesce(wire->>'name', '') || ' ' ||
                                      coalesce(wire->>'vanity_url_code', '')) AS terms
             FROM rusty_fluxer_guilds ORDER BY guild_id LIMIT $2
         ), needles AS MATERIALIZED (
             SELECT priority, text, plainto_tsquery('simple', text) AS query
             FROM unnest($1::text[]) WITH ORDINALITY AS words(text, priority)
         ), hits AS MATERIALIZED (
             SELECT catalog.guild_id, catalog.wire, needles.priority FROM catalog, needles
             WHERE needles.text = '' OR needles.text = '*' OR terms @@
                 CASE WHEN numnode(needles.query) > 0 THEN
                     CASE WHEN priority = 1 THEN to_tsquery('simple', needles.query::text || ':*')
                          ELSE needles.query END END
         ), matched AS MATERIALIZED (
             SELECT * FROM hits WHERE priority = (SELECT min(priority) FROM hits)
         )
         SELECT (SELECT count(*) FROM catalog), (SELECT count(*) FROM matched),
             coalesce((SELECT jsonb_agg(
                 wire || jsonb_build_object('member_count',
                    (SELECT count(*) FROM rusty_fluxer_guild_members m WHERE m.guild_id = page.guild_id))
                 ORDER BY guild_id)
                 FROM (SELECT * FROM matched ORDER BY guild_id LIMIT $3) page), '[]'::jsonb)",
        &[&variants, &(super::SNAPSHOT_LIMIT + 1), &query.limit],
    )?;
    if row.get::<_, i64>(0) > super::SNAPSHOT_LIMIT {
        return Err(Failure::api(
            StatusCode::SERVICE_UNAVAILABLE,
            "SEARCH_LIMIT_EXCEEDED",
            "Guild search catalog exceeds the supported bound",
        ));
    }
    let wires: Value = row.get(2);
    let guilds = wires
        .as_array()
        .ok_or_else(super::database_error)?
        .iter()
        .map(summary)
        .collect();
    Ok((guilds, row.get(1)))
}

pub(super) async fn lookup(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(value): Path<String>,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let result = run(state, move |client| {
        let mut tx = client.transaction()?;
        let actor_id = authorized(&mut tx, &digest)?;
        let id = guild_id(&value)?;
        let guild = read(&mut tx, id)?;
        audit(
            &mut tx,
            actor_id,
            "get_guild",
            &json!({"selector":"id","found":guild.is_some().to_string()}),
        )?;
        tx.commit()?;
        Ok(json!({"guild":guild}))
    })
    .await?;
    Ok(response(result))
}

fn audit(
    client: &mut impl GenericClient,
    actor: i64,
    action: &str,
    metadata: &Value,
) -> Result<(), Failure> {
    client.execute(
        "INSERT INTO rusty_fluxer_stock_admin_audit (actor_id, action, metadata) VALUES ($1,$2,$3)",
        &[&actor, &action, metadata],
    )?;
    Ok(())
}

fn read(client: &mut impl GenericClient, id: i64) -> Result<Option<Value>, Failure> {
    let Some(row) = client.query_opt(
        "SELECT g.wire, a.username, a.global_name,
            (SELECT count(*) FROM rusty_fluxer_guild_members m WHERE m.guild_id = g.guild_id)
         FROM rusty_fluxer_guilds g
         JOIN rusty_fluxer_ordinary_accounts a ON a.account_id = g.owner_id WHERE g.guild_id = $1",
        &[&id],
    )?
    else {
        return Ok(None);
    };
    let wire: Value = row.get(0);
    let mut result = project(
        &wire,
        &[
            "id",
            "owner_id",
            "name",
            "vanity_url_code",
            "icon",
            "banner",
            "splash",
            "embed_splash",
            "features",
            "badge_ids",
            "verification_level",
            "mfa_level",
            "nsfw_level",
            "nsfw",
            "content_warning_level",
            "content_warning_text",
            "explicit_content_filter",
            "default_message_notifications",
            "afk_channel_id",
            "afk_timeout",
            "system_channel_id",
            "system_channel_flags",
            "rules_channel_id",
            "disabled_operations",
            "planned_join_waves_until",
        ],
    );
    result["owner_username"] = json!(row.get::<_, String>(1));
    result["owner_global_name"] = json!(row.get::<_, Option<String>>(2));
    result["owner_discriminator"] = json!("0000");
    result["member_count"] = json!(row.get::<_, i64>(3));
    // Pinned AdminGuildLookupService fallback and StageConstants.DEFAULT_MAX_VIDEO_USERS.
    result["max_stage_video_channel_users"] = wire
        .get("max_stage_video_channel_users")
        .cloned()
        .unwrap_or(json!(300));
    result["stage_instances"] = wire.get("stage_instances").cloned().unwrap_or(json!([]));
    result["channels"] = json!(client.query(
        "SELECT wire FROM local_guild_channel_config WHERE guild_id = $1 ORDER BY channel_id", &[&id])?
        .iter().map(|row| project(&row.get::<_, Value>(0), &[
            "id","name","type","position","parent_id","nsfw","nsfw_override",
            "content_warning_level","content_warning_text","url"])).collect::<Vec<_>>());
    result["roles"] =
        json!(client.query(
        "SELECT wire FROM rusty_fluxer_guild_roles WHERE guild_id = $1 ORDER BY role_id", &[&id])?
        .iter().map(role).collect::<Vec<_>>());
    Ok(Some(result))
}

fn project(value: &Value, fields: &[&str]) -> Value {
    Value::Object(
        fields
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    value.get(*name).cloned().unwrap_or(Value::Null),
                )
            })
            .collect(),
    )
}

fn role(row: &Row) -> Value {
    project(
        &row.get::<_, Value>(0),
        &[
            "id",
            "name",
            "color",
            "position",
            "permissions",
            "hoist",
            "mentionable",
            "icon",
            "unicode_emoji",
        ],
    )
}

fn summary(guild: &Value) -> Value {
    let mut result = project(
        guild,
        &[
            "id",
            "name",
            "features",
            "owner_id",
            "icon",
            "banner",
            "member_count",
            "nsfw_level",
            "nsfw",
            "content_warning_level",
            "content_warning_text",
        ],
    );
    // The pinned exact-ID search mapper does not load owner records.
    for field in ["owner_username", "owner_global_name", "owner_discriminator"] {
        result[field] = Value::Null;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordinary_word_relaxation_is_ordered_and_bounded() {
        assert_eq!(
            query_variants("  Lantern   Observatory ").unwrap(),
            ["Lantern Observatory", "Lantern"]
        );
        assert_eq!(query_variants("").unwrap(), [""]);
        assert_eq!(query_variants("*").unwrap(), ["*"]);
        assert!(query_variants(&["ordinary"; 17].join(" ")).is_err());
    }

    #[test]
    fn exact_lookup_is_bounded_and_summary_does_not_disclose_owner_profile() {
        assert_eq!(guild_id("123456789").unwrap(), 123456789);
        for input in ["", "0", "+2", "guild", "9223372036854775808"] {
            assert!(guild_id(input).is_err());
        }
        let input = json!({"id":"2","owner_id":"3","name":"Fixture","owner_username":"private",
            "owner_global_name":"Private","owner_discriminator":"0000","member_count":1});
        let result = summary(&input);
        assert_eq!(result["id"], "2");
        assert_eq!(result["owner_username"], Value::Null);
        assert!(result.get("channels").is_none());
        assert_eq!(
            super::super::role_acls(Some(true), Some(false), Some(false), None),
            ["admin:authenticate", "user:lookup"]
        );
        assert_eq!(
            super::super::role_acls(Some(false), Some(true), Some(false), None),
            ["admin:authenticate", "guild:lookup"]
        );
        assert!(super::super::role_acls(None, None, None, None).is_empty());
    }
}
