// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pinned stock admin's private authorization and Users lookup surface.

mod audit;
mod guilds;
mod memberships;
mod oauth;
mod reports;
pub(crate) use reports::profile_reason;

use super::{Origin, boundary, secrets::parse_digest, single_header};
use crate::{invalid_data, json_response, ordinary_accounts::SNAPSHOT_LIMIT, pg_storage::PgStorage};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::{HeaderMap, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use postgres::{Client, GenericClient, Row};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read},
    path::Path,
    sync::Arc,
};
use url::{Url, form_urlencoded};

const CLIENT_ID: &str = "1234567890123456789";
const ACCESS_PREFIX: &str = "rf_stock_access_";
const ACCESS_SECONDS: i32 = 3600;

#[derive(Clone)]
struct AdminState {
    storage: PgStorage,
    origin: Arc<Origin>,
    callback: Url,
    client_secret_hash: [u8; 32],
}

pub fn router(storage: PgStorage, expected_origin: &str, secret_path: &Path) -> io::Result<Router> {
    let origin = Arc::new(Origin::parse(expected_origin)?);
    let callback = Url::parse(&format!("{}/admin/oauth2_callback", origin.text))
        .map_err(|_| invalid_data("invalid stock admin callback"))?;
    let invalid_secret = || invalid_data("stock admin secret must be a private, mounted base64url credential");
    if !secret_path.metadata()?.is_file() {
        return Err(invalid_secret());
    }
    let mut secret = String::new();
    File::open(secret_path)?.take(131).read_to_string(&mut secret)?;
    let secret = secret.trim_end_matches(['\r', '\n']);
    if !(43..=128).contains(&secret.len())
        || !secret.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(invalid_secret());
    }
    let state = AdminState {
        storage,
        origin: Arc::clone(&origin),
        callback,
        client_secret_hash: Sha256::digest(secret.as_bytes()).into(),
    };
    let api = oauth::routes()
        .route("/users/@me", get(oauth_user))
        .route("/admin/users/@me", get(current_admin))
        .route("/admin/users", get(search_users))
        .route("/admin/audit-logs", get(audit::list))
        .route("/admin/audit-logs/{log_id}", get(audit::get))
        .route("/admin/users/{user_id}/guilds", get(memberships::list))
        .route("/admin/users/{user_id}", get(lookup_user))
        .route("/admin/reports", get(reports::search))
        .route("/admin/reports/{report_id}", get(reports::detail::get).patch(reports::resolution::resolve))
        .route("/admin/report-groups", get(reports::groups))
        .route("/admin/report-reasons", get(reports::reasons))
        .route("/admin/guilds", get(guilds::search))
        .route("/admin/guilds/{guild_id}", get(guilds::lookup));
    Ok(Router::new()
        .nest("/v1", api)
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(origin, boundary))
        .with_state(state))
}

pub fn run_cli(client: &mut Client, args: &[OsString]) -> io::Result<()> {
    let usage = || invalid_data("use --stock-admin-role grant-lookup|grant-user-guild-detail|grant-user-audit-view|grant-user-guilds|grant-user-report-view|grant-guild-lookup|grant-report-view|grant-report-resolve|grant-audit-view|grant-authenticate|revoke <username>");
    let [action, username] = args else {
        return Err(usage());
    };
    let action = action.to_str().ok_or_else(usage)?;
    let username = username.to_str().map(crate::local_auth::normalized).ok_or_else(usage)?;
    let mut tx = client.transaction().map_err(|_| database_error())?;
    let id: i64 = tx
        .query_opt("SELECT account_id FROM rusty_fluxer_ordinary_accounts WHERE username = $1", &[&username])
        .map_err(|_| database_error())?
        .ok_or_else(|| invalid_data("unknown ordinary account for stock admin role"))?
        .get(0);
    match action {
        "grant-lookup" | "grant-user-guild-detail" | "grant-user-audit-view" | "grant-user-guilds" | "grant-user-report-view" | "grant-guild-lookup" | "grant-report-view" | "grant-report-resolve" | "grant-audit-view" | "grant-authenticate" => {
            tx.execute(
                "INSERT INTO rusty_fluxer_stock_admin_roles (account_id, user_lookup, guild_lookup, report_view, audit_log_view, report_resolve, user_list_guilds) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (account_id) DO UPDATE
                    SET user_lookup = EXCLUDED.user_lookup, guild_lookup = EXCLUDED.guild_lookup, report_view = EXCLUDED.report_view, audit_log_view = EXCLUDED.audit_log_view, report_resolve = EXCLUDED.report_resolve, user_list_guilds = EXCLUDED.user_list_guilds",
                &[&id, &matches!(action, "grant-lookup" | "grant-user-guild-detail" | "grant-user-audit-view" | "grant-user-guilds" | "grant-user-report-view"), &matches!(action, "grant-guild-lookup" | "grant-user-guild-detail"), &matches!(action, "grant-report-view" | "grant-report-resolve" | "grant-user-report-view"), &matches!(action, "grant-audit-view" | "grant-user-audit-view"), &(action == "grant-report-resolve"), &matches!(action, "grant-user-guilds" | "grant-user-guild-detail")],
            ).map_err(|_| database_error())?;
        }
        "revoke" => {
            tx.execute("DELETE FROM rusty_fluxer_stock_admin_roles WHERE account_id = $1", &[&id])
                .map_err(|_| database_error())?;
            tx.execute(
                "DELETE FROM rusty_fluxer_stock_admin_grants grant_row
                 USING rusty_fluxer_auth_sessions session_row
                 WHERE grant_row.session_hash = session_row.token_hash AND session_row.user_id = $1::bigint",
                &[&id],
            ).map_err(|_| database_error())?;
        }
        _ => return Err(usage()),
    }
    tx.commit().map_err(|_| database_error())?;
    println!("Updated the stock admin role.");
    Ok(())
}

async fn oauth_user(State(state): State<AdminState>, headers: HeaderMap) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let user = run(state, move |client| actor(client, &digest)).await?;
    Ok(response(json!({"id": user.get::<_, i64>(0).to_string()})))
}

async fn current_admin(State(state): State<AdminState>, headers: HeaderMap) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let row = run(state, move |client| actor(client, &digest)).await?;
    Ok(response(json!({"user": admin_user(&row), "pending_registration_count": 0})))
}

async fn search_users(
    State(state): State<AdminState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let fields = uri.query().unwrap_or_default().to_owned();
    let result = run(state, move |client| {
        let mut tx = client.transaction()?;
        let id = authorized_user_lookup(&mut tx, &digest)?;
        let search = Search::parse(&fields)?;
        check_read_quota(&mut tx, id)?;
        let ranked_ids = ranked_lookup_ids(&mut tx, &search.q)?;
        let search_total: i64 = tx.query_one(
            "SELECT count(*) FROM rusty_fluxer_ordinary_accounts
             WHERE strpos(username, $1) > 0 OR account_id = ANY($2)",
            &[&search.q, &ranked_ids],
        )?.get(0);
        let direct_id = search.direct_account_id();
        let matches = tx.query(
            "WITH search_page AS (
                 SELECT a.account_id, n.rank
                 FROM rusty_fluxer_ordinary_accounts a
                 LEFT JOIN unnest($5::bigint[]) WITH ORDINALITY AS n(account_id, rank)
                    USING (account_id)
                 WHERE n.rank IS NOT NULL OR strpos(a.username, $1) > 0
                 ORDER BY n.rank NULLS LAST, CASE WHEN $1 = '' THEN a.account_id END,
                          a.username, a.account_id
                 LIMIT $2 OFFSET $3
             ), matched_accounts AS (
                 SELECT account_id, rank, FALSE AS added_by_id FROM search_page
                 UNION ALL
                 SELECT account_id, NULL, TRUE FROM rusty_fluxer_ordinary_accounts
                 WHERE account_id = $4
                   AND NOT EXISTS (SELECT 1 FROM search_page WHERE account_id = $4)
             )
             SELECT a.account_id, a.username, a.global_name, r.user_lookup,
                    g.user_id IS NOT NULL, r.guild_lookup, r.report_view, m.added_by_id, r.audit_log_view, r.report_resolve, r.user_list_guilds
             FROM matched_accounts m
             JOIN rusty_fluxer_ordinary_accounts a USING (account_id)
             LEFT JOIN rusty_fluxer_stock_admin_roles r USING (account_id)
             LEFT JOIN rusty_fluxer_gateway_started_users g ON g.user_id = a.account_id
             ORDER BY m.added_by_id DESC, m.rank NULLS LAST,
                      CASE WHEN $1 = '' THEN a.account_id END, a.username, a.account_id",
            &[&search.q, &search.limit, &search.offset, &direct_id, &ranked_ids],
        )?;
        let added_by_id = matches.first().is_some_and(|row| row.get::<_, bool>(7));
        let total = search_total + i64::from(added_by_id);
        let metadata = json!({
            "selector": "search", "has_query": (!search.q.is_empty()).to_string(),
            "limit": search.limit.to_string(), "offset": search.offset.to_string(),
            "result_count": matches.len().to_string(), "total": total.to_string(),
        });
        tx.execute(
            "INSERT INTO rusty_fluxer_stock_admin_audit (actor_id, action, metadata)
             VALUES ($1, 'search_users', $2)",
            &[&id, &metadata],
        )?;
        tx.commit()?;
        Ok(json!({"users": matches.iter().map(admin_user).collect::<Vec<_>>(), "total": total}))
    }).await?;
    Ok(response(result))
}

fn authorized_user_lookup(client: &mut impl GenericClient, digest: &[u8; 32]) -> Result<i64, Failure> {
    let requester = actor(client, digest)?;
    if requester.get::<_, Option<bool>>(3) != Some(true) {
        return Err(Failure::api(StatusCode::FORBIDDEN, "MISSING_ACL", "Missing required ACL"));
    }
    Ok(requester.get(0))
}

fn requested_user_id(value: &str) -> Result<i64, Failure> {
    value.bytes().all(|byte| byte.is_ascii_digit())
        .then(|| value.parse::<i64>().ok())
        .flatten()
        .filter(|id| *id > 0)
        .ok_or_else(|| Failure::api(StatusCode::BAD_REQUEST, "INVALID_FORM_BODY", "Expected an exact user ID"))
}

async fn lookup_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    RoutePath(user_id): RoutePath<String>,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let result = run(state, move |client| {
        let mut tx = client.transaction()?;
        let actor_id = authorized_user_lookup(&mut tx, &digest)?;
        let requested_id = requested_user_id(&user_id)?;
        check_read_quota(&mut tx, actor_id)?;
        let user = tx.query_opt(
            "SELECT a.account_id, a.username, a.global_name, r.user_lookup,
                    g.user_id IS NOT NULL, r.guild_lookup, r.report_view, r.audit_log_view, r.report_resolve, r.user_list_guilds,
                    a.bio, a.pronouns
             FROM rusty_fluxer_ordinary_accounts a
             LEFT JOIN rusty_fluxer_stock_admin_roles r USING (account_id)
             LEFT JOIN rusty_fluxer_gateway_started_users g ON g.user_id = a.account_id
             WHERE a.account_id = $1",
            &[&requested_id],
        )?;
        // The scoped read records its actor and outcome, never credentials or criteria.
        let metadata = json!({"selector":"id","found":user.is_some()});
        tx.execute(
            "INSERT INTO rusty_fluxer_stock_admin_audit (actor_id, action, metadata)
             VALUES ($1, 'get_user', $2)",
            &[&actor_id, &metadata],
        )?;
        audit::record_user(&mut tx, actor_id, requested_id, user.is_some())?;
        // Only the audited exact lookup carries the two Overview text fields.
        let users = user.iter().map(|row| {
            overview(admin_user(row), row.get("bio"), row.get("pronouns"))
        }).collect::<Vec<_>>();
        tx.commit()?;
        Ok(json!({"users": users}))
    }).await?;
    Ok(response(result))
}

// The pinned Users index defaults to trailing-query-term relaxation. This bounded
// username path covers ASCII token queries; numeric substitution ranking stays separate.
fn ranked_lookup_ids(client: &mut impl GenericClient, query: &str) -> Result<Vec<i64>, Failure> {
    if query.bytes().all(|byte| byte.is_ascii_digit()) {
        return ranked_decimal_ids(client, query);
    }
    if !query.is_ascii() {
        return Ok(Vec::new());
    }
    let terms: Vec<_> = query.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|term| !term.is_empty()).collect();
    if terms.len() < 2 {
        return Ok(Vec::new());
    }
    let rows = client.query(
        "SELECT account_id, username FROM rusty_fluxer_ordinary_accounts
         ORDER BY account_id LIMIT $1",
        &[&(SNAPSHOT_LIMIT + 1)],
    )?;
    if rows.len() > SNAPSHOT_LIMIT as usize {
        return Err(database_error().into());
    }
    let mut ranked: Vec<_> = rows.iter().filter_map(|row| {
        let score = username_match_score(&terms, row.get::<_, &str>(1));
        (score > 0).then(|| (std::cmp::Reverse(score), row.get::<_, i64>(0)))
    }).collect();
    ranked.sort_unstable();
    Ok(ranked.into_iter().map(|(_, id)| id).collect())
}

fn username_match_score(query: &[&str], username: &str) -> usize {
    let words: Vec<_> = username.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty()).collect();
    let mut score = 0;
    for (index, term) in query.iter().copied().enumerate() {
        let matched = words.iter().copied().any(|word| {
            if index + 1 == query.len() { word.starts_with(term) } else { word == term }
        });
        if !matched { break; }
        score += 1;
    }
    score
}

fn ranked_decimal_ids(client: &mut impl GenericClient, query: &str) -> Result<Vec<i64>, Failure> {
    if !(5..=19).contains(&query.len())
        || query.starts_with('0')
        || !query.bytes().all(|digit| digit.is_ascii_digit())
    {
        return Ok(Vec::new());
    }

    let lower = 10_i64.pow((query.len() - 1) as u32);
    let upper = lower.checked_mul(10).map_or(i64::MAX, |bound| bound - 1);
    let rows = client.query(
        "SELECT account_id FROM rusty_fluxer_ordinary_accounts
         WHERE account_id BETWEEN $1 AND $2 ORDER BY account_id LIMIT $3",
        &[&lower, &upper, &(SNAPSHOT_LIMIT + 1)],
    )?;
    if rows.len() > SNAPSHOT_LIMIT as usize {
        return Err(database_error().into());
    }

    let mut ranked: Vec<(usize, i64)> = rows
        .into_iter()
        .filter_map(|row| {
            let id: i64 = row.get(0);
            decimal_substitution_cost(query, &id.to_string()).map(|cost| (cost, id))
        })
        .collect();
    ranked.sort_unstable();
    Ok(ranked.into_iter().map(|(_, id)| id).collect())
}

// The stock numeric index gives substitutions in the first digit double weight.
fn decimal_substitution_cost(query: &str, candidate: &str) -> Option<usize> {
    if query.len() != candidate.len() || query.len() < 5 {
        return None;
    }
    let budget = if query.len() < 9 { 1 } else { 2 };
    let cost = query.bytes().zip(candidate.bytes()).enumerate()
        .filter(|(_, (expected, actual))| expected != actual)
        .map(|(position, _)| if position == 0 { 2 } else { 1 })
        .sum();
    (cost <= budget).then_some(cost)
}

struct Search {
    q: String,
    limit: i64,
    offset: i64,
}

impl Search {
    fn parse(input: &str) -> Result<Self, Failure> {
        let invalid = || Failure::api(StatusCode::BAD_REQUEST, "INVALID_FORM_BODY", "Invalid search parameters");
        if input.len() > 4096 {
            return Err(invalid());
        }
        let (mut q, mut limit, mut offset) = (None, None, None);
        for (field, value) in form_urlencoded::parse(input.as_bytes()) {
            match field.as_ref() {
                "q" if q.is_none() && (1..=1024).contains(&value.chars().count()) && !value.contains('\0') => {
                    q = Some(value.trim().to_ascii_lowercase());
                }
                "limit" if limit.is_none() => {
                    limit = Some(value.parse().ok().filter(|n| (1..=200).contains(n)).ok_or_else(invalid)?);
                }
                "offset" if offset.is_none() => {
                    offset = Some(value.parse().ok().filter(|n| (0..=100_000).contains(n)).ok_or_else(invalid)?);
                }
                _ => return Err(invalid()),
            }
        }
        Ok(Self { q: q.unwrap_or_default(), limit: limit.unwrap_or(50), offset: offset.unwrap_or(0) })
    }

    fn direct_account_id(&self) -> Option<i64> {
        if self.offset != 0 || !self.q.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // The pinned upstream reserves IDs 0 and 1 for synthetic users.
        self.q.parse::<i64>().ok().filter(|id| *id > 1)
    }
}

fn access_digest(headers: &HeaderMap) -> Result<[u8; 32], Failure> {
    single_header(headers, header::AUTHORIZATION)
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| parse_digest(token, ACCESS_PREFIX))
        .ok_or_else(unauthorized)
}

fn actor(client: &mut impl GenericClient, digest: &[u8; 32]) -> Result<Row, Failure> {
    let row = client.query_opt(
        "SELECT a.account_id, a.username, a.global_name, r.user_lookup, g.user_id IS NOT NULL, r.guild_lookup, r.report_view, r.audit_log_view, r.report_resolve, r.user_list_guilds
         FROM rusty_fluxer_stock_admin_grants grant_row
         JOIN rusty_fluxer_auth_sessions session_row ON session_row.token_hash = grant_row.session_hash
         JOIN rusty_fluxer_ordinary_accounts a ON a.account_id = session_row.user_id
         LEFT JOIN rusty_fluxer_stock_admin_roles r USING (account_id)
         LEFT JOIN rusty_fluxer_gateway_started_users g ON g.user_id = a.account_id
         WHERE grant_row.access_hash = $1 AND grant_row.access_expires_at > clock_timestamp()",
        &[&&digest[..]],
    )?.ok_or_else(unauthorized)?;
    if row.get::<_, Option<bool>>(3).is_none() {
        return Err(Failure::api(StatusCode::FORBIDDEN, "MISSING_PERMISSIONS", "Missing admin access"));
    }
    Ok(row)
}

fn check_read_quota(client: &mut impl GenericClient, id: i64) -> Result<(), Failure> {
    if client.query_one(
            "SELECT count(*) FROM rusty_fluxer_stock_admin_audit WHERE actor_id = $1
             AND occurred_at > clock_timestamp() - INTERVAL '1 minute'",
            &[&id],
        )?.get::<_, i64>(0) >= 200
        {
            return Err(Failure::api(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED", "Too many requests"));
        }
    Ok(())
}

fn role_acls(users: Option<bool>, guilds: Option<bool>, reports: Option<bool>, audit: Option<bool>) -> Vec<&'static str> {
    let mut acls = Vec::new();
    if users.is_some() {
        acls.push("admin:authenticate");
        if users == Some(true) { acls.push("user:lookup"); }
        if guilds == Some(true) { acls.push("guild:lookup"); }
        if reports == Some(true) { acls.push("report:view"); }
        if audit == Some(true) { acls.push("audit_log:view"); }
    }
    acls
}

fn overview(mut profile: Value, bio: Option<&str>, pronouns: Option<&str>) -> Value {
    profile["bio"] = json!(bio);
    profile["pronouns"] = json!(pronouns);
    profile
}

fn admin_user(account: &Row) -> Value {
    let mut acls = role_acls(account.get(3), account.get(5), account.get(6), account.get("audit_log_view"));
    if account.get::<_, Option<bool>>("user_list_guilds") == Some(true) {
        acls.push("user:list:guilds");
    }
    if acls.contains(&"report:view") && account.get::<_,Option<bool>>("report_resolve") == Some(true) { acls.push("report:resolve"); }
    let flags = if account.get::<_, bool>(4) { "549755813888" } else { "0" };
    let mut profile = json!({
        "id": account.get::<_, i64>(0).to_string(),
        "username": account.get::<_, String>(1),
        "global_name": account.get::<_, Option<String>>(2),
        "discriminator": 0, "bot": false, "system": false, "flags": flags,
        "premium_flags": 0, "email_verified": false, "email_bounced": false,
        "premium_type": 0, "profile_badges": [], "acls": acls, "traits": [],
        "badge_ids": [], "has_totp": false, "has_password": true, "claimed": true,
        "account_tier": "verified", "date_of_birth_required": false, "authenticator_types": [],
    });
    for field in [
        "avatar", "banner", "bio", "pronouns", "accent_color", "email", "date_of_birth",
        "locale", "premium_since", "premium_until", "premium_grace_ends_at",
        "premium_lifetime_sequence", "temp_banned_until", "pending_deletion_at",
        "pending_bulk_message_deletion_at", "deletion_reason_code", "deletion_public_reason",
        "deletion_audit_log_reason", "deletion_scheduled_by", "deletion_scheduled_at",
        "enforcement_decision_id", "last_active_at", "last_active_ip", "last_active_ip_reverse",
        "last_active_location",
    ] {
        profile[field] = Value::Null;
    }
    profile
}

async fn run<T: Send + 'static>(
    state: AdminState,
    f: impl FnOnce(&mut Client) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(move || state.storage.call(f))
        .await
        .map_err(|_| Failure::from(database_error()))?
}

fn response(body: Value) -> Response {
    json_response(body.to_string().into())
}

#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: &'static str,
    message: Option<&'static str>,
}

impl Failure {
    fn api(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self { status, code, message: Some(message) }
    }

    fn oauth(status: StatusCode, code: &'static str) -> Self {
        Self { status, code, message: None }
    }
}

impl From<postgres::Error> for Failure {
    fn from(_: postgres::Error) -> Self {
        database_error().into()
    }
}

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::api(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "Stock admin is unavailable")
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let body = match self.message {
            Some(message) => json!({"code": self.code, "message": message}),
            None => json!({"error": self.code}),
        };
        let mut result = response(body);
        *result.status_mut() = self.status;
        result
    }
}

fn database_error() -> io::Error {
    io::Error::other("stock admin PostgreSQL operation failed")
}

fn unauthorized() -> Failure {
    Failure::api(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_report_reader_has_only_lookup_and_report_view() {
        assert_eq!(
            role_acls(Some(true), Some(false), Some(true), Some(false)),
            vec!["admin:authenticate", "user:lookup", "report:view"]
        );
        assert_eq!(
            role_acls(Some(false), Some(false), Some(true), Some(false)),
            vec!["admin:authenticate", "report:view"]
        );
    }

    #[test]
    fn audit_view_is_explicit_and_does_not_grant_user_lookup() {
        assert_eq!(role_acls(Some(false),Some(false),Some(false),Some(true)), vec!["admin:authenticate","audit_log:view"]);
        assert!(role_acls(None,None,None,Some(true)).is_empty());
        assert_eq!(role_acls(Some(true),Some(false),Some(false),Some(false)), vec!["admin:authenticate","user:lookup"]);
    }

    #[test]
    fn exact_user_lookup_accepts_only_positive_decimal_ids() {
        assert!(requested_user_id("9007199254740993").is_ok_and(|id| id == 9007199254740993));
        for value in ["", "0", "ordinary-user"] { assert!(requested_user_id(value).is_err()); }
    }

    #[test]
    fn username_lookup_validates_paging_and_literal_query_terms() {
        let search = Search::parse("q=%20Ada_123%20&limit=25&offset=2").unwrap();
        assert_eq!((search.q.as_str(), search.limit, search.offset), ("ada_123", 25, 2));
        assert!(Search::parse("q=ada&q=bob").is_err());
        assert!(Search::parse("q=ada%00").is_err());
        assert_eq!(Search::parse("q=TARGET").unwrap().q, "target");
        assert!(Search::parse("limit=201").is_err());
        assert!(Search::parse("offset=100001").is_err());
        assert!(Search::parse("email=example%40example.test").is_err());
    }

    #[test]
    fn overview_projects_only_optional_profile_text() {
        let summary = json!({"id":"42", "email":null, "bio":null, "pronouns":null});
        assert_eq!(overview(summary.clone(), None, None), summary);
        assert_eq!(
            overview(summary, Some("Synthetic garden"), Some("they/them")),
            json!({"id":"42", "email":null, "bio":"Synthetic garden", "pronouns":"they/them"})
        );
    }

    #[test]
    fn username_tokens_rank_full_match_before_trailing_term_fallback() {
        let query = ["local", "admin", "target"];
        assert_eq!(username_match_score(&query, "local_admin_target"), 3);
        assert_eq!(username_match_score(&query, "local_admin_owner"), 2);
        assert_eq!(username_match_score(&query, "local_admin_allowed"), 2);
        assert_eq!(username_match_score(&query, "local_admin_lower"), 2);
        assert_eq!(username_match_score(&query, "another_account"), 0);
        assert_eq!(username_match_score(&["local", "admin", "tar"], "local_admin_target"), 3);
        assert_eq!(username_match_score(&["local", "ad", "target"], "local_admin_target"), 1);
    }

    #[test]
    fn numeric_lookup_scores_bounded_equal_width_substitutions() {
        let id = "123456789123456789";
        assert_eq!(decimal_substitution_cost(id, id), Some(0));
        assert_eq!(decimal_substitution_cost("123450789123456789", id), Some(1));
        assert_eq!(decimal_substitution_cost("223456789123456789", id), Some(2));
        assert_eq!(decimal_substitution_cost("123450789120456789", id), Some(2));
        assert_eq!(decimal_substitution_cost("223450789123456789", id), None);
        assert_eq!(decimal_substitution_cost("923450789120456789", id), None);
        assert_eq!(decimal_substitution_cost("12345678912345678", id), None);
        assert_eq!(decimal_substitution_cost("12340", "12345"), Some(1));
        assert_eq!(decimal_substitution_cost("22345", "12345"), None);
        assert_eq!(decimal_substitution_cost("1234", "1234"), None);
    }

    #[test]
    fn direct_id_is_an_ordinary_decimal_account_on_the_first_page() {
        let exact = Search::parse("q=%20000234%20&limit=25&offset=0").unwrap();
        assert_eq!(exact.direct_account_id(), Some(234));

        for query in ["q=0", "q=1", "q=2&offset=25", "q=9223372036854775808", "q=%2B2", "q=2a", "limit=25"] {
            assert_eq!(Search::parse(query).unwrap().direct_account_id(), None);
        }
    }
}
