// SPDX-License-Identifier: AGPL-3.0-or-later
//! Scoped report reads and decisions. Account sanctions remain unsupported.
pub(super) mod detail;
pub(super) mod resolution;
mod grouping;
mod catalog;
pub(crate) fn profile_reason(key: &str) -> Option<(&'static str, &'static str)> {
    catalog::REASONS.iter().find(|r| r.key == key && !r.highest_priority).map(|r| (r.label, r.legacy_category_user))
}
use super::{AdminState, Failure, access_digest, actor, check_read_quota, response, run};
use axum::{extract::State, http::{HeaderMap, StatusCode, Uri}, response::Response};
use postgres::GenericClient;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use url::form_urlencoded;

#[derive(Debug, PartialEq)]
struct Query {
    exact: Value,
    token: Option<String>,
    target: Option<String>,
    reason: Option<String>,
    status: Option<i16>,
    kind: Option<i16>,
    sort: &'static str,
    order: &'static str,
    limit: i64,
    offset: i64,
}
fn invalid() -> Failure {
    Failure::api(StatusCode::BAD_REQUEST, "INVALID_FORM_BODY", "Unsupported or invalid report filter")
}
impl Query {
    fn parse(raw: &str) -> Result<Self, Failure> {
        if raw.len() > 4096 { return Err(invalid()); }
        let mut q = Self { exact:json!({}), token:None, target:None, reason:None, status:None, kind:None, sort:"reported_at", order:"DESC", limit:50, offset:0 };
        let mut seen = BTreeSet::new();
        for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
            if !seen.insert(key.to_string()) { return Err(invalid()); }
            // The pinned native admin serializes every optional filter, including blanks.
            // Only a known blank filter means absent; nonempty unsupported filters still fail.
            if value.is_empty() && matches!(key.as_ref(),
                "q" | "status" | "report_type" | "category" | "reason" | "reporter_id"
                | "reported_user_id" | "reported_webhook_id" | "reported_guild_id"
                | "reported_channel_id" | "guild_context_id" | "resolved_by_admin_id"
                | "target_key" | "sort_by" | "sort_order"
            ) { continue; }
            match key.as_ref() {
                "q" => {
                    if value.len()>64 || !value.bytes().all(|b|b.is_ascii_alphabetic()) { return Err(invalid()); }
                    q.token=Some(value.to_ascii_lowercase());
                },
                "reporter_id" | "reported_user_id" | "reported_webhook_id" | "reported_guild_id"
                | "reported_channel_id" | "resolved_by_admin_id" => {
                    if !value.bytes().all(|b| b.is_ascii_digit()) { return Err(invalid()); }
                    let id = value.parse::<u64>().ok().filter(|id| *id > 0).ok_or_else(invalid)?;
                    q.exact[key.as_ref()] = Value::String(id.to_string());
                }
                "category" => {
                    if value.len() > 100 || !value.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                        return Err(invalid());
                    }
                    q.exact["category"] = Value::String(value.into_owned());
                }
                "reason" => {
                    if value.len()>100 || !value.bytes().all(|b|b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'_') {return Err(invalid());}
                    q.reason=Some(value.into_owned());
                },
                "target_key" => {
                    let Some((kind,id))=value.split_once(':') else { return Err(invalid()); };
                    if !matches!(kind,"user"|"webhook"|"guild"|"message"|"report") || id.parse::<u64>().ok().filter(|v|*v>0).is_none() {return Err(invalid());}
                    q.target=Some(value.into_owned());
                },
                "status" => q.status = Some(match value.as_ref() { "pending"=>0, "resolved"=>1, _=>return Err(invalid()) }),
                "report_type" => q.kind = Some(match value.as_ref() { "message"=>0, "user"=>1, "guild"=>2, _=>return Err(invalid()) }),
                "sort_by" => q.sort = match value.as_ref() { "reported_at"=>"reported_at", "created_at"=>"created_at", "resolved_at"=>"resolved_at", _=>return Err(invalid()) },
                "sort_order" => q.order = match value.as_ref() { "asc"=>"ASC", "desc"=>"DESC", _=>return Err(invalid()) },
                "limit" => { q.limit = value.parse().map_err(|_| invalid())?; if !(1..=200).contains(&q.limit) { return Err(invalid()); } },
                "offset" => { q.offset = value.parse().map_err(|_| invalid())?; if !(0..=10000).contains(&q.offset) { return Err(invalid()); } },
                _ => return Err(invalid()),
            }
        }
        Ok(q)
    }
}
fn target_expression() -> &'static str {
    "CASE WHEN wire->>'reported_user_id' IS NOT NULL THEN 'user:'||(wire->>'reported_user_id')
     WHEN wire->>'reported_webhook_id' IS NOT NULL THEN 'webhook:'||(wire->>'reported_webhook_id')
     WHEN report_type=2 AND wire->>'reported_guild_id' IS NOT NULL THEN 'guild:'||(wire->>'reported_guild_id')
     WHEN wire->>'reported_message_id' IS NOT NULL THEN 'message:'||(wire->>'reported_message_id')
     ELSE 'report:'||report_id::text END"
}
fn predicate() -> String {
    format!("($1::smallint IS NULL OR status=$1) AND ($2::smallint IS NULL OR report_type=$2)
    AND ($3::text IS NULL OR to_tsvector('simple',concat_ws(' ',wire->>'category',wire->>'additional_info',wire->>'reported_guild_name',wire->>'reported_channel_name')) @@ plainto_tsquery('simple',$3))
    AND ($4::text IS NULL OR ({})=$4) AND ($5::text IS NULL OR wire->>'reason'=$5) AND wire @> $6::jsonb",target_expression())
}
pub(super) use grouping::groups;
fn project(mut wire: Value) -> Result<Value, Failure> {
    let row = wire.as_object_mut().ok_or_else(super::database_error)?;
    // No reporter-PII grant exists in this slice. Normal reporter identity remains visible upstream.
    for key in ["reporter_email","reporter_full_legal_name","reporter_country_of_residence"] {
        row.insert(key.into(), Value::Null);
    }
    Ok(wire)
}
fn authorized(client: &mut impl GenericClient, digest: &[u8;32]) -> Result<i64, Failure> {
    let row = actor(client,digest)?;
    if row.get::<_,Option<bool>>(6) != Some(true) {
        return Err(Failure::api(StatusCode::FORBIDDEN,"MISSING_ACL","Missing required ACL"));
    }
    let id = row.get(0);
    check_read_quota(client,id)?;
    Ok(id)
}
pub(super) async fn search(State(state):State<AdminState>,headers:HeaderMap,uri:Uri) -> Result<Response,Failure> {
    let digest=access_digest(&headers)?;
    let raw=uri.query().unwrap_or_default().to_owned();
    let result=run(state,move |client| {
        let mut tx=client.transaction()?;
        tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET LOCAL statement_timeout='1500ms'")?;
        let actor_id=authorized(&mut tx,&digest)?;
        let q=Query::parse(&raw)?;
        let predicate=predicate();
        let total:i64=tx.query_one(&format!("SELECT count(*) FROM rusty_fluxer_effective_reports WHERE {predicate}"),
            &[&q.status,&q.kind,&q.token,&q.target,&q.reason,&q.exact])?.get(0);
        // SQL identifiers are closed enums; user values stay bound parameters.
        let sql=format!("SELECT wire FROM rusty_fluxer_effective_reports WHERE {predicate}
            ORDER BY {} {} NULLS LAST, report_id {} LIMIT $7 OFFSET $8",q.sort,q.order,q.order);
        let reports:Vec<Value>=tx.query(&sql,&[&q.status,&q.kind,&q.token,&q.target,&q.reason,&q.exact,&q.limit,&q.offset])?.into_iter()
            .map(|r| project(r.get(0))).collect::<Result<_,_>>()?;
        let meta=json!({"has_query":q.token.is_some().to_string(),"status_filter":q.status.is_some().to_string(),
            "type_filter":q.kind.is_some().to_string(),"limit":q.limit.to_string(),
            "offset":q.offset.to_string(),"result_count":reports.len().to_string(),"total":total.to_string()});
        tx.execute("INSERT INTO rusty_fluxer_stock_admin_audit(actor_id,action,metadata)
            VALUES($1,'search_reports',$2)",&[&actor_id,&meta])?;
        tx.commit()?;
        Ok(json!({"reports":reports,"total":total,"limit":q.limit,"offset":q.offset}))
    }).await?;
    Ok(response(result))
}
pub(super) async fn reasons(State(state):State<AdminState>,headers:HeaderMap)->Result<Response,Failure>{
    let digest=access_digest(&headers)?;
    let body=run(state,move|client|{
        let mut tx=client.transaction()?;
        tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET LOCAL statement_timeout='1500ms'")?;
        let actor_id=authorized(&mut tx,&digest)?;
        let metadata=json!({"result_count":catalog::REASONS.len().to_string()});
        tx.execute("INSERT INTO rusty_fluxer_stock_admin_audit(actor_id,action,metadata) VALUES($1,'list_report_reasons',$2)",&[&actor_id,&metadata])?;
        tx.commit()?;
        Ok(json!({"reasons":catalog::wire_reasons()}))
    }).await?;
    Ok(response(body))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_flat_filter_contract() {
        let q=Query::parse("status=resolved&report_type=guild&sort_by=created_at&sort_order=asc&limit=1&offset=10000").unwrap();
        assert_eq!(q.status,Some(1));assert_eq!(q.kind,Some(2));assert_eq!(q.limit,1);assert_eq!(q.offset,10000);
        assert_eq!(q.sort,"created_at");assert_eq!(q.order,"ASC");
        let q=Query::parse("").unwrap();assert_eq!(q.status,None);assert_eq!(q.limit,50);
        assert_eq!(Query::parse("status=pending").unwrap().status,Some(0));
        for raw in ["status=0","limit=0","limit=201","offset=10001","category=two+words","status=pending&status=resolved"] {
            assert!(Query::parse(raw).is_err(),"{raw}");
        }
    }
    #[test]
    fn native_admin_blank_filters_are_absent_not_unsupported() {
        let q = Query::parse("q=&status=pending&report_type=&category=&reason=&reporter_id=&reported_user_id=&reported_webhook_id=&reported_guild_id=&reported_channel_id=&guild_context_id=&resolved_by_admin_id=&target_key=&sort_by=reported_at&sort_order=desc&limit=25&offset=0").unwrap();
        assert_eq!(q.status, Some(0));
        assert_eq!(q.kind, None);
        assert_eq!(q.limit, 25);
        assert_eq!(Query::parse("status=&report_type=&sort_by=&sort_order=").unwrap(), Query::parse("").unwrap());
        for raw in ["guild_context_id=123", "reporter_id=none",  "unknown=", "status=&status=pending"] {
            assert!(Query::parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn entity_filters_are_conjunctive_and_use_visible_wire_fields() {
        let q = Query::parse("reporter_id=42&reported_user_id=43&category=spam_account&reason=spam").unwrap();
        assert_eq!(q.exact, json!({"reporter_id":"42","reported_user_id":"43","category":"spam_account"}));
        assert_eq!(q.reason.as_deref(), Some("spam"));
        for key in ["reported_guild_id","reported_channel_id","reported_webhook_id","resolved_by_admin_id"] {
            let q = Query::parse(&format!("{key}=123")).unwrap();
            assert_eq!(q.exact[key], "123");
        }
        assert_eq!(Query::parse("category=&reporter_id=").unwrap().exact, json!({}));
        for raw in ["reporter_id=0", "reported_user_id=unknown", "reported_user_id=42&reported_user_id=43"] {
            assert!(Query::parse(raw).is_err());
        }
    }

    #[test]
    fn ordinary_word_and_target_filter() {
        assert_eq!(Query::parse("q=Orchid&target_key=user%3A123").unwrap().token.as_deref(),Some("orchid"));
        for raw in ["q=two words","q=",&format!("q={}", "a".repeat(65))] {
            if raw=="q=" {assert_eq!(Query::parse(raw).unwrap().token,None);}
            else {assert!(Query::parse(raw).is_err());}
        }
        assert!(Query::parse("target_key=unsupported:123").is_err());
    }
    #[test]
    fn typed_reason_catalog_and_exact_filter() {
        let wire=serde_json::to_value(catalog::wire_reasons()).unwrap();
        let rows=wire.as_array().unwrap();
        assert_eq!(rows.len(),57);assert_eq!(rows[0]["key"],"spam");
        assert_eq!(rows.last().unwrap()["key"],"other");
        let keys=rows.iter().map(|r|r["key"].as_str().unwrap()).collect::<BTreeSet<_>>();
        assert_eq!(keys.len(),57);
        assert!(rows.iter().all(|r|r["highest_priority"].is_boolean() && r["legacy_category_user"].is_string()));
        assert_eq!(Query::parse("reason=spam").unwrap().reason.as_deref(),Some("spam"));
        assert_eq!(Query::parse("reason=").unwrap().reason,None);
        assert_eq!(Query::parse("reason=not_catalogued").unwrap().reason.as_deref(),Some("not_catalogued"));
    }
    #[test]
    fn pii_projection_and_least_privilege() {
        let v=project(json!({"report_id":"1","reporter_id":"2","reporter_email":"synthetic@example.test",
            "reporter_full_legal_name":"Synthetic Reporter","reporter_country_of_residence":"US"})).unwrap();
        assert_eq!(v["reporter_id"],"2");
        for k in ["reporter_email","reporter_full_legal_name","reporter_country_of_residence"] { assert!(v[k].is_null()); }
        assert_eq!(super::super::role_acls(Some(false),Some(false),Some(true),None),vec!["admin:authenticate","report:view"]);
        assert!(super::super::role_acls(None,None,Some(true),None).is_empty());
    }
}

#[cfg(test)]
mod postgres_fixture {
    use super::*;
    use crate::{operator::Origin, pg_storage::{PgConfig, PgStorage}};
    use axum::{body::to_bytes, http::header, response::IntoResponse};
    use sha2::{Digest, Sha256};
    use std::{ffi::OsString, fs, path::Path, sync::Arc};
    use url::Url;

    #[test]
    #[ignore = "Requires the isolated synthetic Reports fixture and its normal PKCE sessions"]
    fn durable_scoped_reads_after_additive_migration() {
        let input = fs::read(std::env::var_os("RUSTY_REPORT_FIXTURE").expect("fixture input path")).unwrap();
        let f: Value = serde_json::from_slice(&input).unwrap();
        let config = |kind:&str| PgConfig::read(Path::new(f[kind].as_str().unwrap()),Some(Path::new(f["ca"].as_str().unwrap())),false).unwrap();
        let before: i64 = config("migration").connect_operator().unwrap()
            .query_one("SELECT count(*) FROM rusty_migrations.schema_versions", &[]).unwrap().get(0);
        assert_eq!(before, 21, "fixture must start from its pinned 32d baseline");
        let applied = crate::pg_storage::migrate(config("migration")).unwrap();
        let after: i64 = config("migration").connect_operator().unwrap()
            .query_one("SELECT count(*) FROM rusty_migrations.schema_versions", &[]).unwrap().get(0);
        assert_eq!(after - before, i64::try_from(applied).unwrap());
        // PgStorage::open below additionally verifies every current version and digest.
        {
            let mut client=config("migration").connect_operator().unwrap();
            super::super::run_cli(&mut client,&[OsString::from("grant-report-view"),OsString::from("local_admin_allowed")]).unwrap();
            for (id,status,kind,date) in [(101_i64,0_i16,1_i16,"2026-01-01T00:00:00Z"),(102,1,2,"2026-01-02T00:00:00Z"),(103,0,0,"2026-01-03T00:00:00Z")] {
                let wire=json!({"report_id":id.to_string(),"status":status,"report_type":kind,"reported_at":date,
                    "category":"spam","additional_info":"Synthetic report catalog row","reporter_id":"2",
                    "reporter_email":"synthetic@example.test","reporter_full_legal_name":"Synthetic Reporter",
                    "reporter_country_of_residence":"US"});
                client.execute("INSERT INTO rusty_fluxer_stock_admin_reports(report_id,status,report_type,reported_at,created_at,resolved_at,wire)
                    VALUES($1,$2,$3,$4::text::timestamptz,$4::text::timestamptz,
                    CASE WHEN $2::smallint=1 THEN $4::text::timestamptz ELSE NULL END,$5)",
                    &[&id,&status,&kind,&date,&wire]).unwrap();
            }
            let p=client.query_one("SELECT has_table_privilege('rusty_app','rusty_fluxer_stock_admin_reports','SELECT'),
                has_table_privilege('rusty_app','rusty_fluxer_stock_admin_reports','INSERT'),
                has_table_privilege('rusty_app','rusty_fluxer_stock_admin_reports','UPDATE'),
                has_table_privilege('rusty_app','rusty_fluxer_stock_admin_reports','DELETE')",&[]).unwrap();
            assert!(p.get::<_,bool>(0));assert!(!(1..4).any(|i|p.get::<_,bool>(i)));
        }
        let secret=fs::read(f["secret"].as_str().unwrap()).unwrap();
        let state=AdminState{storage:PgStorage::open(config("runtime")).unwrap(),
            origin:Arc::new(Origin::parse("http://127.0.0.1:18390").unwrap()),
            callback:Url::parse("http://127.0.0.1:18390/admin/oauth2_callback").unwrap(),
            client_secret_hash:Sha256::digest(secret.strip_suffix(b"\n").unwrap_or(&secret)).into()};
        async fn call(state:&AdminState,token:Option<&str>,q:&str)->Result<Value,StatusCode>{
            let mut h=HeaderMap::new();
            if let Some(t)=token {h.insert(header::AUTHORIZATION,t.parse().unwrap());}
            match search(State(state.clone()),h,format!("/v1/admin/reports?{q}").parse().unwrap()).await {
                Ok(r)=>Ok(serde_json::from_slice(&to_bytes(r.into_body(),1_048_576).await.unwrap()).unwrap()),
                Err(e)=>Err(e.into_response().status()),
            }
        }
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
        let allowed=f["tokens"]["allowed"].as_str();
        let all=call(&state,allowed,"limit=2").await.unwrap();
        assert_eq!(all["total"],3);assert_eq!(all["reports"][0]["report_id"],"103");assert_eq!(all["reports"][1]["report_id"],"102");
        assert!(all["reports"][0]["reporter_email"].is_null());
        let pending=call(&state,allowed,"status=pending&limit=1&offset=1").await.unwrap();
        assert_eq!(pending["total"],2);assert_eq!(pending["reports"][0]["report_id"],"101");
        let resolved=call(&state,allowed,"status=resolved").await.unwrap();
        assert_eq!(resolved["reports"][0]["report_id"],"102");
        assert_eq!(call(&state,allowed,"report_type=guild&status=pending").await.unwrap()["total"],0);
        assert_eq!(call(&state,f["tokens"]["lower"].as_str(),"").await.unwrap_err(),StatusCode::FORBIDDEN);
        assert_eq!(call(&state,f["tokens"]["ordinary"].as_str(),"").await.unwrap_err(),StatusCode::UNAUTHORIZED);
        assert_eq!(call(&state,None,"").await.unwrap_err(),StatusCode::UNAUTHORIZED);
        });
        let mut audit_client=config("migration").connect_operator().unwrap();
        let audit=audit_client.query_one(
            "SELECT count(*),bool_and(NOT(metadata::text ~ '(synthetic|example|token|secret|password|flx_|rf_stock_)')) FROM rusty_fluxer_stock_admin_audit WHERE action='search_reports'",
            &[]).unwrap();
        assert_eq!(audit.get::<_,i64>(0),4);assert!(audit.get::<_,bool>(1));
    }
}
