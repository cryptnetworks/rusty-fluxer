// SPDX-License-Identifier: AGPL-3.0-or-later
//! New typed reads and report decisions; neither legacy audit table is a public read model.
use super::{AdminState, Failure, access_digest, actor, response, run};
use axum::{extract::{Path, State}, http::{HeaderMap, StatusCode, Uri}, response::Response};
use postgres::{GenericClient, Row, Transaction};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use url::form_urlencoded;

#[derive(Debug, PartialEq)]
struct Query {
    actor: Option<i64>, kind: Option<String>, target: Option<i64>,
    access: Option<String>, search_order: Option<&'static str>, limit: i64, offset: i64,
}
fn invalid() -> Failure {
    Failure::api(StatusCode::BAD_REQUEST,"INVALID_FORM_BODY","Unsupported or invalid audit filter")
}
fn id(value: &str) -> Result<i64, Failure> {
    if value.is_empty() || !value.bytes().all(|b|b.is_ascii_digit()) {return Err(invalid());}
    value.parse::<i64>().ok().filter(|v|*v>=0).ok_or_else(invalid)
}
impl Query {
    fn parse(raw: &str) -> Result<Self,Failure> {
        if raw.len()>4096 {return Err(invalid());}
        let mut q=Self{actor:None,kind:None,target:None,access:None,search_order:None,limit:50,offset:0};
        let mut order = "desc";
        let mut relevance = false;
        let mut seen=BTreeSet::new();
        for (k,v) in form_urlencoded::parse(raw.as_bytes()) {
            if !seen.insert(k.to_string()) {return Err(invalid());}
            if v.is_empty() && matches!(k.as_ref(),"q"|"admin_user_id"|"target_type"|"target_id"|"access"|"sort_by"|"sort_order") {continue;}
            match k.as_ref() {
                "q" if matches!(v.as_ref(),"resolve_report"|"Resolve report"|"resolve")=>q.search_order=Some("desc"),
                "admin_user_id"=>q.actor=Some(id(&v)?),
                "target_id"=>q.target=Some(id(&v)?),
                "target_type" if matches!(v.as_ref(),"user"|"audit_log"|"report")=>q.kind=Some(v.into_owned()),
                "access" if matches!(v.as_ref(),"read"|"write")=>q.access=Some(v.into_owned()),
                // AuditLogAdminController drops both sort options without q.
                // Accept the stock selects while preserving the default time order.
                "sort_by" if matches!(v.as_ref(),"createdAt"|"relevance")=>relevance=v=="relevance",
                "sort_order" if matches!(v.as_ref(),"desc"|"asc")=>order=if v=="asc" {"asc"} else {"desc"},
                "limit"=>{q.limit=v.parse().map_err(|_|invalid())?;if !(1..=200).contains(&q.limit){return Err(invalid());}},
                "offset"=>{q.offset=v.parse().map_err(|_|invalid())?;if !(0..=100000).contains(&q.offset){return Err(invalid());}},
                // No search index or untyped target data is substituted for these unsupported modes.
                _=>return Err(invalid()),
            }
        }
        if q.search_order.is_some() {
            if relevance {return Err(invalid());}
            q.search_order=Some(order);
        }
        Ok(q)
    }
}
pub(super) fn next(tx:&mut Transaction<'_>)->Result<i64,Failure> {
    let value=crate::pg_storage::allocate_snowflake(tx,0)?;
    i64::try_from(value).map_err(|_| super::database_error().into())
}
pub(super) fn record_user(tx:&mut Transaction<'_>,actor:i64,target:i64,found:bool)->Result<(),Failure>{
    let log=next(tx)?;
    tx.execute("INSERT INTO rusty_fluxer_canonical_admin_audit(log_id,actor_id,target_type,target_id,action,found) VALUES($1,$2,'user',$3,'get_user',$4)",&[&log,&actor,&target,&found])?;
    Ok(())
}
// Pinned ADMIN_AUDIT_LOG policy: 100/minute. Full middleware bucket/error parity remains separate.
const AUDIT_READ_LIMIT_PER_MINUTE: i64 = 100;
fn authorized(client:&mut impl GenericClient,digest:&[u8;32])->Result<i64,Failure>{
    let row=actor(client,digest)?;
    if row.get::<_,Option<bool>>("audit_log_view")!=Some(true) {
        return Err(Failure::api(StatusCode::FORBIDDEN,"MISSING_ACL","Missing required ACL"));
    }
    let id=row.get(0);
    if client.query_one("SELECT count(*) FROM rusty_fluxer_canonical_admin_audit WHERE actor_id=$1 AND action IN ('list_audit_logs','get_audit_log','search_audit_logs') AND created_at>clock_timestamp()-INTERVAL '1 minute'",&[&id])?.get::<_,i64>(0)>=AUDIT_READ_LIMIT_PER_MINUTE {
        return Err(Failure::api(StatusCode::TOO_MANY_REQUESTS,"RATE_LIMITED","Too many requests"));
    }
    Ok(id)
}
const SELECT:&str=r#"SELECT e.log_id,e.actor_id,e.target_type,e.target_id,e.action,e.found,
 e.page_limit,e.page_offset,e.result_count,e.total_count,e.filter_actor,e.filter_kind,e.filter_target,e.filter_access,
 to_char(e.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 a.username,a.global_name,t.username,t.global_name,e.report_type,e.report_status,e.resolution,e.duplicate_of,e.outcome,e.notify_reporter,e.access,c.search_order,c.after_guild_id,c.before_guild_id
 FROM rusty_fluxer_admin_events e
 LEFT JOIN rusty_fluxer_canonical_admin_audit c ON c.log_id=e.log_id AND e.access='read'
 LEFT JOIN rusty_fluxer_ordinary_accounts a ON a.account_id=e.actor_id
 LEFT JOIN rusty_fluxer_ordinary_accounts t ON e.target_type='user' AND t.account_id=e.target_id"#;
const PREDICATE:&str="($1::bigint IS NULL OR e.actor_id=$1) AND ($2::text IS NULL OR e.target_type=$2)
 AND ($3::bigint IS NULL OR e.target_id=$3) AND ($4::text IS NULL OR $4=e.access)";
fn summary(id:i64,name:Option<String>,global:Option<String>)->Value{
    name.map(|username|json!({"id":id.to_string(),"username":username,"discriminator":"0000","global_name":global})).unwrap_or(Value::Null)
}
fn put<T:ToString>(out:&mut Map<String,Value>,key:&str,v:Option<T>){
    if let Some(v)=v {out.insert(key.into(),Value::String(v.to_string()));}
}
fn metadata(row:&Row)->Result<Value,Failure>{
    let mut out=Map::new();
    match row.get::<_,String>(4).as_str() {
        "list_user_guilds"=>{
            put(&mut out,"limit",row.get::<_,Option<i32>>(6));
            put(&mut out,"guild_count",row.get::<_,Option<i32>>(8));
            put(&mut out,"with_counts",Some(true));
            for field in ["after_guild_id","before_guild_id"] {
                put(&mut out,field,row.get::<_,Option<i64>>(field));
            }
        }
        "get_user"=>put(&mut out,"found",row.get::<_,Option<bool>>(5)),
        "resolve_report"=>{
            put(&mut out,"report_id",Some(row.get::<_,i64>(3)));
            put(&mut out,"report_type",row.get::<_,Option<i16>>("report_type"));
            put(&mut out,"resolution",row.get::<_,Option<String>>("resolution"));
            put(&mut out,"notify_reporter",row.get::<_,Option<bool>>("notify_reporter"));
            put(&mut out,"duplicate_of",row.get::<_,Option<i64>>("duplicate_of"));
            let outcome=row.get::<_,Option<String>>("outcome");
            if outcome.is_some() {
                for key in ["reporter_dm_sent","reporter_email_sent","reporter_dsa_email_sent"] { put(&mut out,key,Some(false)); }
                put(&mut out,"reporter_notice_skipped",Some("reporter_account_deleted"));
            } else {
                put(&mut out,"reporter_notice_skipped",Some("duplicate_outcome_unknown"));
            }
            put(&mut out,"outcome",outcome);
        }
        "get_report"=>{
            put(&mut out,"report_type",row.get::<_,Option<i16>>("report_type"));
            put(&mut out,"status",row.get::<_,Option<i16>>("report_status"));
        },
        "get_audit_log"=>{},
        "list_audit_logs"|"search_audit_logs"=>{
            if let Some(order)=row.get::<_,Option<String>>("search_order") {
                put(&mut out,"sort_by",Some("createdAt"));
                put(&mut out,"sort_order",Some(order));
            }
            put(&mut out,"limit",row.get::<_,Option<i32>>(6));put(&mut out,"offset",row.get::<_,Option<i32>>(7));
            put(&mut out,"result_count",row.get::<_,Option<i32>>(8));put(&mut out,"total",row.get::<_,Option<i64>>(9));
            put(&mut out,"filter_admin_user_id",row.get::<_,Option<i64>>(10));
            put(&mut out,"filter_target_type",row.get::<_,Option<String>>(11));
            put(&mut out,"filter_target_id",row.get::<_,Option<i64>>(12));
            put(&mut out,"access",row.get::<_,Option<String>>(13));
        },
        _=>return Err(super::database_error().into()),
    }
    Ok(Value::Object(out))
}
fn project(rows:&[Row])->Result<Vec<Value>,Failure>{
    let mut related=Map::new();
    for row in rows {
        for (id,name,global) in [(row.get::<_,i64>(1),row.get::<_,Option<String>>(15),row.get::<_,Option<String>>(16)),(row.get::<_,i64>(3),row.get::<_,Option<String>>(17),row.get::<_,Option<String>>(18))] {
            let user=summary(id,name,global);if !user.is_null(){related.insert(id.to_string(),user);}
        }
    }
    rows.iter().map(|row|{
        let actor=row.get::<_,i64>(1);let target=row.get::<_,i64>(3);let kind=row.get::<_,String>(2);
        Ok(json!({
            "log_id":row.get::<_,i64>(0).to_string(),"admin_user_id":actor.to_string(),
            "admin_user":related.get(&actor.to_string()).cloned().unwrap_or(Value::Null),
            "target_type":kind,"target_id":target.to_string(),
            "target_user":if kind=="user"{related.get(&target.to_string()).cloned().unwrap_or(Value::Null)}else{Value::Null},
            "target_guild":null,"target_channel":null,"related_users":related.clone(),"related_guilds":{},"related_channels":{},
            "action":row.get::<_,String>(4),"access":row.get::<_,String>("access"),"audit_log_reason":null,
            "metadata":metadata(row)?,"created_at":row.get::<_,String>(14)
        }))
    }).collect()
}
pub(super) async fn list(State(state):State<AdminState>,headers:HeaderMap,uri:Uri)->Result<Response,Failure>{
    let digest=access_digest(&headers)?;let raw=uri.query().unwrap_or_default().to_owned();
    let result=run(state,move|client|{
        let mut tx=client.transaction()?;let actor=authorized(&mut tx,&digest)?;let q=Query::parse(&raw)?;
        // Only constant SQL fragments. Never query metadata, notes or report content.
        let (scope,action)=if q.search_order.is_some() {
            (" AND e.action='resolve_report'", "search_audit_logs")
        }else{("", "list_audit_logs")};
        let order=if q.search_order==Some("asc"){"ASC"}else{"DESC"};
        let total:i64=tx.query_one(&format!("SELECT count(*) FROM rusty_fluxer_admin_events e WHERE {PREDICATE}{scope}"),&[&q.actor,&q.kind,&q.target,&q.access])?.get(0);
        let rows=tx.query(&format!("{SELECT} WHERE {PREDICATE}{scope} ORDER BY e.created_at {order},e.log_id {order} LIMIT $5 OFFSET $6"),&[&q.actor,&q.kind,&q.target,&q.access,&q.limit,&q.offset])?;
        let logs=project(&rows)?;let log=next(&mut tx)?;
        tx.execute("INSERT INTO rusty_fluxer_canonical_admin_audit(log_id,actor_id,target_type,target_id,action,page_limit,page_offset,result_count,total_count,filter_actor,filter_kind,filter_target,filter_access,search_order)
         VALUES($1,$2,'audit_log',0,$11,$3,$4,$5,$6,$7,$8,$9,$10,$12)",&[&log,&actor,&(q.limit as i32),&(q.offset as i32),&(logs.len() as i32),&total,&q.actor,&q.kind,&q.target,&q.access,&action,&q.search_order])?;
        tx.commit()?;Ok(json!({"logs":logs,"total":total}))
    }).await?;
    Ok(response(result))
}
pub(super) async fn get(State(state):State<AdminState>,headers:HeaderMap,Path(log):Path<String>)->Result<Response,Failure>{
    let digest=access_digest(&headers)?;
    let result=run(state,move|client|{
        let mut tx=client.transaction()?;let actor=authorized(&mut tx,&digest)?;let target=id(&log)?;
        if target==0{return Err(invalid());}
        let rows=tx.query(&format!("{SELECT} WHERE e.log_id=$1"),&[&target])?;
        let mut logs=project(&rows)?;
        let Some(wire)=logs.pop()else{return Err(Failure::api(StatusCode::NOT_FOUND,"NOT_FOUND","Unknown audit log"));};
        let log=next(&mut tx)?;
        tx.execute("INSERT INTO rusty_fluxer_canonical_admin_audit(log_id,actor_id,target_type,target_id,action) VALUES($1,$2,'audit_log',$3,'get_audit_log')",&[&log,&actor,&target])?;
        tx.commit()?;Ok(wire)
    }).await?;
    Ok(response(result))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn native_blank_filters_and_bounds_are_explicit(){
        let q=Query::parse("q=&admin_user_id=&target_type=&target_id=&access=&sort_by=createdAt&sort_order=desc&limit=50&offset=0").unwrap();
        assert_eq!(q,Query{actor:None,kind:None,target:None,access:None,search_order:None,limit:50,offset:0});
        assert!(Query::parse("access=write&target_type=user&target_id=99").is_ok());
        for s in ["q=ordinary","limit=201","offset=100001","access=other","target_type=guild","limit=10&limit=50","sort_order=sideways","sort_by=other"] {assert!(Query::parse(s).is_err(),"{s}");}
    }
    #[test] fn blank_search_ignores_stock_sort_options_only(){
        let newest = Query::parse("access=write&limit=25&offset=25").unwrap();
        for sort in ["createdAt", "relevance"] {
            let raw = format!("access=write&limit=25&offset=25&q=&sort_by={sort}&sort_order=asc");
            assert_eq!(Query::parse(&raw).unwrap(), newest);
        }
        assert!(Query::parse("sort_order=asc&q=report").is_err());
    }
    #[test] fn resolution_search_is_scoped_and_order_independent(){
        for term in ["resolve_report","Resolve+report","resolve"] {
            let q=Query::parse(&format!("sort_order=asc&q={term}&access=write&offset=1&limit=1")).unwrap();
            assert_eq!(q.search_order,Some("asc"));
            assert_eq!(q.access.as_deref(),Some("write"));
            assert_eq!((q.offset,q.limit),(1,1));
        }
        assert_eq!(Query::parse("q=resolve_report&access=read").unwrap().search_order,Some("desc"));
        for raw in ["q=duplicate","q=get_report","q=resolve&sort_by=relevance"] {
            assert!(Query::parse(raw).is_err());
        }
    }
    #[test] fn canonical_identity_and_summary_never_include_private_account_fields(){
        assert_eq!(id("9007199254740993").unwrap(),9007199254740993);
        assert!(id("ordinary-user").is_err());assert!(id("-1").is_err());
        let s=summary(7,Some("synthetic".into()),Some("Fixture".into()));
        assert_eq!(s.as_object().unwrap().len(),4);assert!(s.get("email").is_none());assert!(s.get("last_active_ip").is_none());
    }
}
