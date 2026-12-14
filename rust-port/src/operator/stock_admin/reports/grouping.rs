// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::collections::{BTreeMap,BTreeSet};
const MAX_ROWS:i64=2000;
const MAX_BYTES:i64=16*1024*1024;
struct Group { rows:Vec<Value> }
fn text<'a>(v:&'a Value,k:&str)->Option<&'a str>{v.get(k)?.as_str()}
fn counts(rows:&[Value],field:&str,limit:usize)->Vec<Value>{
 let mut counts=BTreeMap::<String,usize>::new();
 for r in rows {if let Some(v)=text(r,field){*counts.entry(v.to_owned()).or_default()+=1;}}
 let mut pairs=counts.into_iter().collect::<Vec<_>>();
 pairs.sort_by(|a,b|b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
 pairs.into_iter().take(limit).map(|(value,count)|json!({"value":value,"count":count})).collect()
}
fn moment(v:&Value)->Option<&str>{text(v,"__reported_second").or_else(||text(v,"reported_at"))}
fn group_wire(key:&str,mut rows:Vec<Value>,ascending:bool)->Result<Value,Failure>{
 rows.sort_by(|a,b|{
  let order=moment(a).cmp(&moment(b));
  let order=if ascending {order}else{order.reverse()};
  order.then_with(||text(a,"report_id").and_then(|x|x.parse::<u64>().ok()).cmp(&text(b,"report_id").and_then(|x|x.parse::<u64>().ok())))
 });
 let mut sample=rows.first().ok_or_else(super::super::database_error)?.clone();
 sample.as_object_mut().ok_or_else(super::super::database_error)?.remove("__reported_second");
 let sample=project(sample)?;
 let oldest=rows.iter().filter_map(moment).min().ok_or_else(super::super::database_error)?;
 let newest=rows.iter().filter_map(moment).max().ok_or_else(super::super::database_error)?;
 let unique=|field:&str|rows.iter().filter_map(|x|text(x,field)).collect::<BTreeSet<_>>().len();
 let reporters=rows.iter().map(|x|text(x,"reporter_id").unwrap_or("anonymous")).collect::<BTreeSet<_>>().len();
 let reasons=counts(&rows,"reason",50).into_iter().map(|mut v|{
  let wire=rows.iter().find(|r|r["reason"]==v["value"]).expect("counted reason exists");
  v["label"]=wire["reason_label"].as_str().map(Value::from).unwrap_or_else(||v["value"].clone());
  v["highest_priority"]=json!(wire["reason_highest_priority"].as_bool().unwrap_or(false));v
 }).collect::<Vec<_>>();
 let (kind,id)=key.split_once(':').ok_or_else(super::super::database_error)?;
 Ok(json!({"target_key":key,"target_type":kind,"target_id":id,"report_count":rows.len(),
 "reporter_count":reporters,"oldest_reported_at":oldest,"newest_reported_at":newest,
 "categories":counts(&rows,"category",50),"reasons":reasons,"messages":counts(&rows,"reported_message_id",20),
 "message_count":unique("reported_message_id"),"sample_report":sample}))
}
pub(in super::super) async fn groups(State(state):State<AdminState>,headers:HeaderMap,uri:Uri)->Result<Response,Failure>{
 let digest=access_digest(&headers)?;
 let raw=uri.query().unwrap_or_default().to_owned();
 let body=run(state,move|client|{
  let mut tx=client.transaction()?;
  tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET LOCAL statement_timeout='1500ms'")?;
  let actor=authorized(&mut tx,&digest)?;
  let q=Query::parse(&raw)?;
  if q.offset>1000 || q.limit>100 {return Err(invalid());}
  let predicate=predicate();
  // Check serialized charge before materializing any report objects. Never truncate a group.
  let size=tx.query_one(&format!("SELECT count(*),COALESCE(sum(octet_length(wire::text)),0)::bigint FROM rusty_fluxer_stock_admin_reports WHERE {predicate}"),&[&q.status,&q.kind,&q.token,&q.target,&q.reason,&q.exact])?;
  if size.get::<_,i64>(0)>MAX_ROWS || size.get::<_,i64>(1)>MAX_BYTES{
   return Err(Failure::api(StatusCode::SERVICE_UNAVAILABLE,"SERVICE_UNAVAILABLE","Report group read exceeds the supported catalog bound"));
  }
  let sql=format!("SELECT {},wire || jsonb_build_object('__reported_second',to_char(date_trunc('second',reported_at) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\".000Z\"')) FROM rusty_fluxer_stock_admin_reports WHERE {predicate}",target_expression());
  let mut buckets=BTreeMap::<String,Group>::new();
  for row in tx.query(&sql,&[&q.status,&q.kind,&q.token,&q.target,&q.reason,&q.exact])?{
   buckets.entry(row.get(0)).or_insert_with(||Group{rows:vec![]}).rows.push(row.get(1));
  }
  let ascending=q.order=="ASC";
  let mut groups=buckets.into_iter().map(|(key,g)|group_wire(&key,g.rows,ascending)).collect::<Result<Vec<_>,_>>()?;
  let field=if ascending {"oldest_reported_at"}else{"newest_reported_at"};
  groups.sort_by(|a,b|{
   let cmp=a[field].as_str().cmp(&b[field].as_str());
   (if ascending {cmp}else{cmp.reverse()}).then_with(||a["target_key"].as_str().cmp(&b["target_key"].as_str()))
  });
  let total=groups.len();
  let page=groups.into_iter().skip(q.offset as usize).take(q.limit as usize).collect::<Vec<_>>();
  let meta=json!({"has_query":q.token.is_some().to_string(),"result_count":page.len().to_string(),"total":total.to_string(),"limit":q.limit.to_string(),"offset":q.offset.to_string()});
  tx.execute("INSERT INTO rusty_fluxer_stock_admin_audit(actor_id,action,metadata) VALUES($1,'list_report_groups',$2)",&[&actor,&meta])?;
  tx.commit()?;
  Ok(json!({"groups":page,"total":total,"ungrouped_count":0,"limit":q.limit,"offset":q.offset}))
 }).await?;
 Ok(response(body))
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn group_counts_sample_and_redaction(){
  let make=|id:&str,reporter:&str,date:&str|json!({"report_id":id,"reporter_id":reporter,"reported_at":date,"category":"other","reporter_email":"synthetic@example.test"});
  let rows=vec![make("3","2","2026-01-02T00:00:00.000Z"),make("1","2","2026-01-01T00:00:00.000Z"),make("2","4","2026-01-01T00:00:00.000Z")];
  let g=group_wire("user:5",rows.clone(),true).unwrap();
  assert_eq!(g["report_count"],3);assert_eq!(g["reporter_count"],2);assert_eq!(g["categories"][0]["count"],3);assert_eq!(g["message_count"],0);
  assert_eq!(g["sample_report"]["report_id"],"1");assert!(g["sample_report"]["reporter_email"].is_null());
  assert_eq!(group_wire("user:5",rows,false).unwrap()["sample_report"]["report_id"],"3");
 }
}
