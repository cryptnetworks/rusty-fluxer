// SPDX-License-Identifier: AGPL-3.0-or-later
//! Verified username accounts, English in-app profile and plain guild text reports only.
//! report_user_en.json is the unmodified compact JSON from the upstream
//! /reports/flows/user?surface=in_app&locale=en-US (59c8ccd2, no guidelines URL).
mod message;
use super::{
    LocalAuth, auth_json, error_json, failure, request_token, unauthorized, unavailable,
    with_api_headers,
};
use crate::{
    operator::stock_admin::profile_reason,
    pg_storage::{Storage, allocate_snowflake},
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode as S, Uri, header},
    response::Response,
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

const FORM: &str = include_str!("report_user_en.json");
static CATALOG: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(FORM).expect("pinned user report flow"));
static FETCHES: Mutex<VecDeque<Instant>> = Mutex::new(VecDeque::new());

fn limit(q: &Mutex<VecDeque<Instant>>, max: usize, seconds: u64) -> Option<Response> {
    let Ok(mut q) = q.lock() else {
        return Some(unavailable());
    };
    let window = Duration::from_secs(seconds);
    let now = Instant::now();
    while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
        q.pop_front();
    }
    if q.len() >= max {
        return Some(limited((window - now.duration_since(q[0])).as_secs() + 1));
    }
    q.push_back(now);
    None
}
fn limited(retry: u64) -> Response {
    let mut r = error_json(
        S::TOO_MANY_REQUESTS,
        json!({"code":"RATE_LIMITED","message":"You're being rate limited.","retry_after":retry,"global":false}),
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry));
    r
}
pub(super) async fn flow(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let supported =
        url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).all(|(k, v)| {
            matches!(
                (k.as_ref(), v.as_ref()),
                ("surface", "in_app") | ("locale", "en" | "en-US")
            )
        });
    let mut r = if !supported {
        unavailable()
    } else if let Some(r) = limit(&FETCHES, 40, 10) {
        r
    } else {
        auth_json(Bytes::from_static(
            if uri.path().ends_with("/message") {
                message::FORM
            } else {
                FORM
            }
            .trim_end()
            .as_bytes(),
        ))
    };
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    r.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept-Language"));
    with_api_headers(&auth, &headers, r)
}
#[derive(Debug, PartialEq)]
enum Refusal {
    Invalid,
    Step(usize),
    Outdated,
    Unsupported,
}
fn answers(v: &Value) -> Result<(&'static str, Value), Refusal> {
    use Refusal::*;
    let revision = v["revision_hash"]
        .as_str()
        .filter(|x| !x.is_empty() && x.len() <= 64)
        .ok_or(Invalid)?;
    if v.get("guild_id").is_some() || v.get("locale").is_some_and(|s| s != "en-US") {
        return Err(Unsupported);
    }
    let steps = v["steps"]
        .as_array()
        .filter(|s| (1..=16).contains(&s.len()))
        .ok_or(Invalid)?;
    let mut expected = Some("user_start");
    let mut reason = None;
    let mut result = vec![];
    for (i, step) in steps.iter().enumerate() {
        let bad = || {
            if revision != CATALOG["revision_hash"] {
                Outdated
            } else {
                Step(i)
            }
        };
        let id = expected.ok_or_else(bad)?;
        if step["screen_id"] != id {
            return Err(bad());
        }
        let screen = CATALOG["screens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .ok_or(Unsupported)?;
        let mut entry = json!({"screen_id":id,"screen_title":screen["title"],"option_id":null,"option_label":null,"items":[]});
        let outcome = if id == "profile_parts" {
            let ids = step["item_ids"]
                .as_array()
                .filter(|x| !x.is_empty() && x.len() <= 32)
                .ok_or_else(bad)?;
            if step.get("option_id").is_some() {
                return Err(bad());
            }
            let items: Vec<_> = screen["checklist"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| ids.contains(&x["id"]))
                .map(|x| json!({"id":x["id"],"label":x["label"]}))
                .collect();
            if items.len() != ids.len() {
                return Err(bad());
            }
            if ids.iter().any(|x| x == "photo") {
                return Err(Unsupported);
            }
            entry["items"] = Value::Array(items);
            &screen["checklist"]["outcome"]
        } else {
            let opt = screen["options"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["id"] == step["option_id"])
                .ok_or_else(bad)?;
            if step.get("item_ids").is_some() {
                return Err(bad());
            }
            if !matches!(
                (id, opt["id"].as_str()),
                ("user_start", Some("profile"))
                    | ("root_user", Some("spam"))
                    | ("spam_profile", Some("spam_profile" | "fake_account"))
            ) {
                return Err(Unsupported);
            }
            entry["option_id"] = opt["id"].clone();
            entry["option_label"] = opt["label"].clone();
            &opt["outcome"]
        };
        result.push(entry);
        expected = outcome["screen_id"].as_str();
        reason = outcome["reason"].as_str();
    }
    let Some(reason @ ("spam" | "fake_account")) = reason else {
        return Err(if revision != CATALOG["revision_hash"] {
            Outdated
        } else {
            Step(steps.len() - 1)
        });
    };
    if revision != CATALOG["revision_hash"] {
        return Err(Unsupported);
    }
    Ok((
        reason,
        json!({"revision_hash":revision,"surface":"in_app","locale":"en-US","steps":result}),
    ))
}

pub(super) async fn submit(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(token) = request_token(&headers).map(str::to_owned) else {
        return with_api_headers(&auth, &headers, unauthorized());
    };
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().is_some_and(|x| {
        origins.next().is_some()
            || !x
                .to_str()
                .is_ok_and(|v| auth.origins.iter().any(|s| s == v))
    }) {
        return with_api_headers(
            &auth,
            &headers,
            failure(S::FORBIDDEN, "ACCESS_DENIED", "Invalid origin."),
        );
    }
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return with_api_headers(&auth, &headers, invalid());
    }
    let state = auth.clone();
    let r = tokio::task::spawn_blocking(move || {
        file(
            &state,
            &token,
            &body,
            uri.path().ends_with("/message/submissions"),
        )
        .unwrap_or_else(|_| unavailable())
    })
    .await
    .unwrap_or_else(|_| unavailable());
    with_api_headers(&auth, &headers, r)
}
fn invalid() -> Response {
    failure(S::BAD_REQUEST, "INVALID_FORM_BODY", "Invalid report.")
}
fn file(auth: &LocalAuth, token: &str, body: &[u8], is_message: bool) -> io::Result<Response> {
    let Some(account) = auth.account_for_token(token)? else {
        return Ok(unauthorized());
    };
    let Storage::Postgres(db) = auth.sessions.backend() else {
        return Ok(unavailable());
    };
    let user: Value = serde_json::from_slice(&account.private_profile())?;
    if user["account_tier"] != "verified"
        || user["claimed"] != true
        || user["account_limited"] != false
        || user["flags"] != 0
    {
        return Ok(failure(
            S::FORBIDDEN,
            "ACCESS_DENIED",
            "Reporting unavailable.",
        ));
    }
    if let Some(r) = limit(&account.report_attempts, 100, 3600) {
        return Ok(r);
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return Ok(invalid());
    };
    if is_message {
        return message::submit(auth, &account, &v);
    }
    let Some(target) = v["user_id"]
        .as_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|id| *id > 0)
    else {
        return Ok(invalid());
    };
    let (reason, flow) = match answers(&v) {
        Ok(x) => x,
        Err(Refusal::Step(i)) => {
            return Ok(error_json(
                S::BAD_REQUEST,
                json!({"code":"INVALID_REPORT_FLOW_ANSWERS","message":"Invalid report answers.","step_index":i}),
            ));
        }
        Err(Refusal::Invalid) => return Ok(invalid()),
        Err(Refusal::Outdated) => {
            return Ok(failure(
                S::CONFLICT,
                "REPORT_FLOW_OUTDATED",
                "Report flow outdated.",
            ));
        }
        Err(Refusal::Unsupported) => return Ok(unavailable()),
    };
    let reporter = account.id as i64;
    if target == reporter {
        return Ok(failure(
            S::BAD_REQUEST,
            "CANNOT_REPORT_YOURSELF",
            "You cannot report yourself.",
        ));
    }
    db.call(move |c| {
        store(
            c.transaction().map_err(io::Error::other)?,
            reporter,
            target,
            reason,
            flow,
            None,
        )
    })
}

fn store(
    mut tx: postgres::Transaction<'_>,
    reporter: i64,
    target: i64,
    reason: &'static str,
    flow: Value,
    evidence: Option<message::Evidence>,
) -> io::Result<Response> {
    tx.batch_execute("SET LOCAL statement_timeout='1500ms'")
        .map_err(io::Error::other)?;
    // The allocator row lock serializes concurrent reservations through commit.
    let id = allocate_snowflake(&mut tx, 0)? as i64;
    let Some(row) = tx
        .query_opt(
            "SELECT a.username,a.global_name,b.username,b.global_name,b.bio,b.pronouns,
 to_char(transaction_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')
 FROM rusty_fluxer_ordinary_accounts a CROSS JOIN rusty_fluxer_ordinary_accounts b
 WHERE a.account_id=$1 AND b.account_id=$2",
            &[&reporter, &target],
        )
        .map_err(io::Error::other)?
    else {
        return Ok(failure(S::NOT_FOUND, "UNKNOWN_USER", "Unknown user."));
    };
    let kind: i16 = if evidence.is_some() { 0 } else { 1 };
    let reporter = reporter.to_string();
    let target_key = target.to_string();
    let prior = tx
        .query_one(
            "SELECT count(*) FILTER (WHERE reported_at>now()-interval '1 hour'),
 count(*) FILTER (WHERE report_type=$3 AND
 (CASE WHEN $3::smallint=0 THEN wire->>'reported_message_id'=$2 AND wire->>'reported_channel_id'=$4
 ELSE wire->>'reported_user_id'=$2 END)) FROM rusty_fluxer_stock_admin_reports
 WHERE report_type IN (0,1) AND wire->>'reporter_id'=$1",
            &[
                &reporter,
                &evidence
                    .as_ref()
                    .map(|e| e.message.to_string())
                    .unwrap_or_else(|| target_key.clone()),
                &kind,
                &evidence.as_ref().map(|e| e.channel.to_string()),
            ],
        )
        .map_err(io::Error::other)?;
    if prior.get::<_, i64>(0) >= 100 {
        return Ok(limited(3600));
    }
    if prior.get::<_, i64>(1) > 0 {
        return Ok(failure(S::CONFLICT, "CONFLICT", "Already reported."));
    }
    let name: &str = row.get(0);
    let subject: &str = row.get(2);
    let when: &str = row.get(6);
    let Some((label, category)) = (if evidence.is_some() {
        Some(("Spam", "spam"))
    } else {
        profile_reason(reason)
    }) else {
        return Ok(unavailable());
    };
    let mut wire = json!({"report_id":id.to_string(),"reported_at":when,"status":0,"report_type":kind,"category":category,"reason":reason,"reason_label":label,"reason_highest_priority":false,"flow":flow,
 "reporter_id":reporter,"reporter_username":name,"reporter_tag":name,"reporter_global_name":row.get::<_,Option<String>>(1),"reporter_discriminator":"0000",
 "reported_user_id":target_key,"reported_user_username":subject,"reported_user_tag":subject,"reported_user_global_name":row.get::<_,Option<String>>(3),"reported_user_discriminator":"0000","reported_user_bot":false,
 "message_context":[],"message_responses":[],"reporter_good_faith_confirmed":null});
    if let Some(e) = &evidence {
        e.identify(&mut wire);
    }
    tx.execute("INSERT INTO rusty_fluxer_stock_admin_reports(report_id,status,report_type,reported_at,created_at,wire)
 VALUES($1,0,$4,$2::text::timestamptz,now(),$3)",&[&id,&when,&wire,&kind]).map_err(io::Error::other)?;
    tx.execute("INSERT INTO rusty_fluxer_report_user_snapshots(report_id,user_id,captured_at,username,discriminator,global_name,bio,pronouns)
 VALUES($1,$2,now(),$3,'0000',$4,$5,$6)",&[&id,&target,&subject,&row.get::<_,Option<String>>(3),&row.get::<_,Option<String>>(4),&row.get::<_,Option<String>>(5)]).map_err(io::Error::other)?;
    if let Some(e) = evidence {
        e.save(&mut tx, id)?;
    }
    tx.commit().map_err(io::Error::other)?;
    Ok(auth_json(
        json!({"report_id":id.to_string(),"status":"pending","reported_at":when})
            .to_string()
            .into(),
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn report() -> Value {
        json!({"user_id":"42","revision_hash":"3e8f5036633ff0ec","locale":"en-US","steps":[{"screen_id":"user_start","option_id":"profile"},{"screen_id":"profile_parts","item_ids":["name"]},{"screen_id":"root_user","option_id":"spam"},{"screen_id":"spam_profile","option_id":"spam_profile"}]})
    }
    #[test]
    fn pinned_profile_path_uses_server_copy() {
        let mut v = report();
        let (reason, x) = answers(&v).unwrap();
        assert_eq!(reason, "spam");
        assert_eq!(
            x["steps"][1]["items"],
            json!([{"id":"name","label":"Names"}])
        );
        assert_eq!(
            x["steps"][3]["option_label"],
            "Their profile is used for spam or advertising"
        );
        assert_eq!(profile_reason("spam"), Some(("Spam", "spam_account")));
        v["steps"][1]["item_ids"] = json!(["profile_text", "name"]);
        assert_eq!(answers(&v).unwrap().1["steps"][1]["items"][0]["id"], "name");
    }
    #[test]
    fn deceptive_account_uses_the_pinned_terminal_choice() {
        let mut v = report();
        v["steps"][3]["option_id"] = json!("fake_account");
        let (reason, flow) = answers(&v).unwrap();
        assert_eq!(reason, "fake_account");
        assert_eq!(
            profile_reason(reason),
            Some(("Fake or deceptive account", "spam_account"))
        );
        assert_eq!(
            flow["steps"][3]["option_label"],
            "A fake or deceptive account"
        );
        v["steps"][3]["option_id"] = json!("platform_abuse");
        assert_eq!(answers(&v), Err(Refusal::Unsupported));
    }
    #[test]
    fn require_real_choices_and_complete_walk() {
        let mut v = report();
        v["steps"].as_array_mut().unwrap().pop();
        assert_eq!(answers(&v), Err(Refusal::Step(2)));
        for items in [json!([]), json!(["name", "name"]), json!(["other"])] {
            let mut v = report();
            v["steps"][1]["item_ids"] = items;
            assert_eq!(answers(&v), Err(Refusal::Step(1)));
        }
    }
    #[test]
    fn unsupported_evidence_does_not_fall_back() {
        let mut v = report();
        v["guild_id"] = json!("12");
        assert_eq!(answers(&v), Err(Refusal::Unsupported));
        let mut v = report();
        v["steps"][1]["item_ids"] = json!(["photo"]);
        assert_eq!(answers(&v), Err(Refusal::Unsupported));
    }
}
