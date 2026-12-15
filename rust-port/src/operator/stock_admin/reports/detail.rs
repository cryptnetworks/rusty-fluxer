// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read account and guild text reports with a stored, text-only snapshot. Never infer evidence from a list row.
use super::{AdminState, Failure, access_digest, authorized, response, run};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::{Value, json};

pub(super) fn report_id(raw: &str) -> Result<i64, Failure> {
    raw.parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && raw.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            Failure::api(
                StatusCode::BAD_REQUEST,
                "INVALID_FORM_BODY",
                "Expected a report ID",
            )
        })
}

// Project the published account fields explicitly. Rich context and private
// contact fields must never be inherited from an imported catalog document.
fn account(wire: &Value) -> Value {
    let mut out = json!({});
    for field in [
        "report_id",
        "reporter_id",
        "reporter_tag",
        "reporter_username",
        "reporter_global_name",
        "reporter_discriminator",
        "reported_at",
        "status",
        "report_type",
        "category",
        "additional_info",
        "reported_user_id",
        "reported_user_tag",
        "reported_user_username",
        "reported_user_global_name",
        "reported_user_discriminator",
        "reported_user_avatar_hash",
        "reported_user_bot",
        "resolved_at",
        "resolved_by_admin_id",
        "public_comment",
        "reason",
        "reason_label",
        "reason_highest_priority",
        "reporter_good_faith_confirmed",
    ] {
        let v = &wire[field];
        if !v.is_object() && !v.is_array() {
            out[field] = v.clone();
        }
    }
    for key in [
        "reporter_email",
        "reporter_full_legal_name",
        "reporter_country_of_residence",
        "reported_webhook_id",
        "reported_guild_id",
        "reported_message_id",
        "reported_channel_id",
        "mutual_dm_channel_id",
        "legal_hold_until",
        "legal_hold_reason",
    ] {
        out[key] = Value::Null;
    }
    out["flow"] = Value::Null;
    if wire["flow"].is_object() {
        let flow = &wire["flow"];
        let mut steps = Vec::new();
        for step in flow["steps"].as_array().into_iter().flatten() {
            let mut items = Vec::new();
            for item in step["items"].as_array().into_iter().flatten() {
                items.push(json!({"id": item["id"].as_str(), "label": item["label"].as_str()}));
            }
            steps.push(json!({
                "screen_id": step["screen_id"].as_str(),
                "screen_title": step["screen_title"].as_str(),
                "option_id": step["option_id"].as_str(),
                "option_label": step["option_label"].as_str(),
                "items": items
            }));
        }
        out["flow"] = json!({
            "revision_hash": flow["revision_hash"].as_str(),
            "locale": flow["locale"].as_str(),
            "surface": flow["surface"].as_str(),
            "steps": steps
        });
    }
    out["message_context"] = json!([]);
    out["message_responses"] = json!([]);
    out
}

pub(super) const SELECT_DETAIL: &str = r#"SELECT r.wire, r.status,
 jsonb_build_object('captured_at',to_char(s.captured_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 'user',jsonb_build_object('id',s.user_id::text,'username',s.username,'discriminator',s.discriminator,
 'global_name',s.global_name,'bio',s.bio,'pronouns',s.pronouns,'custom_status',NULL,'avatar',NULL,'banner',NULL),
 'member',NULL,'guild',NULL),
 (SELECT coalesce(jsonb_agg(jsonb_build_object('note_id',n.note_id::text,'author_id',n.author_id::text,
 'body',n.body,'created_at',to_char(n.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
 ORDER BY n.note_id),'[]'::jsonb) FROM (SELECT note_id,author_id,body,created_at FROM rusty_fluxer_report_notes
 WHERE report_id=r.report_id ORDER BY note_id LIMIT 101) n)
 FROM rusty_fluxer_effective_reports r JOIN rusty_fluxer_report_user_snapshots s USING(report_id)
 WHERE r.report_id=$1 AND r.wire->>'reported_user_id'=s.user_id::text
 AND ((r.report_type=1 AND r.wire->>'reported_message_id' IS NULL AND r.wire->>'reported_guild_id' IS NULL
 AND r.wire->>'reported_channel_id' IS NULL)
 OR (r.report_type=0 AND r.wire->>'reported_guild_id' IS NOT NULL AND EXISTS (
 SELECT FROM rusty_fluxer_report_text_context t WHERE t.report_id=r.report_id
 AND t.message_id::text=r.wire->>'reported_message_id' AND t.channel_id::text=r.wire->>'reported_channel_id'
 AND t.author_id=s.user_id)))
 AND r.wire->>'mutual_dm_channel_id' IS NULL AND r.wire->>'legal_hold_until' IS NULL
 AND r.wire->>'legal_hold_reason' IS NULL
 AND r.wire->>'reported_webhook_id' IS NULL"#;

pub(in super::super) async fn get(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    let result = run(state, move |client| read(client, &digest, &raw)).await?;
    Ok(response(result))
}

fn read(client: &mut postgres::Client, digest: &[u8; 32], raw: &str) -> Result<Value, Failure> {
    let mut tx = client.transaction()?;
    tx.batch_execute("SET LOCAL statement_timeout='1500ms'")?;
    let actor = authorized(&mut tx, digest)?;
    let id = report_id(raw)?;
    // Read notes and snapshot in one statement before committing the read audit.
    let row = tx
        .query_opt(SELECT_DETAIL, &[&id])?
        .ok_or_else(|| Failure::api(StatusCode::NOT_FOUND, "UNKNOWN_REPORT", "Unknown report."))?;
    let notes: Value = row.get(3);
    if notes.as_array().is_none_or(|a| a.len() > 100) {
        return Err(super::super::database_error().into());
    }
    let wire: Value = row.get(0);
    let mut out = account(&wire);
    out["reported_profile_snapshot"] = row.get(2);
    out["notes"] = notes;
    let kind: i16 = if wire["report_type"] == 0 {
        message_context(&mut tx, id, &wire, &mut out)?;
        0
    } else {
        1
    };
    let status: i16 = row.get(1);
    let log = super::super::audit::next(&mut tx)?;
    tx.execute("INSERT INTO rusty_fluxer_canonical_admin_audit(log_id,actor_id,target_type,target_id,action,report_type,report_status)
 VALUES($1,$2,'report',$3,'get_report',$5,$4)",&[&log,&actor,&id,&status,&kind])?;
    tx.execute("INSERT INTO rusty_fluxer_stock_admin_audit(actor_id,action,metadata) VALUES($1,'get_report','{}')",&[&actor])?;
    tx.commit()?;
    Ok(out)
}
// Frozen text is available only after REPORT_VIEW and an evidence-bound detail read.
// Never substitute a current message for the captured version or expose new edits.
fn message_context(
    tx: &mut postgres::Transaction<'_>,
    id: i64,
    wire: &Value,
    out: &mut Value,
) -> Result<(), Failure> {
    for k in [
        "reported_message_id",
        "reported_channel_id",
        "reported_channel_name",
        "reported_guild_id",
        "reported_guild_name",
    ] {
        out[k] = json!(wire[k].as_str());
    }
    let mut captured = vec![];
    let mut live = vec![];
    let rows=tx.query(r#"SELECT e.message_id,e.author_id,e.username,e.global_name,e.content,
 to_char(e.sent_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),e.nick,
 to_char(e.joined_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),m.body
 FROM rusty_fluxer_report_text_context e LEFT JOIN rusty_fluxer_message_rows m USING(channel_id,message_id)
 WHERE e.report_id=$1 AND e.channel_id::text=$2 ORDER BY e.message_id LIMIT 52"#,&[&id,&wire["reported_channel_id"].as_str()])?;
    if rows.is_empty() || rows.len() > 51 {
        return Err(super::super::database_error().into());
    }
    let mut rows = rows;
    let target = wire["reported_message_id"]
        .as_str()
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(super::super::database_error)?;
    order_context(&mut rows, target, |row| row.get(0)).ok_or_else(super::super::database_error)?;
    for e in rows {
        let mid = e.get::<_, i64>(0).to_string();
        let author = e.get::<_, i64>(1).to_string();
        let name: &str = e.get(2);
        let global: Option<&str> = e.get(3);
        let text: &str = e.get(4);
        let at: &str = e.get(5);
        if wire["reported_message_id"] == mid {
            out["reported_profile_snapshot"]["member"] = json!({"guild_id":out["reported_guild_id"],"nick":e.get::<_,Option<&str>>(6),"joined_at":e.get::<_,Option<&str>>(7),"avatar":null,"banner":null,"pronouns":null,"bio":null});
        }
        captured.push(json!({"id":mid,"channel_id":out["reported_channel_id"],"guild_id":out["reported_guild_id"],
 "content":text,"timestamp":at,"author_id":author,"author_username":name,"author_discriminator":"0000",
 "author_global_name":global,"author_avatar":null,"author_bot":false,"webhook_id":null,
 "attachments":[],"missing_attachments":[]}));
        if let Some(raw) = e.get::<_, Option<&str>>(8)
            && let Ok(m) = serde_json::from_str::<Value>(raw)
            && m["author"]["id"] == author
            && m["content"] == text
            && m["edited_timestamp"].is_null()
            && let Some(flags) = m["author"]["flags"]
                .as_u64()
                .filter(|n| *n <= i32::MAX as u64)
        {
            live.push(json!({"id":mid,"channel_id":out["reported_channel_id"],"content":text,"timestamp":at,
 "author":{"id":author,"username":name,"global_name":global,"discriminator":"0000","avatar":null,"avatar_color":null,"flags":flags},
 "type":0,"flags":0,"edited_timestamp":null,"pinned":m["pinned"].as_bool(),"mention_everyone":false,"tts":false,
 "mentions":[],"mention_roles":[],"embeds":[],"attachments":[],"stickers":[]}));
        }
    }
    out["message_context"] = Value::Array(captured);
    out["message_responses"] = Value::Array(live);
    Ok(())
}
// Input is ordered by message ID. ReportService.gatherMessageContext reverses
// only the earlier history, leaving the later history newest first.
fn order_context<T>(rows: &mut [T], target: i64, id: impl Fn(&T) -> i64) -> Option<()> {
    let pivot = rows.iter().position(|row| id(row) == target)?;
    rows[pivot + 1..].reverse();
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_account_excludes_contact_data_and_unrelated_fields() {
        let v = account(
            &json!({"report_id":"123","reporter_email":"fixture@example.invalid","notes":[],"flow":{"steps":[],"extra":"private"},"extra":"private"}),
        );
        assert_eq!(v["report_id"], "123");
        assert!(v["reporter_email"].is_null());
        assert!(
            v.get("notes").is_none()
                && v.get("extra").is_none()
                && v["flow"].get("extra").is_none()
        );
    }
    #[test]
    fn report_window_keeps_earlier_chronology_and_later_history_order() {
        let mut ids = [1, 2, 3, 4, 5];
        assert_eq!(order_context(&mut ids, 3, |id| *id), Some(()));
        assert_eq!(ids, [1, 2, 3, 5, 4]);
        assert_eq!(order_context(&mut [1, 2], 3, |id| *id), None);
        assert_eq!(order_context(&mut [3], 3, |id| *id), Some(()));
    }
    #[test]
    fn exact_positive_identifier() {
        assert!(report_id("123").is_ok_and(|n| n == 123));
        assert!(report_id("0").is_err());
        assert!(report_id("missing").is_err());
    }
}
