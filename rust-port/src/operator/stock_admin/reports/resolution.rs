// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single staff decision on supported account evidence. No delivery impersonation.
use super::{AdminState, Failure, access_digest, actor, check_read_quota, detail, response, run};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::Value;

fn invalid() -> Failure {
    Failure::api(
        StatusCode::BAD_REQUEST,
        "INVALID_FORM_BODY",
        "Invalid report resolution",
    )
}
fn missing() -> Failure {
    Failure::api(StatusCode::NOT_FOUND, "UNKNOWN_REPORT", "Unknown report.")
}
fn closed() -> Failure {
    Failure::api(
        StatusCode::BAD_REQUEST,
        "REPORT_ALREADY_RESOLVED",
        "Report already resolved.",
    )
}
fn unavailable() -> Failure {
    Failure::api(
        StatusCode::SERVICE_UNAVAILABLE,
        "FEATURE_TEMPORARILY_DISABLED",
        "Reporter delivery is unavailable.",
    )
}

struct Decision<'a> {
    resolution: &'a str,
    outcome: Option<&'a str>,
    duplicate: Option<i64>,
    notify: bool,
    comment: Option<&'a str>,
}
fn parse(id: i64, v: &Value) -> Result<Decision<'_>, Failure> {
    if v["status"] != "resolved"
        || v.as_object().is_none_or(|m| {
            m.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "status"
                        | "resolution"
                        | "outcome"
                        | "duplicate_of"
                        | "notify_reporter"
                        | "public_comment"
                )
            })
        })
    {
        return Err(invalid());
    }
    let text = |key: &str| {
        v.get(key)
            .map(|x| x.as_str().ok_or_else(invalid))
            .transpose()
    };
    let resolution = text("resolution")?.ok_or_else(invalid)?;
    let duplicate = text("duplicate_of")?.map(detail::report_id).transpose()?;
    let outcome = match (resolution, text("outcome")?, duplicate) {
        ("no_violation", None | Some("no_violation"), None) => Some("no_violation"),
        ("actioned", Some(o @ ("removed" | "warned" | "restricted" | "action_taken")), None) => {
            Some(o)
        }
        ("duplicate", None, Some(other)) if other != id => None,
        _ => return Err(invalid()),
    };
    let notify = v
        .get("notify_reporter")
        .map(|x| x.as_bool().ok_or_else(invalid))
        .transpose()?
        .unwrap_or(true);
    let comment = text("public_comment")?.filter(|s| !s.is_empty());
    if comment.is_some_and(|s| s.chars().count() > 512 || s.contains('\0')) {
        return Err(invalid());
    }
    Ok(Decision {
        resolution,
        outcome,
        duplicate,
        notify,
        comment,
    })
}

pub(in crate::operator::stock_admin) async fn resolve(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let digest = access_digest(&headers)?;
    if headers.contains_key("origin") && !state.origin.permits_submit(&headers) {
        return Err(Failure::api(
            StatusCode::FORBIDDEN,
            "MISSING_PERMISSIONS",
            "Invalid request origin",
        ));
    }
    if !headers
        .get("content-type")
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.split(';').next())
        .is_some_and(|x| x.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(invalid());
    }
    let result = run(state, move |client| decide(client, &digest, &raw, &body)).await?;
    Ok(response(result))
}

fn decide(
    client: &mut postgres::Client,
    digest: &[u8; 32],
    raw: &str,
    body: &[u8],
) -> Result<Value, Failure> {
    let mut tx = client.transaction()?;
    tx.batch_execute("SET LOCAL statement_timeout='1500ms'")?;
    let user = actor(&mut tx, digest)?;
    if user.get::<_, Option<bool>>("report_resolve") != Some(true)
        || user.get::<_, Option<bool>>("report_view") != Some(true)
    {
        return Err(Failure::api(
            StatusCode::FORBIDDEN,
            "MISSING_ACL",
            "Missing required ACL",
        ));
    }
    let who: i64 = user.get(0);
    check_read_quota(&mut tx, who)?;
    let id = detail::report_id(raw)?;
    let v: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    let d = parse(id, &v)?;
    let log = super::super::audit::next(&mut tx)?;
    let row = tx
        .query_opt(detail::SELECT_DETAIL, &[&id])?
        .ok_or_else(missing)?;
    if row.get::<_, i16>(1) != 0 {
        return Err(closed());
    }
    if row
        .get::<_, Value>(3)
        .as_array()
        .is_none_or(|a| a.len() > 100)
    {
        return Err(invalid());
    }
    let original;
    let outcome = if let Some(other) = d.duplicate {
        let target=tx.query_opt("SELECT r.status,d.outcome,d.report_id IS NOT NULL
 FROM rusty_fluxer_stock_admin_reports r LEFT JOIN rusty_fluxer_report_resolutions d USING(report_id)
 WHERE r.report_id=$1",&[&other])?.ok_or_else(missing)?;
        original = target.get::<_, Option<String>>(1);
        if target.get::<_, i16>(0) != 0 && !target.get::<_, bool>(2) {
            return Err(unavailable());
        }
        original.as_deref()
    } else {
        d.outcome
    };
    // notify_reporter controls sharing the comment, never whether delivery is required.
    if outcome.is_some() {
        let wire: Value = row.get(0);
        let reporter = detail::report_id(wire["reporter_id"].as_str().ok_or_else(unavailable)?)?;
        if tx
            .query_opt(
                "SELECT account_id FROM rusty_fluxer_ordinary_accounts WHERE account_id=$1",
                &[&reporter],
            )?
            .is_some()
        {
            return Err(unavailable());
        }
    }
    let (public, internal) = if d.notify {
        (d.comment, None)
    } else {
        (None, d.comment)
    };
    if tx.execute("INSERT INTO rusty_fluxer_report_resolutions(report_id,log_id,actor_id,resolution,duplicate_of,outcome,notify_reporter,public_comment,internal_comment)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(report_id) DO NOTHING",&[&id,&log,&who,&d.resolution,&d.duplicate,&outcome,&d.notify,&public,&internal])?!=1{return Err(closed())}
    let out=tx.query_one("SELECT jsonb_build_object('report_id',report_id::text,'status',status,'resolved_at',wire->'resolved_at','public_comment',wire->'public_comment') FROM rusty_fluxer_effective_reports WHERE report_id=$1",&[&id])?.get::<_,Value>(0);
    tx.commit()?;
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn stock_choices() {
        let mut v = json!({"status":"resolved","resolution":"duplicate","duplicate_of":"12"});
        assert!(parse(12, &v).is_err());
        assert!(parse(11, &v).is_ok_and(|d| d.notify && d.duplicate == Some(12)));
        v["outcome"] = json!("removed");
        assert!(parse(11, &v).is_err());
        v["resolution"] = json!("actioned");
        assert!(parse(11, &v).is_err());
        v.as_object_mut().unwrap().remove("duplicate_of");
        assert!(parse(11, &v).is_ok());
        v["resolution"] = json!("no_violation");
        assert!(parse(11, &v).is_err());
    }
    #[test]
    fn comment_policy() {
        let mut v = json!({"status":"resolved","resolution":"no_violation","public_comment":"staff only","notify_reporter":false});
        assert!(parse(11, &v).is_ok_and(|d| !d.notify && d.outcome == Some("no_violation")));
        v["public_comment"] = json!("x".repeat(513));
        assert!(parse(11, &v).is_err());
    }
}
