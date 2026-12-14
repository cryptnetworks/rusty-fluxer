// SPDX-License-Identifier: AGPL-3.0-or-later
//! Plain guild text only. The stock English form is pinned to 59c8ccd2.
use super::*;
use crate::{local_auth::Account, local_guilds::READ_MESSAGE_HISTORY};

pub(super) const FORM: &str = include_str!("../report_message_en.json");
static PIN: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(FORM).expect("pinned message form"));

fn id(v: &Value) -> Option<i64> {
    let raw = v.as_str()?;
    raw.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| raw.parse().ok())
        .flatten()
        .filter(|n| *n > 0)
}
fn flow(v: &Value) -> Option<Value> {
    let screen = &PIN["screens"]
        .as_array()?
        .iter()
        .find(|x| x["id"] == "root_message")?;
    let opt = screen["options"]
        .as_array()?
        .iter()
        .find(|x| x["id"] == "spam" && x["outcome"]["reason"] == "spam")?;
    if v["revision_hash"] != PIN["revision_hash"]
        || v["locale"] != "en-US"
        || v["steps"] != json!([{"screen_id":"root_message","option_id":"spam"}])
    {
        return None;
    }
    Some(
        json!({"surface":"in_app","locale":"en-US","revision_hash":PIN["revision_hash"],
 "steps":[{"screen_id":screen["id"],"screen_title":screen["title"],"option_id":opt["id"],"option_label":opt["label"],"items":[]}]}),
    )
}
struct Line {
    id: i64,
    author: i64,
    name: String,
    global: Option<String>,
    text: String,
    sent: String,
}
fn plain(key: i64, channel: i64, m: &Value) -> Option<Line> {
    let text = m["content"].as_str()?;
    if id(&m["id"]) != Some(key)
        || id(&m["channel_id"]) != Some(channel)
        || m["type"] != 0
        || m["flags"] != 0
        || m["mention_everyone"] != false
        || !m["webhook_id"].is_null()
        || !m["message_reference"].is_null()
        || [
            "attachments",
            "embeds",
            "stickers",
            "mentions",
            "mention_roles",
        ]
        .iter()
        .any(|k| !m[*k].as_array().is_some_and(Vec::is_empty))
        || !(1..=16384).contains(&text.len())
        || text.contains('\0')
    {
        return None;
    }
    let a = &m["author"];
    Some(Line {
        id: key,
        author: id(&a["id"])?,
        name: a["username"].as_str()?.to_string(),
        global: a["global_name"].as_str().map(str::to_owned),
        text: text.to_owned(),
        sent: m["timestamp"].as_str()?.to_string(),
    })
}

pub(super) struct Evidence {
    pub(super) channel: i64,
    pub(super) message: i64,
    guild: u64,
    guild_name: String,
    channel_name: String,
    lines: Vec<Line>,
    member: Value,
}
impl Evidence {
    pub(super) fn identify(&self, w: &mut Value) {
        w["reported_channel_id"] = json!(self.channel.to_string());
        w["reported_message_id"] = json!(self.message.to_string());
        w["reported_guild_id"] = json!(self.guild.to_string());
        w["reported_guild_name"] = json!(self.guild_name);
        w["reported_channel_name"] = json!(self.channel_name);
    }
    pub(super) fn save(self, tx: &mut postgres::Transaction<'_>, report: i64) -> io::Result<()> {
        let stmt = tx
            .prepare(
                "INSERT INTO rusty_fluxer_report_text_context
 (report_id,channel_id,message_id,author_id,username,global_name,content,sent_at,nick,joined_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8::text::timestamptz,$9,$10::text::timestamptz)",
            )
            .map_err(io::Error::other)?;
        for line in self.lines {
            let member = line.id == self.message;
            let nick = self.member["nick"].as_str().filter(|_| member);
            let joined = self.member["joined_at"].as_str().filter(|_| member);
            tx.execute(
                &stmt,
                &[
                    &report,
                    &self.channel,
                    &line.id,
                    &line.author,
                    &line.name,
                    &line.global,
                    &line.text,
                    &line.sent,
                    &nick,
                    &joined,
                ],
            )
            .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

pub(super) fn submit(auth: &LocalAuth, account: &Account, v: &Value) -> io::Result<Response> {
    let (Some(channel), Some(message)) = (id(&v["channel_id"]), id(&v["message_id"])) else {
        return Ok(invalid());
    };
    if v["steps"].as_array().is_none_or(Vec::is_empty) {
        return Ok(invalid());
    }
    let Some(flow) = flow(v) else {
        return Ok(unavailable());
    };
    let (Some(runtime), Storage::Postgres(db)) = (&auth.guilds, auth.sessions.backend()) else {
        return Ok(unavailable());
    };
    let denied = || failure(S::NOT_FOUND, "UNKNOWN_CHANNEL", "Unknown channel.");
    if !runtime.has_guild_access(account) {
        return Ok(denied());
    }
    // Hold the read guard through commit so an intervening permission change cannot expand evidence.
    let catalog = runtime
        .catalog
        .read()
        .map_err(|_| io::Error::other("Catalog unavailable"))?;
    let Ok(access) = catalog.channel(account.id, channel as u64) else {
        return Ok(denied());
    };
    if !access.is_text() || !access.can(READ_MESSAGE_HISTORY) {
        return Ok(denied());
    }
    let guild = access.guild_id;
    let Ok(g) = catalog.guild(account.id, guild) else {
        return Ok(denied());
    };
    if g["nsfw"] != false
        || g["content_warning_level"] != 0
        || access.wire["nsfw"] != false
        || access.wire["content_warning_level"] != 0
    {
        return Ok(unavailable());
    }
    let mut evidence = Evidence {
        channel,
        message,
        guild,
        guild_name: g["name"].as_str().unwrap_or_default().to_owned(),
        channel_name: access.wire["name"].as_str().unwrap_or_default().to_owned(),
        lines: vec![],
        member: Value::Null,
    };
    let reporter = account.id as i64;
    db.call(move|c|{
 let mut tx=c.transaction().map_err(io::Error::other)?;
 tx.batch_execute("SET LOCAL statement_timeout='1500ms'").map_err(io::Error::other)?;
 // Never include messages from another channel or project full message JSON into Reports.
 let rows=tx.query("SELECT message_id,body FROM (
 (SELECT message_id,body FROM rusty_fluxer_message_rows WHERE channel_id=$1 AND message_id<$2 ORDER BY message_id DESC LIMIT 25)
 UNION ALL (SELECT message_id,body FROM rusty_fluxer_message_rows WHERE channel_id=$1 AND message_id=$2)
 UNION ALL (SELECT message_id,body FROM rusty_fluxer_message_rows WHERE channel_id=$1 AND message_id>$2 ORDER BY message_id LIMIT 25)
 ) AS context ORDER BY message_id",&[&channel,&message]).map_err(io::Error::other)?;
 for row in rows{
 let m:Value=serde_json::from_str(row.get(1))?;
 let Some(line)=plain(row.get(0),channel,&m) else{return Ok(unavailable())};
 evidence.lines.push(line)
 }
 let Some(author)=evidence.lines.iter().find(|l|l.id==message).map(|l|l.author) else{return Ok(failure(S::NOT_FOUND,"UNKNOWN_MESSAGE","Unknown message."))};
 if author==reporter{return Ok(failure(S::BAD_REQUEST,"CANNOT_REPORT_OWN_MESSAGE","Cannot report own message."))}
 let Some(member)=tx.query_opt("SELECT wire FROM rusty_fluxer_guild_members WHERE guild_id=$1 AND account_id=$2",&[&(guild as i64),&author]).map_err(io::Error::other)? else{return Ok(unavailable())};
 evidence.member=member.get(0);
 store(tx,reporter,author,"spam",flow,Some(evidence))
 })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_pinned_message_spam() {
        let mut x = json!({"revision_hash":"ef8f256a7ff16bf4","locale":"en-US","steps":[{"screen_id":"root_message","option_id":"spam"}]});
        assert_eq!(
            flow(&x).unwrap()["steps"][0]["option_label"],
            "Spam or unwanted ads"
        );
        x["steps"][0]["option_id"] = json!("dislike");
        assert!(flow(&x).is_none());
    }
    #[test]
    fn bind_evidence_to_plain_channel_line() {
        let mut m = json!({"channel_id":"42","id":"19","type":0,"flags":0,"mention_everyone":false,"mentions":[],"mention_roles":[],"attachments":[],"embeds":[],"stickers":[],"content":"Example","timestamp":"2026-01-01T00:00:00Z","author":{"id":"24","username":"example"}});
        assert!(plain(19, 42, &m).is_some());
        assert!(plain(19, 43, &m).is_none());
        m["attachments"] = json!([{"filename":"example.txt"}]);
        assert!(plain(19, 42, &m).is_none());
    }
}
