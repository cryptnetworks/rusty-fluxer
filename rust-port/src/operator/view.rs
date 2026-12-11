// SPDX-License-Identifier: AGPL-3.0-or-later

use chrono::{DateTime, SecondsFormat};
use std::fmt::Write as _;

use super::{Origin, db::Panel};

pub(super) const STYLESHEET: &str = r#"
  :root { color-scheme: light dark; font-family: system-ui, sans-serif; line-height: 1.55; }
  body { margin: 0; background: Canvas; color: CanvasText; }
  main { max-width: 55rem; margin: 2.5rem auto; padding: 0 1.25rem; }
  nav { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; margin-bottom: 2rem; }
  nav form { margin: 0 0 0 auto; }
  h1 { line-height: 1.15; }
  h2 { margin: 2rem 0 .5rem; }
  .login { max-width: 24rem; }
  label, input { display: block; }
  input { box-sizing: border-box; width: 100%; padding: .6rem; margin: .35rem 0 1rem; }
  button { font: inherit; padding: .4rem .85rem; cursor: pointer; }
  .alert { border: 1px solid currentColor; padding: .65rem; }
  dl { display: grid; grid-template-columns: minmax(10rem, .8fr) minmax(8rem, 1.2fr); margin: 0; }
  dt, dd { margin: 0; border-bottom: 1px solid GrayText; padding: .55rem .4rem; overflow-wrap: anywhere; }
  dt { font-weight: 600; }
  ol { padding-left: 1.5rem; }
  li + li { margin-top: .45rem; }
  time { color: GrayText; }
  @media (max-width: 32rem) { dl { grid-template-columns: 1fr; } dt { border-bottom: 0; padding-bottom: 0; } }
"#;

pub(super) fn login(message: Option<&str>) -> String {
    let mut body = String::from(r#"<main class="login"><h1>Operator sign-in</h1>"#);
    if let Some(message) = message {
        let _ = write!(
            body,
            r#"<p class="alert" role="alert">{}</p>"#,
            escaped(message)
        );
    }
    body.push_str(r#"
      <form action="/admin/login" method="post">
        <label for="operator-name">Operator username</label>
        <input id="operator-name" name="username" autocomplete="username" required maxlength="32">
        <label for="operator-password">Operator password</label>
        <input id="operator-password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form></main>"#);
    page("Operator sign-in", &body)
}

pub(super) fn dashboard(origin: &Origin, panel: &Panel) -> String {
    let mut body = begin_panel("Operator status", &panel.username);
    if let Some(activity) = &panel.activity {
        body.push_str("<h2>Storage</h2><dl>");
        row(&mut body, "PostgreSQL", "Ready");
        row(
            &mut body,
            "Stored application sessions",
            &format_count(activity.application_sessions),
        );
        row(
            &mut body,
            "Stored channels",
            &format_count(activity.channel_rows),
        );
        row(
            &mut body,
            "Stored messages",
            &format_count(activity.stored_messages),
        );
        body.push_str("</dl><h2>Recent security events</h2>");
        if activity.audit.is_empty() {
            body.push_str("<p>No security events recorded.</p>");
        } else {
            body.push_str("<ol>");
            for (event, seconds) in &activity.audit {
                let time = DateTime::from_timestamp(*seconds, 0).map_or_else(
                    || seconds.to_string(),
                    |time| time.to_rfc3339_opts(SecondsFormat::Secs, true),
                );
                let _ = write!(
                    body,
                    "<li>{} <time>{}</time></li>",
                    escaped(&event.replace('_', " ")),
                    escaped(&time)
                );
            }
            body.push_str("</ol>");
        }
    }
    let _ = write!(
        body,
        "<p>Operator origin <code>{}</code></p>",
        escaped(&origin.text)
    );
    body.push_str("</main>");
    page("Operator status", &body)
}

pub(super) fn configuration(origin: &Origin, panel: &Panel) -> String {
    let mut body = begin_panel("Runtime configuration", &panel.username);
    body.push_str("<dl>");
    row(&mut body, "Operator origin", &origin.text);
    row(
        &mut body,
        "Operator transport",
        if origin.secure {
            "HTTPS"
        } else {
            "Loopback HTTP"
        },
    );
    row(&mut body, "PostgreSQL version", &panel.postgres_version);
    row(&mut body, "Database schema", &panel.database_schema);
    row(
        &mut body,
        "Database connection TLS",
        if panel.database_tls { "On" } else { "Off" },
    );
    row(
        &mut body,
        "Database default transaction mode",
        if panel.database_read_only {
            "Read only"
        } else {
            "Read and write"
        },
    );
    row(
        &mut body,
        "Applied schema migrations",
        &format_count(panel.migrations),
    );
    body.push_str("</dl></main>");
    page("Runtime configuration", &body)
}

fn begin_panel(title: &str, username: &str) -> String {
    format!(
        r#"<main><nav aria-label="Operator panel"><a href="/admin/dashboard">Status</a>
        <a href="/admin/instance-config">Configuration</a>
        <form action="/admin/logout" method="post"><button type="submit">Sign out</button></form></nav>
        <h1>{}</h1><p>Signed in as <strong>{}</strong></p>"#,
        escaped(title),
        escaped(username)
    )
}

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{} | Rusty Fluxer</title><link rel="stylesheet" href="/admin/operator.css">
        </head><body>{body}</body></html>"#,
        escaped(title)
    )
}

fn row(body: &mut String, key: &str, value: &str) {
    let _ = write!(body, "<dt>{}</dt><dd>{}</dd>", escaped(key), escaped(value));
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            value => out.push(value),
        }
    }
    out
}

fn format_count(count: i64) -> String {
    usize::try_from(count).map_or_else(|_| count.to_string(), group_digits)
}

// Reused verbatim from pinned Fluxer fluxer_admin/src/utils/plural.rs for status counters.
fn group_digits(count: usize) -> String {
    let digits = count.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}
