// SPDX-License-Identifier: AGPL-3.0-or-later

use super::{
    BrowserSetup, SetupError, SetupRow, object, operation_failed, read_challenge, read_row,
    response, run, token,
};
use crate::{
    auth_sessions::{generate_token, token_hash},
    local_auth::{LocalAuth, error_json, normalized, valid_username},
    operator::secrets::password_hash,
    ordinary_accounts::{OrdinaryAccount, SNAPSHOT_LIMIT},
    pg_storage::allocate_snowflake,
};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
};
use chrono::{DateTime, Datelike, NaiveDate};
use postgres::{Transaction, error::SqlState};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) async fn available(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    run(&auth, &headers, false, move |auth, _| {
        let given = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
            .find_map(|(key, value)| (key == "username").then(|| value.into_owned()));
        let username = username(given.as_deref())?;
        response(json!({"available": auth.account_id_by_username(&username).is_none()}))
    })
    .await
}

pub(super) async fn register(
    State(auth): State<Arc<LocalAuth>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(&auth, &headers, true, move |auth, setup| {
        let data = object(&body)?;
        let candidate = Candidate::parse(&data)?;
        let supplied = token(&data, false)?;
        let _guard = setup.changes.lock().map_err(|_| operation_failed())?;
        let _credentials = auth.credential_writes.lock().map_err(|_| operation_failed())?;
        let store = Arc::clone(setup);
        let (row, proof) = setup.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            let proof = registration_access(&mut tx, &store, &row, supplied.as_deref())?;
            Ok::<_, SetupError>((row, proof))
        })?;
        let config = setup.config(&row);
        let email = if row.mode == "email" { Some(email(data["email"].as_str())?) } else { None };
        let collect = config["app_public"]["registration"]["collect_date_of_birth"] == true;
        let birth_date = birth_date(collect, data["date_of_birth"].as_str())?;
        let legal = &config["app_public"]["legal"];
        if (legal["terms_url"].as_str().is_some() || legal["privacy_url"].as_str().is_some()) && data["consent"] != true {
            return Err(SetupError::Field("consent", "CONSENT_REQUIRED", "Agree to the instance policies to create an account."));
        }
        let _hashing = auth.password_workers.clone().try_acquire_owned().map_err(|_| SetupError::RateLimited(1))?;
        setup.record_registration()?;
        let password_phc = password_hash(candidate.password.as_bytes())?;
        let token = generate_token()?;
        let session_hash = token_hash(&token);
        let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| operation_failed())?.as_millis().to_string();
        let mut account = OrdinaryAccount {
            id: 0, username: candidate.username, password_phc, email,
            global_name: candidate.global_name, bio: None, pronouns: None, accent_color: None,
            birth_date, theme: candidate.theme,
        };
        let owner = proof.is_some();
        let (account, row) = setup.database.call(move |client| {
            let mut tx = client.transaction().map_err(|_| operation_failed())?;
            let id = i64::try_from(allocate_snowflake(&mut tx, 0)?).map_err(|_| operation_failed())?;
            let count: i64 = tx.query_one("SELECT count(*) FROM rusty_fluxer_ordinary_accounts", &[])
                .and_then(|row| row.try_get(0)).map_err(|_| operation_failed())?;
            if count >= SNAPSHOT_LIMIT { return Err(SetupError::Unavailable); }
            tx.execute(
                "INSERT INTO rusty_fluxer_ordinary_accounts (account_id, username, password_phc, email, global_name, birth_date, theme)
                 VALUES ($1, $2, $3, $4, $5, $6::text::date, $7)",
                &[&id, &account.username, &account.password_phc, &account.email, &account.global_name, &account.birth_date, &account.theme],
            ).map_err(account_insert_error)?;
            if let Some(digest) = proof {
                let claimed: bool = tx.query_one("SELECT rusty_fluxer_claim_browser_owner($1, $2)", &[&digest.as_slice(), &id])
                    .and_then(|result| result.try_get(0)).map_err(|_| operation_failed())?;
                if !claimed { return Err(SetupError::Locked); }
            }
            tx.execute(
                "INSERT INTO rusty_fluxer_auth_sessions (token_hash, user_id, last_used_ms)
                 VALUES ($1, $2::bigint::numeric, $3::text::numeric)", &[&session_hash.as_slice(), &id, &time],
            ).map_err(|_| operation_failed())?;
            account.id = u64::try_from(id).map_err(|_| operation_failed())?;
            let row = read_row(&mut tx)?;
            tx.commit().map_err(|_| operation_failed())?;
            Ok::<_, SetupError>((account, row))
        })?;
        let account = auth.publish_account(account, collect, owner)?;
        if owner { setup.publish(row)?; }
        response(json!({"token":token, "user_id":account.id.to_string(), "user":account.public_profile()}))
    }).await
}

fn registration_access(
    tx: &mut Transaction<'_>,
    setup: &BrowserSetup,
    row: &SetupRow,
    supplied: Option<&str>,
) -> Result<Option<crate::operator::secrets::SecretDigest>, SetupError> {
    if row.lock_reason().is_none() {
        return read_challenge(tx, setup, supplied).map(Some);
    }
    if row.configured() && setup.config(row)["registration"]["mode"] == "open" && supplied.is_none()
    {
        return Ok(None);
    }
    Err(SetupError::Response(Box::new(error_json(
        StatusCode::FORBIDDEN,
        json!({
            "code":"REGISTRATION_CLOSED", "message":"Registration is closed on this instance."
        }),
    ))))
}

struct Candidate {
    username: String,
    password: String,
    global_name: Option<String>,
    theme: Option<String>,
}

impl Candidate {
    fn parse(data: &Value) -> Result<Self, SetupError> {
        let username = username(data["username"].as_str())?;
        let password = data["password"]
            .as_str()
            .map(normalized)
            .filter(|password| valid_password(password))
            .ok_or(SetupError::Field(
                "password",
                "PASSWORD_LENGTH_INVALID",
                "Use 8 to 256 characters for the password.",
            ))?;
        if data["invite_code"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
            || !data["registration_url_code"].is_null()
        {
            return Err(SetupError::Unsupported(
                "Invite and registration links are unavailable during browser registration.",
            ));
        }
        let global_name = optional_string(data, "global_name")?.map(normalized);
        if global_name.as_ref().is_some_and(|value| {
            !(1..=32).contains(&value.encode_utf16().count()) || value.chars().any(char::is_control)
        }) {
            return Err(SetupError::Field(
                "global_name",
                "GLOBAL_NAME_LENGTH_INVALID",
                "Use 1 to 32 characters for the display name.",
            ));
        }
        let theme = optional_string(data, "theme")?
            .filter(|theme| *theme != "system")
            .map(str::to_owned);
        if theme
            .as_deref()
            .is_some_and(|theme| !matches!(theme, "light" | "dark"))
        {
            return Err(SetupError::Field(
                "theme",
                "INVALID_FORMAT",
                "Choose a valid theme.",
            ));
        }
        Ok(Self {
            username,
            password,
            global_name,
            theme,
        })
    }
}

fn optional_string<'a>(data: &'a Value, name: &'static str) -> Result<Option<&'a str>, SetupError> {
    match data.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(SetupError::Field(
            name,
            "INVALID_FORMAT",
            "The provided value is in an invalid format.",
        )),
    }
}

pub(crate) fn valid_password(password: &str) -> bool {
    (8..=256).contains(&password.encode_utf16().count()) && !password.contains(['\0', '\r', '\n'])
}

fn username(given: Option<&str>) -> Result<String, SetupError> {
    let name = given
        .map(str::trim)
        .filter(|name| (1..=32).contains(&name.encode_utf16().count()))
        .ok_or(SetupError::Field(
            "username",
            "USERNAME_LENGTH_INVALID",
            "Use 1 to 32 characters for the username.",
        ))?;
    if !valid_username(name) {
        return Err(SetupError::Field(
            "username",
            "USERNAME_INVALID_CHARACTERS",
            "Usernames can only include letters, numbers and underscores.",
        ));
    }
    let name = name.to_ascii_lowercase();
    if matches!(name.as_str(), "everyone" | "here") {
        return Err(SetupError::Field(
            "username",
            "USERNAME_RESERVED_VALUE",
            "That username is reserved.",
        ));
    }
    if name.contains("fluxer") {
        return Err(SetupError::Field(
            "username",
            "USERNAME_CANNOT_CONTAIN_RESERVED_TERMS",
            "That username includes reserved terms.",
        ));
    }
    Ok(name)
}

pub(super) fn email(given: Option<&str>) -> Result<String, SetupError> {
    let invalid = || {
        SetupError::Field(
            "email",
            "INVALID_EMAIL_FORMAT",
            "Enter a valid email address.",
        )
    };
    let email = given
        .map(normalized)
        .filter(|value| value.len() <= 254)
        .ok_or_else(invalid)?;
    let (local, domain) = email.split_once('@').ok_or_else(invalid)?;
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    let ending = domain.rsplit_once('.').and_then(|(_, ending)| {
        (ending.len() >= 2 && ending.bytes().all(|b| b.is_ascii_alphabetic())).then_some(ending)
    });
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&byte))
        || ending.is_none()
        || !domain.split('.').all(label)
    {
        return Err(invalid());
    }
    Ok(email.to_ascii_lowercase())
}

fn birth_date(collect: bool, input: Option<&str>) -> Result<Option<String>, SetupError> {
    if !collect {
        return Ok(None);
    }
    let Some(value) = input else {
        return Ok(None);
    };
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .ok()
        .filter(|date| date.to_string() == value)
        .ok_or(SetupError::Field(
            "date_of_birth",
            "INVALID_FORMAT",
            "Use a valid date of birth.",
        ))?;
    let today = DateTime::from(SystemTime::now()).date_naive();
    if today.years_since(date).unwrap_or(0) < 13 || date.year() < 1900 {
        return Err(SetupError::Field(
            "date_of_birth",
            "MUST_BE_MINIMUM_AGE",
            "You must be at least 13 years old.",
        ));
    }
    Ok(Some(value.to_owned()))
}

fn account_insert_error(error: postgres::Error) -> SetupError {
    if let Some(details) = error
        .as_db_error()
        .filter(|details| details.code() == &SqlState::UNIQUE_VIOLATION)
    {
        return match details.constraint() {
            Some("rusty_fluxer_ordinary_accounts_username_key") => SetupError::Field(
                "username",
                "USERNAME_ALREADY_TAKEN",
                "That username is already taken.",
            ),
            Some("rusty_fluxer_ordinary_accounts_email_key") => SetupError::Field(
                "email",
                "EMAIL_ALREADY_IN_USE",
                "That email address is already in use.",
            ),
            _ => SetupError::Unavailable,
        };
    }
    SetupError::Unavailable
}

#[cfg(test)]
mod tests {
    use super::{Candidate, birth_date, email, username};
    use serde_json::json;

    #[test]
    fn conservative_username_and_email_validation() {
        assert_eq!(
            username(Some(" Example_28 ")).ok().as_deref(),
            Some("example_28")
        );
        for name in ["HERE", "has.period", "fluxer_team", "a-b"] {
            assert!(username(Some(name)).is_err());
        }
        assert_eq!(
            email(Some("Member+local@Example.Test")).ok().as_deref(),
            Some("member+local@example.test")
        );
        for value in [
            "member@example",
            "bad..dots@example.test",
            "a@x@b.test",
            "a@-test.example",
        ] {
            assert!(email(Some(value)).is_err());
        }
        assert!(birth_date(true, Some("2000-02-30")).is_err());
        assert!(matches!(birth_date(false, Some("2000-02-29")), Ok(None)));
    }

    #[test]
    fn ignores_no_passwordless_account_or_nonempty_invite() {
        assert!(Candidate::parse(&json!({"username":"wizards"})).is_err());
        assert!(Candidate::parse(&json!({"username":"wizards", "password":"example synthetic pass", "invite_code":"needs-wiring"})).is_err());
    }
}
