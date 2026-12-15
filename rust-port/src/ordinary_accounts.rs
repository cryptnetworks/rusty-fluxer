// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL accounts provisioned by the local operator maintenance command.

use crate::{
    local_auth::normalized,
    operator::{
        bootstrap::read_private_file,
        secrets::{password_hash, valid_password},
    },
    pg_storage::{PgStorage, allocate_snowflake},
};
use postgres::Client;
use std::{ffi::OsString, io, path::Path};

// The local authentication service holds a single immutable account snapshot.
pub(crate) const SNAPSHOT_LIMIT: i64 = 4096;

pub(crate) struct OrdinaryAccount {
    pub(crate) id: u64,
    pub(crate) username: String,
    pub(crate) password_phc: String,
    pub(crate) email: Option<String>,
    pub(crate) global_name: Option<String>,
    pub(crate) bio: Option<String>,
    pub(crate) pronouns: Option<String>,
    pub(crate) accent_color: Option<i32>,
    pub(crate) birth_date: Option<String>,
    pub(crate) theme: Option<String>,
}

/// Load the complete production account snapshot, or fail if it exceeds capacity.
pub(crate) fn load(storage: &PgStorage) -> io::Result<Vec<OrdinaryAccount>> {
    storage.call(|client| {
        let rows = client
            .query(
                "SELECT account_id, username, password_phc, email, global_name, birth_date::text, theme,
                        bio, pronouns, accent_color
                 FROM rusty_fluxer_ordinary_accounts
                 ORDER BY account_id LIMIT $1",
                &[&(SNAPSHOT_LIMIT + 1)],
            )
            .map_err(|_| database_error())?;
        if rows.len() as i64 > SNAPSHOT_LIMIT {
            return Err(capacity_reached());
        }
        rows.into_iter()
            .map(|row| {
                let id: i64 = row.try_get(0).map_err(|_| database_error())?;
                Ok(OrdinaryAccount {
                    id: u64::try_from(id).map_err(|_| database_error())?,
                    username: row.try_get(1).map_err(|_| database_error())?,
                    password_phc: row.try_get(2).map_err(|_| database_error())?,
                    email: row.try_get(3).map_err(|_| database_error())?,
                    global_name: row.try_get(4).map_err(|_| database_error())?,
                    birth_date: row.try_get(5).map_err(|_| database_error())?,
                    theme: row.try_get(6).map_err(|_| database_error())?,
                    bio: row.try_get(7).map_err(|_| database_error())?,
                    pronouns: row.try_get(8).map_err(|_| database_error())?,
                    accent_color: row.try_get(9).map_err(|_| database_error())?,
                })
            })
            .collect()
    })
}

/// Provision a single ordinary account using the scoped maintenance connection.
pub fn run_cli(client: &mut Client, args: &[OsString]) -> io::Result<()> {
    if let [action, name, address, output] = args
        && action == "issue-verification"
    {
        let username = name
            .to_str()
            .and_then(normalize_username)
            .ok_or_else(usage)?;
        let email = read_email(Path::new(address))?;
        let available:bool=client.query_one("SELECT EXISTS (SELECT FROM rusty_fluxer_browser_setup
            WHERE singleton AND mode='email' AND configured AND owner_account_id IS NOT NULL)
            AND NOT EXISTS (SELECT FROM rusty_fluxer_ordinary_accounts WHERE email=$1 OR username=$2)",
            &[&email,&username]).and_then(|r|r.try_get(0)).map_err(|_|database_error())?;
        if !available {
            return Err(crate::invalid_data("Enrollment unavailable"));
        }
        return crate::mailbox::issue(&username, &email, Path::new(output));
    }
    let (username, password_file, email) = match args {
        [action, username, password] if action == "create" => (username, password, None),
        [action, username, password, flag, path]
            if (action == "create" || action == "create-confirmed") && flag == "--email-file" =>
        {
            let email = read_email(Path::new(path))?;
            (username, password, Some(email))
        }
        _ => return Err(usage()),
    };
    let username = username
        .to_str()
        .and_then(normalize_username)
        .ok_or_else(|| {
            crate::invalid_data("ordinary username needs 1–32 ASCII letters, digits or underscores")
        })?;
    let mut password = read_private_file(Path::new(password_file), 1024)?;
    if !valid_account_password(&password) {
        password.fill(0);
        return Err(crate::invalid_data(
            "use a normalized ordinary account password of at least 12 UTF-8 bytes and at most 256 UTF-16 code units",
        ));
    }
    let phc = password_hash(&password);
    password.fill(0);
    create(
        client,
        &username,
        &phc?,
        email.as_deref(),
        args[0] == "create-confirmed",
    )
}

fn read_email(path: &Path) -> io::Result<String> {
    let input = read_private_file(path, 256)?;
    std::str::from_utf8(&input)
        .ok()
        .and_then(crate::browser_setup::normalize_registration_email)
        .ok_or_else(|| crate::invalid_data("invalid ordinary account email address"))
}

fn valid_account_password(password: &[u8]) -> bool {
    valid_password(password)
        && std::str::from_utf8(password)
            .is_ok_and(|value| value.encode_utf16().count() <= 256 && normalized(value) == value)
}

fn check_identity(mode: &str, has_email: bool) -> io::Result<()> {
    match (mode, has_email) {
        ("email", true) | ("username", false) => Ok(()),
        ("email", false) => Err(crate::invalid_data("email sign-in requires --email-file")),
        _ => Err(crate::invalid_data("email input requires email sign-in")),
    }
}

fn create(
    client: &mut Client,
    username: &str,
    phc: &str,
    email: Option<&str>,
    confirmed: bool,
) -> io::Result<()> {
    let mut tx = client.transaction().map_err(|_| database_error())?;
    let has_owner: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT FROM rusty_fluxer_operator_owner WHERE singleton)",
            &[],
        )
        .and_then(|row| row.try_get(0))
        .map_err(|_| database_error())?;
    if !has_owner {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bootstrap the operator owner before provisioning ordinary accounts",
        ));
    }

    let mode: String = tx
        .query_one(
            "SELECT mode FROM rusty_fluxer_browser_setup WHERE singleton FOR SHARE",
            &[],
        )
        .and_then(|row| row.try_get(0))
        .map_err(|_| database_error())?;
    check_identity(&mode, email.is_some())?;

    // The allocator row also orders concurrent maintenance commands before the capacity check.
    let id = i64::try_from(allocate_snowflake(&mut tx, 0)?).map_err(|_| database_error())?;
    let count: i64 = tx
        .query_one("SELECT count(*) FROM rusty_fluxer_ordinary_accounts", &[])
        .and_then(|row| row.try_get(0))
        .map_err(|_| database_error())?;
    if count >= SNAPSHOT_LIMIT {
        return Err(capacity_reached());
    }

    let inserted = tx
        .execute(
            "INSERT INTO rusty_fluxer_ordinary_accounts (account_id, username, password_phc, email)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            &[&id, &username, &phc, &email],
        )
        .map_err(|_| database_error())?;
    if inserted != 1 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "ordinary account username or email already exists",
        ));
    }
    if confirmed {
        crate::mailbox::take(username, email.ok_or_else(usage)?)?;
    }
    tx.commit().map_err(|_| database_error())
}

fn normalize_username(username: &str) -> Option<String> {
    ((1..=32).contains(&username.len())
        && username
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_'))
    .then(|| username.to_ascii_lowercase())
}

fn usage() -> io::Error {
    crate::invalid_data(
        "use --ordinary-account create <username> <password-file> [--email-file <private-file>]",
    )
}

fn capacity_reached() -> io::Error {
    io::Error::other("ordinary account snapshot supports at most 4096 accounts")
}

fn database_error() -> io::Error {
    io::Error::other("ordinary account database operation failed")
}

#[cfg(test)]
mod tests {
    use super::{normalize_username, valid_account_password};

    #[test]
    fn maintenance_account_must_match_instance_identity() {
        assert!(super::check_identity("email", true).is_ok());
        assert!(super::check_identity("username", false).is_ok());
        assert!(super::check_identity("email", false).is_err());
        assert!(super::check_identity("username", true).is_err());
        assert!(super::check_identity("unknown", false).is_err());
        assert_eq!(
            crate::browser_setup::normalize_registration_email("Member@Example.test").as_deref(),
            Some("member@example.test")
        );
        assert!(crate::browser_setup::normalize_registration_email("invalid").is_none());
    }

    #[test]
    fn ordinary_usernames_use_the_chat_identity_and_normalize_ascii_case() {
        assert_eq!(
            normalize_username("New_User99").as_deref(),
            Some("new_user99")
        );
        assert!(normalize_username("a").is_some());
        assert!(normalize_username("").is_none());
        assert!(normalize_username("not-operator.name").is_none());
        assert!(normalize_username("user\u{e9}").is_none());
        assert!(normalize_username(&"a".repeat(33)).is_none());
    }

    #[test]
    fn provisioned_password_can_be_submitted_through_existing_login() {
        assert!(valid_account_password(b"correct example password"));
        assert!(!valid_account_password(b" leading space password"));
        assert!(!valid_account_password(
            "example\u{202e} password".as_bytes()
        ));
        assert!(valid_account_password("🌱".repeat(128).as_bytes()));
        assert!(!valid_account_password("🌱".repeat(129).as_bytes()));
    }
}
