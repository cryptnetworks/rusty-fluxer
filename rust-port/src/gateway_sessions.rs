// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    auth_sessions::token_hash,
    gateway_handshake::{Close, Resume},
    gateway_payload::encode_dispatch_json,
    local_auth::{Account, LocalAuth},
};
use axum::extract::ws::Utf8Bytes;
use ctutils::CtEq as _;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::oneshot, task::AbortHandle, time::Instant};

const MAX_SESSIONS: usize = 256;
const RESUME_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REPLAY_ENTRIES: usize = 4096;
const MAX_REPLAY_BYTES: usize = 16_777_216;
const MAX_REPLAY_ENTRY_BYTES: usize = 2_097_152;
const REPLAY_ENTRY_OVERHEAD: usize = 64;

pub(crate) const INVALID_TOKEN: Close = Close {
    code: 4004,
    reason: "Invalid token",
};
pub(crate) const INVALID_SEQUENCE: Close = Close {
    code: 4007,
    reason: "Invalid sequence",
};
pub(crate) const SESSION_START_FAILED: Close = Close {
    code: 4000,
    reason: "Session start failed",
};
const TOO_MANY_SESSIONS: Close = Close {
    code: 4008,
    reason: "Too many sessions",
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Presence {
    pub(crate) status: &'static str,
    pub(crate) afk: bool,
    pub(crate) mobile: bool,
}

struct ReplayEntry {
    sequence: i64,
    size: usize,
    wire: Utf8Bytes,
}

struct Dispatches {
    sequence: i64,
    acknowledged: i64,
    floor: i64,
    bytes: usize,
    entries: VecDeque<ReplayEntry>,
}

impl Dispatches {
    fn after_ready() -> Self {
        Self {
            sequence: 1,
            acknowledged: 0,
            floor: 0,
            bytes: 0,
            entries: VecDeque::new(),
        }
    }

    fn dispatch(&mut self, event: &str, data: &Value) -> Utf8Bytes {
        self.sequence += 1;
        let data = data.to_string();
        let frame: Utf8Bytes = encode_dispatch_json(self.sequence, event, &data).into();
        if matches!(
            event,
            "GUILD_MEMBERS_CHUNK"
                | "GUILD_MEMBER_LIST_UPDATE"
                | "GUILD_SYNC"
                | "THREAD_LIST_SYNC"
                | "THREAD_MEMBER_LIST_UPDATE"
        ) {
            return frame;
        }
        let size = data.len() + event.len() + REPLAY_ENTRY_OVERHEAD;
        if size > MAX_REPLAY_ENTRY_BYTES {
            self.floor = self.sequence;
            return frame;
        }
        self.bytes += size;
        self.entries.push_back(ReplayEntry {
            sequence: self.sequence,
            size,
            wire: frame.clone(),
        });
        while self.entries.len() > MAX_REPLAY_ENTRIES || self.bytes > MAX_REPLAY_BYTES {
            let removed = self.entries.pop_front().expect("replay limit exceeded");
            self.bytes -= removed.size;
            self.floor = self.floor.max(removed.sequence);
        }
        frame
    }

    fn acknowledge(&mut self, sequence: i64) {
        self.acknowledged = self.acknowledged.max(sequence.min(self.sequence));
        while self
            .entries
            .front()
            .is_some_and(|entry| entry.sequence <= self.acknowledged)
        {
            self.bytes -= self.entries.pop_front().expect("acknowledged entry").size;
        }
    }

    fn replay(&self, sequence: i128) -> Result<Option<Vec<Utf8Bytes>>, Close> {
        if sequence > i128::from(self.sequence) || sequence < i128::from(self.acknowledged) {
            return Err(INVALID_SEQUENCE);
        }
        if sequence < i128::from(self.floor) {
            return Ok(None);
        }
        let mut frames: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| i128::from(entry.sequence) > sequence)
            .map(|entry| entry.wire.clone())
            .collect();
        frames.push(encode_dispatch_json(self.sequence, "RESUMED", "{}").into());
        Ok(Some(frames))
    }
}

pub(crate) enum Signal {
    Replaced,
    Revoked,
}

struct Owner {
    generation: u64,
    signal: oneshot::Sender<Signal>,
}

enum Link {
    Attached(Owner),
    Detached {
        generation: u64,
        until: Instant,
        expiry: AbortHandle,
    },
}

impl Link {
    fn expired(&self, now: Instant) -> bool {
        matches!(self, Self::Detached { until, .. } if now >= *until)
    }
}

struct Session {
    digest: [u8; 32],
    presence: Presence,
    force_invisible: bool,
    dispatches: Dispatches,
    link: Link,
}

impl Session {
    fn presence_rows(&self, id: &str) -> Value {
        let Presence {
            status,
            afk,
            mobile,
        } = self.presence;
        let status = if self.force_invisible && status != "offline" {
            "invisible"
        } else {
            status
        };
        let aggregate_mobile = status == "online" && mobile;
        json!([
            {"session_id": "all", "status": status, "afk": afk && !aggregate_mobile, "mobile": aggregate_mobile},
            {"session_id": id, "status": status, "afk": afk, "mobile": mobile},
        ])
    }
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<Arc<str>, Session>,
    generation: u64,
}

#[derive(Default)]
pub(crate) struct GatewaySessions(Mutex<Registry>);

pub(crate) struct Attachment {
    registry: Arc<GatewaySessions>,
    pub(crate) id: Arc<str>,
    generation: u64,
    pub(crate) signal: oneshot::Receiver<Signal>,
}

impl Registry {
    fn connect(&mut self, registry: &Arc<GatewaySessions>, id: Arc<str>) -> (Owner, Attachment) {
        self.generation += 1;
        let generation = self.generation;
        let (notify, signal) = oneshot::channel();
        (
            Owner {
                generation,
                signal: notify,
            },
            Attachment {
                registry: Arc::clone(registry),
                id,
                generation,
                signal,
            },
        )
    }
}

impl GatewaySessions {
    pub(crate) fn start(
        self: &Arc<Self>,
        auth: &LocalAuth,
        digest: [u8; 32],
        mut presence: Presence,
    ) -> Result<(Attachment, Arc<Account>, Value), Close> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| SESSION_START_FAILED)?;
        let id: Arc<str> = format!("{:032X}", u128::from_be_bytes(random)).into();
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        // Serialize admission with notification after durable HTTP logout.
        let account = auth
            .gateway_account(&digest)
            .map_err(|_| SESSION_START_FAILED)?
            .ok_or(INVALID_TOKEN)?;
        let seed = account.gateway_ready.as_ref().ok_or(SESSION_START_FAILED)?;
        if state.sessions.len() >= MAX_SESSIONS {
            let now = Instant::now();
            state
                .sessions
                .retain(|_, session| !session.link.expired(now));
            if state.sessions.len() >= MAX_SESSIONS {
                return Err(TOO_MANY_SESSIONS);
            }
        }
        if state.sessions.contains_key(&id) {
            return Err(SESSION_START_FAILED);
        }
        let settings_status = seed["user_settings"]["status"].as_str();
        presence.status = match (presence.status, settings_status) {
            ("online", Some("idle")) => "idle",
            ("online", Some("dnd")) => "dnd",
            ("online", Some("invisible")) => "invisible",
            ("online", Some("offline")) => "offline",
            (requested, _) => requested,
        };
        let (owner, attachment) = state.connect(self, Arc::clone(&id));
        let session = Session {
            digest,
            presence,
            force_invisible: settings_status == Some("invisible"),
            dispatches: Dispatches::after_ready(),
            link: Link::Attached(owner),
        };
        let rows = session.presence_rows(&id);
        state.sessions.insert(id, session);
        Ok((attachment, account, rows))
    }

    pub(crate) fn resume(
        self: &Arc<Self>,
        resume: Resume<'_>,
    ) -> Result<Option<(Attachment, Vec<Utf8Bytes>)>, Close> {
        if resume.session_id.len() != 32 {
            return Ok(None);
        }
        let digest = token_hash(resume.token);
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        let Some((id, session)) = state.sessions.get_key_value(resume.session_id) else {
            return Ok(None);
        };
        if session.link.expired(Instant::now()) {
            state.sessions.remove(resume.session_id);
            return Ok(None);
        }
        if !bool::from(session.digest.ct_eq(&digest)) {
            return Err(INVALID_TOKEN);
        }
        let Some(replay) = session.dispatches.replay(resume.sequence)? else {
            return Ok(None);
        };
        let id = Arc::clone(id);
        let (owner, socket) = state.connect(self, id);
        let session = state
            .sessions
            .get_mut(resume.session_id)
            .expect("session found");
        match std::mem::replace(&mut session.link, Link::Attached(owner)) {
            Link::Attached(previous) => {
                let _ = previous.signal.send(Signal::Replaced);
            }
            Link::Detached { expiry, .. } => expiry.abort(),
        }
        Ok(Some((socket, replay)))
    }

    pub(crate) fn revoke(&self, digest: &[u8; 32]) {
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        for (_, session) in state
            .sessions
            .extract_if(|_, session| session.digest == *digest)
        {
            match session.link {
                Link::Attached(owner) => {
                    let _ = owner.signal.send(Signal::Revoked);
                }
                Link::Detached { expiry, .. } => expiry.abort(),
            }
        }
    }
}

impl Attachment {
    fn owns(&self, session: &Session) -> bool {
        matches!(&session.link, Link::Attached(owner) if owner.generation == self.generation)
    }

    pub(crate) fn acknowledge(&self, sequence: i64) {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        if let Some(session) = state
            .sessions
            .get_mut(&self.id)
            .filter(|session| self.owns(session))
        {
            session.dispatches.acknowledge(sequence);
        }
    }

    pub(crate) fn update_presence(&self, presence: Presence) -> Option<Utf8Bytes> {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        let session = state
            .sessions
            .get_mut(&self.id)
            .filter(|session| self.owns(session))?;
        if session.presence == presence {
            return None;
        }
        session.presence = presence;
        let rows = session.presence_rows(&self.id);
        Some(session.dispatches.dispatch("SESSIONS_REPLACE", &rows))
    }

    pub(crate) fn close_cleanly(&self) {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        if state
            .sessions
            .get(&self.id)
            .is_some_and(|session| self.owns(session))
        {
            state.sessions.remove(&self.id);
        }
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        let Some(session) = state
            .sessions
            .get_mut(&self.id)
            .filter(|session| self.owns(session))
        else {
            return;
        };
        let deadline = Instant::now() + RESUME_TIMEOUT;
        let generation = self.generation;
        let registry = Arc::downgrade(&self.registry);
        let id = Arc::clone(&self.id);
        let timer = tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(registry) = registry.upgrade() {
                let mut state = registry.0.lock().expect("Gateway registry poisoned");
                if state.sessions.get(&id).is_some_and(|session| {
                    matches!(session.link, Link::Detached { generation: current, .. } if current == generation)
                }) {
                    state.sessions.remove(&id);
                }
            }
        });
        session.link = Link::Detached {
            generation,
            until: deadline,
            expiry: timer.abort_handle(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_tracks_acknowledgements_evictions_and_unbuffered_events() {
        let mut dispatches = Dispatches::after_ready();
        dispatches.dispatch("GUILD_MEMBERS_CHUNK", &Value::Null);
        for _ in 0..=MAX_REPLAY_ENTRIES {
            dispatches.dispatch("SESSIONS_REPLACE", &Value::Null);
        }
        assert_eq!(dispatches.entries.len(), MAX_REPLAY_ENTRIES);
        assert!(dispatches.replay(2).unwrap().is_none());
        let frames = dispatches.replay(3).unwrap().unwrap();
        assert_eq!(frames.len(), MAX_REPLAY_ENTRIES + 1);
        assert_eq!(
            frames[0].as_str(),
            r#"{"op":0,"t":"SESSIONS_REPLACE","s":4,"d":null}"#
        );
        let tail = dispatches.sequence;
        dispatches.acknowledge(tail + 1);
        dispatches.acknowledge(tail - 2);
        assert_eq!(
            dispatches.replay(i128::from(tail - 1)),
            Err(INVALID_SEQUENCE)
        );
        assert!(dispatches.entries.is_empty());
        assert_eq!(dispatches.bytes, 0);
        assert_eq!(
            dispatches.replay(i128::from(tail)).unwrap().unwrap().len(),
            1
        );
    }

    #[test]
    fn replay_byte_budget_marks_oversized_entries_and_evicted_ranges() {
        let mut dispatches = Dispatches::after_ready();
        let large = Value::String("x".repeat(1024 * 1024));
        for _ in 0..16 {
            dispatches.dispatch("EVENT", &large);
        }
        assert!(dispatches.bytes <= MAX_REPLAY_BYTES);
        assert_eq!(dispatches.floor, 2);
        assert!(dispatches.replay(1).unwrap().is_none());
        dispatches.dispatch("EVENT", &Value::String("x".repeat(MAX_REPLAY_ENTRY_BYTES)));
        assert!(dispatches.replay(17).unwrap().is_none());
        assert_eq!(dispatches.replay(18).unwrap().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_expires_detached_sessions_and_leaves_resumed_sessions_owned() {
        let sessions = Arc::new(GatewaySessions::default());
        let id: Arc<str> = "0123456789ABCDEF0123456789ABCDEF".into();
        let digest = token_hash("disposable-token");
        let initial = {
            let mut state = sessions.0.lock().unwrap();
            let (owner, socket) = state.connect(&sessions, Arc::clone(&id));
            state.sessions.insert(
                Arc::clone(&id),
                Session {
                    digest,
                    presence: Presence {
                        status: "online",
                        afk: false,
                        mobile: false,
                    },
                    force_invisible: false,
                    dispatches: Dispatches::after_ready(),
                    link: Link::Attached(owner),
                },
            );
            socket
        };
        let resume = || Resume {
            token: "disposable-token",
            session_id: &id,
            sequence: 1,
        };
        drop(initial);
        tokio::time::advance(RESUME_TIMEOUT - Duration::from_secs(1)).await;
        let (replacement, _) = sessions.resume(resume()).unwrap().unwrap();
        tokio::time::advance(RESUME_TIMEOUT).await;
        assert!(sessions.0.lock().unwrap().sessions.contains_key(&id));
        drop(replacement);
        tokio::task::yield_now().await;
        tokio::time::advance(RESUME_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(sessions.0.lock().unwrap().sessions.is_empty());
        assert!(sessions.resume(resume()).unwrap().is_none());
    }
}
