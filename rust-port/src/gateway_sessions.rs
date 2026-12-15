// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::{
    auth_sessions::token_hash,
    gateway_handshake::{Close, Resume},
    gateway_payload::encode_dispatch_json,
    local_auth::{Account, LocalAuth},
    local_guilds::ChannelChange,
};
use axum::extract::ws::Utf8Bytes;
use ctutils::CtEq as _;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::AbortHandle,
    time::Instant,
};

const MAX_SESSIONS: usize = 256;
const RESUME_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REPLAY_ENTRIES: usize = 4096;
const MAX_REPLAY_BYTES: usize = 16_777_216;
const MAX_REPLAY_ENTRY_BYTES: usize = 2_097_152;
const REPLAY_ENTRY_OVERHEAD: usize = 64;
const MAX_PENDING_DISPATCHES: usize = 256;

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
    channel: Option<u64>,
    history_scoped: bool,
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

    #[cfg(test)]
    fn dispatch(&mut self, event: &str, data: &Value) -> Utf8Bytes {
        self.dispatch_json(event, &data.to_string(), None)
    }

    fn dispatch_json(&mut self, event: &str, data: &str, channel: Option<u64>) -> Utf8Bytes {
        self.sequence += 1;
        let frame: Utf8Bytes = encode_dispatch_json(self.sequence, event, data).into();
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
            channel,
            history_scoped: matches!(
                event,
                "MESSAGE_ACK" | "MESSAGE_REACTION_ADD" | "MESSAGE_REACTION_REMOVE"
            ),
        });
        while self.entries.len() > MAX_REPLAY_ENTRIES || self.bytes > MAX_REPLAY_BYTES {
            let removed = self.entries.pop_front().expect("replay limit exceeded");
            self.bytes -= removed.size;
            self.floor = self.floor.max(removed.sequence);
        }
        frame
    }

    fn forget_channel(&mut self, channel: u64, history_only: bool) {
        self.entries.retain(|entry| {
            if entry.channel == Some(channel) && (!history_only || entry.history_scoped) {
                self.floor = self.floor.max(entry.sequence);
                self.bytes -= entry.size;
                false
            } else {
                true
            }
        });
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
    Reconnect,
    Revoked,
}

struct Owner {
    generation: u64,
    signal: Option<oneshot::Sender<Signal>>,
    dispatch: mpsc::Sender<Utf8Bytes>,
}

impl Owner {
    fn notify(&mut self, signal: Signal) {
        if let Some(initial) = self.signal.take() {
            let _ = initial.send(signal);
        }
    }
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
    user_id: u64,
    guild_access: bool,
    digest: [u8; 32],
    presence: Presence,
    force_invisible: bool,
    dispatches: Dispatches,
    link: Link,
}

impl Session {
    fn send(&mut self, event: &str, data: &str, channel: Option<u64>) {
        let frame = self.dispatches.dispatch_json(event, data, channel);
        if let Link::Attached(owner) = &mut self.link
            && let Err(mpsc::error::TrySendError::Full(_)) = owner.dispatch.try_send(frame)
        {
            owner.notify(Signal::Reconnect);
        }
    }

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
    pub(crate) user_id: u64,
    pub(crate) guild_access: bool,
    generation: u64,
    pub(crate) signal: oneshot::Receiver<Signal>,
    pub(crate) dispatch: mpsc::Receiver<Utf8Bytes>,
}

impl Registry {
    fn connect(
        &mut self,
        registry: &Arc<GatewaySessions>,
        id: Arc<str>,
        user_id: u64,
        guild_access: bool,
    ) -> (Owner, Attachment) {
        self.generation += 1;
        let generation = self.generation;
        let (notify, signal) = oneshot::channel();
        let (outbound, dispatch) = mpsc::channel(MAX_PENDING_DISPATCHES);
        (
            Owner {
                generation,
                signal: Some(notify),
                dispatch: outbound,
            },
            Attachment {
                registry: Arc::clone(registry),
                id,
                user_id,
                guild_access,
                generation,
                signal,
                dispatch,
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
        if !auth
            .mark_gateway_started(&account, &digest)
            .map_err(|_| SESSION_START_FAILED)?
        {
            return Err(INVALID_TOKEN);
        }
        let guild_access = auth
            .guilds
            .as_ref()
            .is_none_or(|guilds| guilds.has_guild_access(&account));
        let (owner, attachment) = state.connect(self, Arc::clone(&id), account.id, guild_access);
        let session = Session {
            user_id: account.id,
            guild_access,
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
        let user_id = session.user_id;
        let guild_access = session.guild_access;
        let id = Arc::clone(id);
        let (owner, socket) = state.connect(self, id, user_id, guild_access);
        let session = state
            .sessions
            .get_mut(resume.session_id)
            .expect("session found");
        match std::mem::replace(&mut session.link, Link::Attached(owner)) {
            Link::Attached(mut previous) => previous.notify(Signal::Reconnect),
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
                Link::Attached(mut owner) => owner.notify(Signal::Revoked),
                Link::Detached { expiry, .. } => expiry.abort(),
            }
        }
    }

    pub(crate) fn publish_channel(
        &self,
        channel: u64,
        recipients: &[u64],
        event: &str,
        payload: &Value,
    ) {
        self.publish_to(Some(channel), event, payload, |_, session| {
            session.guild_access && recipients.contains(&session.user_id)
        });
    }

    pub(crate) fn publish_reaction(
        &self,
        channel: u64,
        recipients: &[u64],
        actor: u64,
        source: Option<&str>,
        event: &str,
        payload: &Value,
    ) {
        self.publish_to(Some(channel), event, payload, |id, session| {
            session.guild_access
                && recipients.contains(&session.user_id)
                && !(session.user_id == actor && source == Some(id))
        });
    }

    pub(crate) fn publish_direct_message(
        &self,
        channel: u64,
        participants: &[u64],
        event: &str,
        payload: &Value,
    ) {
        self.publish_to(Some(channel), event, payload, |_, session| {
            participants.contains(&session.user_id)
        });
    }

    pub(crate) fn publish_private_user(
        &self,
        user: u64,
        channel: Option<u64>,
        event: &str,
        payload: &Value,
    ) {
        self.publish_to(channel, event, payload, |_, session| {
            session.user_id == user
        });
    }

    fn publish_to(
        &self,
        channel: Option<u64>,
        event: &str,
        payload: &Value,
        addressed: impl Fn(&str, &Session) -> bool,
    ) {
        let json = payload.to_string();
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        let now = Instant::now();
        for (id, session) in &mut state.sessions {
            if addressed(id, session) && !session.link.expired(now) {
                session.send(event, &json, channel);
            }
        }
    }

    pub(crate) fn publish_guild_update(&self, members: &[u64], payload: &Value) {
        self.publish_to(None, "GUILD_UPDATE", payload, |_, session| {
            session.guild_access && members.binary_search(&session.user_id).is_ok()
        });
    }

    pub(crate) fn publish_guild_create(&self, creator: u64, payload: &Value) {
        let wire = payload.to_string();
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        let now = Instant::now();
        for session in state.sessions.values_mut() {
            if session.user_id == creator && session.guild_access && !session.link.expired(now) {
                session.send("GUILD_CREATE", &wire, None);
            }
        }
    }

    pub(crate) fn publish_channel_change(&self, change: &ChannelChange, created: bool) {
        let mut wire = change.wire.clone();
        wire["guild_id"] = json!(change.guild_id.to_string());
        let wire = wire.to_string();
        let hidden =
            json!({"id":change.channel_id.to_string(),"guild_id":change.guild_id.to_string()})
                .to_string();
        let before: HashSet<_> = change.before.iter().copied().collect();
        let after: HashSet<_> = change.after.iter().copied().collect();
        let mut state = self.0.lock().expect("Gateway registry poisoned");
        let now = Instant::now();
        let channel = Some(change.channel_id);
        for session in state
            .sessions
            .values_mut()
            .filter(|session| session.guild_access && !session.link.expired(now))
        {
            let was_visible = before.contains(&session.user_id);
            let is_visible = after.contains(&session.user_id);
            if was_visible && !is_visible {
                session.dispatches.forget_channel(change.channel_id, false);
                session.send("CHANNEL_DELETE", &hidden, None);
            }
            if is_visible {
                if !was_visible {
                    session.send("CHANNEL_CREATE", &wire, channel);
                }
                if !created {
                    // An overwrite can revoke history while leaving the channel visible.
                    // Require fresh READY if replay would expose old read positions or reactions.
                    session.dispatches.forget_channel(change.channel_id, true);
                    session.send("CHANNEL_UPDATE", &wire, channel);
                }
            }
        }
    }

    pub(crate) fn online_count(&self, members: &[u64]) -> usize {
        let state = self.0.lock().expect("Gateway registry poisoned");
        state
            .sessions
            .values()
            .filter(|session| {
                session.guild_access
                    && matches!(session.link, Link::Attached(_))
                    && !matches!(session.presence.status, "invisible" | "offline")
                    && members.contains(&session.user_id)
            })
            .map(|session| session.user_id)
            .collect::<HashSet<_>>()
            .len()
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

    pub(crate) fn update_presence(&self, presence: Presence) {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        let Some(session) = state
            .sessions
            .get_mut(&self.id)
            .filter(|session| self.owns(session))
        else {
            return;
        };
        if session.presence == presence {
            return;
        }
        session.presence = presence;
        let rows = session.presence_rows(&self.id);
        session.send("SESSIONS_REPLACE", &rows.to_string(), None);
    }

    pub(crate) fn send(&self, event: &str, payload: &Value) {
        let mut state = self.registry.0.lock().expect("Gateway registry poisoned");
        if let Some(session) = state
            .sessions
            .get_mut(&self.id)
            .filter(|session| self.owns(session))
        {
            session.send(event, &payload.to_string(), None);
        }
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

    fn attach_fixture(
        sessions: &Arc<GatewaySessions>,
        id: u64,
        user_id: u64,
        guild_access: bool,
        token: &str,
    ) -> Attachment {
        let id: Arc<str> = format!("{id:032X}").into();
        let mut state = sessions.0.lock().unwrap();
        let (owner, socket) = state.connect(sessions, Arc::clone(&id), user_id, guild_access);
        state.sessions.insert(
            id,
            Session {
                user_id,
                guild_access,
                digest: token_hash(token),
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
    }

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
            let (owner, socket) = state.connect(&sessions, Arc::clone(&id), 1, true);
            state.sessions.insert(
                Arc::clone(&id),
                Session {
                    user_id: 1,
                    guild_access: true,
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

    #[tokio::test]
    async fn guild_create_is_delivered_and_replayed_only_for_eligible_creator_sessions() {
        let sessions = Arc::new(GatewaySessions::default());
        let token = "disposable-guild-creator";
        let attach =
            |id, user_id, guild_access| attach_fixture(&sessions, id, user_id, guild_access, token);
        let mut creator = attach(1, 42, true);
        let detached = attach(2, 42, true);
        let mut outsider = attach(3, 43, true);
        let mut denied = attach(4, 42, false);
        let detached_id = Arc::clone(&detached.id);
        drop(detached);

        sessions.publish_guild_create(42, &json!({"id":"998"}));
        let live = creator.dispatch.try_recv().unwrap();
        assert_eq!(
            live.as_str(),
            r#"{"op":0,"t":"GUILD_CREATE","s":2,"d":{"id":"998"}}"#
        );
        assert!(outsider.dispatch.try_recv().is_err());
        assert!(denied.dispatch.try_recv().is_err());
        let (_resumed, replay) = sessions
            .resume(Resume {
                token,
                session_id: &detached_id,
                sequence: 1,
            })
            .unwrap()
            .unwrap();
        assert_eq!(replay[0], live);
        assert_eq!(replay[1].as_str(), r#"{"op":0,"t":"RESUMED","s":2,"d":{}}"#);
    }

    #[tokio::test]
    async fn direct_close_reaches_only_the_closing_accounts_live_and_resumed_sessions() {
        let sessions = Arc::new(GatewaySessions::default());
        let sender_token = "disposable-dm-closer";
        let mut sender = attach_fixture(&sessions, 1, 42, false, sender_token);
        let mut peer = attach_fixture(&sessions, 2, 43, false, "disposable-dm-peer");
        let detached = attach_fixture(&sessions, 3, 42, false, sender_token);
        let detached_id = Arc::clone(&detached.id);
        drop(detached);

        let channel =
            json!({"id":"998","type":1,"last_message_id":"999","last_pin_timestamp":null});
        sessions.publish_private_user(42, Some(998), "CHANNEL_DELETE", &channel);
        let wire = sender.dispatch.try_recv().unwrap();
        let event: Value = serde_json::from_str(wire.as_str()).unwrap();
        assert_eq!(event["t"], "CHANNEL_DELETE");
        assert_eq!(event["d"], channel);
        assert!(peer.dispatch.try_recv().is_err());
        let (_, replay) = sessions
            .resume(Resume {
                token: sender_token,
                session_id: &detached_id,
                sequence: 1,
            })
            .unwrap()
            .unwrap();
        assert_eq!(replay[0], wire);
    }

    #[tokio::test]
    async fn group_dispatch_reaches_each_member_session_and_excludes_nonmembers() {
        let sessions = Arc::new(GatewaySessions::default());
        let mut sockets = [42, 43, 44, 44, 45]
            .into_iter()
            .enumerate()
            .map(|(i, user)| {
                attach_fixture(&sessions, i as u64 + 1, user, false, "synthetic-group")
            })
            .collect::<Vec<_>>();
        let message = json!({"channel_id":"998","channel_type":3,"content":"group sample"});
        sessions.publish_direct_message(998, &[42, 43, 44], "MESSAGE_CREATE", &message);
        for (i, socket) in sockets.iter_mut().enumerate() {
            if i < 4 {
                let wire = socket.dispatch.try_recv().unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(wire.as_str()).unwrap()["d"],
                    message
                );
            }
            assert!(socket.dispatch.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn direct_dispatch_targets_participants_independently_of_guild_access() {
        let sessions = Arc::new(GatewaySessions::default());
        let sender_token = "disposable-dm-sender";
        let recipient_token = "disposable-dm-recipient";
        let outsider_token = "disposable-dm-outsider";
        let mut sender = attach_fixture(&sessions, 1, 42, false, sender_token);
        let mut recipient = attach_fixture(&sessions, 2, 43, false, recipient_token);
        let mut outsider = attach_fixture(&sessions, 3, 44, true, outsider_token);
        let offline_recipient = attach_fixture(&sessions, 4, 43, false, recipient_token);
        let offline_outsider = attach_fixture(&sessions, 5, 44, true, outsider_token);
        let recipient_id = Arc::clone(&offline_recipient.id);
        let outsider_id = Arc::clone(&offline_outsider.id);
        drop(offline_recipient);
        drop(offline_outsider);

        let relationship = json!({"id": "43", "type": 1});
        sessions.publish_private_user(42, None, "RELATIONSHIP_ADD", &relationship);
        let sender_view = json!({"id": "998", "type": 1, "recipients": [{"id": "43"}]});
        let recipient_view = json!({"id": "998", "type": 1, "recipients": [{"id": "42"}]});
        sessions.publish_private_user(42, Some(998), "CHANNEL_CREATE", &sender_view);
        sessions.publish_private_user(43, Some(998), "CHANNEL_CREATE", &recipient_view);
        let message = json!({"id": "999", "channel_id": "998", "content": "private note"});
        sessions.publish_direct_message(998, &[42, 43], "MESSAGE_CREATE", &message);

        let take = |socket: &mut Attachment| -> Value {
            serde_json::from_str(socket.dispatch.try_recv().unwrap().as_str()).unwrap()
        };
        assert_eq!(take(&mut sender)["d"], relationship);
        assert_eq!(take(&mut sender)["d"], sender_view);
        assert_eq!(take(&mut sender)["d"], message);
        let live_create = recipient.dispatch.try_recv().unwrap();
        let live_message = recipient.dispatch.try_recv().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(live_create.as_str()).unwrap()["d"],
            recipient_view
        );
        assert_eq!(
            serde_json::from_str::<Value>(live_message.as_str()).unwrap()["d"],
            message
        );
        assert!(recipient.dispatch.try_recv().is_err());
        assert!(outsider.dispatch.try_recv().is_err());

        let resume = |token, session_id| {
            sessions.resume(Resume {
                token,
                session_id,
                sequence: 1,
            })
        };
        assert!(matches!(
            resume(outsider_token, &recipient_id),
            Err(INVALID_TOKEN)
        ));
        let (_resumed, replay) = resume(recipient_token, &recipient_id).unwrap().unwrap();
        assert_eq!(replay.len(), 3);
        assert_eq!(&replay[..2], &[live_create, live_message]);
        let (_resumed, replay) = resume(outsider_token, &outsider_id).unwrap().unwrap();
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].as_str(), r#"{"op":0,"t":"RESUMED","s":1,"d":{}}"#);
    }
}
