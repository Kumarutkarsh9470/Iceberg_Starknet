// The secret box on the account page (src/iceberg_engine/vault.py, P0-1's secret-entry channel).
//
// A secret typed into a request is refused (it would reach the planner). This is where it goes instead: sealed
// with the PC account's key, listed by label only. A value is shown again only after the account password, and
// only until Hide, another account or a new reveal. Typed values and passwords are cleared once sent.

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::theme::Tone;

#[derive(Clone)]
pub enum Msg {
    Label(String),
    Value(String),
    Save,
    Delete(String),
    Password(String),
    Reveal(String),
    Hide,
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Label(l) => write!(f, "Label({l:?})"),
            Msg::Value(_) => f.write_str("Value(<hidden>)"),
            Msg::Save => f.write_str("Save"),
            Msg::Delete(l) => write!(f, "Delete({l:?})"),
            Msg::Password(_) => f.write_str("Password(<hidden>)"),
            Msg::Reveal(l) => write!(f, "Reveal({l:?})"),
            Msg::Hide => f.write_str("Hide"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum SOp {
    /// vault.list / delete: the label list comes back.
    List,
    /// vault.put: the list, after a save.
    Put,
    Reveal,
}

#[derive(Default)]
pub struct Secrets {
    /// vault.list: [{label, kind, chars, added}]; None until read for this account.
    pub entries: Option<Vec<Value>>,
    pub label: String,
    value: String,
    password: String,
    /// (label, value) shown after vault.reveal.
    shown: Option<(String, String)>,
    pub busy: bool,
}

impl Secrets {
    pub fn value(&self) -> &str {
        &self.value
    }
    pub fn password(&self) -> &str {
        &self.password
    }
    pub fn shown(&self) -> Option<(&str, &str)> {
        self.shown.as_ref().map(|(l, v)| (l.as_str(), v.as_str()))
    }
    /// Another account, or logged out: nothing of the previous one stays in memory.
    pub fn forget(&mut self) {
        *self = Secrets::default();
    }
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() || app.auth.account().is_none() {
        return Task::none();
    }
    app.call(Op::Secrets(SOp::List), "vault.list", json!({}))
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    let s = &mut app.secrets;
    match msg {
        Msg::Label(v) => s.label = v.chars().take(64).collect(),
        Msg::Value(v) => s.value = v,
        Msg::Password(v) => s.password = v,
        Msg::Hide => s.shown = None,
        Msg::Save => {
            if s.busy || s.label.trim().is_empty() || s.value.is_empty() {
                return Task::none();
            }
            s.busy = true;
            let params = json!({"label": s.label.trim(), "value": std::mem::take(&mut s.value)});
            return app.call(Op::Secrets(SOp::Put), "vault.put", params);
        }
        Msg::Delete(label) => {
            if s.busy {
                return Task::none();
            }
            s.busy = true;
            if s.shown.as_ref().is_some_and(|(l, _)| *l == label) {
                s.shown = None;
            }
            return app.call(Op::Secrets(SOp::List), "vault.delete", json!({"label": label}));
        }
        Msg::Reveal(label) => {
            if s.busy || s.password.is_empty() {
                return Task::none();
            }
            s.busy = true;
            s.shown = None;
            let params = json!({"label": label, "password": std::mem::take(&mut s.password)});
            return app.call(Op::Secrets(SOp::Reveal), "vault.reveal", params);
        }
    }
    Task::none()
}

pub fn on_reply(app: &mut App, op: SOp, r: Result<Value, Failure>) -> Task<Message> {
    app.secrets.busy = false;
    match (op, r) {
        (op @ (SOp::List | SOp::Put), Ok(v)) => {
            if matches!(op, SOp::Put) {
                app.secrets.label.clear();
                app.toast(Tone::Ok, "Secret saved, sealed with this account's key.");
            }
            app.secrets.entries = Some(crate::model::arr(&v, &["entries"]).to_vec());
        }
        (SOp::Reveal, Ok(v)) => {
            let label = crate::model::s(&v, &["label"]).unwrap_or("").to_owned();
            let value = crate::model::s(&v, &["value"]).unwrap_or("").to_owned();
            app.secrets.shown = Some((label, value));
        }
        (_, Err(e)) => app.toast(Tone::Warn, e.message),
    }
    Task::none()
}
