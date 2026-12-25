// TUNABLE PARAMETERS
/// Characters of the admin's address shown on each side of the "…" in the top bar.
pub const ADDRESS_HEAD: usize = 6;
pub const ADDRESS_TAIL: usize = 4;

// Who is using the app (src/iceberg_engine/auth.py): nobody (the Login page), the admin, or one session.
//
// The engine decides the role and refuses every op the role may not call; this module only mirrors it so the
// UI shows the right pages. The admin logs in by signing SNIP-12 typed data in their Starknet wallet (Argent X,
// Braavos) on a page this computer serves to its own browser (`auth.admin.begin` opens it); then `auth.admin.wait`
// is called again and again (each call blocks at most the engine's slice) until the page reports. A session logs in
// with its wallet's name and password (payment.rs, `pw.login`); after any login or logout the role is read again
// with `auth.status`.

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op, Page};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Session,
}

#[derive(Clone)]
pub enum Msg {
    /// Sign in with the Starknet wallet extension in this computer's browser.
    AdminBegin,
    AdminOpen,
    AdminCancel,
    Logout,
    /// Admin sign-in, when the engine knows no RPC to check a login through (auth.status chain.login_rpc.host is
    /// None): a preset chosen, or a URL typed (it may carry an API key: never shown in the trace).
    LoginRpcPreset(String),
    LoginRpcUrl(String),
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::AdminBegin => f.write_str("AdminBegin"),
            Msg::AdminOpen => f.write_str("AdminOpen"),
            Msg::AdminCancel => f.write_str("AdminCancel"),
            Msg::Logout => f.write_str("Logout"),
            Msg::LoginRpcPreset(id) => write!(f, "LoginRpcPreset({id:?})"),
            Msg::LoginRpcUrl(_) => f.write_str("LoginRpcUrl(<hidden>)"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AuOp {
    /// auth.status / auth.logout: the role comes back.
    Status,
    Begin,
    Wait,
    /// open / cancel: nothing to show (the pending wait reports the outcome).
    Quiet,
    /// admin.book: the admin's address book.
    Book,
}

pub struct Auth {
    /// `auth.status`: {role, admin, session: {id, label}, ended, chain}.
    pub status: Option<Value>,
    /// The admin sign-in in progress: its token, and the page version already seen.
    pub token: Option<String>,
    pub seen: i64,
    pub busy: bool,
    /// The admin's address book ({contacts, own, max, error, editable}), read when the admin opens it.
    pub book: Option<Value>,
    /// The RPC chosen on the admin sign-in for the login (a preset id, or a typed URL). Sent with auth.admin.begin
    /// only while the engine knows none; the URL is cleared once sent.
    pub login_preset: Option<String>,
    login_url: String,
}

impl Auth {
    pub fn new() -> Self {
        Auth { status: None, token: None, seen: -1, busy: false, book: None, login_preset: None, login_url: String::new() }
    }

    pub fn login_url(&self) -> &str {
        &self.login_url
    }

    /// What auth.admin.begin is sent as "rpc": None while the engine has a login RPC of its own (or nothing is chosen).
    pub fn login_rpc_choice(&self) -> Option<String> {
        let needed = self.chain().login_rpc.is_some_and(|l| l.host.is_none());
        let url = self.login_url.trim();
        needed.then(|| self.login_preset.clone().or_else(|| (!url.is_empty()).then(|| url.to_owned()))).flatten()
    }

    /// The admin can start a login: an RPC to check it through is known or chosen.
    pub fn can_admin_begin(&self) -> bool {
        let needed = self.chain().login_rpc.is_some_and(|l| l.host.is_none());
        !self.busy && self.token.is_none() && (!needed || self.login_rpc_choice().is_some())
    }

    /// Forget the login attempt in progress.
    fn end_attempt(&mut self) {
        self.token = None;
    }

    /// The chain the engine runs on (Starknet Sepolia until `auth.status` says otherwise).
    pub fn chain(&self) -> model::Chain {
        self.status.as_ref().map(model::Chain::from_status).unwrap_or_default()
    }

    pub fn role(&self) -> Option<Role> {
        match self.status.as_ref().and_then(|s| model::s(s, &["role"])) {
            Some("admin") => Some(Role::Admin),
            Some("session") => Some(Role::Session),
            _ => None,
        }
    }

    /// "admin 0x12…ab" or the session wallet's name, for the top bar.
    pub fn who(&self) -> Option<String> {
        let st = self.status.as_ref()?;
        match self.role()? {
            Role::Admin => {
                let a = model::s(st, &["admin"]).unwrap_or("");
                let short = if a.is_ascii() && a.len() > ADDRESS_HEAD + ADDRESS_TAIL { format!("{}…{}", &a[..ADDRESS_HEAD], &a[a.len() - ADDRESS_TAIL..]) } else { model::safe(a) };
                Some(format!("admin {short}"))
            }
            Role::Session => Some(model::safe(model::s(st, &["session", "label"]).unwrap_or("session"))),
        }
    }
}

/// The pages each role sees, in tab order. Logged out: only the login page and the engine.
pub fn pages(auth: &Auth) -> &'static [Page] {
    match auth.role() {
        None => &[Page::Login, Page::Log],
        Some(Role::Admin) => &[Page::Login, Page::Admin, Page::History, Page::Rules, Page::Wallet, Page::Log],
        Some(Role::Session) => &[Page::Run, Page::Query, Page::History, Page::Rules, Page::Wallet, Page::Log],
    }
}

pub fn allowed(app: &App, page: Page) -> bool {
    pages(&app.auth).contains(&page)
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    app.call(Op::Auth(AuOp::Status), "auth.status", json!({}))
}

pub fn load_book(app: &App) -> Task<Message> {
    if !app.ready() || app.auth.role() != Some(Role::Admin) {
        return Task::none();
    }
    app.call(Op::Auth(AuOp::Book), "admin.book", json!({}))
}

fn wait(app: &App) -> Task<Message> {
    match &app.auth.token {
        Some(t) => app.call(Op::Auth(AuOp::Wait), "auth.admin.wait", json!({"token": t, "seen": app.auth.seen})),
        None => Task::none(),
    }
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::AdminBegin => {
            if !app.ready() || app.auth.busy || app.auth.token.is_some() {
                return Task::none();
            }
            let mut params = json!({"via": "browser"});
            if let Some(rpc) = app.auth.login_rpc_choice() {
                params["rpc"] = json!(rpc);
            } else if !app.auth.can_admin_begin() {
                return Task::none();
            }
            app.auth.busy = true;
            app.call(Op::Auth(AuOp::Begin), "auth.admin.begin", params)
        }
        Msg::LoginRpcPreset(id) => {
            app.auth.login_preset = Some(id);
            app.auth.login_url.clear();
            Task::none()
        }
        Msg::LoginRpcUrl(v) => {
            app.auth.login_url = v;
            app.auth.login_preset = None;
            Task::none()
        }
        Msg::AdminOpen => match app.auth.token.clone() {
            Some(t) if app.ready() => app.call(Op::Auth(AuOp::Quiet), "auth.admin.open", json!({"token": t})),
            _ => Task::none(),
        },
        Msg::AdminCancel => match app.auth.token.clone() {
            Some(t) if app.ready() => app.call(Op::Auth(AuOp::Quiet), "auth.admin.cancel", json!({"token": t})),
            _ => {
                app.auth.end_attempt();
                Task::none()
            }
        },
        Msg::Logout => {
            if !app.ready() || app.auth.busy {
                return Task::none();
            }
            app.auth.busy = true;
            app.call(Op::Auth(AuOp::Status), "auth.logout", json!({}))
        }
    }
}

pub fn on_reply(app: &mut App, op: AuOp, r: Result<Value, Failure>) -> Task<Message> {
    match (op, r) {
        (AuOp::Status, Ok(v)) => {
            app.auth.busy = false;
            let st = v.get("auth").cloned().unwrap_or(v);
            apply(app, st)
        }
        (AuOp::Status, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Begin, Ok(v)) => {
            app.auth.busy = false;
            // The engine checked the chosen RPC and keeps it for the login: the typed URL is not kept here.
            app.auth.login_url.clear();
            app.auth.login_preset = None;
            app.auth.token = model::s(&v, &["token"]).map(str::to_owned);
            app.auth.seen = v.get("version").and_then(Value::as_i64).unwrap_or(-1);
            if v.get("opened").and_then(Value::as_bool) != Some(true) {
                let url = model::s(&v, &["url"]).unwrap_or("").to_owned();
                let wallet = app.auth.chain().owner_wallet;
                app.toast(Tone::Warn, format!("Could not open the browser. Open {url} in the browser with {wallet}."));
            }
            wait(app)
        }
        (AuOp::Begin, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Wait, Ok(v)) => {
            // A reply to a login attempt that was since canceled or replaced is ignored.
            if model::s(&v, &["token"]) != app.auth.token.as_deref() {
                return Task::none();
            }
            if v.get("logged_in").and_then(Value::as_bool) == Some(true) {
                app.auth.end_attempt();
                app.toast(Tone::Ok, "Logged in as admin.");
                return match v.get("auth").cloned() {
                    Some(st) => apply(app, st),
                    None => refresh(app),
                };
            }
            let state = model::s(&v, &["state"]).unwrap_or("");
            if matches!(state, "signed" | "rejected" | "canceled" | "expired" | "failed" | "confirmed") {
                app.auth.end_attempt();
                let why = model::s(&v, &["error"]).unwrap_or("The login was not completed.");
                app.toast(Tone::Info, model::safe(why));
                return Task::none();
            }
            app.auth.seen = v.get("version").and_then(Value::as_i64).unwrap_or(app.auth.seen);
            wait(app)
        }
        (AuOp::Wait, Err(e)) => {
            app.auth.end_attempt();
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Quiet, Ok(_)) => Task::none(),
        (AuOp::Quiet, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Book, Ok(v)) => {
            app.auth.book = v.get("book").cloned();
            Task::none()
        }
        (AuOp::Book, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
    }
}

/// A new `auth.status`. When the role, the session or the admin account changed, everything shown for the previous
/// one is dropped (another session's runs, another admin account's wallets) and the first page of the new role opens.
pub fn apply(app: &mut App, v: Value) -> Task<Message> {
    if app.dev_fake {
        return Task::none();
    }
    let before = app.auth.role();
    let id = |a: &Auth| {
        let s = a.status.as_ref()?;
        model::s(s, &["session", "id"]).or_else(|| model::s(s, &["admin"])).map(str::to_owned)
    };
    let old_id = id(&app.auth);
    app.auth.status = Some(v);
    // A session login waits for this status (the role changes here), so its loading screen ends now.
    app.pay.login_pending = false;
    if app.auth.role() == before && id(&app.auth) == old_id {
        return Task::none();
    }
    if before == Some(Role::Admin) && app.auth.role().is_none() {
        // The engine ended the admin login on its own; switch_role below drops every unsaved admin form.
        match app.auth.status.as_ref().and_then(|s| model::s(s, &["ended"])) {
            Some("idle") => app.toast(Tone::Info, "Admin login ended after inactivity. Unsent changes were discarded."),
            _ => {}
        }
    }
    Task::batch([app.switch_role(), crate::payment::refresh(app)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn starknet(role: Option<&str>, host: Option<&str>) -> Auth {
        let mut a = Auth::new();
        a.status = Some(json!({"role": role, "session": {"label": "Spend"}, "chain": {
            "key": "starknet-sepolia", "native": "STRK", "capabilities": ["pause", "send", "send_token"],
            "login_rpc": {"host": host, "presets": [{"id": "devnet", "label": "Local starknet-devnet"}]}}}));
        a
    }

    #[test]
    fn each_role_sees_its_own_pages() {
        assert_eq!(pages(&starknet(None, Some("x"))), &[Page::Login, Page::Log]);
        assert!(pages(&starknet(Some("admin"), Some("x"))).contains(&Page::Admin));
        let session = pages(&starknet(Some("session"), Some("x")));
        assert!(session.contains(&Page::Run) && !session.contains(&Page::Admin));
    }

    #[test]
    fn a_login_rpc_is_sent_only_while_the_engine_knows_none() {
        // Before the engine has answered: no RPC choice is asked for.
        let mut fresh = Auth::new();
        fresh.login_url = "https://x.example/rpc".into();
        assert_eq!(fresh.login_rpc_choice(), None);
        assert!(fresh.can_admin_begin());
        // A known RPC: the login goes through it; nothing chosen here is sent.
        let mut known = starknet(None, Some("rpc.example"));
        known.login_preset = Some("devnet".into());
        assert_eq!(known.login_rpc_choice(), None);
        assert!(known.can_admin_begin());
        // None known: one must be chosen, a preset or a typed URL (the last one picked wins).
        let mut none = starknet(None, None);
        assert!(!none.can_admin_begin());
        none.login_url = "  https://rpc.example/v1/key  ".into();
        assert_eq!(none.login_rpc_choice().as_deref(), Some("https://rpc.example/v1/key"));
        none.login_preset = Some("devnet".into());
        assert_eq!(none.login_rpc_choice().as_deref(), Some("devnet"));
        assert!(none.can_admin_begin());
        none.busy = true;
        assert!(!none.can_admin_begin());
    }

    #[test]
    fn a_typed_login_rpc_never_reaches_the_trace() {
        assert_eq!(format!("{:?}", Msg::LoginRpcUrl("https://rpc.example/v1/SECRET".into())), "LoginRpcUrl(<hidden>)");
        assert_eq!(format!("{:?}", Msg::LoginRpcPreset("devnet".into())), "LoginRpcPreset(\"devnet\")");
    }
}
