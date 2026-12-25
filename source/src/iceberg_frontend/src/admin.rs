// TUNABLE PARAMETERS
/// Longest text an admin form field keeps (the engine validates every field again).
pub const FIELD_CHARS: usize = 200;
/// Form defaults: session length in days, the top-up in the native asset (STRK).
pub const DEFAULT_SESSION_DAYS: &str = "30";
pub const DEFAULT_FUND_ETH: &str = "0.05";

// Admin page state and update: several IcebergAccounts, one active (src/iceberg_engine/admin.py, admin_starknet.py).
//
// Local edits (signer limits, the session's address book, the off-chain freeze switch, which wallet is active) are
// engine calls that change files under signer_data/. On-chain owner actions are built by the engine and opened in
// this computer's browser, where the owner's Starknet wallet (Argent X, Braavos) signs them; this module then waits
// on the action (`admin.chain.wait`, one call at a time) until the page or the engine's own RPC reports a final
// state.

use std::collections::HashMap;

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    Label,
    Password,
    Password2,
    PerTx,
    Daily,
    Days,
    Guardian,
    Fund,
    Existing,
    /// Tokens: amount and recipient of an owner token transfer (empty recipient = the admin's account).
    TokenAmount,
    TokenTo,
    /// Owner withdrawal of the native asset (e.g. moving funds to a newly deployed wallet); empty recipient = the
    /// admin's account.
    WithdrawAmount,
    WithdrawTo,
    /// A typed RPC URL: often carries an API key, so it is hidden in the trace like a password.
    Rpc,
    /// A contact the admin adds to the selected session's own address book.
    SbName,
    SbAddress,
    /// The network fee caps, in the native asset, and the owner delay, a whole number of `Admin::delay_unit`.
    FeePerTx,
    FeeDaily,
    Delay,
}

impl Input {
    fn secret(self) -> bool {
        matches!(self, Input::Password | Input::Password2 | Input::Rpc)
    }
}

/// A network a new wallet can be created on (admin.list "chains"). Its id is the engine's, as JSON ("SN_SEPOLIA").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainOpt {
    pub id: Value,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationUnit {
    Minutes,
    Hours,
    Days,
}

impl DurationUnit {
    pub const ALL: [DurationUnit; 3] = [DurationUnit::Minutes, DurationUnit::Hours, DurationUnit::Days];

    pub fn as_str(self) -> &'static str {
        match self {
            DurationUnit::Minutes => "minutes",
            DurationUnit::Hours => "hours",
            DurationUnit::Days => "days",
        }
    }
}

/// Seconds in one `u`.
pub fn unit_seconds(u: DurationUnit) -> u64 {
    match u {
        DurationUnit::Minutes => 60,
        DurationUnit::Hours => 3_600,
        DurationUnit::Days => 86_400,
    }
}

impl std::fmt::Display for DurationUnit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Display for ChainOpt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// On-chain owner actions (signed in the owner's Starknet wallet).
#[derive(Debug, Clone)]
pub enum Owner {
    Deploy,
    /// The native session and every token's limits, in one owner transaction (engine action `apply`).
    Apply,
    Revoke,
    Allow(String, String),
    Disallow(String, String),
    Guardian,
    Pause,
    Unpause,
    Fund,
    /// Owner transfer of the selected token (to the admin's own account unless an address is typed).
    SendToken,
    /// Owner transfer of the native asset out of the account, e.g. to migrate to a new one.
    Withdraw,
    /// IcebergAccount: the network fee caps, the owner delay, and running or cancelling a queued change (its id).
    FeeCaps,
    Delay,
    RunQueued(u64),
    CancelQueued(u64),
}

#[derive(Clone)]
pub enum Msg {
    Refresh,
    Select(String),
    Input(Input, String),
    Chain(ChainOpt),
    DurationUnit(DurationUnit),
    /// The unit the owner delay is typed in.
    DelayUnit(DurationUnit),
    ToggleCreate,
    Create,
    Activate,
    /// `false` asks for confirmation, `true` archives.
    Archive(bool),
    /// `false` asks for confirmation, `true` permanently deletes the wallet.
    Delete(bool),
    /// Add the typed contact to the selected session's address book, or remove one by name.
    AddSessionContact,
    RemoveSessionContact(String),
    /// Off-chain freeze switch on (`true`) or off.
    Freeze(bool),
    UseWallet,
    /// Use an RPC preset (by id) or, with None, the typed URL.
    RpcUse(Option<String>),
    RpcReset,
    Owner(Owner),
    OpenAction,
    CancelAction,
    /// Read the selected wallet's exact on-chain state (`true`, also "refresh"), or hide it.
    Details(bool),
    /// Check the open details with a storage proof anchored in the Starknet state root Ethereum L1 holds
    /// (admin.chain.verify).
    Verify,
    /// Show (`true`) or hide the one-transaction setup form of a wallet that already has a contract.
    SetupOpen(bool),
    /// Tick or untick an address-book contact (by address) for the setup's allowlist.
    SetupRecipient(String),
    /// The token the Tokens forms act on (a symbol from the engine's token list).
    Token(String),
    /// Session limit typed in the setup form for a token: (symbol, `true` for the daily field, text).
    SetupToken(String, bool, String),
    /// The asset whose limits the setup form shows: "" (the native asset) or a token symbol.
    SetupAsset(String),
    /// The asset whose limits the session card edits on a deployed contract: "" (the native asset) or a token symbol.
    LimitsAsset(String),
    /// Token limit typed in the session card: (symbol, `true` for the daily field, text).
    LimitsToken(String, bool, String),
}

/// Passwords never reach the debug trace (ICEBERG_UI_TRACE prints every message).
impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Input(i, _) if i.secret() => write!(f, "Input({i:?}, <hidden>)"),
            Msg::Input(i, v) => write!(f, "Input({i:?}, {v:?})"),
            Msg::Refresh => f.write_str("Refresh"),
            Msg::Select(id) => write!(f, "Select({id})"),
            Msg::Chain(c) => write!(f, "Chain({})", c.id),
            Msg::DurationUnit(u) => write!(f, "DurationUnit({})", u.as_str()),
            Msg::DelayUnit(u) => write!(f, "DelayUnit({})", u.as_str()),
            Msg::Owner(o) => write!(f, "Owner({o:?})"),
            Msg::SetupOpen(b) => write!(f, "SetupOpen({b})"),
            Msg::SetupRecipient(a) => write!(f, "SetupRecipient({a})"),
            Msg::Token(t) => write!(f, "Token({t})"),
            Msg::SetupAsset(t) => write!(f, "SetupAsset({t})"),
            Msg::LimitsAsset(t) => write!(f, "LimitsAsset({t})"),
            Msg::LimitsToken(t, daily, v) => write!(f, "LimitsToken({t}, {daily}, {v:?})"),
            Msg::SetupToken(t, daily, v) => write!(f, "SetupToken({t}, {daily}, {v:?})"),
            Msg::Archive(b) => write!(f, "Archive({b})"),
            Msg::Delete(b) => write!(f, "Delete({b})"),
            Msg::Freeze(b) => write!(f, "Freeze({b})"),
            Msg::AddSessionContact => f.write_str("AddSessionContact"),
            Msg::RemoveSessionContact(n) => write!(f, "RemoveSessionContact({n})"),
            Msg::ToggleCreate => f.write_str("ToggleCreate"),
            Msg::Create => f.write_str("Create"),
            Msg::Activate => f.write_str("Activate"),
            Msg::UseWallet => f.write_str("UseWallet"),
            Msg::RpcUse(Some(id)) => write!(f, "RpcUse({id})"),
            Msg::RpcUse(None) => f.write_str("RpcUse(<typed url>)"),
            Msg::RpcReset => f.write_str("RpcReset"),
            Msg::OpenAction => f.write_str("OpenAction"),
            Msg::CancelAction => f.write_str("CancelAction"),
            Msg::Details(b) => write!(f, "Details({b})"),
            Msg::Verify => f.write_str("Verify"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AOp {
    List,
    Status(String),
    /// A local edit; the string is what to say when it worked.
    Edit(&'static str),
    Create,
    Begin,
    Wait,
    Quiet,
    /// admin.chain.details for (wallet id, request number).
    Details(String, u64),
    /// admin.chain.verify for (wallet id, request number).
    Verify(String, u64),
}

/// The on-chain details panel of one wallet (admin.chain.details).
pub struct Details {
    pub id: String,
    pub data: Option<Value>,
    pub error: Option<String>,
    /// (engine generation, request number) of the read in flight. Only the reply to the newest request is
    /// used; a read on an engine that has since been restarted no longer counts as loading.
    loading: Option<(u64, u64)>,
    /// The newest request was an automatic re-read after an address change: never chain another one.
    auto: bool,
    /// The last storage-proof check (admin.chain.verify), or why it failed; `proving` as `loading`.
    pub proof: Option<Value>,
    pub proof_error: Option<String>,
    proving: Option<(u64, u64)>,
}

impl Details {
    pub fn loading(&self, generation: u64) -> bool {
        matches!(self.loading, Some((g, _)) if g == generation)
    }

    pub fn proving(&self, generation: u64) -> bool {
        matches!(self.proving, Some((g, _)) if g == generation)
    }
}

pub struct Admin {
    pub list: Option<Value>,
    pub list_error: Option<Failure>,
    pub selected: Option<String>,
    pub status: Option<Value>,
    pub status_for: Option<String>,
    pub busy: bool,
    pub creating: bool,
    pub confirm_archive: bool,
    pub confirm_delete: bool,
    pub chain: Option<ChainOpt>,
    pub duration_unit: DurationUnit,
    pub delay_unit: DurationUnit,
    fields: HashMap<Input, String>,
    filled_for: Option<String>,
    /// The owner action waiting for the owner's signature, as the engine last reported it.
    pub action: Option<Value>,
    /// Engine generation a `admin.chain.wait` is in flight on (at most one at a time).
    wait_gen: Option<u64>,
    /// Open on-chain details panel, for one wallet.
    pub details: Option<Details>,
    details_seq: u64,
    /// The setup form is open on a wallet that already has a contract ("deploy a new one").
    pub setup_open: bool,
    /// Address-book contacts (lowercase addresses) left out of the setup's allowlist; all others are in.
    pub setup_skip: std::collections::BTreeSet<String>,
    /// Symbol picked in Tokens (None: the first token the engine lists).
    pub token: Option<String>,
    /// Token limits typed in the setup form: symbol -> (per payment, per day), in token units.
    pub setup_tokens: std::collections::BTreeMap<String, (String, String)>,
    /// Asset shown in the setup form's limits row: a token symbol, or the native asset's ("" also means the native
    /// one: "ETH" is a token here, not the native asset).
    pub setup_asset: String,
    /// Asset the session card's limits editor shows (as `setup_asset`).
    pub limits_asset: String,
    /// Token limits drafted in the session card: symbol -> (per payment, per day); starts from the contract.
    pub limits_tokens: std::collections::BTreeMap<String, (String, String)>,
}

impl Admin {
    pub fn new() -> Self {
        let mut fields = HashMap::new();
        fields.insert(Input::Days, DEFAULT_SESSION_DAYS.to_owned());
        fields.insert(Input::Fund, DEFAULT_FUND_ETH.to_owned());
        Admin {
            list: None,
            list_error: None,
            selected: None,
            status: None,
            status_for: None,
            busy: false,
            creating: false,
            confirm_archive: false,
            confirm_delete: false,
            chain: None,
            duration_unit: DurationUnit::Days,
            delay_unit: DurationUnit::Hours,
            fields,
            filled_for: None,
            action: None,
            wait_gen: None,
            details: None,
            details_seq: 0,
            setup_open: false,
            setup_skip: std::collections::BTreeSet::new(),
            token: None,
            setup_tokens: std::collections::BTreeMap::new(),
            setup_asset: String::new(),
            limits_asset: String::new(),
            limits_tokens: std::collections::BTreeMap::new(),
        }
    }

    /// The admin page offers `feature` (admin.list "features"); nothing before the engine has listed them.
    pub fn has(&self, feature: &str) -> bool {
        self.list.as_ref().and_then(|l| l.get("features")).and_then(Value::as_array).is_some_and(|f| f.iter().any(|x| x.as_str() == Some(feature)))
    }

    pub fn v(&self, i: Input) -> &str {
        self.fields.get(&i).map(String::as_str).unwrap_or("")
    }

    fn take(&self, i: Input) -> String {
        self.v(i).trim().to_owned()
    }

    fn set(&mut self, i: Input, v: impl Into<String>) {
        self.fields.insert(i, v.into());
    }

    pub fn chains(&self) -> Vec<ChainOpt> {
        self.list
            .as_ref()
            .map(|l| model::arr(l, &["chains"]).iter().filter_map(|c| Some(ChainOpt { id: model::get(c, &["id"])?.clone(), label: model::s(c, &["label"])?.to_owned() })).collect())
            .unwrap_or_default()
    }

    /// The status of the selected wallet, if it is the one loaded.
    pub fn current(&self) -> Option<&Value> {
        self.status.as_ref().filter(|_| self.selected.is_some() && self.status_for == self.selected)
    }

    pub fn can_create(&self) -> bool {
        let min = self.list.as_ref().and_then(|l| l.get("min_password")).and_then(Value::as_u64).unwrap_or(12) as usize;
        let pw = self.v(Input::Password);
        !self.busy && self.chain.is_some() && !self.take(Input::Label).is_empty() && pw.chars().count() >= min && pw == self.v(Input::Password2)
    }

    /// The details panel, if it is open for the selected wallet.
    pub fn details_shown(&self) -> Option<&Details> {
        self.details.as_ref().filter(|d| self.selected.as_deref() == Some(d.id.as_str()))
    }

    /// Owner actions are offered one at a time.
    pub fn owner_free(&self) -> bool {
        self.action.is_none()
    }
}

pub fn refresh(app: &mut App) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    let mut tasks = vec![app.call(Op::Admin(AOp::List), "admin.list", json!({}))];
    if let Some(id) = app.admin.selected.clone() {
        tasks.push(status(app, id));
    }
    Task::batch(tasks)
}

fn status(app: &App, id: String) -> Task<Message> {
    app.call(Op::Admin(AOp::Status(id.clone())), "admin.status", json!({"id": id}))
}

/// (Re)read the selected wallet's on-chain details. A newer request supersedes one still in flight.
fn load_details(app: &mut App, auto: bool) -> Task<Message> {
    let Some(id) = app.admin.selected.clone() else { return Task::none() };
    if !app.ready() {
        return Task::none();
    }
    let a = &mut app.admin;
    a.details_seq += 1;
    let seq = a.details_seq;
    match a.details.as_mut().filter(|d| d.id == id) {
        Some(d) => {
            d.loading = Some((app.generation, seq));
            d.error = None;
            d.auto = auto;
        }
        None => {
            a.details = Some(Details { id: id.clone(), data: None, error: None, loading: Some((app.generation, seq)), auto, proof: None, proof_error: None, proving: None })
        }
    }
    app.call(Op::Admin(AOp::Details(id.clone(), seq)), "admin.chain.details", json!({"id": id}))
}

/// Check the open details panel's wallet with a storage proof (admin.chain.verify). One check at a time.
fn verify(app: &mut App) -> Task<Message> {
    let Some(id) = app.admin.selected.clone() else { return Task::none() };
    if !app.ready() {
        return Task::none();
    }
    let generation = app.generation;
    let a = &mut app.admin;
    a.details_seq += 1;
    let seq = a.details_seq;
    let Some(d) = a.details.as_mut().filter(|d| d.id == id && !d.proving(generation)) else { return Task::none() };
    d.proving = Some((generation, seq));
    d.proof_error = None;
    app.call(Op::Admin(AOp::Verify(id.clone(), seq)), "admin.chain.verify", json!({"id": id}))
}

/// Re-read the details if they are open for the selected wallet (after its on-chain state may have changed).
fn reload_details(app: &mut App) -> Task<Message> {
    if app.admin.details_shown().is_some() { load_details(app, false) } else { Task::none() }
}

fn edit(app: &mut App, op: &str, params: Value, done: &'static str) -> Task<Message> {
    if app.admin.busy || !app.ready() {
        return Task::none();
    }
    app.admin.busy = true;
    app.call(Op::Admin(AOp::Edit(done)), op, params)
}

fn selected(app: &App) -> Option<String> {
    app.admin.selected.clone()
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    let a = &mut app.admin;
    match msg {
        Msg::Refresh => refresh(app),
        Msg::Select(id) => {
            if a.selected.as_deref() != Some(id.as_str()) {
                a.selected = Some(id.clone());
                a.confirm_archive = false;
                a.confirm_delete = false;
                a.details = None;
                a.setup_open = false;
                a.setup_skip.clear();
                return status(app, id);
            }
            Task::none()
        }
        Msg::Input(i, v) => {
            a.set(i, v.chars().take(FIELD_CHARS).collect::<String>());
            Task::none()
        }
        Msg::Chain(c) => {
            a.chain = Some(c);
            Task::none()
        }
        Msg::DurationUnit(u) => {
            a.duration_unit = u;
            Task::none()
        }
        Msg::DelayUnit(u) => {
            a.delay_unit = u;
            Task::none()
        }
        Msg::Token(t) => {
            a.token = Some(t);
            Task::none()
        }
        Msg::ToggleCreate => {
            a.creating = !a.creating;
            if !a.creating {
                a.set(Input::Password, "");
                a.set(Input::Password2, "");
            }
            if a.chain.is_none() {
                a.chain = a.chains().into_iter().next();
            }
            Task::none()
        }
        Msg::Create => {
            if !app.ready() || !app.admin.can_create() {
                return Task::none();
            }
            let a = &mut app.admin;
            let params = json!({"label": a.take(Input::Label), "password": a.v(Input::Password), "chain_id": a.chain.as_ref().map(|c| c.id.clone())});
            // The password is in the request now; the form does not keep it (on an error it is typed again).
            a.set(Input::Password, "");
            a.set(Input::Password2, "");
            a.busy = true;
            app.call(Op::Admin(AOp::Create), "admin.create", params)
        }
        Msg::Activate => match a.selected.clone() {
            Some(id) => edit(app, "admin.activate", json!({"id": id}), "Active wallet changed"),
            None => Task::none(),
        },
        Msg::Archive(false) => {
            a.confirm_archive = true;
            a.confirm_delete = false;
            Task::none()
        }
        Msg::Archive(true) => {
            a.confirm_archive = false;
            match a.selected.clone() {
                Some(id) => {
                    app.admin.selected = None;
                    app.admin.details = None;
                    edit(app, "admin.archive", json!({"id": id}), "Wallet archived (its files are kept under profiles/.archived)")
                }
                None => Task::none(),
            }
        }
        Msg::Delete(false) => {
            a.confirm_delete = true;
            a.confirm_archive = false;
            Task::none()
        }
        Msg::Delete(true) => {
            a.confirm_delete = false;
            match a.selected.clone() {
                Some(id) => {
                    app.admin.selected = None;
                    app.admin.details = None;
                    edit(app, "admin.delete", json!({"id": id}), "Wallet deleted")
                }
                None => Task::none(),
            }
        }
        Msg::AddSessionContact => match a.selected.clone() {
            Some(id) => {
                let params = json!({"id": id, "name": a.take(Input::SbName), "address": a.take(Input::SbAddress)});
                a.set(Input::SbName, "");
                a.set(Input::SbAddress, "");
                edit(app, "admin.session_book.add", params, "Contact added to the session's address book")
            }
            None => Task::none(),
        },
        Msg::RemoveSessionContact(name) => match a.selected.clone() {
            Some(id) => edit(app, "admin.session_book.remove", json!({"id": id, "name": name}), "Contact removed from the session's address book"),
            None => Task::none(),
        },
        Msg::Freeze(on) => match a.selected.clone() {
            Some(id) if on => edit(app, "admin.freeze", json!({"id": id}), "Frozen on this computer: the signer refuses every payment"),
            Some(id) => edit(app, "admin.unfreeze", json!({"id": id}), "Local freeze cleared"),
            None => Task::none(),
        },
        Msg::UseWallet => match a.selected.clone() {
            Some(id) => {
                let params = json!({"id": id, "address": a.take(Input::Existing)});
                edit(app, "admin.wallet.use", params, "Contract recorded after reading its owner on-chain")
            }
            None => Task::none(),
        },
        Msg::RpcUse(preset) => {
            let params = match preset {
                Some(id) => json!({"preset": id}),
                None => json!({"url": a.take(Input::Rpc)}),
            };
            a.set(Input::Rpc, "");
            edit(app, "admin.rpc.set", params, "RPC changed: it answered, and it is used from now on")
        }
        Msg::RpcReset => edit(app, "admin.rpc.reset", json!({}), "Saved RPC forgotten"),
        Msg::Owner(o) => begin(app, o),
        Msg::SetupOpen(b) => {
            a.setup_open = b;
            Task::none()
        }
        Msg::SetupAsset(sym) => {
            a.setup_asset = sym;
            Task::none()
        }
        Msg::LimitsAsset(sym) => {
            a.limits_asset = sym;
            Task::none()
        }
        Msg::LimitsToken(sym, daily, v) => {
            let row = a.limits_tokens.entry(sym).or_default();
            if daily { row.1 = v } else { row.0 = v }
            Task::none()
        }
        Msg::SetupToken(sym, daily, v) => {
            let row = a.setup_tokens.entry(sym).or_default();
            if daily { row.1 = v } else { row.0 = v }
            Task::none()
        }
        Msg::SetupRecipient(addr) => {
            let addr = addr.to_lowercase();
            if !a.setup_skip.remove(&addr) {
                a.setup_skip.insert(addr);
            }
            Task::none()
        }
        Msg::OpenAction => match token(app) {
            Some(t) => app.call(Op::Admin(AOp::Quiet), "admin.chain.open", json!({"token": t})),
            None => Task::none(),
        },
        Msg::CancelAction => match token(app) {
            Some(t) => app.call(Op::Admin(AOp::Quiet), "admin.chain.cancel", json!({"token": t})),
            None => Task::none(),
        },
        Msg::Details(true) => load_details(app, false),
        Msg::Verify => verify(app),
        Msg::Details(false) => {
            a.details = None;
            Task::none()
        }
    }
}

/// (name, address, ticked) for each address-book contact, as the setup form shows them.
pub fn setup_recipients(app: &App) -> Vec<(String, String, bool)> {
    let a = &app.admin;
    let Some(st) = a.status.as_ref() else { return Vec::new() };
    model::arr(st, &["recipients"])
        .iter()
        .filter_map(|r| {
            let addr = model::s(r, &["address"])?.to_owned();
            let on = !a.setup_skip.contains(&addr.to_lowercase());
            Some((model::s(r, &["name"]).unwrap_or("?").to_owned(), addr, on))
        })
        .collect()
}

fn token(app: &App) -> Option<String> {
    app.admin.action.as_ref().and_then(|a| model::s(a, &["token"])).map(str::to_owned)
}

/// The token rows of the selected wallet's on-chain state (admin.status chain.tokens), if any.
pub fn token_rows(app: &App) -> Vec<Value> {
    app.admin.current().map(|st| model::arr(st, &["chain", "tokens", "tokens"]).to_vec()).unwrap_or_default()
}

/// The contract of the selected wallet has token functions (admin.status chain.tokens.token_support).
pub fn session_token_support(app: &App) -> bool {
    app.admin.current().and_then(|st| st.get("chain")).and_then(|c| c.get("tokens")).and_then(|t| t.get("token_support")).and_then(Value::as_bool)
        == Some(true)
}

/// Tokens the session card asks limits for: every token of the chain's list, when the contract supports tokens.
pub fn session_token_symbols(app: &App) -> Vec<String> {
    if !session_token_support(app) {
        return Vec::new();
    }
    token_rows(app).iter().filter_map(|r| model::s(r, &["symbol"])).map(str::to_owned).collect()
}

/// Tokens the setup form asks limits for: every token of the chain's list (admin.status setup_tokens).
pub fn setup_token_symbols(app: &App) -> Vec<String> {
    app.admin
        .current()
        .map(|st| model::arr(st, &["setup_tokens"]).iter().filter_map(|t| model::s(t, &["symbol"])).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The symbols among `syms` whose two boxes are not both filled in.
pub fn unset(map: &std::collections::BTreeMap<String, (String, String)>, syms: &[String]) -> Vec<String> {
    syms.iter().filter(|s| map.get(*s).is_none_or(|(p, d)| p.trim().is_empty() || d.trim().is_empty())).cloned().collect()
}

fn token_args(map: &std::collections::BTreeMap<String, (String, String)>, syms: &[String]) -> Value {
    json!(
        syms.iter()
            .map(|s| {
                let (p, d) = map.get(s).cloned().unwrap_or_default();
                json!({"symbol": s, "per_tx": p.trim(), "daily": d.trim()})
            })
            .collect::<Vec<_>>()
    )
}

/// The token the Tokens forms act on: the picked one if the engine still lists it, else the first.
pub fn token_symbol(app: &App) -> String {
    let rows = token_rows(app);
    let listed = |t: &str| rows.iter().any(|r| model::s(r, &["symbol"]) == Some(t));
    match app.admin.token.as_deref() {
        Some(t) if listed(t) => t.to_owned(),
        _ => rows.first().and_then(|r| model::s(r, &["symbol"])).unwrap_or("").to_owned(),
    }
}

fn begin(app: &mut App, o: Owner) -> Task<Message> {
    let Some(id) = selected(app) else { return Task::none() };
    let a = &app.admin;
    if !a.owner_free() || a.busy || !app.ready() {
        return Task::none();
    }
    let (action, args) = match o {
        Owner::Deploy => {
            let Ok(duration) = a.take(Input::Days).parse::<u64>() else {
                app.toast(Tone::Warn, "Session duration: a whole number.");
                return Task::none();
            };
            // Every address-book contact the admin did not untick; the engine checks and lists them on the owner page.
            let recipients: Vec<String> = setup_recipients(app).into_iter().filter(|(_, _, on)| *on).map(|(_, addr, _)| addr).collect();
            let mut args = json!({
                "per_tx": a.take(Input::PerTx), "daily": a.take(Input::Daily),
                "duration": duration, "unit": a.duration_unit.as_str(),
                "recipients": recipients, "fund": a.take(Input::Fund),
            });
            if a.has("fee_caps") {
                args["fee_per_tx"] = json!(a.take(Input::FeePerTx));
                args["fee_daily"] = json!(a.take(Input::FeeDaily));
            }
            // Every token of the chain's list must be filled in (0 and 0 keeps it off): nothing is left by accident.
            let syms = setup_token_symbols(app);
            let missing = unset(&a.setup_tokens, &syms);
            if !missing.is_empty() {
                app.toast(Tone::Warn, format!("Set limits for every token (0 and 0 keeps it off): {}.", missing.join(", ")));
                return Task::none();
            }
            args["tokens"] = token_args(&a.setup_tokens, &syms);
            ("deploy", args)
        }
        Owner::Apply => {
            let Ok(duration) = a.take(Input::Days).parse::<u64>() else {
                app.toast(Tone::Warn, "Session duration: a whole number.");
                return Task::none();
            };
            let syms = session_token_symbols(app);
            let missing = unset(&a.limits_tokens, &syms);
            if !missing.is_empty() {
                app.toast(Tone::Warn, format!("Set limits for every token (0 and 0 keeps it off): {}.", missing.join(", ")));
                return Task::none();
            }
            let args = json!({"per_tx": a.take(Input::PerTx), "daily": a.take(Input::Daily), "duration": duration,
                              "unit": a.duration_unit.as_str(), "tokens": token_args(&a.limits_tokens, &syms)});
            ("apply", args)
        }
        Owner::Revoke => ("revoke_session", json!({})),
        Owner::Allow(name, addr) => ("allow", json!({"name": name, "address": addr})),
        Owner::Disallow(name, addr) => ("disallow", json!({"name": name, "address": addr})),
        Owner::Guardian => ("set_guardian", json!({"address": a.take(Input::Guardian)})),
        Owner::Pause => ("pause", json!({})),
        Owner::Unpause => ("unpause", json!({})),
        Owner::Fund => ("fund", json!({"amount": a.take(Input::Fund)})),
        Owner::SendToken => ("send_token", json!({"symbol": token_symbol(app), "amount": a.take(Input::TokenAmount), "to": a.take(Input::TokenTo)})),
        Owner::Withdraw => ("withdraw", json!({"amount": a.take(Input::WithdrawAmount), "to": a.take(Input::WithdrawTo)})),
        Owner::FeeCaps => ("fee_limits", json!({"per_tx": a.take(Input::FeePerTx), "daily": a.take(Input::FeeDaily)})),
        Owner::Delay => {
            let Some(seconds) = a.take(Input::Delay).parse::<u64>().ok().and_then(|n| n.checked_mul(unit_seconds(a.delay_unit))) else {
                app.toast(Tone::Warn, "Owner delay: a whole number (0 removes it).");
                return Task::none();
            };
            ("delay", json!({"seconds": seconds}))
        }
        Owner::RunQueued(id) => ("run_queued", json!({"queued_id": id})),
        Owner::CancelQueued(id) => ("cancel_queued", json!({"queued_id": id})),
    };
    app.admin.busy = true;
    app.call(Op::Admin(AOp::Begin), "admin.chain.begin", json!({"id": id, "action": action, "args": args}))
}

/// Wait on the pending owner action, unless a wait is already in flight on this engine.
fn watch(app: &mut App) -> Task<Message> {
    let Some(act) = app.admin.action.as_ref() else { return Task::none() };
    if app.admin.wait_gen == Some(app.generation) {
        return Task::none();
    }
    let params = json!({"token": model::s(act, &["token"]).unwrap_or(""), "seen": act.get("version").cloned().unwrap_or(json!(-1))});
    app.admin.wait_gen = Some(app.generation);
    app.call(Op::Admin(AOp::Wait), "admin.chain.wait", params)
}

const FINAL: [&str; 5] = ["confirmed", "failed", "rejected", "canceled", "expired"];

fn finish(app: &mut App, v: &Value) -> Task<Message> {
    let title = model::s(v, &["title"]).unwrap_or("Owner action").to_owned();
    let state = model::s(v, &["state"]).unwrap_or("");
    match state {
        "confirmed" => app.toast(Tone::Ok, format!("{title}: confirmed on-chain")),
        _ => {
            let why = model::s(v, &["error"]).unwrap_or(state).to_owned();
            app.toast(if state == "canceled" { Tone::Info } else { Tone::Warn }, format!("{title}: {why}"));
        }
    }
    if v.get("recorded").is_some_and(Value::is_object) {
        app.toast(Tone::Ok, format!("New {} recorded after reading its owner on-chain", app.auth.chain().contract));
        app.admin.setup_open = false;
    }
    // Changes the account holds behind its owner delay (IcebergAccount): when each can run.
    for q in model::arr(v, &["queued"]) {
        let what = model::s(q, &["title"]).unwrap_or("A change");
        let when = model::s(q, &["eta_at"]).map(|t| format!(" It can run after {t}.")).unwrap_or_default();
        app.toast(Tone::Info, format!("Queued: {what}.{when}"));
    }
    if let Some(e) = model::s(v, &["record_error"]) {
        app.toast(Tone::Danger, format!("Not recorded: {e}"));
    }
    app.admin.action = None;
    // Any owner action can change what the details show; a deploy records a new address (see the Status reply).
    // The Wallet tab shows the same wallet's session and limits: re-read them too.
    Task::batch([refresh(app), reload_details(app), crate::payment::refresh(app)])
}

pub fn on_reply(app: &mut App, op: AOp, r: Result<Value, Failure>) -> Task<Message> {
    // Debug preview (devscript `fakeadmin`): the engine's list and status do not replace the pretend data.
    if app.dev_fake && matches!(op, AOp::List | AOp::Status(_)) {
        return Task::none();
    }
    match (op, r) {
        (AOp::List, Ok(v)) => {
            app.admin.list_error = None;
            let ids: Vec<String> = model::arr(&v, &["profiles"]).iter().filter_map(|p| model::s(p, &["id"])).map(str::to_owned).collect();
            let active = model::s(&v, &["active"]).map(str::to_owned);
            let resume = model::arr(&v, &["actions"]).first().cloned();
            app.admin.list = Some(v);
            if app.admin.chain.is_none() {
                app.admin.chain = app.admin.chains().into_iter().next();
            }
            let mut tasks = Vec::new();
            if !app.admin.selected.as_ref().is_some_and(|s| ids.contains(s)) {
                app.admin.selected = active.filter(|a| ids.contains(a)).or_else(|| ids.first().cloned());
                app.admin.details = None;
                if let Some(id) = app.admin.selected.clone() {
                    tasks.push(status(app, id));
                }
            }
            if app.admin.action.is_none() && resume.is_some() {
                app.admin.action = resume;
            }
            tasks.push(watch(app));
            Task::batch(tasks)
        }
        (AOp::List, Err(e)) => {
            app.admin.list_error = Some(e);
            Task::none()
        }
        (AOp::Status(id), Ok(v)) => {
            if app.admin.selected.as_deref() == Some(id.as_str()) {
                if app.admin.filled_for.as_deref() != Some(id.as_str()) {
                    prefill(&mut app.admin, &v);
                    app.admin.filled_for = Some(id.clone());
                }
                // The contract address changed (deploy, "use address"): details of the old one would mislead.
                let wallet = |v: &Value, path: &[&str]| model::s(v, path).map(str::to_lowercase);
                let now = wallet(&v, &["profile", "wallet"]);
                let stale = app.admin.details_shown().and_then(|d| d.data.as_ref()).is_some_and(|d| wallet(d, &["wallet"]) != now);
                app.admin.status = Some(v);
                app.admin.status_for = Some(id);
                if stale {
                    if now.is_some() {
                        return load_details(app, false);
                    }
                    app.admin.details = None;
                }
            }
            Task::none()
        }
        (AOp::Status(_), Err(e)) => {
            app.toast(Tone::Danger, e.message);
            Task::none()
        }
        (AOp::Edit(done), r) => {
            app.admin.busy = false;
            match r {
                Ok(v) => {
                    app.toast(Tone::Ok, done);
                    if let Some(n) = model::s(&v, &["note"]) {
                        app.toast(Tone::Info, n.to_owned());
                    }
                    app.admin.set(Input::Existing, "");
                }
                Err(e) => app.toast(Tone::Warn, e.message),
            }
            // Activating, archiving or editing a wallet changes which IcebergAccount Home signs with.
            Task::batch([refresh(app), crate::payment::refresh(app)])
        }
        (AOp::Create, r) => {
            app.admin.busy = false;
            match r {
                Ok(v) => {
                    let a = &mut app.admin;
                    a.creating = false;
                        a.set(Input::Password, "");
                    a.set(Input::Password2, "");
                    a.set(Input::Label, "");
                    a.selected = model::s(&v, &["profile", "id"]).map(str::to_owned);
                    app.toast(Tone::Ok, "Wallet created with its own session key. Next: deploy its contract.");
                    refresh(app)
                }
                Err(e) => {
                    app.toast(Tone::Warn, e.message);
                    Task::none()
                }
            }
        }
        (AOp::Begin, r) => {
            app.admin.busy = false;
            match r {
                Ok(v) => {
                    if v.get("opened").and_then(Value::as_bool) == Some(false) {
                        app.toast(Tone::Warn, "Could not open the browser. Use “open again”, or copy the link.");
                    }
                    app.admin.action = Some(v);
                    watch(app)
                }
                Err(e) => {
                    app.toast(Tone::Warn, e.message);
                    Task::none()
                }
            }
        }
        (AOp::Wait, r) => {
            // No wait in flight: the state was reset (logout or another account) after this one started.
            if app.admin.wait_gen.take().is_none() {
                return Task::none();
            }
            match r {
                Ok(v) if FINAL.contains(&model::s(&v, &["state"]).unwrap_or("")) => finish(app, &v),
                Ok(v) => {
                    app.admin.action = Some(v);
                    watch(app)
                }
                Err(e) if e.code == "no_action" => {
                    app.admin.action = None;
                    Task::none()
                }
                // Stop looping on an engine error; Refresh (or opening the page) resumes the wait.
                Err(e) => {
                    app.toast(Tone::Warn, e.message);
                    Task::none()
                }
            }
        }
        (AOp::Details(id, seq), r) => {
            let recorded = app.admin.current().and_then(|st| model::s(st, &["profile", "wallet"])).map(str::to_lowercase);
            let Some(d) = app.admin.details.as_mut().filter(|d| d.id == id && matches!(d.loading, Some((_, s)) if s == seq)) else {
                return Task::none(); // superseded, hidden, or another wallet was selected meanwhile
            };
            d.loading = None;
            match r {
                Ok(v) => {
                    // Read for an address that was replaced while it was in flight: read the new one.
                    let read_for = model::s(&v, &["wallet"]).map(str::to_lowercase);
                    let retry = !d.auto && recorded.is_some() && read_for != recorded;
                    d.data = Some(v);
                    d.error = None;
                    if retry {
                        return load_details(app, true);
                    }
                }
                Err(e) => d.error = Some(e.message), // an older read, if any, stays visible and is marked as such
            }
            Task::none()
        }
        (AOp::Verify(id, seq), r) => {
            let Some(d) = app.admin.details.as_mut().filter(|d| d.id == id && matches!(d.proving, Some((_, s)) if s == seq)) else {
                return Task::none(); // hidden, or another wallet was selected meanwhile
            };
            d.proving = None;
            match r {
                Ok(v) => {
                    d.proof = Some(v);
                    d.proof_error = None;
                }
                Err(e) => d.proof_error = Some(e.message),
            }
            Task::none()
        }
        (AOp::Quiet, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AOp::Quiet, Ok(v)) => {
            if v.get("opened").and_then(Value::as_bool) == Some(false) {
                app.toast(Tone::Warn, "Could not open the browser. Copy the link instead.");
            }
            Task::none()
        }
    }
}

/// Fill the forms from a wallet the first time it is shown: its current limits and guardian.
fn prefill(a: &mut Admin, st: &Value) {
    let pol = |k: &str| model::s(st, &["policy", k]).unwrap_or("").to_owned();
    a.set(Input::PerTx, pol("per_tx"));
    a.set(Input::Daily, pol("daily"));
    a.limits_asset = String::new();
    // IcebergAccount: the fee caps and the delay as the account has them; before a deploy, the engine's defaults.
    let chain = st.get("chain").filter(|c| c.is_object());
    let defaults = a.list.as_ref().and_then(|l| l.get("fee_defaults")).cloned().unwrap_or(Value::Null);
    let fee = |k: &str, d: &str| chain.and_then(|c| model::s(c, &[k])).or_else(|| model::s(&defaults, &[d])).unwrap_or("").to_owned();
    let (per, day) = (fee("fee_per_tx", "per_tx"), fee("fee_daily", "daily"));
    a.set(Input::FeePerTx, per);
    a.set(Input::FeeDaily, day);
    if let Some(d) = chain.and_then(|c| c.get("delay")).and_then(Value::as_u64) {
        // Shown in the largest unit it is a whole number of; a delay that is not whole minutes leaves the box empty.
        match DurationUnit::ALL.iter().rev().find(|u| d % unit_seconds(**u) == 0) {
            Some(u) => {
                a.delay_unit = *u;
                a.set(Input::Delay, (d / unit_seconds(*u)).to_string());
            }
            None => a.set(Input::Delay, ""),
        }
    }
    // The session card starts from the contract: each token's limits (0 and 0 when it is off).
    let info = st.get("chain").and_then(|c| c.get("tokens")).filter(|t| t.get("token_support").and_then(Value::as_bool) == Some(true));
    a.limits_tokens = info
        .map(|t| {
            model::arr(t, &["tokens"])
                .iter()
                .filter_map(|r| {
                    let sym = model::s(r, &["symbol"])?.to_owned();
                    let on = r.get("allowed").and_then(Value::as_bool) == Some(true);
                    let g = |k: &str| if on { model::s(r, &[k]).unwrap_or("").to_owned() } else { "0".to_owned() };
                    Some((sym, (g("per_tx"), g("daily"))))
                })
                .collect()
        })
        .unwrap_or_default();
    let chain = st.get("chain").cloned().unwrap_or(Value::Null);
    let g = model::s(&chain, &["guardian"]).filter(|g| g.trim_start_matches("0x").chars().any(|c| c != '0')).unwrap_or("");
    a.set(Input::Guardian, g);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_follow_the_engine() {
        let mut a = Admin::new();
        assert!(!a.has("fee_caps"));
        a.list = Some(json!({"features": ["withdraw", "send_token", "fee_caps", "timelock", "verified_reads"]}));
        assert!(a.has("fee_caps") && a.has("timelock") && a.has("verified_reads") && !a.has("other"));
    }

    #[test]
    fn chain_ids_are_kept_as_the_engine_wrote_them() {
        let mut a = Admin::new();
        a.list = Some(json!({"chains": [{"id": "SN_SEPOLIA", "label": "Starknet Sepolia"}, {"label": "no id"}]}));
        let ids: Vec<Value> = a.chains().into_iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![json!("SN_SEPOLIA")]);
    }

    #[test]
    fn the_account_rules_are_prefilled_from_the_account_or_the_defaults() {
        let mut a = Admin::new();
        a.list = Some(json!({"fee_defaults": {"per_tx": "1", "daily": "10", "unit": "STRK"}}));
        prefill(&mut a, &json!({"policy": {}}));
        assert_eq!((a.v(Input::FeePerTx), a.v(Input::FeeDaily)), ("1", "10"));
        prefill(&mut a, &json!({"policy": {}, "chain": {"fee_per_tx": "2", "fee_daily": "20", "delay": 7200}}));
        assert_eq!((a.v(Input::FeePerTx), a.v(Input::FeeDaily), a.v(Input::Delay), a.delay_unit), ("2", "20", "2", DurationUnit::Hours));
        prefill(&mut a, &json!({"policy": {}, "chain": {"delay": 90}}));
        assert_eq!(a.v(Input::Delay), "");   // not whole minutes: typed again rather than rounded
        prefill(&mut a, &json!({"policy": {}, "chain": {"delay": 172800}}));
        assert_eq!((a.v(Input::Delay), a.delay_unit), ("2", DurationUnit::Days));
        assert_eq!(a.limits_asset, "");   // the native asset, whatever it is called on this chain
    }
}
