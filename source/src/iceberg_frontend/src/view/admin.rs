// TUNABLE PARAMETERS
/// Width of the label column in the admin forms, and of the name column in contact lists.
pub const LABEL_W: f32 = 120.0;
pub const NAME_W: f32 = 130.0;
/// Characters of a pv1 private address shown in the list (it is 131 long).
pub const PV1_SHOWN: usize = 24;
/// Subscriptions listed in the on-chain details (the engine reads at most MAX_MANDATES_READ, newest first).
pub const MANDATES_SHOWN: usize = 20;
/// Page width (Figma W8 cards): Wallets | Network on top, then the selected wallet in two columns.
pub const PAGE_MAX_W: f32 = 1180.0;
pub const GRID_GAP: f32 = 14.0;
/// Card padding (vertical, horizontal), the icon tile's side, and the label column inside a card.
pub const CARD_PAD: [f32; 2] = [14.0, 16.0];
pub const TILE: f32 = 28.0;
pub const TILE_RADIUS: f32 = 8.0;
pub const TILE_ICON: f32 = 14.0;
pub const KEY_W: f32 = 84.0;
pub const CARD_TITLE: f32 = 14.0;
/// Tint of the pending owner-action banner (accent fill and edge alpha).
pub const BANNER_FILL_A: f32 = 0.08;
pub const BANNER_EDGE_A: f32 = 0.3;

// Admin: the PolicyWallets the agent can pay from (one active), and for the selected one its signer
// policy (this computer) next to its on-chain state (read through the RPC). Every on-chain button opens
// the browser for MetaMask; the pending action shows as a banner at the top until it is final.

use iced::widget::{column, container, pick_list, row, space, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::admin::{DurationUnit, Input, Msg, Owner};
use crate::icons::{self, Icon};
use crate::app::{App, Message};
use crate::model;
use crate::theme::{self, MONO, Pal, SIZE_L, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::{centered_w, intro};
use crate::widget::{El, action, address, chip, copy_button, empty, ic, icon, overline, pane, pill, sized, stat};

fn m(msg: Msg) -> Message {
    Message::Admin(msg)
}

pub fn view(app: &App) -> El<'_> {
    let p = app.ink();
    let a = &app.admin;
    match (&a.list, &a.list_error) {
        (None, Some(e)) => pane(app.pal, container(empty(p, ic::WALLET, "admin unavailable", &e.message)).center(Length::Fill), true),
        (None, None) => pane(app.pal, container(empty(p, ic::WALLET, "loading…", "")).center(Length::Fill), true),
        (Some(list), _) => {
            let page = centered_w(app, "admin", PAGE_MAX_W, move || body(app, list));
            let dock = app.admin.action.as_ref().map(|act| pending(app, act));
            pane(app.pal, crate::view::docked(p, page, dock, PAGE_MAX_W), true)
        }
    }
}

fn body<'a>(app: &'a App, list: &'a Value) -> El<'a> {
    let p = app.ink();
    let head = row![
        intro(
            p,
            "Admin",
            &format!("Wallets the agent can pay from; one is active. On-chain changes open in {}.", app.auth.chain().owner_wallet)
        ),
        space::horizontal(),
        action(
            "log out",
            (app.ready() && !app.auth.busy).then_some(Message::Auth(crate::auth::Msg::Logout)),
            theme::secondary(p)
        ),
    ]
    .spacing(12)
    .align_y(Alignment::Center);
    let mut col = column![head].spacing(GRID_GAP);
    // MetaMask on the phone or in this browser, and the PC account's password: only where both exist.
    if app.auth.chain().phone {
        col = col.push(phone_channel(app));
    }
    // Top: the wallet list and the network side by side (both page-wide settings). Below, at full width: the
    // selected wallet. A side column here left a long empty strip next to the wallet's cards.
    let current = app.admin.current();
    let top = row![
        container(wallets(app, list)).width(Length::FillPortion(1)),
        container(network(app, list)).width(Length::FillPortion(1)),
    ]
    .spacing(GRID_GAP);
    let main: El = match current {
        Some(st) => detail(app, list, st),
        None if app.admin.selected.is_some() => text("reading wallet…").size(SIZE_S).color(p.faint).into(),
        None => text("Select a wallet on the left.").size(SIZE_S).color(p.faint).into(),
    };
    col.push(top).push(main).into()
}

fn phone_channel<'a>(app: &'a App) -> El<'a> {
    let p = app.ink();
    let by_phone = app.auth.admin_by_phone();
    let offline = by_phone && app.auth.phone_offline();
    let busy = app.auth.busy || !app.ready();
    let mut col = column![].spacing(10);
    let mut bar = row![
        overline(p, "MetaMask signer"),
        chip(p, if offline { "phone page closed: logging out unless it reopens" } else if by_phone { "phone" } else { "browser" },
             if offline { p.warn } else if by_phone { p.ok } else { p.muted }),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if by_phone {
        if app.auth.phone_qr.is_some() {
            bar = bar.push(action("new phone QR", (!busy).then_some(Message::Auth(crate::auth::Msg::PhoneConnect)), theme::ghost(p)));
        }
        bar = bar.push(action("use this computer instead", (!busy).then_some(Message::Auth(crate::auth::Msg::PhoneDisconnect)), theme::secondary(p)));
    } else {
        bar = bar.push(action("use phone for MetaMask", (!busy).then_some(Message::Auth(crate::auth::Msg::PhoneConnect)), theme::secondary(p)));
    }
    col = col.push(bar);
    if let Some(qr) = &app.auth.phone_qr {
        col = col.push(crate::phone::qr_box(qr));
        col = col.push(note(p, "Open in MetaMask's browser on your phone (same Wi-Fi). Closing it logs you out."));
    }
    if app.auth.can_change_password() {
        col = col.push(password_change(app, busy));
    }
    container(col).padding(Padding::from([10, 14])).width(Length::Fill).style(move |_| theme::card(p)).into()
}

/// New PC account password, typed twice. Shown only while the engine allows it (the login was signed in MetaMask on
/// the phone and that page is open); the engine checks the same thing again.
fn password_change<'a>(app: &'a App, busy: bool) -> El<'a> {
    let p = app.ink();
    let (new, again) = app.auth.new_pass();
    let pass = |placeholder: &str, v: &str, f: fn(String) -> crate::auth::Msg| {
        text_input(placeholder, v).on_input(move |x| Message::Auth(f(x))).secure(true).size(SIZE_M)
            .padding(theme::INPUT_PAD).width(Length::FillPortion(1)).style(theme::input(p))
    };
    let go = (!busy && !new.is_empty() && !again.is_empty()).then_some(Message::Auth(crate::auth::Msg::ChangePassword));
    column![
        overline(p, "Account password"),
        row![
            pass("new password", new, crate::auth::Msg::NewPass),
            pass("repeat it", again, crate::auth::Msg::NewPassAgain).on_submit_maybe(go.clone()),
            action("change password", go, theme::secondary(p)),
        ].spacing(10).align_y(Alignment::Center),
        note(p, "Old password not needed (phone MetaMask login)."),
    ]
    .spacing(8)
    .into()
}

// ---------------------------------------------------------------- pieces

/// A card (Figma W8): icon tile, title, an aside on the right, then the body.
fn section<'a>(p: Pal, title: &str, aside: Option<El<'a>>, body: impl Into<El<'a>>) -> El<'a> {
    let mut head = row![tile(p, card_icon(title), p.muted), text(title.to_owned()).size(CARD_TITLE).font(UI_SEMIBOLD).color(p.text), space::horizontal()]
        .spacing(10)
        .align_y(Alignment::Center);
    if let Some(a) = aside {
        head = head.push(a);
    }
    container(column![head, container(body.into()).width(Length::Fill)].spacing(12))
        .padding(Padding::from(CARD_PAD))
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

/// The square behind a card's icon.
fn tile<'a>(p: Pal, i: Icon, c: iced::Color) -> El<'a> {
    container(icons::icon(i, TILE_ICON, c))
        .center_x(TILE)
        .center_y(TILE)
        .style(move |_| container::Style {
            background: Some(p.btn.into()),
            border: iced::Border { color: p.border, width: 1.0, radius: TILE_RADIUS.into() },
            ..container::Style::default()
        })
        .into()
}

/// Icon for each card, from the embedded Noir set (the W8 globe, layers, snowflake and eye-off icons are not in
/// it, so Network, Contract, Freeze and Private payments use the closest ones).
fn card_icon(title: &str) -> Icon {
    match title {
        "Wallets" => Icon::Wallet,
        "Network" => Icon::Link,
        "Recipients" | "Session address book" => Icon::Users,
        "Contract" => Icon::Rules,
        "Session key and limits" => Icon::Key,
        "Freeze" => Icon::Ban,
        "Funds" | "Balances & withdraw" | "Aave lending" => Icon::Coins,
        "Private payments" => Icon::Lock,
        "NFT collection" => Icon::Sparkles,
        _ => Icon::Shield,
    }
}

/// `label  value` inside a card, with the label in a fixed column.
fn kv<'a>(p: Pal, label: &str, value: impl Into<El<'a>>) -> El<'a> {
    row![text(label.to_owned()).size(SIZE_S).color(p.faint).width(KEY_W), value.into()].spacing(8).align_y(Alignment::Center).into()
}

/// A line inside a card that holds a state and its button (Freeze).
fn inset<'a>(p: Pal, body: impl Into<El<'a>>) -> El<'a> {
    container(body.into())
        .padding(Padding::from([6, 10]))
        .width(Length::Fill)
        .style(move |_| container::Style { border: iced::Border { color: p.rule, width: 1.0, radius: theme::RADIUS_MD.into() }, ..container::Style::default() })
        .into()
}

fn input<'a>(app: &'a App, placeholder: &str, f: Input, width: impl Into<Length>) -> iced::widget::TextInput<'a, Message> {
    let p = app.ink();
    text_input(placeholder, app.admin.v(f)).on_input(move |v| m(Msg::Input(f, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(width).style(theme::input(p))
}

fn field<'a>(p: Pal, label: &str, body: impl Into<El<'a>>) -> El<'a> {
    row![text(label.to_owned()).size(SIZE_S).color(p.faint).width(LABEL_W), body.into()].spacing(12).align_y(Alignment::Center).into()
}

fn note<'a>(p: Pal, t: &str) -> El<'a> {
    text(t.to_owned()).size(SIZE_XS).color(p.faint).into()
}

fn warn_line<'a>(p: Pal, t: String) -> El<'a> {
    row![icon(ic::WARN, SIZE_S, p.warn), text(t).size(SIZE_S).color(p.warn)].spacing(8).align_y(Alignment::Center).into()
}

fn small<'a>(p: Pal, label: &str, msg: Option<Message>) -> El<'a> {
    sized(text(label.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe(msg).style(theme::ghost(p)).into()
}

/// The primary style when `on`, else the default button (one closure type for both).
fn emphasis(p: Pal, on: bool) -> impl Fn(&iced::Theme, iced::widget::button::Status) -> iced::widget::button::Style {
    move |t, s| if on { theme::primary(p)(t, s) } else { theme::secondary(p)(t, s) }
}

fn short(a: &str) -> String {
    if a.len() > 14 { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a.to_owned() }
}

/// An amount of the chain's native asset (`unit`: "ETH", "STRK"), as the engine wrote it.
fn eth(v: Option<&str>, unit: &str) -> String {
    v.map(|x| format!("{x} {unit}")).unwrap_or_else(|| "—".into())
}

fn is_zero(a: &str) -> bool {
    a.trim_start_matches("0x").chars().all(|c| c == '0')
}

/// An on-chain button: enabled only when no other owner action is waiting and nothing local is in flight.
fn owner_msg(app: &App, o: Owner, extra: bool) -> Option<Message> {
    (extra && app.admin.owner_free() && !app.admin.busy && app.ready()).then(|| m(Msg::Owner(o)))
}

fn local_msg(app: &App, msg: Msg, extra: bool) -> Option<Message> {
    (extra && !app.admin.busy && app.ready()).then(|| m(msg))
}

// ---------------------------------------------------------------- pending MetaMask action

fn pending<'a>(app: &'a App, act: &'a Value) -> El<'a> {
    let p = app.ink();
    let state = model::s(act, &["state"]).unwrap_or("waiting");
    let title = model::s(act, &["title"]).unwrap_or("owner action");
    // Signed by the owner's wallet app on the admin's phone (the admin logged in from it), or in this computer's browser.
    let phone = model::s(act, &["via"]) == Some("phone");
    let wallet = app.auth.chain().owner_wallet;
    let line = match (state, phone) {
        ("waiting", true) if app.auth.phone_offline() => "Phone page closed. Reopen it or this is discarded.".to_owned(),
        ("waiting", true) => format!("Waiting for the phone: open the Iceberg page in {wallet}."),
        ("opened", true) => format!("On the phone: check and confirm in {wallet}."),
        ("waiting", false) => format!("Opened in your browser: check and confirm in {wallet}."),
        ("opened", false) => format!("The page is open; waiting for {wallet}."),
        ("sent", _) => "Sent. Waiting to be mined.".to_owned(),
        (other, _) => other.to_owned(),
    };
    // On the phone and not sent yet: the same button moves it to MetaMask on this computer instead.
    let open = match (phone, state) {
        (true, "sent") => None,
        (true, _) => Some("sign on this computer instead"),
        (false, _) => Some("open again"),
    };
    let mut col = column![
        row![
            tile(p, if phone { Icon::Phone } else { Icon::Link }, p.accent),
            column![
                text(format!("Owner action · {}", title.to_lowercase())).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                text(line).size(SIZE_S).color(p.muted),
            ]
            .spacing(2)
            .width(Length::Fill),
            pill(state, p.accent),
            open.map(|label| action(label, Some(m(Msg::OpenAction)), theme::secondary(p))),
            action(if state == "sent" { "stop watching" } else { "cancel" }, Some(m(Msg::CancelAction)), theme::ghost(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(10);
    if let Some(h) = model::s(act, &["hash"]) {
        col = col.push(row![overline(p, "tx"), text(model::safe(h)).size(SIZE_XS).font(MONO).color(p.muted), copy_button(p, Message::Copy(h.to_owned()))].spacing(8).align_y(Alignment::Center));
    }
    if let Some(e) = model::s(act, &["error"]) {
        col = col.push(warn_line(p, model::safe(e)));
    }
    if let Some(url) = model::s(act, &["url"]) {
        col = col.push(row![note(p, "link (this computer only)"), copy_button(p, Message::Copy(url.to_owned()))].spacing(8).align_y(Alignment::Center));
    }
    container(col)
        .padding(Padding::from([10, 14]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(theme::alpha(p.accent, BANNER_FILL_A).into()),
            border: iced::Border { color: theme::alpha(p.accent, BANNER_EDGE_A), width: 1.0, radius: theme::RADIUS_LG.into() },
            ..container::Style::default()
        })
        .into()
}

// ---------------------------------------------------------------- network (RPC)

/// Where the RPC in use comes from (`origin`) and what Reset would fall back to (`reset_to`). Reset only deletes this
/// account's own choice, so it is offered only for "own".
fn origin_note(origin: &str, reset_to: &str, env_host: &str) -> String {
    const ENV_HOW: &str = "remove POLICY_WALLET_RPC_URL (Windows: reg delete HKCU\\Environment /v POLICY_WALLET_RPC_URL /f), then start the app from a newly opened terminal: one opened earlier, and editors such as VS Code, keep the old value";
    const SHARED: &str = "the older shared RPC file (signer_data/policy_wallet/rpc.json, which every account on this computer falls back to)";
    match (origin, reset_to) {
        ("own", "default") => "Reset goes back to the default public provider.".into(),
        ("own", "env") => format!("Reset goes back to POLICY_WALLET_RPC_URL ({env_host})."),
        ("own", _) => format!("Reset goes back to {SHARED}."),
        ("shared", _) => format!("It comes from {SHARED}."),
        ("env", _) => format!("It comes from POLICY_WALLET_RPC_URL: to change it, {ENV_HOW}."),
        _ => String::new(),
    }
}

/// The RPC this account's wallets are read and paid through (each account has its own choice). Only its host is ever shown: the path and query often
/// carry an API key. A new choice is tested by the engine (it must answer as Sepolia or anvil) before it is saved.
fn network<'a>(app: &'a App, list: &'a Value) -> El<'a> {
    let p = app.ink();
    let rpc = list.get("rpc").cloned().unwrap_or(Value::Null);
    let host = model::s(&rpc, &["host"]).unwrap_or("?").to_owned();
    let source = model::s(&rpc, &["source"]).unwrap_or("default");
    let current = model::s(&rpc, &["preset"]).map(str::to_owned);
    // An older engine sends no "origin": treat "saved" as this account's own choice, as before.
    let origin = model::s(&rpc, &["origin"]).unwrap_or(if source == "saved" { "own" } else { source });
    let (why, c) = match origin {
        "own" => ("chosen here", p.ok),
        "shared" => ("older shared file", p.muted),
        "env" => ("from POLICY_WALLET_RPC_URL", p.muted),
        // Starknet has no default provider: nothing is read until one is chosen.
        "none" => ("not chosen yet", p.warn),
        _ => ("default: public provider", p.muted),
    };
    // Presets as a dropdown (label -> id); picking the current one does nothing.
    let presets: Vec<(String, String)> = model::arr(&rpc, &["presets"])
        .iter()
        .map(|pr| {
            let id = model::s(pr, &["id"]).unwrap_or("").to_owned();
            (model::s(pr, &["label"]).unwrap_or(&id).to_owned(), id)
        })
        .collect();
    let chosen = presets.iter().find(|(_, id)| current.as_deref() == Some(id.as_str())).map(|(l, _)| l.clone());
    // While something is in flight the list offers nothing, so a pick cannot start a second change; the current
    // preset is left out so picking it cannot re-test and re-save the same RPC.
    let free = !app.admin.busy && app.ready();
    let labels: Vec<String> = presets.iter().map(|(l, _)| l.clone()).filter(|l| free && chosen.as_deref() != Some(l.as_str())).collect();
    let picker = pick_list(labels, chosen, move |l: String| m(Msg::RpcUse(Some(presets.iter().find(|(x, _)| *x == l).map(|(_, id)| id.clone()).unwrap_or_default()))))
    .placeholder("presets")
    .text_size(SIZE_S)
    .padding(theme::INPUT_PAD)
    .width(Length::Fill)
    .style(theme::picker(p))
    .menu_style(theme::picker_menu(p));
    let typed = !app.admin.v(Input::Rpc).trim().is_empty();
    let mut buttons = row![space::horizontal(), action("use", local_msg(app, Msg::RpcUse(None), typed), theme::secondary(p))].spacing(8).align_y(Alignment::Center);
    // Reset deletes only this account's own file; for the other origins it would change nothing.
    if origin == "own" {
        buttons = buttons.push(action("reset", local_msg(app, Msg::RpcReset, true), theme::ghost(p)));
    }
    let mut col = column![
        text(host).size(SIZE_M).font(MONO).color(p.text).wrapping(text::Wrapping::WordOrGlyph),
        picker,
        input(app, "or your own RPC URL", Input::Rpc, Length::Fill).secure(true).on_submit_maybe(local_msg(app, Msg::RpcUse(None), typed)),
        buttons,
    ]
    .spacing(10);
    // Wallets are read and paid through the RPC chosen here. The default is a public provider; like any remote RPC it
    // sees every wallet address and the IP. An RPC Handler run separately on this computer keeps the reads local.
    if rpc.get("external").and_then(Value::as_bool) == Some(true) {
        let env_host = model::s(&rpc, &["env_host"]).unwrap_or("?");
        let how = origin_note(origin, model::s(&rpc, &["reset_to"]).unwrap_or("default"), env_host);
        // The RPC Handler (a local Ethereum light client) exists for Ethereum only.
        let local = if app.auth.chain().family == "ethereum" { " To keep reads on this computer, run an RPC Handler on 127.0.0.1:8000 and choose its preset." } else { "" };
        col = col.push(warn_line(p, format!(
            "A remote RPC: its operator sees your addresses, balances and IP.{local} {how}"
        ).trim_end().to_owned()));
        col = col.push(note(p, "API keys in URLs stay on this computer; only the host is shown."));
    }
    if let Some(crawler) = rpc.get("crawler") {
        let reachable = crawler.get("reachable").and_then(Value::as_bool) == Some(true);
        if !reachable {
            let why = crawler.get("note").and_then(Value::as_str).map(|n| format!(" {n}")).unwrap_or_default();
            col = col.push(warn_line(p, format!("Local RPC Handler not answering: reads and payments fail.{why} Refresh to retry.")));
        } else {
            let serving = crawler.get("serving_local").and_then(Value::as_bool) == Some(true);
            let verified = crawler.get("verified").and_then(Value::as_bool) == Some(true);
            let fallback = crawler.get("fallback_provider").and_then(Value::as_str);
            let stable = crawler.get("stable_peers").and_then(Value::as_u64);
            let peers = match (stable, crawler.get("peers").and_then(Value::as_u64)) {
                (Some(stable), Some(total)) => format!("{stable} stable / {total} connected"),
                _ => "Peer status unavailable".to_owned(),
            };
            let state = match (serving, verified, crawler.get("block").and_then(Value::as_u64)) {
                (true, true, Some(block)) => format!("Serving verified block {block}"),
                (true, false, Some(block)) => format!("Serving provisional block {block}"),
                _ => "Waiting for local state".to_owned(),
            };
            col = col.push(row![
                chip(p, state, if serving && verified { p.ok } else { p.warn }),
                chip(p, peers, if stable.unwrap_or(0) > 0 { p.ok } else { p.warn }),
                match fallback {
                    Some(host) => chip(p, format!("Other requests go to {host}"), p.accent),
                    None => chip(p, "No fallback provider", p.muted),
                },
            ].spacing(8).wrap());
            if let Some(egress) = crawler.get("egress") {
                // Requests to the provider that should have used Tor but showed it this computer's IP.
                let direct = egress.get("direct_provider_requests").and_then(Value::as_u64).unwrap_or(0);
                col = match egress.get("mode").and_then(Value::as_str) {
                    Some("direct") => col.push(warn_line(p, format!(
                        "Tor unavailable: providers see your IP ({direct} direct requests)."
                    ))),
                    Some("blocked") => col.push(warn_line(p, "Tor unavailable. Outside requests fail until it returns.".to_owned())),
                    Some("starting") => col.push(row![chip(p, "Waiting for Tor", p.warn)]),
                    Some("tor") if direct > 0 => col.push(warn_line(p, format!(
                        "Back on Tor ({direct} requests went direct)."
                    ))),
                    Some("tor") => col.push(row![chip(p, "Outside requests use Tor", p.ok)]),
                    Some("off") => col.push(row![chip(p, "Tor is off", p.muted)]),
                    _ => col,
                };
            }
            if let Some(broadcast) = crawler.get("broadcast").filter(|value| value.is_object()) {
                let ready = broadcast.get("ready").and_then(Value::as_u64).unwrap_or(0);
                let direct = broadcast.get("direct_broadcasts").and_then(Value::as_u64).unwrap_or(0);
                col = if direct > 0 {
                    col.push(warn_line(p, format!(
                        "{direct} payments went to peers directly, showing your IP address, because no Tor broadcast session was ready."
                    )))
                } else if ready > 0 {
                    col.push(row![chip(p, format!("Payments go to peers over Tor ({ready} sessions ready)"), p.ok)])
                } else {
                    col.push(warn_line(p, "No Tor broadcast session ready yet: a payment now would go to peers directly.".to_owned()))
                };
            }
            col = col.push(note(p, "Reads come from verified local state; peers never get your addresses. The provider above only answers what peers cannot (it sees your IP unless over Tor). Peers see your IP, except for payments sent over Tor."));
        }
    }
    section(p, "Network", Some(chip(p, why, c)), col)
}

// ---------------------------------------------------------------- wallet list

/// A wallet's network by its chain id (a number on Ethereum, a string on Starknet), as admin.list "chains" names it.
fn chain_name(list: &Value, id: Option<&Value>) -> String {
    let Some(id) = id.filter(|i| !i.is_null()) else { return "—".into() };
    model::arr(list, &["chains"]).iter().find(|c| c.get("id") == Some(id)).and_then(|c| model::s(c, &["label"])).map(str::to_owned).unwrap_or_else(|| model::show(id))
}

fn wallets<'a>(app: &'a App, list: &'a Value) -> El<'a> {
    let p = app.ink();
    let a = &app.admin;
    let profiles = model::arr(list, &["profiles"]);
    let mut rows = column![].spacing(2);
    for w in profiles {
        let id = model::s(w, &["id"]).unwrap_or("").to_owned();
        let active = w.get("active").and_then(Value::as_bool) == Some(true);
        let frozen = w.get("frozen_offchain").and_then(Value::as_bool) == Some(true);
        let contract = model::s(w, &["wallet"]).map(short).unwrap_or_else(|| "no contract".into());
        let sub = format!("{contract} · {}", chain_name(list, w.get("chain_id")));
        let mut r = row![
            column![
                text(model::safe(model::s(w, &["label"]).unwrap_or(&id))).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                text(sub).size(SIZE_XS).color(p.faint),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if frozen {
            r = r.push(pill("frozen", p.danger));
        }
        if active {
            r = r.push(pill("active", p.ok));
        }
        let selected = a.selected.as_deref() == Some(id.as_str());
        rows = rows.push(
            iced::widget::button(r).padding(Padding::from([7, 10])).width(Length::Fill).on_press(m(Msg::Select(id))).style(theme::nav(p, selected)),
        );
    }
    let mut col = column![].spacing(10);
    if profiles.is_empty() {
        col = col.push(text("no wallets yet").size(SIZE_S).color(p.muted));
    } else {
        col = col.push(rows);
    }
    if let Some(l) = list.get("legacy").filter(|l| l.is_object()) {
        col = col.push(legacy(app, l));
    }
    if a.creating {
        col = col.push(create_form(app));
    }
    col = col.push(
        sized(container(text(if a.creating { "close" } else { "+ new wallet" }).size(SIZE_M)).center_x(Length::Fill), theme::BTN_H, theme::BTN_PX)
            .width(Length::Fill)
            .on_press_maybe(local_msg(app, Msg::ToggleCreate, true))
            .style(emphasis(p, profiles.is_empty() && !a.creating)),
    );
    let aside = row![text(profiles.len().to_string()).size(SIZE_S).color(p.faint), small(p, "refresh", app.ready().then(|| m(Msg::Refresh)))]
        .spacing(6)
        .align_y(Alignment::Center);
    section(p, "Wallets", Some(aside.into()), col)
}

fn legacy<'a>(app: &'a App, l: &'a Value) -> El<'a> {
    let p = app.ink();
    let who = model::s(l, &["wallet"]).or_else(|| model::s(l, &["session_address"])).map(short).unwrap_or_default();
    container(
        column![
            text(format!("A CLI wallet exists ({who}). Import it to manage it here."))
                .size(SIZE_S)
                .color(p.muted),
            row![input(app, "name, e.g. Imported", Input::AdoptLabel, Length::Fill), action("import", local_msg(app, Msg::Adopt, true), theme::secondary(p))].spacing(8).align_y(Alignment::Center),
        ]
        .spacing(10),
    )
    .padding(Padding::from([10, 12]))
    .width(Length::Fill)
    .style(move |_| theme::well(p))
    .into()
}

fn create_form<'a>(app: &'a App) -> El<'a> {
    let p = app.ink();
    let a = &app.admin;
    let min = a.list.as_ref().and_then(|l| l.get("min_password")).and_then(Value::as_u64).unwrap_or(12);
    let pw = a.v(Input::Password);
    let mismatch = !a.v(Input::Password2).is_empty() && pw != a.v(Input::Password2);
    let mut col = column![
        boxed(p, "name", input(app, "e.g. team payments", Input::Label, Length::Fill)),
        boxed(
            p,
            "network",
            pick_list(a.chains(), a.chain.clone(), |c| m(Msg::Chain(c))).text_size(SIZE_M).padding(theme::INPUT_PAD).width(Length::Fill).style(theme::picker(p)).menu_style(theme::picker_menu(p))
        ),
        boxed(p, "password", input(app, &format!("at least {min} characters"), Input::Password, Length::Fill).secure(true)),
        boxed(p, "repeat", input(app, "same password", Input::Password2, Length::Fill).secure(true).on_submit(m(Msg::Create))),
    ]
    .spacing(10);
    if mismatch {
        col = col.push(warn_line(p, "The passwords differ.".into()));
    }
    let can_create = a.can_create();
    // The note wraps to the full width; the button gets its own line so the row can never squeeze it.
    col = col
        .push(note(p, "Encrypts the new session key. It cannot be recovered."))
        .push(row![space::horizontal(), action("create wallet", can_create.then(|| m(Msg::Create)), theme::primary(p))]);
    container(col).padding(Padding::from([12, 12])).width(Length::Fill).style(move |_| theme::well(p)).into()
}

// ---------------------------------------------------------------- selected wallet

fn detail<'a>(app: &'a App, list: &'a Value, st: &'a Value) -> El<'a> {
    let p = app.ink();
    let a = &app.admin;
    let prof = st.get("profile").cloned().unwrap_or(Value::Null);
    let active = prof.get("active").and_then(Value::as_bool) == Some(true);
    let label = model::safe(model::s(&prof, &["label"]).unwrap_or("?"));
    let chain_id = prof.get("chain_id");

    let mut head = row![
        text(label).size(SIZE_L).font(theme::SANS_SEMIBOLD).color(p.text),
        text(chain_name(list, chain_id)).size(SIZE_S).color(p.muted),
        space::horizontal(),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if active {
        head = head.push(pill("the agent pays from this wallet", p.ok));
    } else {
        head = head.push(action("make active", local_msg(app, Msg::Activate, true), theme::primary(p)));
        head = head.push(if a.confirm_archive {
            action("confirm archive", local_msg(app, Msg::Archive(true), true), theme::danger(p))
        } else {
            action("archive", local_msg(app, Msg::Archive(false), true), theme::ghost(p))
        });
    }
    head = head.push(if a.confirm_delete {
        action("confirm delete", local_msg(app, Msg::Delete(true), true), theme::danger(p))
    } else {
        action("delete", local_msg(app, Msg::Delete(false), true), theme::ghost(p))
    });

    let mut col = column![head].spacing(GRID_GAP);
    if let Some(e) = model::s(st, &["rpc_error"]) {
        col = col.push(warn_line(p, format!("On-chain state unavailable through {}: {}", model::s(st, &["rpc_host"]).unwrap_or("?"), model::safe(e))));
    }
    let chain = st.get("chain").filter(|c| c.is_object());
    if let Some(c) = chain
        && c.get("chain_mismatch").and_then(Value::as_bool) == Some(true)
    {
        col = col.push(warn_line(
            p,
            format!("The RPC ({}) is on chain {}, but this wallet is set up for {}. {}", model::s(st, &["rpc_host"]).unwrap_or("?"), c.get("chain_id").map(model::show).unwrap_or_default(), chain_name(list, chain_id),
                if app.auth.chain().family == "ethereum" { "Point POLICY_WALLET_RPC_URL at the right network." } else { "Choose an RPC on that network in Network." }),
        ));
    }
    if model::s(st, &["profile", "wallet"]).is_none() || app.admin.setup_open {
        // Nothing else works without a contract; the setup form in Contract covers all of it in one transaction,
        // and it needs the full width.
        col = col.push(contract(app, list, st, chain));
        if model::s(st, &["profile", "wallet"]).is_none() {
            return col.into();
        }
    }
    // Two columns, each a stack, balanced by height so the full-width cards below start without a hole:
    // Contract, Freeze and Recipients | Session (the tallest) and Funds.
    let mut left = column![].spacing(GRID_GAP).width(Length::FillPortion(1));
    if !app.admin.setup_open {
        left = left.push(contract(app, list, st, chain));
    }
    left = left.push(freeze(app, st, chain)).push(recipients(app, st));
    if app.admin.has("fee_caps") || app.admin.has("timelock") {
        left = left.push(account_rules(app, st, chain));
    }
    let right = column![session(app, st, chain), funds(app, st, chain)].spacing(GRID_GAP).width(Length::FillPortion(1));
    col = col.push(row![left, right].spacing(GRID_GAP));
    if let Some(d) = app.admin.details_shown() {
        col = col.push(onchain(app, d));
    }
    if app.admin.has("private") {
        col = col.push(private(app, st, chain));
    }
    col = col.push(session_book(app, st)).push(tokens(app, st, chain)).push(lending(app, st));
    if app.admin.has("nft") {
        col = col.push(nft_collection(app, st));
    }
    col.into()
}

/// Per-transaction and daily boxes for one Aave token, in the setup form (`setup`) or the Lending section.
fn lend_boxes<'a>(app: &'a App, setup: bool, sym: &str, map: &std::collections::BTreeMap<String, (String, String)>) -> El<'a> {
    let p = app.ink();
    let (per, day) = map.get(sym).cloned().unwrap_or_default();
    let (s1, s2) = (sym.to_owned(), sym.to_owned());
    row![
        boxed(p, "per transaction", text_input("0", &per).on_input(move |v| m(Msg::LendLimit(setup, s1.clone(), false, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
        boxed(p, "per day", text_input("0", &day).on_input(move |v| m(Msg::LendLimit(setup, s2.clone(), true, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
    ]
    .spacing(8)
    .align_y(Alignment::End)
    .into()
}

// ---------------------------------------------------------------- Aave lending

/// The wallet's Aave settings (pool on/off, health-factor floor, each Aave token's limits) and its position.
/// Shown only when this chain's token list has a lending pool. Addresses come from that list, never a field.
fn lending<'a>(app: &'a App, st: &'a Value) -> El<'a> {
    let p = app.ink();
    let Some(l) = crate::admin::lending(app) else { return space().height(0).into() };
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    match l.get("lending_support").and_then(Value::as_bool) {
        Some(false) => {
            let col = column![
                warn_line(p, "This contract was deployed before lending, so it cannot use Aave.".into()),
                note(p, "To lend: deploy a new contract, then move the ETH to it."),
            ]
            .spacing(10);
            return section(p, "Aave lending", Some(chip(p, "not supported", p.warn)), col);
        }
        None => {
            let e = model::s(l, &["error"]).map(model::safe).unwrap_or_else(|| "not read".into());
            return section(p, "Aave lending", Some(chip(p, "unknown", p.faint)), column![warn_line(p, format!("Lending state not read: {e}"))]);
        }
        Some(true) => {}
    }
    let enabled = l.get("enabled").and_then(Value::as_bool) == Some(true);
    let floor = model::s(l, &["min_health_factor"]);
    let mut col = column![].spacing(10);
    let pool = model::s(l, &["pool"]).unwrap_or("?");
    col = col.push(field(
        p,
        "pool",
        row![
            address(p, pool, SIZE_S),
            space::horizontal(),
            if enabled {
                action("turn lending off", owner_msg(app, Owner::LendingOff, has_wallet), theme::secondary(p))
            } else {
                action("turn lending on", owner_msg(app, Owner::LendingOn, has_wallet && floor.is_some()), theme::primary(p))
            },
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ));
    col = col.push(field(
        p,
        "health floor",
        row![
            text(floor.map_or("currently unset".to_owned(), |f| format!("currently {f}"))).size(SIZE_S).color(if floor.is_some() { p.muted } else { p.warn }),
            input(app, "1.5", Input::LendFloor, 80),
            space::horizontal(),
            action("set floor", owner_msg(app, Owner::LendingFloor, has_wallet), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ));
    let faucet = model::s(l, &["faucet"]).is_some();
    for t in model::arr(l, &["tokens"]) {
        let Some(sym) = model::s(t, &["symbol"]) else { continue };
        let name = model::safe(model::s(t, &["label"]).unwrap_or(sym));
        let now = if t.get("allowed").and_then(Value::as_bool) == Some(true) {
            format!("now {} / tx, {} / day", model::s(t, &["per_tx"]).unwrap_or("?"), model::s(t, &["daily"]).unwrap_or("?"))
        } else {
            "now off".to_owned()
        };
        col = col.push(space().height(4)).push(asset_row(
            p,
            &name,
            row![
                text(format!("{} in wallet · {now}", model::s(t, &["balance"]).unwrap_or("?"))).size(SIZE_S).color(p.muted),
            ]
            .into(),
        ));
        col = col.push(field(
            p,
            "session may borrow",
            row![
                lend_boxes(app, false, sym, &app.admin.lend_limits),
                space::horizontal(),
                action("set limits", owner_msg(app, Owner::LendingLimits(sym.to_owned()), has_wallet), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::End),
        ));
        if faucet {
            col = col.push(field(
                p,
                "test faucet",
                row![
                    input(app, "amount", Input::FaucetAmount, 100),
                    space::horizontal(),
                    action(&format!("get test {}", model::safe(sym)), owner_msg(app, Owner::Faucet(sym.to_owned()), has_wallet), theme::secondary(p)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ));
        }
    }
    if let Some(pos) = l.get("position").filter(|v| v.is_object()) {
        let usd = |k: &str| model::s(pos, &[k]).map_or("—".to_owned(), |v| format!("${v}"));
        col = col.push(space().height(4)).push(
            row![
                stat(p, "collateral", usd("collateral_usd")),
                stat(p, "debt", usd("debt_usd")),
                stat(p, "can borrow", usd("available_borrow_usd")),
                stat(p, "health factor", model::s(pos, &["health_factor"]).unwrap_or("no debt").to_owned()),
            ]
            .spacing(36),
        );
    }
    col = col.push(note(
        p,
        "The session key supplies ETH and borrows the tokens above; anything leaving the health factor below the floor reverts. Set the floor before turning lending on.",
    ));
    let tag = if enabled { chip(p, "on", p.ok) } else { chip(p, "off", p.faint) };
    section(p, "Aave lending", Some(tag), col)
}

/// The IcebergNFT collection this wallet's session key mints into (deployed and signed in MetaMask).
fn nft_collection<'a>(app: &'a App, st: &'a Value) -> El<'a> {
    let p = app.ink();
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let current = model::s(st, &["profile", "nft_collection"]);
    let session = model::s(st, &["profile", "session_address"]).unwrap_or("");
    let stale = current.is_some()
        && model::s(st, &["profile", "nft_minter"]).is_some_and(|m| !m.eq_ignore_ascii_case(session));
    let mut col = column![
        field(
            p,
            "collection",
            row![
                match current {
                    Some(a) => address(p, a, SIZE_S),
                    None => text("none yet: the agent cannot mint").size(SIZE_S).color(p.muted).into(),
                },
                space::horizontal(),
                action(if current.is_some() { "deploy a new one" } else { "deploy collection" }, owner_msg(app, Owner::NftDeploy, has_wallet), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
        ),
        field(
            p,
            "mints per day",
            row![
                text(match st.get("profile").and_then(|v| v.get("nft_max_per_day")).and_then(Value::as_u64) {
                    Some(0) => "currently off".to_owned(),
                    Some(n) => format!("currently {n}"),
                    None => "currently unknown".to_owned(),
                })
                .size(SIZE_S)
                .color(p.muted),
                input(app, "new cap", Input::NftCap, 100),
                space::horizontal(),
                action("set cap", owner_msg(app, Owner::NftCap, has_wallet && current.is_some()), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
        ),
        note(p, "Tokens go to the owner's account. Mints are public and permanent on-chain. Daily cap 0 turns minting off."),
    ]
    .spacing(10);
    if stale {
        col = col.push(
            row![
                text("The minter is an older session key: the agent cannot mint.").size(SIZE_S).color(p.warn),
                space::horizontal(),
                action("use current session key", owner_msg(app, Owner::NftMinter, has_wallet), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    let tag = if stale {
        chip(p, "minter outdated", p.warn)
    } else if current.is_some() {
        chip(p, "ready", p.ok)
    } else {
        chip(p, "off", p.faint)
    };
    section(p, "NFT collection", Some(tag), col)
}

fn contract<'a>(app: &'a App, list: &'a Value, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let net = app.auth.chain();
    let unit = net.native.clone();
    let wallet = model::s(st, &["profile", "wallet"]);
    let can_deploy = list.get("can_deploy").and_then(Value::as_bool) == Some(true);
    let mut col = column![].spacing(8);
    match wallet {
        Some(w) => {
            col = col.push(kv(p, "address", row![text(short(w)).size(SIZE_S).font(MONO).color(p.text), copy_button(p, Message::Copy(w.to_owned()))].spacing(8).align_y(Alignment::Center)));
            let owner = chain.and_then(|c| model::s(c, &["owner"])).or_else(|| model::s(st, &["profile", "owner"])).map(short).unwrap_or_else(|| "—".into());
            let state = match chain.and_then(|c| c.get("paused")).and_then(Value::as_bool) {
                Some(true) => "frozen on-chain",
                Some(false) => "active · not frozen",
                None => "—",
            };
            let shown = app.admin.details_shown();
            let loading = shown.is_some_and(|d| d.loading(app.generation));
            let toggle = match shown {
                Some(_) => small(p, "hide on-chain details", Some(m(Msg::Details(false)))),
                None => small(p, "view on-chain details", app.ready().then(|| m(Msg::Details(true)))),
            };
            let mono = |v: String| text(v).size(SIZE_S).font(MONO).color(p.text);
            col = col
                .push(kv(p, "owner", mono(owner)))
                .push(kv(p, "balance", mono(eth(chain.and_then(|c| model::s(c, &["balance_eth"])), &unit))))
                .push(kv(p, "state", mono(state.to_owned())))
                .push(row![space::horizontal(), if loading { text("reading…").size(SIZE_S).color(p.faint).into() } else { toggle }]);
        }
        None => col = col.push(text("No contract yet. Deploy one below or enter an existing address.").size(SIZE_S).color(p.muted)),
    }
    let open = wallet.is_none() || app.admin.setup_open;
    if open {
        col = col.push(setup(app, can_deploy, wallet.is_some()));
    }
    col = col.push(
        row![
            input(app, &format!("existing {} 0x…", net.contract), Input::Existing, Length::Fill).font(MONO),
            action("use", local_msg(app, Msg::UseWallet, !app.admin.v(Input::Existing).trim().is_empty()), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    if !open {
        col = col.push(row![space::horizontal(), small(p, "deploy a new one", local_msg(app, Msg::SetupOpen(true), true))]);
    }
    if !can_deploy {
        let why = model::s(list, &["deploy_problem"]).unwrap_or("Deploying needs the compiled contract: contracts/artifacts/PolicyWallet.json is missing.");
        col = col.push(warn_line(p, model::safe(why)));
    }
    let tag = if wallet.is_some() { pill("recorded", p.ok) } else { pill("not deployed", p.warn) };
    section(p, "Contract", Some(tag), col)
}

/// Deploy + session key and limits + recipients + funds (+ gas on Ethereum, fee caps on Starknet): one transaction,
/// one confirmation in the owner's wallet app.
fn setup<'a>(app: &'a App, can_deploy: bool, replacing: bool) -> El<'a> {
    let p = app.ink();
    let net = app.auth.chain();
    let unit = net.native.clone();
    let mut col = column![overline(p, &format!("set up in one {} transaction", net.owner_wallet))].spacing(10);
    // One card, one asset at a time: the native asset first, then each token of this chain's list. Every asset keeps
    // what was typed for it; a ✓ in the list marks the ones that will get limits. Token limits go into the same deploy.
    let mut assets: Vec<String> = vec![unit.clone()];
    if let Some(st) = app.admin.current() {
        assets.extend(model::arr(st, &["setup_tokens"]).iter().filter_map(|t| model::s(t, &["symbol"])).map(str::to_owned));
    }
    let shown = if assets.contains(&app.admin.setup_asset) { app.admin.setup_asset.clone() } else { unit.clone() };
    let limits: El = if shown == unit {
        row![boxed(p, "per payment", input(app, "0.01", Input::PerTx, 110)), boxed(p, "per day", input(app, "0.05", Input::Daily, 110)), text(unit.clone()).size(SIZE_S).color(p.muted)]
            .spacing(8)
            .align_y(Alignment::End)
            .into()
    } else {
        let (per, day) = app.admin.setup_tokens.get(&shown).map(|(a, b)| (a.as_str(), b.as_str())).unwrap_or(("", ""));
        let (s1, s2) = (shown.clone(), shown.clone());
        row![
            boxed(p, "per payment", text_input("0", per).on_input(move |v| m(Msg::SetupToken(s1.clone(), false, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
            boxed(p, "per day", text_input("0", day).on_input(move |v| m(Msg::SetupToken(s2.clone(), true, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
            text(model::safe(&shown)).size(SIZE_S).color(p.muted),
        ]
        .spacing(8)
        .align_y(Alignment::End)
        .wrap()
        .into()
    };
    // The dropdown says which tokens still need values, which are off (0 and 0) and which are on.
    let marked: Vec<String> = assets.iter().map(|a| if *a == unit { a.clone() } else { token_label(&app.admin.setup_tokens, a) }).collect();
    let missing = crate::admin::unset(&app.admin.setup_tokens, &crate::admin::setup_token_symbols(app));
    let current = marked[assets.iter().position(|a| *a == shown).unwrap_or(0)].clone();
    let by_label = assets.clone();
    col = col.push(field(
        p,
        "limits for",
        row![
            pick_list(marked.clone(), Some(current), move |l: String| {
                let sym = l.split(" · ").next().unwrap_or("").to_owned();
                m(Msg::SetupAsset(by_label.iter().find(|a| **a == sym).cloned().unwrap_or(sym)))
            })
            .text_size(SIZE_S)
            .padding(theme::INPUT_PAD)
            .width(150)
            .style(theme::picker(p))
            .menu_style(theme::picker_menu(p)),
            limits,
        ]
        .spacing(8)
        .align_y(Alignment::End),
    ));
    if assets.len() > 1 {
        col = col.push(field(p, "", tokens_notice(p, &missing)));
    }
    let pairs: Vec<(String, String)> = app
        .admin
        .current()
        .map(|st| {
            model::arr(st, &["setup_pairs"])
                .iter()
                .filter_map(|pr| Some((pr.get(0)?.as_str()?.to_owned(), pr.get(1)?.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    if !pairs.is_empty() {
        col = col.push(field(p, "swaps", swap_picks(app, true, app.admin.setup_swaps_on, &app.admin.setup_pairs, pairs.into_iter().map(|(a, b)| (a, b, None)).collect())));
    }
    if let Some(lend) = crate::admin::setup_lending(app) {
        let on = app.admin.setup_lending_on;
        let default_floor = model::s(lend, &["min_health_factor"]).unwrap_or("1.5");
        col = col.push(field(
            p,
            "Aave lending",
            row![
                sized(text(if on { "✓ lending on" } else { "lending off" }).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
                    .on_press_maybe(local_msg(app, Msg::SetupLendingOn(!on), true))
                    .style(theme::tab(p, on)),
                text("health-factor floor").size(SIZE_S).color(p.muted),
                input(app, default_floor, Input::LendFloor, 64),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ));
        for t in model::arr(lend, &["tokens"]) {
            let Some(sym) = model::s(t, &["symbol"]) else { continue };
            let name = model::s(t, &["label"]).unwrap_or(sym);
            col = col.push(field(p, &format!("borrow {}", model::safe(name)), lend_boxes(app, true, sym, &app.admin.setup_lend)));
        }
    }
    col = col.push(field(
        p,
        "session",
        row![
            text("lasts").size(SIZE_S).color(p.muted),
            input(app, "duration", Input::Days, 64),
            pick_list(&DurationUnit::ALL[..], Some(app.admin.duration_unit), |u| m(Msg::DurationUnit(u)))
                .text_size(SIZE_S)
                .padding(theme::INPUT_PAD)
                .width(96)
                .style(theme::picker(p))
                .menu_style(theme::picker_menu(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ));
    let mut send = row![input(app, &unit, Input::Fund, 90), text(format!("{unit} to the wallet")).size(SIZE_S).color(p.muted)].spacing(8).align_y(Alignment::Center);
    if app.admin.has("session_gas") {
        send = send.push(text("·").size(SIZE_S).color(p.muted)).push(input(app, &unit, Input::Gas, 90)).push(text(format!("{unit} to the session key for gas")).size(SIZE_S).color(p.muted));
    }
    col = col.push(field(p, "send", send));
    if app.admin.has("fee_caps") {
        col = col.push(field(
            p,
            "network fees",
            row![
                boxed(p, "per transaction", input(app, "1", Input::FeePerTx, 90)),
                boxed(p, "per day", input(app, "10", Input::FeeDaily, 90)),
                text(format!("{unit}, paid by the account itself")).size(SIZE_S).color(p.muted),
            ]
            .spacing(8)
            .align_y(Alignment::End),
        ));
    }
    if app.admin.selected_has_phone() {
        col = col.push(field(
            p,
            "guardian",
            row![
                input(app, "ETH", Input::GuardianGas, 90),
                text("ETH to the paired phone's guardian key, so it can pay for a freeze").size(SIZE_S).color(p.muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ));
    }
    let contacts = crate::admin::setup_recipients(app);
    let allow: El = if contacts.is_empty() {
        text("the address book is empty: allow recipients later").size(SIZE_S).color(p.muted).into()
    } else {
        let mut chips = row![].spacing(6).align_y(Alignment::Center);
        for (name, addr, on) in contacts {
            let label = if on { format!("✓ {}", model::safe(&name)) } else { model::safe(&name) };
            chips = chips.push(sized(text(label).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe(local_msg(app, Msg::SetupRecipient(addr), true)).style(theme::tab(p, on)));
        }
        chips.wrap().vertical_spacing(6).into()
    };
    col = col.push(field(p, "allow", allow));
    let mut buttons = row![space::horizontal()].spacing(8).align_y(Alignment::Center);
    if replacing {
        buttons = buttons.push(action("cancel", local_msg(app, Msg::SetupOpen(false), true), theme::ghost(p)));
    }
    buttons = buttons.push(action(
        if replacing { "deploy a new one and set it up" } else { "deploy and set up" },
        owner_msg(app, Owner::Deploy, can_deploy && missing.is_empty()),
        theme::primary(p),
    ));
    col = col.push(buttons);
    col = col.push(note(
        p,
        &format!("One transaction deploys, sets the limits, allows the ticked contacts (public on-chain) and funds the wallet. {} shows it before you confirm.", net.owner_wallet),
    ));
    container(col).padding(Padding::from([12, 14])).width(Length::Fill).style(move |_| theme::card(p)).into()
}

fn session<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let unit = app.auth.chain().native;
    let key = model::s(st, &["profile", "session_address"]).unwrap_or("");
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let on_chain = chain.filter(|c| c.get("session_key").is_some());
    let mut col = column![kv(p, "session key", row![text(short(key)).size(SIZE_S).font(MONO).color(p.text), copy_button(p, Message::Copy(key.to_owned()))].spacing(8).align_y(Alignment::Center))].spacing(10);

    // ETH limits: the signer's copy next to the contract's, one row per limit.
    let unset = on_chain.and_then(|c| c.get("session_key")).and_then(Value::as_str).is_some_and(is_zero);
    let from_chain = |k: &str| -> String {
        match on_chain {
            Some(_) if unset => "not set".into(),
            Some(c) if k == "session_expires_at" => model::s(c, &[k]).unwrap_or("?").to_owned(),
            Some(c) => eth(model::s(c, &[k]), &unit),
            None => "—".into(),
        }
    };
    let cell = |v: String, c: iced::Color| text(v).size(SIZE_S).font(MONO).color(c).width(Length::FillPortion(1));
    let table_row = |label: &str, signer: String, contract: String| -> El<'a> {
        row![text(label.to_owned()).size(SIZE_S).color(p.faint).width(KEY_W), cell(signer, p.text), cell(contract, p.text)].spacing(8).into()
    };
    let tag = match on_chain {
        None => chip(p, if has_wallet { "unknown" } else { "no contract" }, p.faint),
        Some(_) if unset => pill("not set", p.warn),
        Some(c) if c.get("session_is_ours").and_then(Value::as_bool) != Some(true) => pill("other key", p.danger),
        Some(c) if c.get("session_expired").and_then(Value::as_bool) == Some(true) => pill("expired", p.warn),
        Some(_) => pill("own key", p.ok),
    };
    if let Some(c) = on_chain
        && c.get("session_is_ours").and_then(Value::as_bool) == Some(false)
        && !c.get("session_key").and_then(Value::as_str).is_some_and(is_zero)
    {
        col = col.push(warn_line(p, "Session key mismatch: set the session again.".into()));
    }

    // What the key may spend: the native asset, then every token of this chain's list, each with what the contract
    // holds now.
    let info = chain.and_then(|c| c.get("tokens")).filter(|t| t.is_object());
    let token_support = info.and_then(|t| t.get("token_support")).and_then(Value::as_bool);
    let rows = info.map(|t| model::arr(t, &["tokens"]).to_vec()).unwrap_or_default();
    col = col.push(
        column![
            row![space().width(KEY_W), cell("Signer".into(), p.faint), cell("Contract".into(), p.faint)].spacing(8),
            table_row("per payment", eth(model::s(st, &["policy", "per_tx"]), &unit), from_chain("per_tx_eth")),
            table_row("per day", eth(model::s(st, &["policy", "daily"]), &unit), from_chain("daily_eth")),
            table_row("left today", "".into(), from_chain("remaining_today_eth")),
            table_row("valid until", model::s(st, &["policy", "session_expires_at"]).unwrap_or("—").to_owned(), from_chain("session_expires_at")),
        ]
        .spacing(4),
    );
    if token_support == Some(true) && !rows.is_empty() {
        col = col.push(space().height(2)).push(overline(p, "tokens (on-chain)"));
    }
    match token_support {
        Some(true) => {
            for t in &rows {
                let sym = model::s(t, &["symbol"]).unwrap_or("?");
                let body: El = if t.get("allowed").and_then(Value::as_bool) == Some(true) {
                    row![
                        text(format!("{} per payment · {} per day", model::s(t, &["per_tx"]).unwrap_or("?"), model::s(t, &["daily"]).unwrap_or("?"))).size(SIZE_S),
                        chip(p, "allowed", p.ok)
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .into()
                } else {
                    chip(p, "not allowed: pick it below and set limits", p.muted)
                };
                col = col.push(asset_row(p, sym, body));
            }
        }
        Some(false) => col = col.push(asset_row(p, "tokens", text("this contract predates token support (deploy a new one to use tokens)").size(SIZE_S).color(p.warn).into())),
        None => col = col.push(asset_row(p, "tokens", text("not read").size(SIZE_S).color(p.faint).into())),
    }

    // One editor; the dropdown picks which asset's boxes are shown. Everything typed (ETH, every token, swaps) is
    // sent together by one button, as one owner transaction.
    let mut assets = vec![unit.clone()];
    if token_support == Some(true) {
        assets.extend(rows.iter().filter_map(|t| model::s(t, &["symbol"])).map(str::to_owned));
    }
    let drafts = &app.admin.limits_tokens;
    let shown = if assets.contains(&app.admin.limits_asset) { app.admin.limits_asset.clone() } else { unit.clone() };
    let marked: Vec<String> = assets.iter().map(|a| if *a == unit { a.clone() } else { token_label(drafts, a) }).collect();
    let current = marked[assets.iter().position(|a| *a == shown).unwrap_or(0)].clone();
    let picker = pick_list(marked, Some(current), |l: String| m(Msg::LimitsAsset(l.split(" · ").next().unwrap_or("").to_owned())))
        .text_size(SIZE_S)
        .padding(theme::INPUT_PAD)
        .width(150)
        .style(theme::picker(p))
        .menu_style(theme::picker_menu(p));
    let fields: El = if shown == unit {
        row![
            boxed(p, &format!("per payment ({unit})"), input(app, "0.01", Input::PerTx, 110)),
            boxed(p, &format!("per day ({unit})"), input(app, "0.05", Input::Daily, 110)),
            boxed(
                p,
                "session lasts",
                row![
                    input(app, "duration", Input::Days, 64),
                    pick_list(&DurationUnit::ALL[..], Some(app.admin.duration_unit), |u| m(Msg::DurationUnit(u)))
                        .text_size(SIZE_S)
                        .padding(theme::INPUT_PAD)
                        .width(96)
                        .style(theme::picker(p))
                        .menu_style(theme::picker_menu(p)),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
            ),
        ]
        .spacing(8)
        .align_y(Alignment::End)
        .wrap()
        .into()
    } else {
        let (per, day) = drafts.get(&shown).map(|(a, b)| (a.as_str(), b.as_str())).unwrap_or(("", ""));
        let (s1, s2) = (shown.clone(), shown.clone());
        row![
            boxed(p, "per payment", text_input("0", per).on_input(move |v| m(Msg::LimitsToken(s1.clone(), false, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
            boxed(p, "per day", text_input("0", day).on_input(move |v| m(Msg::LimitsToken(s2.clone(), true, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(110).style(theme::input(p))),
            text(model::safe(&shown)).size(SIZE_S).color(p.muted),
        ]
        .spacing(8)
        .align_y(Alignment::End)
        .wrap()
        .into()
    };
    col = col.push(space().height(4)).push(column![boxed(p, "change", picker), fields].spacing(8));
    let missing = crate::admin::unset(drafts, &crate::admin::session_token_symbols(app));
    if token_support == Some(true) && !rows.is_empty() {
        col = col.push(tokens_notice(p, &missing));
    }

    // Swaps are a session permission too: on/off and which pairs, sent with the limits in the same transaction.
    if token_support == Some(true)
        && let Some(info) = info
    {
        let sw = info.get("swaps").filter(|s| s.is_object());
        let pairs: Vec<(String, String, Option<bool>)> = sw
            .map(|s| model::arr(s, &["pairs"]))
            .unwrap_or_default()
            .iter()
            .filter_map(|pr| Some((model::s(pr, &["a"])?.to_owned(), model::s(pr, &["b"])?.to_owned(), pr.get("allowed").and_then(Value::as_bool))))
            .collect();
        if sw.is_some() {
            col = col.push(boxed(p, "swaps", swap_picks(app, false, app.admin.swaps_on, &app.admin.swap_pairs, pairs)));
        }
    }
    col = col.push(
        row![
            space::horizontal(),
            action("revoke", owner_msg(app, Owner::Revoke, on_chain.is_some_and(|c| !c.get("session_key").and_then(Value::as_str).is_some_and(is_zero))), theme::danger(p)),
            action("set on-chain", owner_msg(app, Owner::Apply, has_wallet && missing.is_empty()), theme::primary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    col = col.push(note(
        p,
        "One transaction sends only what changed. A token at 0 and 0 cannot be spent. Raises are queued when an owner delay is set.",
    ));
    section(p, "Session key and limits", Some(tag), col)
}

/// An IcebergAccount's own rules (admin.list features "fee_caps", "timelock"): the network fees the account may pay
/// for the session key, the owner delay, and the changes this app queued behind it, run once due or cancelled.
fn account_rules<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let unit = app.auth.chain().native;
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let mono = |v: String| text(v).size(SIZE_S).font(MONO).color(p.text);
    let mut col = column![].spacing(10);
    if app.admin.has("fee_caps") {
        let fee = |k: &str| eth(chain.and_then(|c| model::s(c, &[k])), &unit);
        col = col
            .push(overline(p, "network fees (paid by the account)"))
            .push(kv(p, "caps", mono(format!("{} per transaction · {} per day", fee("fee_per_tx"), fee("fee_daily")))))
            .push(kv(p, "spent today", mono(fee("fee_spent_today"))))
            .push(
                row![
                    boxed(p, &format!("per transaction ({unit})"), input(app, "1", Input::FeePerTx, 100)),
                    boxed(p, &format!("per day ({unit})"), input(app, "10", Input::FeeDaily, 100)),
                    space::horizontal(),
                    action("set fee caps", owner_msg(app, Owner::FeeCaps, has_wallet), theme::secondary(p)),
                ]
                .spacing(8)
                .align_y(Alignment::End),
            );
    }
    let queued = model::arr(st, &["queued"]);
    if app.admin.has("timelock") {
        let delay = chain.and_then(|c| c.get("delay")).and_then(Value::as_u64);
        let said = match delay {
            Some(0) => "none: owner changes run at once".to_owned(),
            Some(s) => format!("{} before a change that adds power can run", period(s)),
            None => "—".to_owned(),
        };
        col = col.push(space().height(2)).push(overline(p, "owner delay")).push(kv(p, "delay", mono(said))).push(
            row![
                input(app, "0", Input::Delay, 64),
                pick_list(&DurationUnit::ALL[..], Some(app.admin.delay_unit), |u| m(Msg::DelayUnit(u)))
                    .text_size(SIZE_S)
                    .padding(theme::INPUT_PAD)
                    .width(96)
                    .style(theme::picker(p))
                    .menu_style(theme::picker_menu(p)),
                space::horizontal(),
                action("change delay", owner_msg(app, Owner::Delay, has_wallet), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
        if !queued.is_empty() {
            col = col.push(space().height(2)).push(overline(p, "queued changes"));
        }
        for q in queued {
            let Some(id) = u(q, "id") else { continue };
            let state = model::s(q, &["state"]);
            let tag = match state {
                Some("due") => chip(p, "due", p.ok),
                Some("waiting") => chip(p, "waiting", p.warn),
                Some("ran") => chip(p, "already ran", p.muted),
                Some("cancelled") => chip(p, "cancelled", p.faint),
                Some("unknown") => chip(p, "not on the account", p.danger),
                _ => chip(p, "state not read", p.faint),
            };
            let when = model::s(q, &["eta_at"]).map(|t| format!("can run after {t}")).unwrap_or_default();
            col = col.push(
                row![
                    text(format!("#{id}")).size(SIZE_S).font(MONO).color(p.muted).width(40),
                    column![
                        text(model::safe(model::s(q, &["title"]).unwrap_or("queued change"))).size(SIZE_S).color(p.text),
                        text(when).size(SIZE_XS).color(p.faint),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    tag,
                    small(p, "run", owner_msg(app, Owner::RunQueued(id), state == Some("due"))),
                    small(p, "cancel", owner_msg(app, Owner::CancelQueued(id), matches!(state, Some("due" | "waiting")))),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        // queued_count counts every change ever queued (ran and cancelled ones too): the on-chain details list them all.
    }
    col = col.push(note(
        p,
        "Raising a fee cap or shortening the delay waits out the current delay; lowering a cap or lengthening the delay runs at once.",
    ));
    let waiting = queued.iter().filter(|q| matches!(model::s(q, &["state"]), Some("due" | "waiting"))).count();
    let tag: El = if waiting > 0 { pill(&format!("{waiting} queued"), p.warn) } else { text("owner only").size(SIZE_S).color(p.faint).into() };
    section(p, "Account rules", Some(tag), col)
}

fn asset_row<'a>(p: Pal, name: &str, body: El<'a>) -> El<'a> {
    row![text(model::safe(name)).size(SIZE_S).font(UI_SEMIBOLD).color(p.text).width(KEY_W), body].spacing(8).align_y(Alignment::Center).into()
}

/// An input with its name written above it.
fn boxed<'a>(p: Pal, label: &str, body: impl Into<El<'a>>) -> El<'a> {
    column![text(label.to_owned()).size(SIZE_XS).color(p.faint), body.into()].spacing(3).into()
}

/// Dropdown label for a token draft: still to fill in, off (0 and 0), or on.
fn token_label(map: &std::collections::BTreeMap<String, (String, String)>, sym: &str) -> String {
    let zero = |v: &str| v.trim().parse::<f64>().is_ok_and(|x| x == 0.0);
    match map.get(sym) {
        Some((a, b)) if a.trim().is_empty() || b.trim().is_empty() => format!("{sym} · not set"),
        None => format!("{sym} · not set"),
        Some((a, b)) if zero(a) && zero(b) => format!("{sym} · off"),
        Some(_) => format!("{sym} · on"),
    }
}

/// "Configure every token" reminder, with the tokens still empty.
fn tokens_notice<'a>(p: Pal, missing: &[String]) -> El<'a> {
    if missing.is_empty() {
        note(p, "Every token is configured. 0 and 0 keeps a token off.")
    } else {
        warn_line(p, format!("Set every token (0 and 0 to block it): {} empty.", missing.iter().map(|s| model::safe(s)).collect::<Vec<_>>().join(", ")))
    }
}

/// Swaps on/off and pair toggles. `pairs` carries the on-chain state when known (session card), None in setup.
fn swap_picks<'a>(app: &'a App, setup: bool, on: bool, chosen: &std::collections::BTreeSet<(String, String)>, pairs: Vec<(String, String, Option<bool>)>) -> El<'a> {
    let p = app.ink();
    let mut chips = row![sized(text(if on { "✓ swaps on" } else { "swaps off" }).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
        .on_press_maybe(local_msg(app, Msg::SwapsOn(setup, !on), true))
        .style(theme::tab(p, on))]
    .spacing(6)
    .align_y(Alignment::Center);
    for (x, y, chain) in pairs {
        let ticked = chosen.contains(&(x.clone(), y.clone()));
        let mut label = format!("{}{} ↔ {}", if ticked { "✓ " } else { "" }, model::safe(&x), model::safe(&y));
        if let Some(now) = chain
            && now != ticked
        {
            label.push_str(if now { " (on now)" } else { " (off now)" });
        }
        chips = chips.push(
            sized(text(label).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe(local_msg(app, Msg::SwapPick(setup, x, y, !ticked), on)).style(theme::tab(p, ticked)),
        );
    }
    chips.wrap().vertical_spacing(6).into()
}

fn recipients<'a>(app: &'a App, st: &'a Value) -> El<'a> {
    let p = app.ink();
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let list = model::arr(st, &["recipients"]);
    let mut col = column![].spacing(6);
    for r in list {
        let name = model::s(r, &["name"]).unwrap_or("?").to_owned();
        let addr = model::s(r, &["address"]).unwrap_or("").to_owned();
        col = col.push(
            row![
                column![text(model::safe(&name)).size(SIZE_M).font(UI_SEMIBOLD).color(p.ok), text(short(&addr)).size(SIZE_XS).font(MONO).color(p.faint)]
                    .spacing(1)
                    .width(Length::Fill),
                small(p, "allow", owner_msg(app, Owner::Allow(name.clone(), addr.clone()), has_wallet)),
                small(p, "disallow", owner_msg(app, Owner::Disallow(name, addr), has_wallet)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
    }
    if let Some(e) = model::s(st, &["address_book_error"]) {
        col = col.push(warn_line(p, model::safe(e)));
    } else if list.is_empty() {
        col = col.push(text("the address book is empty: the agent cannot pay anyone by name").size(SIZE_S).color(p.muted));
    }
    col = col.push(note(
        p,
        "Names from the admin's address book. Only addresses allowed on-chain can be paid; see Contract → view on-chain details.",
    ));
    section(p, "Recipients", Some(text(format!("{} in book", list.len())).size(SIZE_S).color(p.faint).into()), col)
}

/// The selected session's own address book: the names its agent can pay, and the contacts a recipient read from
/// an email or document must match. Local file only (admin.session_book.*).
fn session_book<'a>(app: &'a App, st: &'a Value) -> El<'a> {
    let p = app.ink();
    let book = st.get("session_book").cloned().unwrap_or(Value::Null);
    let contacts = model::arr(&book, &["contacts"]).to_vec();
    let own = book.get("own").and_then(Value::as_bool) == Some(true);
    let max = book.get("max").and_then(Value::as_u64).unwrap_or(0);
    let mut col = column![].spacing(6);
    if let Some(e) = model::s(&book, &["error"]) {
        col = col.push(text(model::safe(e)).size(SIZE_S).color(p.danger));
    } else if contacts.is_empty() {
        col = col.push(text("the session's address book is empty").size(SIZE_S).color(p.muted));
    }
    for c in contacts.iter() {
        let name = model::s(c, &["name"]).unwrap_or("?").to_owned();
        let addr = model::s(c, &["address"]).unwrap_or("").to_owned();
        col = col.push(
            row![
                text(model::safe(&name)).size(SIZE_M).font(UI_SEMIBOLD).width(NAME_W),
                container(address(p, &addr, SIZE_S)).width(Length::Fill),
                copy_button(p, Message::Copy(addr)),
                small(p, "remove", local_msg(app, Msg::RemoveSessionContact(name), true)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    let a = &app.admin;
    let can_add = !a.v(Input::SbName).trim().is_empty() && !a.v(Input::SbAddress).trim().is_empty();
    col = col.push(
        row![
            input(app, "name", Input::SbName, NAME_W),
            input(app, "0x address", Input::SbAddress, Length::Fill).font(MONO).on_submit_maybe(local_msg(app, Msg::AddSessionContact, can_add)),
            action("add", local_msg(app, Msg::AddSessionContact, can_add), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    col = col.push(note(p, if own {
        "The agent resolves names only from this book. Paying still needs an on-chain allowlist entry."
    } else {
        "Sample book until the first edit."
    }));
    let count = if max > 0 { format!("{} / {max}", contacts.len()) } else { contacts.len().to_string() };
    section(p, "Session address book", Some(chip(p, count, p.muted)), col)
}

fn private<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let unit = app.auth.chain().native;
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let vault = chain.and_then(|c| model::s(c, &["vault"]));
    let mut col = column![].spacing(10);
    let current: El = match vault {
        Some(v) => {
            let note = chain.and_then(|c| model::s(c, &["vault_note_eth"])).map(|n| format!("· {n} ETH per note ")).unwrap_or_default();
            row![address(p, v, SIZE_S), text(format!("{note}· {} per day", eth(chain.and_then(|c| model::s(c, &["vault_daily_eth"])), &unit))).size(SIZE_S).color(p.muted)].spacing(8).align_y(Alignment::Center).into()
        }
        None => text(if chain.is_some() { "off" } else { "—" }).size(SIZE_S).color(p.muted).into(),
    };
    col = col.push(field(p, "vault", current));
    col = col.push(
        row![
            input(app, "PrivateVault 0x…", Input::Vault, Length::Fill).font(MONO),
            input(app, "per day", Input::VaultDaily, 100),
            action("set vault", owner_msg(app, Owner::Vault, has_wallet), theme::secondary(p)),
            action("turn off", owner_msg(app, Owner::VaultOff, vault.is_some()), theme::ghost(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    if let Some(shared) = st.get("shared_vault").filter(|v| v.is_object()) {
        // the wallet still uses another vault (e.g. one with a different note size): say so, with both sizes
        let shared_addr = model::s(shared, &["address"]).unwrap_or("");
        if vault.is_none_or(|v| !v.eq_ignore_ascii_case(shared_addr)) {
            let daily = crate::admin::shared_vault(&app.admin).map(|(_, d)| d).unwrap_or_default();
            col = col.push(
                row![
                    action("connect to the shared vault", owner_msg(app, Owner::SharedVault, has_wallet), theme::primary(p)),
                    text(format!("{} ETH notes · {daily} ETH a day · one MetaMask confirmation", model::s(shared, &["note_eth"]).unwrap_or("?"))).size(SIZE_XS).color(p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            );
        }
        if vault.is_some_and(|v| !v.eq_ignore_ascii_case(shared_addr)) {
            let old = chain.and_then(|c| model::s(c, &["vault_note_eth"])).unwrap_or("?");
            let new = model::s(shared, &["note_eth"]).unwrap_or("?");
            col = col.push(text(format!("This wallet uses its own vault ({old} ETH notes), not the shared one ({new} ETH). Old notes stay receivable.")).size(SIZE_XS).color(p.warn).wrapping(text::Wrapping::WordOrGlyph));
        }
        col = col.push(
            row![
                action("use the shared vault", local_msg(app, Msg::SharedVault, true), theme::ghost(p)),
                text(format!("{} ETH per note · then press “set vault”", model::s(shared, &["note_eth"]).unwrap_or("?"))).size(SIZE_XS).color(p.faint),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    col = col.push(note(p, "Privacy comes from sharing one vault. Each note is one transaction; the daily limit caps them."));

    let contacts = model::arr(st, &["private_contacts"]);
    let mut list = column![].spacing(6);
    for c in contacts {
        let name = model::s(c, &["name"]).unwrap_or("?").to_owned();
        let pv1 = model::s(c, &["pv1"]).unwrap_or("");
        let shown = if pv1.len() > PV1_SHOWN { format!("{}…", &pv1[..PV1_SHOWN]) } else { pv1.to_owned() };
        list = list.push(
            row![
                text(model::safe(&name)).size(SIZE_M).font(UI_SEMIBOLD).width(NAME_W),
                text(shown).size(SIZE_S).font(MONO).color(p.muted).width(Length::Fill),
                copy_button(p, Message::Copy(pv1.to_owned())),
                small(p, "forget", local_msg(app, Msg::ForgetPrivate(name), true)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    if contacts.is_empty() {
        list = list.push(text("no private contacts").size(SIZE_S).color(p.muted));
    }
    let a = &app.admin;
    let can_add = !a.v(Input::PvName).trim().is_empty() && !a.v(Input::Pv1).trim().is_empty();
    list = list.push(
        row![
            input(app, "name", Input::PvName, NAME_W),
            input(app, "pv1… (not a 0x address)", Input::Pv1, Length::Fill).font(MONO).on_submit_maybe(local_msg(app, Msg::AddPrivate, can_add)),
            action("add", local_msg(app, Msg::AddPrivate, can_add), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    list = list.push(note(p, "Paste the receiver's private address (pv1…, from their Private tab)."));
    col = col.push(space().height(6)).push(overline(p, "private contacts")).push(list);
    let tag = match vault {
        Some(_) => chip(p, "on", p.ok),
        None => chip(p, "off", p.muted),
    };
    section(p, "Private payments", Some(tag), col)
}

fn freeze<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let local = st.get("profile").and_then(|v| v.get("frozen_offchain")).and_then(Value::as_bool) == Some(true);
    let paused = chain.and_then(|c| c.get("paused")).and_then(Value::as_bool);
    let state = |on: Option<bool>| -> El<'a> {
        match on {
            Some(true) => pill("frozen", p.danger),
            Some(false) => pill("not frozen", p.faint),
            None => pill("unknown", p.faint),
        }
    };
    let guardian = chain.and_then(|c| model::s(c, &["guardian"])).filter(|g| !is_zero(g));
    let line = |label: &str, st: El<'a>, button: El<'a>| -> El<'a> {
        inset(p, row![text(label.to_owned()).size(SIZE_S).color(p.text), space::horizontal(), st, button].spacing(8).align_y(Alignment::Center))
    };
    let col = column![
        line(
            "This computer",
            state(Some(local)),
            if local { action("clear", local_msg(app, Msg::Freeze(false), true), theme::secondary(p)) } else { action("freeze here", local_msg(app, Msg::Freeze(true), true), theme::danger(p)) }
        ),
        line(
            "On-chain",
            state(paused),
            if paused == Some(true) { action("unfreeze", owner_msg(app, Owner::Unpause, true), theme::secondary(p)) } else { action("freeze on-chain", owner_msg(app, Owner::Pause, has_wallet), theme::danger(p)) }
        ),
        kv(
            p,
            "guardian",
            match guardian {
                Some(g) => text(short(g)).size(SIZE_S).font(MONO).color(p.text).into(),
                None => El::from(text(if chain.is_some() { "none" } else { "—" }).size(SIZE_S).color(p.muted)),
            }
        ),
        row![
            input(app, "guardian 0x… (empty removes it)", Input::Guardian, Length::Fill).font(MONO),
            action("set guardian", owner_msg(app, Owner::Guardian, has_wallet), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        note(p, "Local: this computer's signer only. On-chain: every payment; only the owner lifts it."),
    ]
    .spacing(10);
    let tag: El = if local || paused == Some(true) { pill("frozen", p.danger) } else { text("owner lifts").size(SIZE_S).color(p.faint).into() };
    section(p, "Freeze", Some(tag), col)
}

fn funds<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let net = app.auth.chain();
    let unit = net.native.clone();
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let head = |label: &str, v: Option<&str>| -> El<'a> {
        row![text(label.to_owned()).size(SIZE_S).color(p.faint), space::horizontal(), text(eth(v, &unit)).size(SIZE_S).font(MONO).color(p.text)].align_y(Alignment::Center).into()
    };
    let mut col = column![
        head("Wallet", chain.and_then(|c| model::s(c, &["balance_eth"]))),
        row![input(app, &unit, Input::Fund, Length::Fill), action("fund wallet", owner_msg(app, Owner::Fund, has_wallet), theme::secondary(p))].spacing(8).align_y(Alignment::Center),
    ]
    .spacing(8);
    // Ethereum: the session key pays its own gas. An IcebergAccount pays its fees itself, within its fee caps.
    if app.admin.has("session_gas") {
        col = col
            .push(space().height(2))
            .push(head("Session key gas", chain.and_then(|c| model::s(c, &["session_gas_eth"]))))
            .push(row![input(app, &unit, Input::Gas, Length::Fill), action("send gas", owner_msg(app, Owner::Gas, true), theme::secondary(p))].spacing(8).align_y(Alignment::Center));
    }
    col = col.push(note(p, &format!("Sent from your {} account.", net.owner_wallet)));
    section(p, "Funds", Some(text(format!("from {}", net.owner_wallet)).size(SIZE_S).color(p.faint).into()), col)
}

// ---------------------------------------------------------------- tokens & swaps

/// Token balances and session token limits, swaps on/off and allowed pairs, owner token transfers and ETH
/// withdrawal. Token addresses, the router and the pool fee come from the engine's token list, never from a field.
fn tokens<'a>(app: &'a App, st: &'a Value, chain: Option<&'a Value>) -> El<'a> {
    let p = app.ink();
    let has_wallet = model::s(st, &["profile", "wallet"]).is_some();
    let net = app.auth.chain();
    let unit = net.native.clone();
    let yours = format!("to 0x… (empty: your {} account)", net.owner_wallet);
    let info = chain.and_then(|c| c.get("tokens")).filter(|t| t.is_object());
    let withdraw: El = if app.admin.has("withdraw") {
        row![
            input(app, &unit, Input::WithdrawAmount, 100),
            input(app, &yours, Input::WithdrawTo, Length::Fill).font(MONO),
            action(&format!("withdraw {unit}"), owner_msg(app, Owner::Withdraw, has_wallet), theme::secondary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    } else {
        space().height(0).into()
    };
    let Some(info) = info else {
        let why = if chain.is_none() { "on-chain state unavailable" } else { "this app has no token list for this chain" };
        let col = column![text(why).size(SIZE_S).color(p.muted), withdraw].spacing(10);
        return section(p, "Balances & withdraw", Some(chip(p, "—", p.faint)), col);
    };
    match info.get("token_support").and_then(Value::as_bool) {
        Some(false) => {
            let col = column![
                warn_line(p, "This contract predates tokens and swaps.".into()),
                note(p, &format!("Deploy a new contract and move the {unit} to use tokens.")),
                withdraw,
            ]
            .spacing(10);
            return section(p, "Balances & withdraw", Some(chip(p, "not supported", p.warn)), col);
        }
        None => {
            let e = model::s(info, &["error"]).map(model::safe).unwrap_or_else(|| "not read".into());
            let col = column![warn_line(p, format!("Token state not read: {e}")), withdraw].spacing(10);
            return section(p, "Balances & withdraw", Some(chip(p, "unknown", p.faint)), col);
        }
        Some(true) => {}
    }
    let current = crate::admin::token_symbol(app);
    let mut col = column![].spacing(10);
    let mut picker = row![].spacing(6).align_y(Alignment::Center);
    for t in model::arr(info, &["tokens"]) {
        let sym = model::s(t, &["symbol"]).unwrap_or("?").to_owned();
        col = col.push(
            row![
                text(model::safe(&sym)).size(SIZE_M).font(UI_SEMIBOLD).width(NAME_W),
                text(format!("{} {}", model::s(t, &["balance"]).unwrap_or("?"), model::safe(&sym))).size(SIZE_S).width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
        let on = sym == current;
        picker = picker.push(sized(text(model::safe(&sym)).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe(local_msg(app, Msg::Token(sym), !on)).style(theme::tab(p, on)));
    }
    let free = !current.is_empty();
    if app.admin.has("send_token") {
        col = col.push(space().height(4)).push(field(p, "token", picker));
        col = col.push(field(
            p,
            "send",
            row![
                input(app, "amount", Input::TokenAmount, 100),
                input(app, &yours, Input::TokenTo, Length::Fill).font(MONO),
                action(&format!("send {}", model::safe(&current)), owner_msg(app, Owner::SendToken, has_wallet && free), theme::secondary(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ));
    }
    if app.admin.has("withdraw") {
        col = col.push(space().height(4)).push(field(p, "withdraw", withdraw));
    }
    col = col.push(note(p, &format!("Owner transfers via {}: session limits don't apply.", net.owner_wallet)));
    section(p, "Balances & withdraw", None, col)
}

// ---------------------------------------------------------------- on-chain details (admin.chain.details)

fn yes_no<'a>(p: Pal, v: Option<bool>, yes: (&str, iced::Color), no: (&str, iced::Color)) -> El<'a> {
    match v {
        Some(true) => chip(p, yes.0, yes.1),
        Some(false) => chip(p, no.0, no.1),
        None => chip(p, "—", p.faint),
    }
}

fn mono_copy<'a>(p: Pal, v: &str) -> El<'a> {
    row![text(model::safe(v)).size(SIZE_S).font(MONO).color(p.text), copy_button(p, Message::Copy(v.to_owned()))].spacing(8).align_y(Alignment::Center).into()
}

fn line<'a>(p: Pal, t: String) -> El<'a> {
    text(t).size(SIZE_S).color(p.text).into()
}

fn period(secs: u64) -> String {
    match secs {
        0 => "0 s".into(),
        s if s % 86_400 == 0 => format!("{} d", s / 86_400),
        s if s % 3_600 == 0 => format!("{} h", s / 3_600),
        s => format!("{s} s"),
    }
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

/// The contract's exact state at one block, as the engine read it. Read only: every change is an owner action.
fn onchain<'a>(app: &'a App, d: &'a crate::admin::Details) -> El<'a> {
    let p = app.ink();
    let unit = app.auth.chain().native;
    let loading = d.loading(app.generation);
    let mut col = column![].spacing(10);
    if let Some(e) = &d.error {
        col = col.push(warn_line(p, if d.data.is_some() { format!("Could not read again: {} (showing the previous read)", model::safe(e)) } else { model::safe(e) }));
    }
    let Some(v) = &d.data else {
        if d.error.is_none() {
            col = col.push(text(if loading { "reading the contract at one block…" } else { "not read" }).size(SIZE_S).color(p.faint));
        }
        return details_frame(app, d, None, col);
    };
    let block = format!(
        "Block {} · {} · through {}. Every value below is from this one block.",
        v.get("block").map(model::show).unwrap_or_default(),
        model::s(v, &["block_time"]).unwrap_or("?"),
        model::s(v, &["rpc_host"]).unwrap_or("?")
    );
    col = col.push(note(p, &block));
    // The local RPC Handler's X-Iceberg-Source counts (engine: admin.op_chain_details): answers it did not verify.
    let sources = v.get("sources").cloned().unwrap_or(Value::Null);
    let (provider, provisional) = (u(&sources, "provider").unwrap_or(0), u(&sources, "provisional").unwrap_or(0));
    if provider > 0 {
        col = col.push(warn_line(p, format!("{provider} of these answers came from the RPC provider, not verified on this computer.")));
    }
    if provisional > 0 {
        col = col.push(warn_line(p, format!("{provisional} answers are from a block the provider named, not yet confirmed by the light client.")));
    }
    if app.admin.has("verified_reads") {
        col = col.push(proof_section(app, d));
    }

    // contract
    let code = v.get("code").cloned().unwrap_or(Value::Null);
    let build = match code.get("matches_build").and_then(Value::as_bool) {
        Some(true) => chip(p, "matches this repo's build", p.ok),
        Some(false) => chip(p, "differs from this repo's build", p.warn),
        None => chip(p, "no local build to compare", p.faint),
    };
    col = col.push(field(p, "address", mono_copy(p, model::s(v, &["wallet"]).unwrap_or("?"))));
    // Ethereum: the bytecode at the address (its size and keccak). Starknet: the account's class hash.
    let class = model::s(&code, &["kind"]) == Some("class");
    let what = match u(&code, "size") {
        Some(n) => format!("{n} bytes"),
        None if class => "Cairo class".to_owned(),
        None => "—".to_owned(),
    };
    col = col.push(field(p, "code", row![line(p, what), build].spacing(10).align_y(Alignment::Center)));
    col = col.push(field(p, if class { "class hash" } else { "code hash" }, mono_copy(p, model::s(&code, &["hash"]).unwrap_or("?"))));
    col = col.push(field(p, "balance", line(p, eth(model::s(v, &["balance_eth"]), &unit))));
    for b in model::arr(v, &["balances"]).iter().filter(|b| model::s(b, &["symbol"]) != Some(unit.as_str())) {
        let sym = model::safe(model::s(b, &["symbol"]).unwrap_or("?"));
        col = col.push(field(p, "", line(p, format!("{} {sym}", model::s(b, &["amount"]).unwrap_or("?")))));
    }

    // control
    let owner = model::s(v, &["owner"]).unwrap_or("?");
    let owner_tag = match model::s(v, &["owner_expected"]) {
        Some(e) if e.eq_ignore_ascii_case(owner) => chip(p, "as recorded", p.ok),
        Some(_) => chip(p, "not the recorded owner", p.danger),
        None => chip(p, "not recorded", p.faint),
    };
    col = col.push(space().height(4)).push(overline(p, "control"));
    col = col.push(field(p, "owner", row![mono_copy(p, owner), owner_tag].spacing(10).align_y(Alignment::Center)));
    col = col.push(field(
        p,
        "guardian",
        match model::s(v, &["guardian"]) {
            Some(g) => mono_copy(p, g),
            None => line(p, "none".into()),
        },
    ));
    col = col.push(field(p, "paused", yes_no(p, v.get("paused").and_then(Value::as_bool), ("paused: every payment refused", p.danger), ("no", p.ok))));

    // session
    col = col.push(space().height(4)).push(overline(p, "session key"));
    match v.get("session").filter(|s| s.is_object()) {
        None => col = col.push(line(p, "none set".into())),
        Some(s) => {
            let ours = yes_no(p, s.get("is_ours").and_then(Value::as_bool), ("this wallet's key", p.ok), ("another key", p.danger));
            col = col.push(field(p, "key address", row![mono_copy(p, model::s(s, &["key"]).unwrap_or("?")), ours].spacing(10).align_y(Alignment::Center)));
            let expired = s.get("expired").and_then(Value::as_bool) == Some(true);
            col = col.push(field(
                p,
                "valid until",
                row![line(p, model::s(s, &["expires_at"]).unwrap_or("?").to_owned()), if expired { chip(p, "expired", p.warn) } else { chip(p, "valid", p.ok) }].spacing(10).align_y(Alignment::Center),
            ));
            col = col.push(field(p, "limits", line(p, format!("{} per payment · {} per day", eth(model::s(s, &["per_tx_eth"]), &unit), eth(model::s(s, &["daily_eth"]), &unit)))));
            col = col.push(field(p, "today (UTC)", line(p, format!("{} spent · {} left", eth(model::s(s, &["spent_today_eth"]), &unit), eth(model::s(s, &["remaining_today_eth"]), &unit)))));
        }
    }

    // IcebergAccount: each token's limits, the network fees it may pay, the owner delay and the queued changes.
    let tokens = model::arr(v, &["tokens"]);
    if !tokens.is_empty() {
        col = col.push(space().height(4)).push(overline(p, "token limits"));
        for t in tokens {
            let sym = model::safe(model::s(t, &["symbol"]).unwrap_or("?"));
            let per = model::s(t, &["per_tx"]).unwrap_or("?");
            let shown = if per == "0" {
                "not allowed".to_owned()
            } else {
                format!("{per} per payment · {} per day · {} spent today", model::s(t, &["daily"]).unwrap_or("?"), model::s(t, &["spent_today"]).unwrap_or("?"))
            };
            col = col.push(field(p, &sym, line(p, shown)));
        }
    }
    if let Some(f) = v.get("fees").filter(|f| f.is_object()) {
        col = col.push(space().height(4)).push(overline(p, "network fees (paid by the account)"));
        col = col.push(field(p, "caps", line(p, format!("{} per transaction · {} per day", eth(model::s(f, &["per_tx"]), &unit), eth(model::s(f, &["daily"]), &unit)))));
        col = col.push(field(p, "today (UTC)", line(p, format!("{} spent", eth(model::s(f, &["spent_today"]), &unit)))));
    }
    if let Some(delay) = u(v, "delay") {
        col = col.push(space().height(4)).push(overline(p, "owner delay"));
        col = col.push(field(p, "delay", line(p, if delay == 0 { "none: owner changes run at once".to_owned() } else { format!("{} before a change that adds power can run", period(delay)) })));
        let queued = model::arr(v, &["queued"]);
        for q in queued {
            let state = if q.get("executed").and_then(Value::as_bool) == Some(true) {
                chip(p, "ran", p.muted)
            } else if q.get("cancelled").and_then(Value::as_bool) == Some(true) {
                chip(p, "cancelled", p.faint)
            } else {
                chip(p, "waiting or due", p.warn)
            };
            let title = model::s(q, &["title"]).map(model::safe).unwrap_or_else(|| "queued outside this app".into());
            col = col.push(
                row![
                    text(format!("#{}", u(q, "id").unwrap_or(0))).size(SIZE_S).font(MONO).color(p.muted).width(48),
                    line(p, format!("{title} · after {}", model::s(q, &["eta_at"]).unwrap_or("?"))),
                    space::horizontal(),
                    state,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            );
        }
        let count = u(v, "queued_count").unwrap_or(0);
        if (queued.len() as u64) < count {
            col = col.push(note(p, &format!("showing the newest {} of {count} queued changes", queued.len())));
        }
    }

    // private vault (PolicyWallet)
    if let Some(vault) = v.get("vault") {
        col = col.push(space().height(4)).push(overline(p, "private vault"));
        match vault.as_object().map(|_| vault) {
            None => col = col.push(line(p, "off".into())),
            Some(x) => {
                col = col.push(field(p, "vault", mono_copy(p, model::s(x, &["address"]).unwrap_or("?"))));
                col = col.push(field(
                    p,
                    "per day",
                    line(p, format!("{} · {} spent today · {} left", eth(model::s(x, &["daily_eth"]), &unit), eth(model::s(x, &["spent_today_eth"]), &unit), eth(model::s(x, &["remaining_today_eth"]), &unit))),
                ));
            }
        }
    }

    // subscriptions (mandates, PolicyWallet)
    let ms = v.get("mandates").cloned().unwrap_or(Value::Null);
    let count = u(&ms, "count").unwrap_or(0);
    if v.get("mandates").is_some() {
        col = col.push(space().height(4)).push(overline(p, "subscriptions"));
        col = col.push(line(p, format!("{count} created · {} active", u(&ms, "active").unwrap_or(0))));
    }
    let items = model::arr(&ms, &["items"]);
    for it in items.iter().rev().take(MANDATES_SHOWN) {
        let state = if it.get("cancelled").and_then(Value::as_bool) == Some(true) {
            chip(p, "cancelled", p.faint)
        } else if it.get("finished").and_then(Value::as_bool) == Some(true) {
            chip(p, "finished", p.muted)
        } else if it.get("due_now").and_then(Value::as_bool) == Some(true) {
            chip(p, "due now", p.warn)
        } else {
            chip(p, "active", p.ok)
        };
        let terms = format!(
            "{} every {} · {}/{} paid · next {}",
            eth(model::s(it, &["amount_eth"]), &unit),
            period(u(it, "period_s").unwrap_or(0)),
            u(it, "paid").unwrap_or(0),
            u(it, "total").unwrap_or(0),
            model::s(it, &["next_due_at"]).unwrap_or("—")
        );
        col = col.push(
            row![
                text(format!("#{}", u(it, "id").unwrap_or(0))).size(SIZE_S).font(MONO).color(p.muted).width(48),
                container(address(p, model::s(it, &["to"]).unwrap_or(""), SIZE_S)).width(Length::Fill),
                line(p, terms),
                state,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    let shown = items.len().min(MANDATES_SHOWN);
    if (shown as u64) < count {
        col = col.push(note(p, &format!("showing the newest {shown} of {count}")));
    }

    // allowlist
    let al = v.get("allowlist").cloned().unwrap_or(Value::Null);
    let entries = model::arr(&al, &["entries"]);
    let complete = al.get("complete").and_then(Value::as_bool) == Some(true);
    col = col.push(space().height(4)).push(overline(p, "allowlist (who the wallet can pay)"));
    for e in entries {
        let name = model::s(e, &["name"]).map(model::safe);
        let addr = model::s(e, &["address"]).unwrap_or("").to_owned();
        let label = text(name.clone().unwrap_or_else(|| "not in address book".into())).size(SIZE_S).color(if name.is_some() { p.text } else { p.faint }).width(NAME_W);
        col = col.push(
            row![
                label,
                container(address(p, &addr, SIZE_S)).width(Length::Fill),
                copy_button(p, Message::Copy(addr.clone())),
                small(p, "disallow", owner_msg(app, Owner::Disallow(name.unwrap_or_default(), addr), true)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }
    if entries.is_empty() && complete {
        col = col.push(line(p, "nobody is allowed yet".into()));
    }
    if let Some(e) = model::s(&al, &["error"]) {
        col = col.push(warn_line(p, format!("The list may be incomplete: {}.", model::safe(e))));
    }
    if let Some(e) = model::s(v, &["address_book_error"]) {
        col = col.push(warn_line(p, format!("Names unavailable: {}", model::safe(e))));
    }
    col = col.push(note(
        p,
        &format!(
            "From on-chain events since block {}, each confirmed at the block above. Names are matched locally.",
            al.get("from_block").filter(|b| !b.is_null()).map(model::show).unwrap_or_else(|| "?".into())
        ),
    ));
    let tag = if complete { chip(p, format!("{} allowed", entries.len()), p.muted) } else { chip(p, "allowlist incomplete", p.warn) };
    details_frame(app, d, Some(tag), col)
}

/// The storage-proof check (admin.chain.verify): the account's settings and balances proven at one block, that block
/// linked to the Starknet block settled on Ethereum, and the RPC's plain answers compared with the proof.
fn proof_section<'a>(app: &'a App, d: &'a crate::admin::Details) -> El<'a> {
    let p = app.ink();
    let busy = d.proving(app.generation);
    let label = if busy { "checking…" } else if d.proof.is_some() { "check again" } else { "check with a storage proof" };
    let mut head = row![text("proof").size(SIZE_S).font(UI_SEMIBOLD).color(p.text)].spacing(10).align_y(Alignment::Center);
    let mut col = column![].spacing(6);
    if let Some(e) = &d.proof_error {
        col = col.push(warn_line(p, if d.proof.is_some() { format!("Could not check again: {} (showing the previous check)", model::safe(e)) } else { model::safe(e) }));
    }
    match &d.proof {
        None => {
            col = col.push(note(
                p,
                "Reads the settings and balances from a storage proof and links its block, hash by hash, to the Starknet block settled on Ethereum: the Starknet RPC alone cannot change what it shows.",
            ));
        }
        Some(v) if v.get("proof_error").is_some() => {
            head = head.push(chip(p, "proof refused", p.danger));
            col = col.push(warn_line(
                p,
                format!("The RPC's proof does not check out: {}. Do not rely on what this RPC reports.", model::safe(model::s(v, &["proof_error"]).unwrap_or("?"))),
            ));
        }
        Some(v) => {
            let block = v.get("block").map(model::show).unwrap_or_default();
            let mismatches: Vec<String> = model::arr(v, &["mismatches"]).iter().filter_map(|x| x.as_str().map(model::safe)).collect();
            head = head.push(if mismatches.is_empty() { chip(p, "proof checks out", p.ok) } else { chip(p, "RPC answers differ", p.danger) });
            match v.get("linked").filter(|l| l.is_object()) {
                Some(l) => {
                    head = head.push(chip(p, "linked to Ethereum", p.ok));
                    col = col.push(note(
                        p,
                        &format!(
                            "Block {block} ({}): proven, and linked through block hashes to block {}, the block settled on Ethereum (read at Ethereum block {} through {}{}).",
                            model::s(v, &["block_time"]).unwrap_or("?"),
                            l.get("settled_block").map(model::show).unwrap_or_default(),
                            l.get("ethereum_block").map(model::show).unwrap_or_default(),
                            model::safe(model::s(l, &["ethereum_host"]).unwrap_or("?")),
                            if l.get("ethereum_verified").and_then(Value::as_bool) == Some(true) { ", verified by its light client" } else { "" }
                        ),
                    ));
                    if l.get("same_provider").and_then(Value::as_bool) == Some(true) {
                        col = col.push(warn_line(p, "The Ethereum RPC and the Starknet RPC look like one provider: the link is only as independent as they are.".into()));
                    }
                }
                None => {
                    head = head.push(chip(p, "not linked to Ethereum", p.warn));
                    col = col.push(warn_line(
                        p,
                        format!(
                            "Block {block}: proven against the RPC's own block only, not linked to Ethereum ({}).",
                            model::safe(model::s(v, &["link_error"]).unwrap_or("no Ethereum RPC"))
                        ),
                    ));
                }
            }
            if mismatches.is_empty() {
                col = col.push(line(p, "Owner, guardian, session, pause, fee caps, delay, token limits, allowlist entries and balances: the RPC's answers match the proof.".into()));
            } else {
                col = col.push(warn_line(p, format!("At block {block} the RPC's plain answers differ from its own proof: {}. Trust the proof, not the RPC.", mismatches.join(", "))));
            }
            if v.get("deployed").and_then(Value::as_bool) == Some(false) {
                col = col.push(warn_line(p, "The proof shows no contract at this address.".into()));
            } else if v.get("class_is_this_build").and_then(Value::as_bool) == Some(false) {
                col = col.push(warn_line(p, "The proven class is not this repo's IcebergAccount build.".into()));
            }
            let balances: Vec<String> = model::arr(v, &["tokens"])
                .iter()
                .map(|t| format!("{} {}", model::s(t, &["balance"]).unwrap_or("?"), model::safe(model::s(t, &["symbol"]).unwrap_or("?"))))
                .collect();
            col = col.push(field(p, "proven balances", line(p, balances.join(" · "))));
            let session = match model::s(v, &["session_expires_at"]) {
                Some(t) => format!("{} until {t}", crate::view::account::short(&model::safe(model::s(v, &["session_key"]).unwrap_or("?")))),
                None => "none".into(),
            };
            col = col.push(field(p, "proven session", line(p, session)));
            let allowed: Vec<String> = model::arr(v, &["recipients"])
                .iter()
                .map(|r| {
                    let mark = if r.get("allowed").and_then(Value::as_bool) == Some(true) { "allowed" } else { "not allowed" };
                    format!("{} {mark}", model::safe(model::s(r, &["name"]).unwrap_or("?")))
                })
                .collect();
            if !allowed.is_empty() {
                col = col.push(field(p, "address book", line(p, allowed.join(" · "))));
            }
        }
    }
    head = head.push(space::horizontal()).push(small(p, label, (!busy && app.ready()).then(|| m(Msg::Verify))));
    container(column![head, col].spacing(8)).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::card(p)).into()
}

fn details_frame<'a>(app: &'a App, d: &'a crate::admin::Details, tag: Option<El<'a>>, body: iced::widget::Column<'a, Message>) -> El<'a> {
    let p = app.ink();
    let loading = d.loading(app.generation);
    let mut head = row![text("on-chain details").size(SIZE_L).font(UI_SEMIBOLD).color(p.text)].spacing(10).align_y(Alignment::Center);
    if let Some(t) = tag {
        head = head.push(t);
    }
    head = head
        .push(space::horizontal())
        .push(small(p, if loading { "reading…" } else { "refresh" }, (!loading && app.ready()).then(|| m(Msg::Details(true)))))
        .push(small(p, "hide", Some(m(Msg::Details(false)))));
    container(column![head, body].spacing(12)).padding(Padding::from([12, 14])).width(Length::Fill).style(move |_| theme::card(p)).into()
}
