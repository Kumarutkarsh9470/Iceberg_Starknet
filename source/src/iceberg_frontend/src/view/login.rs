// TUNABLE PARAMETERS
/// Gap between the admin card and the session card.
pub const CARD_GAP: f32 = 20.0;
/// Admin home (Figma W13): figure tiles, the wallet table and the session login.
pub const TILE_GAP: f32 = 12.0;
pub const HOME_CARD_PAD: [f32; 2] = [14.0, 16.0];
pub const TILE_VALUE: f32 = 26.0;
pub const GREETING: f32 = 30.0;
pub const AVATAR: f32 = 24.0;
pub const BAR_W: f32 = 110.0;
pub const BAR_H: f32 = 3.0;
pub const BAR_TRACK_A: f32 = 0.2;
/// Width of the table's right column (state tag and Select).
pub const ROW_RIGHT_W: f32 = 190.0;
/// Fill and edge alpha of the chosen wallet's row (accent).
pub const CHOSEN_FILL_A: f32 = 0.06;
pub const CHOSEN_EDGE_A: f32 = 0.45;

// Login page, the only page while logged out: log in as the admin (a SNIP-12 signature in Argent X or Braavos in
// this computer's browser, auth.rs) or to one session (a wallet's name and its session-key password,
// wallet::login). Nothing else is reachable until then: the engine refuses every other op
// (src/iceberg_engine/auth.py). The logged-out screen is view::account::chain_home: the wallets' session login and
// the admin's sign-in; once the admin is signed in, this page is the admin's home.

use iced::widget::{button, column, container, row, space, stack, text, text_input};
use iced::{Alignment, Length, Padding};

use crate::app::{App, Message, Page};
use crate::auth::{Msg, Role};
use crate::theme::{self, Pal, SIZE_L, SIZE_M, SIZE_S, UI_SEMIBOLD};
use crate::icons;
use crate::view::auth_ui::{self, at, brand, status_chip, top_right};
use crate::view::centered;
use crate::widget::{El, action, dot, pane, pill as tag_pill, sized};

pub fn view(app: &App) -> El<'_> {
    let p = app.pal;
    if app.auth.token.is_some() && app.auth.role() != Some(Role::Admin) {
        return admin_signin(app);
    }
    if app.auth.role() == Some(Role::Admin) {
        return pane(p, centered(app, "login", move || admin_home(app)), true);
    }
    crate::view::account::chain_home(app)
}

fn short_addr(a: &str) -> String {
    if a.len() > 14 { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a.to_owned() }
}

/// W13: the admin's home after the sign-in. Figures across the admin's wallets, the wallet list (pick one to
/// start a session, or manage it in Admin) and the session login.
fn admin_home(app: &App) -> El<'_> {
    use crate::admin::Msg as AMsg;
    use crate::payment::Msg as PMsg;
    use serde_json::Value;
    let p = app.ink();
    let chain = app.auth.chain();
    let unit = chain.native.as_str();
    let admin_addr = app.auth.status.as_ref().and_then(|s| crate::model::s(s, &["admin"])).map(short_addr).unwrap_or_else(|| "admin".to_owned());
    let name = "admin".to_owned();
    let profiles = app.admin.list.as_ref().map(|l| crate::model::arr(l, &["profiles"])).unwrap_or(&[]);
    // Balances and today's spend come from pw.overview (one row per wallet, by id); names from admin.list.
    let figures = |id: &str| -> Option<&Value> {
        app.pay.overview.as_ref().and_then(|o| crate::model::arr(o, &["wallets"]).iter().find(|w| crate::model::s(w, &["id"]) == Some(id)))
    };
    let num = |v: Option<&Value>, k: &str| v.and_then(|w| w.get(k)).and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64()));
    let label_of = |w: &Value| crate::model::s(w, &["label"]).or_else(|| crate::model::s(w, &["id"])).unwrap_or("").to_owned();
    // The wallet in the session login's box (shown as Selected), and for the spend figure that one or else the active one.
    let typed = profiles.iter().find(|w| label_of(w).eq_ignore_ascii_case(app.pay.login_name.trim()));
    let chosen = typed.or_else(|| profiles.iter().find(|w| w.get("active").and_then(Value::as_bool) == Some(true)));

    // ---- figures
    let total: f64 = profiles.iter().filter_map(|w| num(figures(crate::model::s(w, &["id"]).unwrap_or("")), "balance_eth")).sum();
    let read_any = app.pay.overview.is_some();
    let (c_spent, c_daily, c_label) = match chosen {
        Some(w) => {
            let f = figures(crate::model::s(w, &["id"]).unwrap_or(""));
            (num(f, "spent_today_eth"), num(f, "daily_eth"), label_of(w))
        }
        None => (None, None, "—".to_owned()),
    };
    let waiting = usize::from(app.proposal.is_some()) + usize::from(app.admin.action.is_some());
    let with_contract = profiles.iter().filter(|w| w.get("wallet").is_some_and(Value::is_string)).count();
    let waiting_what = match (app.proposal.is_some(), app.admin.action.is_some()) {
        (true, true) => "rule change, owner action",
        (true, false) => "rule change",
        (false, true) => "owner action",
        _ => "nothing",
    };
    let waiting_link = if app.proposal.is_some() {
        Some(("Review in Rules →", Message::Nav(Page::Rules)))
    } else if app.admin.action.is_some() {
        Some(("Open Admin →", Message::Nav(Page::Admin)))
    } else {
        None
    };
    let tiles = row![
        stat_tile(p, "Across wallets", if read_any { fmt_eth(total) } else { "—".into() }, unit, None, None),
        stat_tile(
            p,
            &format!("Spent today · {c_label}"),
            c_spent.map(fmt_eth).unwrap_or_else(|| "—".into()),
            &c_daily.map(|d| format!("/ {} {unit}", fmt_eth(d))).unwrap_or_default(),
            c_spent.zip(c_daily).map(|(s, d)| if d > 0.0 { (s / d) as f32 } else { 0.0 }),
            None,
        ),
        stat_tile(p, "Waiting on you", waiting.to_string(), waiting_what, None, waiting_link),
        stat_tile(p, "Wallets", profiles.len().to_string(), &format!("{with_contract} with a contract"), None, None),
    ]
    .spacing(TILE_GAP);

    // ---- wallet table
    let head = |t: &str, w: Length| text(t.to_owned()).size(SIZE_S).color(p.faint).width(w);
    let mut table = column![
        row![head("Wallet", Length::FillPortion(4)), head("Balance", Length::FillPortion(2)), head("Today", Length::FillPortion(3)), space().width(ROW_RIGHT_W)]
            .spacing(12)
            .padding(Padding::from([0, 10]))
    ]
    .spacing(8);
    if app.admin.list.is_none() {
        table = table.push(text("loading wallets…").size(SIZE_S).color(p.muted));
    } else if profiles.is_empty() {
        table = table.push(text(format!("No wallets for this {} account yet. Open Admin to create one.", chain.owner_wallet)).size(SIZE_S).color(p.muted));
    }
    for w in profiles {
        let id = crate::model::s(w, &["id"]).unwrap_or("").to_owned();
        let label = label_of(w);
        let f = figures(&id);
        let active = w.get("active").and_then(Value::as_bool) == Some(true);
        let has_contract = w.get("wallet").is_some_and(Value::is_string);
        let frozen = w.get("frozen_offchain").and_then(Value::as_bool) == Some(true) || f.and_then(|x| x.get("paused")).and_then(Value::as_bool) == Some(true);
        let is_chosen = typed.is_some_and(|c| crate::model::s(c, &["id"]) == Some(id.as_str()));
        let initial = label.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
        let avatar = container(text(initial).size(SIZE_S).font(UI_SEMIBOLD).color(if is_chosen { p.pane } else { p.muted }))
            .center_x(AVATAR)
            .center_y(AVATAR)
            .style(move |_| container::Style {
                background: Some(if is_chosen { p.accent } else { p.btn }.into()),
                border: iced::Border { radius: 6.0.into(), ..iced::Border::default() },
                ..container::Style::default()
            });
        let who = row![
            avatar,
            column![
                text(crate::model::safe(&label)).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                text(crate::model::s(w, &["wallet"]).map(short_addr).unwrap_or_else(|| "no contract".into())).size(SIZE_S).color(p.faint),
            ]
            .spacing(1),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Length::FillPortion(4));
        let balance = text(match num(f, "balance_eth") {
            Some(b) => format!("{} {unit}", fmt_eth(b)),
            None if f.and_then(|x| x.get("error")).is_some() => "unreadable".into(),
            None => "—".into(),
        })
        .size(SIZE_M)
        .color(p.text)
        .width(Length::FillPortion(2));
        let (spent, daily) = (num(f, "spent_today_eth"), num(f, "daily_eth"));
        let today_line = if frozen {
            "frozen by owner".to_owned()
        } else {
            match (spent, daily) {
                (Some(s), Some(d)) => format!("{} of {}", fmt_eth(s), fmt_eth(d)),
                _ if !has_contract => "no limits".to_owned(),
                _ => "—".to_owned(),
            }
        };
        let frac = spent.zip(daily).map(|(s, d)| if d > 0.0 { (s / d) as f32 } else { 0.0 }).unwrap_or(0.0);
        let today = column![text(today_line).size(SIZE_S).color(p.muted), bar(p, frac, BAR_W)].spacing(5).width(Length::FillPortion(3));
        let mut right = row![space::horizontal()].spacing(8).align_y(Alignment::Center).width(ROW_RIGHT_W);
        if frozen {
            right = right.push(tag_pill("frozen", p.danger));
        } else if active {
            right = right.push(tag_pill("active", p.ok));
        }
        if is_chosen && has_contract {
            right = right.push(text("Selected").size(SIZE_S).color(p.accent));
        } else if has_contract {
            right = right.push(sized(text("Select").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press(Message::Pay(PMsg::LoginName(label.clone()))).style(theme::secondary(p)));
        } else {
            right = right.push(sized(text("Set up").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press(Message::Admin(AMsg::Select(id.clone()))).style(theme::secondary(p)));
        }
        let line = row![who, balance, today, right].spacing(12).align_y(Alignment::Center);
        table = table.push(container(line).padding(Padding::from([9, 10])).width(Length::Fill).style(move |_| container::Style {
            background: Some(if is_chosen { theme::alpha(p.accent, CHOSEN_FILL_A) } else { theme::alpha(p.btn, 0.5) }.into()),
            border: iced::Border { color: if is_chosen { theme::alpha(p.accent, CHOSEN_EDGE_A) } else { p.rule }, width: 1.0, radius: theme::RADIUS_MD.into() },
            ..container::Style::default()
        }));
    }
    let wallets_card = card(
        p,
        column![
            row![
                text("Your wallets").size(SIZE_L).font(UI_SEMIBOLD).color(p.text),
                space::horizontal(),
                action("manage in admin", Some(Message::Nav(Page::Admin)), theme::primary(p)),
            ]
            .align_y(Alignment::Center),
            table,
        ]
        .spacing(14),
    );

    // ---- session login
    let pay = &app.pay;
    let submit = (pay.can_login() && app.ready()).then_some(Message::Pay(PMsg::Login));
    let labelled = |t: &str, body: El<'static>| -> El<'static> { column![text(t.to_owned()).size(SIZE_S).color(p.faint), body].spacing(6).width(Length::Fill).into() };
    let session_card = card(
        p,
        column![
            row![
                text("Start a session").size(SIZE_L).font(UI_SEMIBOLD).color(p.text),
                space::horizontal(),
                text("Requests and payments need a session").size(SIZE_S).color(p.faint),
            ]
            .align_y(Alignment::Center),
            row![
                labelled(
                    "Wallet",
                    text_input("pick a wallet above or type its name", &pay.login_name)
                        .on_input(|v| Message::Pay(PMsg::LoginName(v)))
                        .size(SIZE_M)
                        .padding(theme::INPUT_PAD)
                        .style(theme::input(p))
                        .into()
                ),
                labelled(
                    "Session-key password",
                    text_input("its session-key password", pay.login_password())
                        .secure(true)
                        .on_input(|v| Message::Pay(PMsg::LoginPassword(v)))
                        .on_submit_maybe(submit.clone())
                        .size(SIZE_M)
                        .padding(theme::INPUT_PAD)
                        .style(theme::input(p))
                        .into()
                ),
                action(if pay.busy { "checking…" } else { "log in" }, submit, theme::primary(p)),
            ]
            .spacing(12)
            .align_y(Alignment::End),
        ]
        .spacing(14),
    );

    let head = column![
        text("ADMIN · OWNER VIEW").size(SIZE_S).font(UI_SEMIBOLD).color(p.accent),
        row![
            text(format!("Good to see you, {name}")).size(GREETING).color(p.text),
            space::horizontal(),
            action(&format!("disconnect {}", chain.owner_wallet), (app.ready() && !app.auth.busy).then_some(Message::Auth(Msg::Logout)), theme::ghost(p)),
        ]
        .align_y(Alignment::Center),
        text(format!("Admin {admin_addr}. Your wallets:")).size(SIZE_M).color(p.muted),
    ]
    .spacing(8);
    column![head, tiles, wallets_card, session_card].spacing(CARD_GAP).into()
}

/// A W13 card: the page's card style with its padding.
fn card<'a>(p: Pal, body: impl Into<El<'a>>) -> El<'a> {
    container(body.into()).padding(Padding::from(HOME_CARD_PAD)).width(Length::Fill).style(move |_| theme::card(p)).into()
}

/// One figure tile: caption, a large value with its unit, then a bar (0..=1) or a link.
fn stat_tile<'a>(p: Pal, caption: &str, value: String, unit: &str, frac: Option<f32>, link: Option<(&str, Message)>) -> El<'a> {
    let mut col = column![
        text(caption.to_owned()).size(SIZE_S).color(p.muted),
        row![text(value).size(TILE_VALUE).color(p.text), text(unit.to_owned()).size(SIZE_S).color(p.muted)].spacing(6).align_y(Alignment::End),
    ]
    .spacing(8);
    if let Some(f) = frac {
        col = col.push(bar(p, f, Length::Fill));
    }
    if let Some((t, msg)) = link {
        col = col.push(button(text(t.to_owned()).size(SIZE_S).color(p.accent)).padding(0).on_press(msg).style(theme::ghost(p)));
    }
    container(col).padding(Padding::from(HOME_CARD_PAD)).width(Length::FillPortion(1)).style(move |_| theme::card(p)).into()
}

/// A thin progress bar, `frac` (0..=1) of it filled.
fn bar<'a>(p: Pal, frac: f32, w: impl Into<Length>) -> El<'a> {
    let filled = (frac.clamp(0.0, 1.0) * 1000.0).round() as u16;
    let seg = move |c: iced::Color| {
        move |_: &iced::Theme| container::Style { background: Some(c.into()), border: iced::Border { radius: 2.0.into(), ..iced::Border::default() }, ..container::Style::default() }
    };
    let mut r = row![].width(w).height(BAR_H);
    if filled > 0 {
        r = r.push(container(space()).width(Length::FillPortion(filled)).height(BAR_H).style(seg(p.text)));
    }
    if filled < 1000 {
        r = r.push(container(space()).width(Length::FillPortion(1000 - filled)).height(BAR_H).style(seg(theme::alpha(p.muted, BAR_TRACK_A))));
    }
    r.into()
}

/// "1.2046" (at most four decimals, no trailing zeros).
fn fmt_eth(x: f64) -> String {
    let s = format!("{x:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "0" && x > 0.0 { "<0.0001".to_owned() } else { s.to_owned() }
}

/// W12: sign in as admin: wait for the signature in this computer's browser.
fn admin_signin(app: &App) -> El<'_> {
    let p = app.pal;
    let a = &app.auth;
    let chip = status_chip(p, p.ok, "Admin sign-in".into());
    let chain = a.chain();
    let intro_text = format!("Sign the one-time message in {} in the browser (no transaction).", chain.owner_wallet);
    let mut card = column![].align_x(Alignment::Center).width(Length::Fill);
    card = card.push(row![dot(p.accent), text("Waiting for the signature in the browser…").size(13.5).color(p.text)].spacing(10).align_y(Alignment::Center));
    card = card
        .push(crate::widget::gap(14.0))
        .push(
            button(container(text("Open the page again").size(13).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
                .width(Length::Fill)
                .height(34)
                .on_press_maybe(app.ready().then_some(Message::Auth(Msg::AdminOpen)))
                .style(theme::raised_btn(p)),
        )
        .push(crate::widget::gap(8.0));
    card = card.push(
        button(container(text("Cancel").size(13).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
            .width(Length::Fill)
            .height(34)
            .on_press(Message::Auth(Msg::AdminCancel))
            .style(theme::raised_btn(p)),
    );
    let card = container(card).padding(Padding { top: 24.0, bottom: 20.0, left: 20.0, right: 20.0 }).width(Length::Fill).style(move |_| container::Style {
        background: Some(iced::Color { a: 0.86, ..auth_ui::form_bg(p) }.into()),
        border: iced::Border { color: p.rule, width: 1.0, radius: 14.0.into() },
        ..container::Style::default()
    });
    let content = column![
        text("Sign in as admin").size(38).color(p.text),
        crate::widget::gap(14.0),
        text(intro_text).size(13.5).color(p.muted).width(480),
        crate::widget::gap(30.0),
        card,
        crate::widget::gap(14.0),
        text("The page is served by this computer (127.0.0.1) only.").size(12).color(p.faint).width(480),
    ]
    .width(501);
    stack![
        container(icons::dial(754.0)).align_right(Length::Fill).padding(Padding { top: 60.0, right: 34.0, ..Padding::ZERO }),
        container(content).center_y(Length::Fill).padding(Padding { left: 119.0, ..Padding::ZERO }),
        at(19.0, 14.0, brand(p, 26.0, 14.0, 15.5, UI_SEMIBOLD)),
        top_right(p, chip),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}
