// TUNABLE PARAMETERS
/// Fill of the form rows and cards on the login screens (Figma `rgba(12,16,20,0.92)`).
pub const FORM_BG: iced::Color = iced::Color { r: 12.0 / 255.0, g: 16.0 / 255.0, b: 20.0 / 255.0, a: 0.92 };
/// Edge of the password row (Figma `rgba(19,143,226,0.35)`).
pub const FIELD_EDGE: iced::Color = iced::Color { r: 19.0 / 255.0, g: 143.0 / 255.0, b: 226.0 / 255.0, a: 0.35 };
/// Ice Ivory (light) counterparts from the Figma light section: form rows, the password edge, and the shade colour.
pub const FORM_BG_LIGHT: iced::Color = iced::Color { r: 240.0 / 255.0, g: 243.0 / 255.0, b: 244.0 / 255.0, a: 0.92 };
pub const FIELD_EDGE_LIGHT: iced::Color = iced::Color { r: 8.0 / 255.0, g: 87.0 / 255.0, b: 139.0 / 255.0, a: 0.35 };
pub const SHADE_LIGHT: iced::Color = iced::color!(0xf8f9fa);
/// The panel height of the design frame (1416 x 876, the panel of a 1440 x 900 frame).
pub const DESIGN_H: f32 = 876.0;
/// The photo's source width and full height (px).
pub const PHOTO_SRC_W: u32 = 736;
pub const PHOTO_SRC_H_FULL: u32 = 1272;

// Pieces shared by the logged-out screens (Figma W11-W13): the full-bleed page over the photo, the brand mark, the
// status chip, the theme switch and the solid buttons. Each screen is a `stack` of the backdrop and absolutely placed
// children (`at`), as in the design.

use iced::gradient::Linear;
use iced::widget::{button, container, row, stack, text};
use iced::{Alignment, Background, Border, Color, Gradient, Length, Padding, Radians};

use crate::icons;
use crate::theme::{self, Pal};
use crate::widget::{El, dot};

/// A logged-out screen: the fixed backdrop, the design-sized foreground (scrolls when the window is shorter than the
/// design), and the top-right corner, which stays put.
pub fn page<'a>(back: El<'a>, fg: El<'a>, corner: El<'a>) -> El<'a> {
    let fg = iced::widget::scrollable(fg).direction(theme::thin()).width(Length::Fill).height(Length::Fill);
    stack![back, fg, corner].width(Length::Fill).height(Length::Fill).into()
}

pub fn at<'a>(x: f32, y: f32, c: impl Into<El<'a>>) -> El<'a> {
    container(c).padding(Padding { left: x, top: y, right: 0.0, bottom: 0.0 }).into()
}

/// iced's angle 0 runs bottom to top, PI/2 left to right, PI top to bottom.
pub fn shade(angle: f32, stops: &[(f32, f32)], c: Color) -> container::Style {
    let mut g = Linear::new(Radians(angle));
    for &(o, a) in stops {
        g = g.add_stop(o, Color { a, ..c });
    }
    container::Style { background: Some(Background::Gradient(Gradient::Linear(g))), ..container::Style::default() }
}

/// The brand mark: a white circle with the logo, and the word.
pub fn brand<'a>(p: Pal, circle: f32, logo: f32, size: f32, weight: iced::Font) -> El<'a> {
    let mark = container(icons::sized_brand_dot(logo, p.pane)).width(circle).height(circle).center_x(circle).center_y(circle).style(move |_| container::Style {
        background: Some(p.text.into()),
        border: Border { radius: (circle / 2.0).into(), ..Border::default() },
        ..container::Style::default()
    });
    row![mark, text("Iceberg").size(size).font(weight).color(p.text)].spacing(circle * 0.36).align_y(Alignment::Center).into()
}

/// Small bordered chip: a status dot and a label (Figma `status`).
pub fn status_chip<'a>(p: Pal, c: Color, label: String) -> El<'a> {
    container(row![dot(c), text(label).size(12.5).color(p.muted)].spacing(8).align_y(Alignment::Center))
        .padding(Padding::from([6, 12]))
        .style(move |_| container::Style { background: Some(if p.dark { p.bar } else { Color::WHITE }.into()), border: Border { color: p.rule, width: 1.0, radius: theme::RADIUS.into() }, ..container::Style::default() })
        .into()
}

/// The form fill: the dark translucent Noir fill, or white on Ice Ivory.
pub fn form_bg(p: Pal) -> Color {
    p.a(if p.dark { FORM_BG } else { FORM_BG_LIGHT })
}

pub fn field_edge(p: Pal) -> Color {
    p.a(if p.dark { FIELD_EDGE } else { FIELD_EDGE_LIGHT })
}

/// The theme switch: a sun (on dark, "go light") or a moon (on light), in the chip style of the top bars.
pub fn theme_button<'a>(p: Pal) -> El<'a> {
    let (i, tip_text) = if p.dark { (icons::Icon::Sun, "Switch to light theme") } else { (icons::Icon::Moon, "Switch to dark theme") };
    crate::widget::tip(
        p,
        button(container(icons::icon(i, 16.0, p.muted)).center_x(Length::Fill).center_y(Length::Fill)).width(32).height(32).padding(0).on_press(crate::app::Message::ToggleTheme).style(theme::chip_btn(p)),
        tip_text,
        iced::widget::tooltip::Position::Bottom,
    )
}

/// Top-right corner of the logged-out screens: the theme switch and a chip (engine or account status).
pub fn top_right<'a>(p: Pal, chip: El<'a>) -> El<'a> {
    container(row![theme_button(p), chip].spacing(8).align_y(Alignment::Center)).align_right(Length::Fill).padding(Padding { top: 12.0, right: 14.0, ..Padding::ZERO }).into()
}

/// A solid, rounded button style: `bg` and `fg`, a little dimmer on hover and when it cannot be pressed.
pub fn solid(bg: Color, fg: Color, radius: f32, line: Option<Color>) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, s| {
        let a = match s {
            button::Status::Disabled => 0.85,
            button::Status::Hovered => 0.9,
            button::Status::Pressed => 0.75,
            _ => 1.0,
        };
        button::Style {
            background: Some(Color { a: bg.a * a, ..bg }.into()),
            text_color: fg,
            border: Border { color: line.unwrap_or(Color::TRANSPARENT), width: if line.is_some() { 1.0 } else { 0.0 }, radius: radius.into() },
            shadow: iced::Shadow::default(),
            snap: true,
        }
    }
}
