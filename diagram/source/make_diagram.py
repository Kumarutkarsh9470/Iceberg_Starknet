"""Generates iceberg_architecture.drawio: two A3-landscape pages of Iceberg on Starknet.

  1  Overview: components, signing controls and information flows
  2  System architecture and verification pipeline
Usage: python make_diagram.py <out.drawio>   (or run build.py to rebuild the PDF too)
"""
import re
import sys
from xml.sax.saxutils import escape

PW, PH = 1920, 1358          # page size (A3 landscape proportions)
FONT = "Helvetica"
INK, MUTED = "#1f2633", "#4a5568"
KEY_ICON = "&#128273;"
NPAGES = 2


def qattr(s):
    return escape(s, {'"': "&quot;"})


class Page:
    def __init__(self, name, jumps=True):
        self.name = name
        self.jumps = jumps
        self.cells = []
        self.geo = {}
        self.n = 1

    def nid(self):
        self.n += 1
        return f"c{self.n}"

    # ---------------------------------------------------------------- vertices
    def vertex(self, label, style, x, y, w, h):
        i = self.nid()
        self.geo[i] = (x, y, w, h)
        self.cells.append(f'<mxCell id="{i}" value="{qattr(label)}" style="{style}" vertex="1" parent="1">'
                          f'<mxGeometry x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" as="geometry"/></mxCell>')
        return i

    def box(self, x, y, w, h, label, fill, stroke, dashed=0, sw=1.6, extra="", color=INK):
        return self.vertex(label, f"rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
                                  f"strokeWidth={sw};dashed={dashed};fontFamily={FONT};fontColor={color};spacing=4;{extra}",
                           x, y, w, h)

    def zone(self, x, y, w, h, label, color, fill="none", dash="8 5", left=10, align="left", valign="top",
             size=16, sw=2, extra=""):
        return self.vertex(label, f"rounded=1;arcSize=2;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={color};"
                                  f"strokeWidth={sw};dashed=1;dashPattern={dash};fontFamily={FONT};fontColor={color};"
                                  f"fontSize={size};fontStyle=1;align={align};verticalAlign={valign};spacingLeft={left};"
                                  f"spacingRight=10;spacingTop=3;spacingBottom=3;{extra}", x, y, w, h)

    def band(self, x, y, w, h):
        return self.vertex("", "rounded=1;arcSize=6;fillColor=#f7f8fb;strokeColor=#a9b2c4;strokeWidth=2;", x, y, w, h)

    def text(self, x, y, w, h, label, size=15, color=INK, bold=0, align="left", valign="top", bg=None, extra=""):
        b = f"labelBackgroundColor={bg};" if bg else ""
        return self.vertex(label, f"text;html=1;whiteSpace=wrap;fontFamily={FONT};fontSize={size};fontColor={color};"
                                  f"fontStyle={bold};align={align};verticalAlign={valign};spacing=0;{b}{extra}", x, y, w, h)

    def label(self, x, y, s, anchor="middle", size=14, color=MUTED, italic=True, bg="#ffffff", w=None):
        """Edge label: a text cell whose anchor point (start, middle or end) and vertical centre is (x, y)."""
        if w is None:
            plain = re.sub(r"<[^>]+>", "", s.replace("<br>", "\n")).replace("&amp;", "&")
            longest = max(len(t) for t in plain.split("\n"))
            w = longest * size * 0.56 + 10
        lines = s.count("<br>") + 1
        h = size * 1.35 * lines
        x0 = {"start": x, "middle": x - w / 2, "end": x - w}[anchor]
        align = {"start": "left", "middle": "center", "end": "right"}[anchor]
        return self.text(x0, y - h / 2, w, h, s, size=size, color=color, bold=2 if italic else 0, align=align,
                         valign="middle", bg=bg)

    def vlabel(self, cx, cy, length, l1, l2, color):
        """Rotated layer label (reads bottom to top)."""
        html = (f'<b style="font-size:20px;letter-spacing:1.5px">{l1}</b><br>'
                f'<b style="font-size:13px;letter-spacing:1px">{l2}</b>')
        return self.vertex(html, f"text;html=1;whiteSpace=wrap;fontFamily={FONT};fontColor={color};align=center;"
                                 f"verticalAlign=middle;horizontal=0;", cx - 26, cy - length / 2, 52, length)

    # ---------------------------------------------------------------- edges
    def _style(self, color, width, dashed, start, end, size):
        s = (f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor={color};strokeWidth={width};jumpStyle=arc;"
             f"jumpSize=10;endArrow={'block' if end else 'none'};endFill=1;endSize=7;dashed={dashed};"
             f"fontFamily={FONT};fontSize={size};")
        if start:
            s += "startArrow=block;startFill=1;startSize=7;"
        if not self.jumps:
            s = s.replace("jumpStyle=arc;", "jumpStyle=none;")
        return s

    def link(self, src, dst, pts, color, start=False, end=True, dashed=0, width=2):
        """Connected edge following the absolute polyline pts (first and last points lie on src and dst)."""
        def frac(cid, p):
            x, y, w, h = self.geo[cid]
            return min(1, max(0, (p[0] - x) / w)), min(1, max(0, (p[1] - y) / h))
        ex, ey = frac(src, pts[0])
        nx, ny = frac(dst, pts[-1])
        style = self._style(color, width, dashed, start, end, 14)
        style += f"exitX={ex:.4f};exitY={ey:.4f};exitDx=0;exitDy=0;entryX={nx:.4f};entryY={ny:.4f};entryDx=0;entryDy=0;"
        geo = '<mxGeometry relative="1" as="geometry">'
        if len(pts) > 2:
            geo += '<Array as="points">' + "".join(f'<mxPoint x="{px:.1f}" y="{py:.1f}"/>' for px, py in pts[1:-1]) + "</Array>"
        geo += "</mxGeometry>"
        i = self.nid()
        self.cells.append(f'<mxCell id="{i}" value="" style="{style}" edge="1" parent="1" source="{src}" target="{dst}">'
                          f'{geo}</mxCell>')
        return i

    def line(self, pts, color, start=False, end=True, dashed=0, width=2, dash_pattern=None):
        """Free polyline, not attached to shapes (legend samples, boundary outlines)."""
        style = self._style(color, width, dashed, start, end, 14).replace("edgeStyle=orthogonalEdgeStyle;", "")
        style = style.replace("rounded=1;", "rounded=0;")
        if dash_pattern:
            style += f"dashPattern={dash_pattern};"
        geo = (f'<mxGeometry relative="1" as="geometry"><mxPoint x="{pts[0][0]:.1f}" y="{pts[0][1]:.1f}" as="sourcePoint"/>'
               f'<mxPoint x="{pts[-1][0]:.1f}" y="{pts[-1][1]:.1f}" as="targetPoint"/>')
        if len(pts) > 2:
            geo += '<Array as="points">' + "".join(f'<mxPoint x="{px:.1f}" y="{py:.1f}"/>' for px, py in pts[1:-1]) + "</Array>"
        geo += "</mxGeometry>"
        i = self.nid()
        self.cells.append(f'<mxCell id="{i}" value="" style="{style}" edge="1" parent="1">{geo}</mxCell>')
        return i

    # ---------------------------------------------------------------- page furniture
    def header(self, number, title, subtitle):
        self.text(40, 22, 1700, 40, title, size=30, bold=1)
        self.text(1760, 30, 120, 24, f"{number} / {NPAGES}", size=15, color=MUTED, align="right")
        self.text(40, 64, 1840, 44, subtitle, size=16, color=MUTED)

    def xml(self):
        return (f'<diagram id="{self.name.lower().replace(" ", "-")}" name="{qattr(self.name)}">'
                f'<mxGraphModel grid="1" gridSize="5" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" '
                f'pageScale="1" pageWidth="{PW}" pageHeight="{PH}" math="0" shadow="0"><root>'
                f'<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(self.cells) + "</root></mxGraphModel></diagram>")


def html(title, *lines, t=16, s=14):
    out = f'<b style="font-size:{t}px">{title}</b>'
    for ln in lines:
        out += f'<br><span style="font-size:{s}px">{ln}</span>'
    return out


# =====================================================================================================
# Page 1: overview
# =====================================================================================================
def page_overview():
    p = Page("1 Overview")
    TEAM = ("#e9eef9", "#5a6fa8", 0)
    THIRD = ("#fdf3e1", "#c08a2e", 0)
    TRUSTED_IN = ("#ffffff", "#2f855a", 0)
    UNTRUSTED_IN = ("#fff4e8", "#dd6b20", 0)
    KEYBOX = ("#f2eafc", "#6b46c1", 0)
    LOCAL, UNTR, KEY, EXT, GREY = "#2f855a", "#dd6b20", "#6b46c1", "#c53030", "#4a5568"

    def b(x, y, w, h, title, sub="", kind=TEAM):
        label = html(title, sub, t=16, s=14) if sub else f'<b style="font-size:16px">{title}</b>'
        return p.box(x, y, w, h, label, kind[0], kind[1], kind[2])

    def badge(x, y, n):
        p.vertex(f"<b>{n}</b>", f"ellipse;html=1;fillColor={KEY};strokeColor=#ffffff;strokeWidth=2;fontColor=#ffffff;"
                                f"fontSize=15;fontFamily={FONT};", x - 14, y - 14, 28, 28)

    def lab(x, y, t, col, anchor="middle"):
        return p.label(x, y, t, anchor=anchor, size=14, color=col)

    p.header(1, "Iceberg on Starknet: components, signing controls and information flows",
             f"Dashed outlines are trust boundaries. {KEY_ICON} marks where a key is held; numbers 1-4 mark the signing "
             "controls. Read from top to bottom: inputs, the engine, local services, then third parties and the chains.")

    # ---------------------------------------------------------------- zones
    p.zone(40, 110, 1840, 655, "THIS PC (owner's control)", "#2b5797")
    eng = p.zone(490, 222, 905, 333, "ENGINE PROCESS (Python)", "#2b5797", fill="#f8f9fc",
                 dash="4 4", size=15)
    p.zone(790, 615, 200, 128, "Browser", "#c08a2e", dash="4 4", size=14, align="right")
    p.zone(40, 785, 1840, 265, "OUTSIDE: third parties and the public chains", "#c53030", valign="bottom")
    sn = p.zone(495, 905, 1060, 130, "Starknet Sepolia: public and permanent", GREY, dash="4 4", size=15)
    l1 = p.zone(1570, 905, 310, 130, "Ethereum Sepolia (L1)", GREY, dash="4 4", size=15)

    # ---------------------------------------------------------------- this PC
    typed = b(60, 250, 190, 70, "Typed request", "USER segment, trusted", TRUSTED_IN)
    docs = b(60, 335, 190, 70, "Pasted text, PDF", "untrusted; PDF sandboxed", UNTRUSTED_IN)
    ui = b(285, 265, 175, 100, "Desktop UI", "Rust (iced); shows<br>plans and cards;<br>holds no keys")
    pllm = b(640, 122, 175, 64, "P-LLM :11434", "qwen3.5:4b, planner", THIRD)
    qllm = b(840, 122, 175, 64, "Q-LLM :11435", "qwen2.5:0.5b, extractor", THIRD)

    s03 = b(505, 265, 195, 100, "Screening (0-3)", "secret scan,<br>GlyphGuard, Prompt<br>Guard 2, spotlighting")
    s4 = b(730, 265, 195, 100, "Planning (4)", "plan from USER text;<br>extract one value;<br>intent reader")
    s56 = b(955, 265, 195, 100, "Verification (5-6)", "provenance labels,<br>Stage-6 check graph,<br>Cedar rules")
    s7 = b(1180, 265, 195, 100, "Approval (7)", "card with SHA-256<br>digest, risk acks,<br>300 s expiry")
    b(730, 450, 195, 85, "Local records", "metadata-only run logs,<br>hash-chained audit")
    rules = b(955, 450, 195, 85, "Spending rules", "Cedar rules the owner<br>accepts; SMT-checked")
    signer = b(1180, 450, 195, 85, f"{KEY_ICON} Session signer", "scrypt + AES-256-GCM<br>key, decrypted per approval",
               KEYBOX)

    opage = b(605, 645, 170, 80, "Owner page", "loopback, token,<br>exact public calls")
    wallet = b(805, 645, 170, 90, "Argent X / Braavos", f"{KEY_ICON} owner key<br>(extension)", KEYBOX)
    vreads = b(1010, 645, 175, 80, "Verified reads", "storage proofs, block<br>hashes, L1 anchor")

    # ---------------------------------------------------------------- outside
    gapi = b(305, 805, 175, 70, "Gmail API", "opt-in, gmail.readonly", THIRD)
    wrpc = b(805, 805, 170, 70, "Wallet's RPC", "extension's provider", THIRD)
    snrpc = b(1165, 805, 225, 70, "Starknet RPC", "the provider the user<br>chose: reads, broadcast", THIRD)
    ethrpc = b(1420, 805, 200, 70, "Ethereum RPC", "L1 read for the<br>verified read", THIRD)
    b(510, 940, 400, 78, "IcebergAccount", "roles: owner, guardian, session key<br>allowlist, per-token limits, "
                                                  "fee caps, delay, pause")
    b(925, 940, 280, 78, "STRK, ETH", "ERC-20 token contracts", THIRD)
    b(1220, 940, 320, 78, f"{KEY_ICON} Guardian (optional)", "another account: freeze, lower<br>limits, "
                                                                      "cancel queued changes", KEYBOX)
    b(1585, 940, 280, 78, "Starknet core contract", "settled state root<br>and block hash", THIRD)

    # signing controls, marked where they act
    badge(1375, 265, 1)
    badge(1375, 450, 2)
    badge(910, 940, 3)
    badge(1540, 940, 4)

    # ---------------------------------------------------------------- request path
    p.link(typed, ui, [(250, 285), (267, 285), (267, 300), (285, 300)], LOCAL)
    p.link(docs, ui, [(250, 370), (267, 370), (267, 335), (285, 335)], UNTR)
    p.link(ui, s03, [(460, 312), (505, 312)], LOCAL, start=True)
    for a, c, x0, x1 in [(s03, s4, 700, 730), (s4, s56, 925, 955), (s56, s7, 1150, 1180)]:
        p.link(a, c, [(x0, 315), (x1, 315)], LOCAL, width=2.5)
    p.link(s4, pllm, [(760, 265), (760, 186)], LOCAL, start=True)
    lab(752, 204, "USER text", LOCAL, "end")
    p.link(s4, qllm, [(895, 265), (895, 186)], UNTR, start=True)
    lab(903, 204, "one segment, one value", UNTR, "start")
    p.link(rules, s56, [(1052.5, 450), (1052.5, 365)], LOCAL)
    lab(1060, 408, "accepted rules", LOCAL, "start")
    p.link(s7, signer, [(1277.5, 365), (1277.5, 450)], LOCAL, width=2.5)
    lab(1285, 408, "approved digest", LOCAL, "start")
    p.link(gapi, s03, [(475, 805), (475, 345), (505, 345)], UNTR)
    lab(475, 600, "e-mail<br>bodies", UNTR)

    # ---------------------------------------------------------------- keys, signing and reads
    p.link(eng, opage, [(690, 555), (690, 645)], LOCAL)
    lab(698, 600, "owner calls (public)", LOCAL, "start")
    p.link(opage, wallet, [(775, 686), (805, 686)], LOCAL, start=True)
    p.link(eng, vreads, [(1097.5, 555), (1097.5, 645)], LOCAL, start=True)
    lab(1105, 600, "owner's check", LOCAL, "start")
    p.link(signer, snrpc, [(1320, 535), (1320, 805)], KEY, width=2.5)
    lab(1328, 590, "signed INVOKE v3", KEY, "start")

    # ---------------------------------------------------------------- leaving this PC
    p.link(wallet, wrpc, [(890, 735), (890, 805)], EXT)
    lab(890, 768, "owner-signed tx", EXT)
    p.link(vreads, snrpc, [(1185, 675), (1220, 675), (1220, 805)], EXT)
    lab(1212, 768, "proofs, headers", EXT, "end")
    p.link(vreads, ethrpc, [(1185, 712), (1470, 712), (1470, 805)], EXT)
    lab(1478, 768, "L1 read", EXT, "start")
    p.link(wrpc, sn, [(890, 875), (890, 905)], EXT)
    p.link(snrpc, sn, [(1277.5, 875), (1277.5, 905)], EXT)
    p.link(ethrpc, l1, [(1595, 875), (1595, 905)], EXT)

    # ---------------------------------------------------------------- legend
    lx, ly = 40, 1068
    p.vertex("", "rounded=1;arcSize=3;fillColor=#f8f9fc;strokeColor=#a9b2c4;", lx, ly, 560, 272)
    p.text(lx + 16, ly + 12, 200, 22, "LEGEND", size=16, color="#2b5797", bold=1)
    arrows = [(LOCAL, 0, "local data"), (UNTR, 0, "untrusted content"), (KEY, 0, "key or signature"),
              (EXT, 0, "leaves the device")]
    swatches = [(TEAM, "Iceberg component"), (THIRD, "third-party component"), (KEYBOX, "holds a key"),
                (UNTRUSTED_IN, "untrusted input")]
    for k in range(len(arrows)):
        y = ly + 62 + k * 46
        col, dsh, t = arrows[k]
        p.line([(lx + 16, y), (lx + 66, y)], col, dashed=dsh, width=2.5)
        p.text(lx + 78, y - 12, 200, 24, t, size=15)
        kind, t2 = swatches[k]
        p.box(lx + 290, y - 11, 32, 22, "", kind[0], kind[1], kind[2])
        p.text(lx + 334, y - 12, 220, 24, t2, size=15)

    # ---------------------------------------------------------------- signing controls
    controls = ["The owner approves the exact call digest; approval expires after 300 s and is single-use.",
                "The signer re-reads the account's rules from the chain, checks the call against the card, then "
                "decrypts the session key for one signature.",
                "The IcebergAccount enforces the allowlist, per-token limits, fee caps and pause on-chain, even if the "
                "session key leaks; loosening a rule waits behind a delay.",
                "An optional guardian account can freeze the account and cancel queued changes."]
    keys = [("Owner", "Argent X / Braavos", "deploy, session key, limits, allowlist, unpause; never held by Iceberg"),
            ("Session", "this PC, encrypted", "transfers within the on-chain rules; pause, revoke, lower limits"),
            ("Guardian", "another account", "freeze, lower limits; cannot move funds or add power")]
    t = "<div style='text-align:left'><b style='font-size:16px;color:#6b46c1'>SIGNING CONTROLS</b>"
    for i, r in enumerate(controls, 1):
        t += (f"<div style='font-size:14px;margin-top:5px'><span style='display:inline-block;width:20px;height:20px;"
              f"border-radius:10px;background:#6b46c1;color:#fff;text-align:center;font-weight:bold'>{i}</span>"
              f"&nbsp; {r}</div>")
    t += "<table style='font-size:14px;border-collapse:collapse;margin-top:8px' cellpadding='1'>"
    for k, where, can in keys:
        t += f"<tr><td style='white-space:nowrap;padding-right:12px'>{KEY_ICON}&nbsp;<b>{k}</b></td><td style='color:#4a5568;white-space:nowrap;padding-right:14px'>{where}</td><td>{can}</td></tr>"
    t += "</table><div style='font-size:14px;color:#4a5568;margin-top:4px'>Models, UI and pipeline stages hold no key.</div></div>"
    p.vertex(t, f"rounded=1;arcSize=3;whiteSpace=wrap;html=1;fillColor=#faf7fe;strokeColor=#6b46c1;strokeWidth=1.6;"
                f"fontFamily={FONT};fontColor={INK};align=left;verticalAlign=top;spacing=12;", 615, ly, 760, 272)

    # ---------------------------------------------------------------- verified reads
    p.zone(1390, ly, 490, 272, "VERIFIED READS (owner's check, on demand)", GREY)
    p.text(1406, ly + 44, 460, 220,
           "<div style='line-height:1.5'>1. The account's settings and balances are read with "
           "<i>starknet_getStorageProof</i> and every trie node is rehashed.<br>"
           "2. The state root must match the block header; the block hash is recomputed.<br>"
           "3. Parent hashes link that block to the block whose state the Starknet core contract on Ethereum "
           "accepted.<br>"
           "4. The RPC's plain answers at the same block are compared with the proof.<br>"
           "<span style='color:#4a5568'>The Ethereum read is trusted unless it goes through a verifying RPC. "
           "Payments do not wait for proofs.</span></div>", size=14)
    return p


# =====================================================================================================
# Page 2: Report Figure 1 (System Architecture and Verification Pipeline)
# =====================================================================================================
def page_pipeline():
    p = Page("2 Report Fig 1 pipeline", jumps=False)
    p.header(2, "System Architecture and Verification Pipeline",
             "From the owner's request to a payment from the IcebergAccount on Starknet.")
    s, ox, oy = 1.5, 73, 110
    M = lambda x, y: (ox + s * x, oy + s * y)
    DET = ("#e8eaee", "#2d3340")
    UNT = ("#ffffff", "#1f7fd1")
    DARK, BLUE = "#2d3340", "#1f7fd1"

    def b(x, y, w, h, label, kind, valign="middle"):
        X, Y = M(x, y)
        return p.box(X, Y, w * s, h * s, label, kind[0], kind[1], sw=2.2, extra=f"verticalAlign={valign};spacingTop=14;")

    def L(pts, col, src, dst, **kw):
        return p.link(src, dst, [M(*q) for q in pts], col, width=2.4, **kw)

    # machine boundary (L-shaped) and labels
    p.line([M(10, 32), M(1172, 32), M(1172, 753), M(591, 753), M(591, 598), M(10, 598), M(10, 32)], "#8a8f99",
           end=False, dashed=1, width=2, dash_pattern="8 6")
    X, Y = M(26, 563)
    p.text(X, Y, 700, 26, "OWNER'S MACHINE: KEYS NEVER LEAVE IT", size=19, color="#5a6070", extra="spacingLeft=0;")
    X, Y = M(26, 603)
    p.text(X, Y, 400, 26, "ON-CHAIN, PUBLIC", size=19, color="#5a6070")

    T, S = 24, 19
    owner = b(26, 98, 223, 102, html("Owner request", "trusted", t=T, s=S), DET)
    def tall(title, lines):
        return (f'<b style="font-size:{T}px">{title}</b><div style="font-size:{S}px;line-height:1.85;margin-top:16px">'
                + "<br>".join(lines) + "</div>")
    ingress = b(329, 98, 222, 389, tall("Ingress checks", ["sanitizer", "Unicode tiers 1–4", "secret scanner", "Prompt Guard"]),
                DET, valign="top")
    X, Y = M(329, 410)
    p.text(X, Y, 222 * s, 70, '<div style="line-height:1.6">rejects bad input<br>before any model</div>', size=S,
           align="center")
    intent = b(631, 98, 223, 102, html("Intent reader", "code, no model", t=T, s=S), DET)
    planner = b(631, 241, 223, 102, html("Planner model", "owner's words only", t=T, s=S), UNT)
    extractor = b(631, 384, 223, 103, html("Extractor model", "returns one value", t=T, s=S), UNT)
    docs = b(26, 384, 223, 103, html("Documents", "emails, invoices, tools", t=T, s=S), UNT)
    verif = b(934, 98, 222, 389, tall("Verification", ["plan check", "envelope checks", "Stage-6 graph", "Cedar rules"]),
              DET, valign="top")
    p.line([M(965, 327), M(1124, 327)], "#8a8f99", end=False, width=1.5)
    X, Y = M(934, 345)
    p.text(X, Y, 222 * s, 120, '<div style="line-height:1.7"><b>verdict</b><br>allow · flag<br>clarify · reject</div>',
           size=S, align="center")
    approval = b(934, 630, 222, 102, html("Owner approval", "digest, 300 s expiry", t=T, s=S), DET)
    signer = b(631, 630, 223, 102, html("Session signer", "re-checks the call", t=T, s=S), DET)
    policy = b(329, 630, 222, 102, html("IcebergAccount", "allowlist, limits, fee caps", t=T, s=S), DET)
    eth = b(26, 630, 223, 102, html("Starknet", "via RPC provider", t=T, s=S), DET)

    L([(249, 149), (329, 149)], DARK, owner, ingress)
    L([(249, 436), (329, 436)], BLUE, docs, ingress)
    L([(551, 149), (631, 149)], DARK, ingress, intent)
    L([(551, 293), (631, 293)], DARK, ingress, planner)
    L([(551, 436), (631, 436)], BLUE, ingress, extractor)
    L([(854, 149), (934, 149)], DARK, intent, verif)
    L([(854, 293), (934, 293)], BLUE, planner, verif)
    L([(854, 436), (934, 436)], BLUE, extractor, verif)
    L([(1045, 98), (1045, 67), (137, 67), (137, 98)], DARK, verif, owner)
    L([(1045, 487), (1045, 630)], DARK, verif, approval)
    L([(934, 681), (854, 681)], DARK, approval, signer)
    L([(631, 681), (551, 681)], DARK, signer, policy)
    L([(329, 681), (249, 681)], DARK, policy, eth)
    for (x, y, t, col) in [(590, 52, "question when unclear", DARK), (894, 133, "intent", DARK),
                           (894, 276, "plan", BLUE), (894, 419, "value", BLUE), (894, 664, "digest", DARK)]:
        X, Y = M(x, y)
        p.label(X, Y, t, size=18, color=col, italic=False)
    X, Y = M(1060, 558)
    p.label(X, Y, "allow or flag", anchor="start", size=18, color=DARK, italic=False)

    # legend
    X, Y = M(26, 797)
    p.box(X, Y - 11, 30, 22, "", UNT[0], UNT[1], sw=2.2)
    p.text(X + 42, Y - 12, 450, 26, "untrusted: content and model output", size=18)
    X, Y = M(456, 797)
    p.box(X, Y - 11, 30, 22, "", DET[0], DET[1], sw=2.2)
    p.text(X + 42, Y - 12, 400, 26, "deterministic code decides", size=18)
    X, Y = M(830, 797)
    p.line([(X, Y), (X + 45, Y)], "#8a8f99", end=False, dashed=1, width=2, dash_pattern="8 6")
    p.text(X + 58, Y - 12, 300, 26, "machine boundary", size=18)
    return p


pages = [page_overview(), page_pipeline()]
xml = '<mxfile host="drawio">' + "".join(pg.xml() for pg in pages) + "</mxfile>"
open(sys.argv[1], "w", encoding="utf-8").write(xml)
print("pages:", len(pages), "cells:", [len(pg.cells) for pg in pages])
