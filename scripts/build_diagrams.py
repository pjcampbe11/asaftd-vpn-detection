#!/usr/bin/env python3
"""
build_diagrams.py - generate the SVG diagrams in docs/images/.

Why a script instead of hand-drawn files:
  - The diagrams stay consistent (same colours, same numbered attack markers) and can be
    regenerated when the research changes.
  - Every text line is checked against the width of the box it sits in, so a label never
    spills over a border. The check assumes a wide font (DejaVu Sans), so text that fits
    here also fits in the narrower fonts GitHub uses (Segoe UI / Helvetica / Arial).

Diagrams produced:
  1. asaftd-attack-overlay.svg   ASA / FTD appliance architecture with the 2026 VPN attack
                                 points (1-7), post-exploitation (P1-P4) and the FMC branch
                                 (F1-F3) marked on it
  2. attack-stages.svg           Stage 0-4 flow with the evidence for each stage
  3. telemetry-coverage.svg      Matrix: which log or check sees which attack step
  4. defensive-architecture.svg  Reference architecture with numbered controls (C1-C9)
  5. timeline-2026.svg           July-December 2026: every exploited ASA/FTD/FMC bug and fix
  6. version-trap.svg            Why a higher ASA build number can still be vulnerable
  7. fmc-pivot-chain.svg         Secure FMC intrusion chain (Talos) and where each query catches it

Run:  python3 scripts/build_diagrams.py
Writes to docs/images/. No third-party packages needed. Exit 1 if any label doesn't fit.
"""
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
FONT = "Segoe UI, Helvetica, Arial, DejaVu Sans, sans-serif"
MONO = "Consolas, Menlo, DejaVu Sans Mono, monospace"

# ---- Palette (works on GitHub light and dark themes because every diagram has its own
#      white background) ------------------------------------------------------------------
INK = "#1f2933"        # main text
MUTED = "#52606d"      # secondary text
LINE = "#7b8794"       # borders / arrows
BOOT = "#e8eef7"       # boot chain band
USER = "#f5f7fa"       # runtime band
BOX = "#ffffff"
LINA = "#fff8e6"       # the LINA process - where the bug lives and the code runs
VPNWEB = "#fdecea"     # the VPN web server inside LINA
FMCC = "#6a1b9a"       # FMC branch markers
ATTACK = "#c62828"     # attack markers and attack path
POST = "#e65100"       # post-exploitation markers
DEFEND = "#1565c0"     # defensive controls / telemetry
GOOD = "#2e7d32"
PARTIAL = "#f9a825"
BLIND = "#cfd8dc"

WARNINGS = []


def text_width(s, size, mono=False):
    """Rough rendered width for DejaVu Sans (deliberately on the wide side)."""
    per = 0.62 if mono else 0.58
    return len(s) * size * per


class SVG:
    def __init__(self, w, h, title):
        self.w, self.h, self.parts = w, h, []
        self.title = title
        self.rect(0, 0, w, h, fill="#ffffff", stroke="none", rx=0)

    # -- primitives --------------------------------------------------------------------
    def rect(self, x, y, w, h, fill=BOX, stroke=LINE, rx=8, sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
                          f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=13, weight="normal", fill=INK, anchor="start", mono=False,
             italic=False):
        fam = MONO if mono else FONT
        st = ' font-style="italic"' if italic else ""
        if mono:
            st += ' xml:space="preserve"'   # keep column alignment in monospace lines
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" '
                          f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{st}>'
                          f'{escape(s)}</text>')

    def line(self, x1, y1, x2, y2, color=LINE, sw=1.4, dash=None, arrow=True):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
                          f'stroke-width="{sw}"{d}{m}/>')

    def path(self, d, color=LINE, sw=1.4, dash=None, arrow=True):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#arrow-{color.strip("#")})"' if arrow else ""
        self.parts.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da}{m}/>')

    def badge(self, cx, cy, label, color=ATTACK, r=11):
        """Numbered circle used for attack points (red), post-ex (orange), controls (blue)."""
        self.parts.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>')
        self.parts.append(f'<text x="{cx}" y="{cy + 4.5}" font-family="{FONT}" font-size="12.5" '
                          f'font-weight="bold" fill="#ffffff" text-anchor="middle">{escape(label)}</text>')

    # -- composite: box with a bold title and body lines; checks every line fits ----------
    def box(self, x, y, w, h, title, lines=(), fill=BOX, stroke=LINE, title_size=14,
            line_size=12, mono_lines=(), dash=None, pad=12, title_color=INK, sw=1.2):
        self.rect(x, y, w, h, fill=fill, stroke=stroke, dash=dash, sw=sw)
        ty = y + pad + title_size
        if title:
            self.text(x + pad, ty, title, size=title_size, weight="bold", fill=title_color)
            self._check(title, title_size, w - 2 * pad, False, title)
        ly = ty + (line_size + 7 if title else 0)
        for i, ln in enumerate(lines):
            mono = i in mono_lines
            self.text(x + pad, ly, ln, size=line_size, fill=MUTED if not mono else INK, mono=mono)
            self._check(ln, line_size, w - 2 * pad, mono, title)
            ly += line_size + 6
        if ly - line_size > y + h:
            WARNINGS.append(f"[{self.title}] box '{title}' content overflows its height ({ly - line_size:.0f} > {y + h})")

    def _check(self, s, size, room, mono, where):
        need = text_width(s, size, mono)
        if need > room:
            WARNINGS.append(f"[{self.title}] '{s}' in '{where}' needs {need:.0f}px, box gives {room:.0f}px")

    def save(self, name):
        markers = "".join(
            f'<marker id="arrow-{c.strip("#")}" viewBox="0 0 10 10" refX="9" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
            for c in (LINE, ATTACK, POST, DEFEND, INK, FMCC))
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" '
               f'width="{self.w}" height="{self.h}" role="img" aria-label="{escape(self.title)}">'
               f'<title>{escape(self.title)}</title><defs>{markers}</defs>'
               + "".join(self.parts) + "</svg>")
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / name).write_text(svg, encoding="utf-8")
        print("wrote", OUT / name)




# =========================================================================================
# 1. ASA / FTD appliance architecture with the attack overlay
# =========================================================================================
def diagram_architecture():
    s = SVG(1240, 1060, "2026 ASA and FTD VPN attack points on the appliance architecture")
    s.text(24, 38, "Where the 2026 ASA / FTD VPN bugs act inside the firewall", size=21, weight="bold")
    s.text(24, 62, "Red 1-7: the exploited and disclosed VPN bugs. Orange P: what root-level ASA implants did "
                   "after (ArcaneDoor lineage). Purple F: the Secure FMC branch.", size=13, fill=MUTED)

    # Outside
    s.box(20, 96, 210, 128, "Attacker / scanner",
          ["Unauthenticated HTTPS to", "the VPN portal or the", "AnyConnect / Secure Client", "endpoint on outside:443"],
          fill="#ffebee", stroke=ATTACK)
    s.box(20, 244, 210, 104, "Remote VPN users",
          ["Secure Client, clientless", "portal, or IKEv2 with", "client services"], fill=BOX)
    s.box(20, 368, 210, 140, "Not in the path",
          ["A WAF can't see inside", "the VPN TLS session, and", "the ASA doesn't log HTTP", "requests. Evidence comes",
           "from the box's own logs"], fill=BOX, stroke=DEFEND, dash="5 4", title_color=DEFEND)

    # Appliance container
    s.rect(250, 84, 640, 950, fill=USER, stroke="#9aa5b1", sw=1.6)
    s.text(266, 108, "Cisco Secure Firewall ASA / FTD appliance", size=15, weight="bold")

    # Boot chain band
    s.rect(266, 120, 608, 132, fill=BOOT, stroke="none", rx=10)
    s.text(858, 140, "BOOT AND PLATFORM", size=12, weight="bold", fill=MUTED, anchor="end")
    s.box(280, 148, 286, 94, "ROMMON / GRUB / Secure Boot",
          ["RayInitiator bootkit patched GRUB on", "5500-X models without Secure Boot",
           "(2025). firmware_update.log on disk0:"], fill="#fff3e0", stroke=POST, line_size=11.5)
    s.badge(280, 148, "P4", color=POST, r=14)
    s.box(578, 148, 282, 94, "FXOS / platform OS",
          ["FIRESTARTER (Apr 2026) edited the", "CSP_MOUNT_LIST to relaunch as", "lina_cs after a graceful reboot"],
          fill="#fff3e0", stroke=POST, line_size=11.5)
    s.badge(578, 148, "P4", color=POST, r=14)

    # LINA container
    s.rect(266, 266, 608, 754, fill=LINA, stroke="#c9a227", sw=1.6)
    s.text(282, 290, "LINA  (one process, runs as root)", size=14, weight="bold")
    s.text(282, 310, "Data plane, VPN, AAA, CLI and syslog all live here. Code that runs here owns the box.",
           size=12, fill=MUTED)

    s.box(282, 324, 576, 70, "TLS listener on outside:443",
          ["`webvpn` / `enable outside`, or `crypto ikev2 enable outside client-services`",
           "Either one exposes the VPN web server. 725001 logs each TLS handshake"], line_size=11.5)
    s.badge(282, 324, "1")

    s.rect(282, 408, 576, 300, fill=VPNWEB, stroke=ATTACK, sw=1.4)
    s.text(296, 430, "VPN web server and login flow", size=14, weight="bold")
    s.box(296, 442, 270, 124, "HTTP request handling",
          ["CVE-2026-131524: heap overflow,", "unauthenticated, CVSS 10.0", "CVE-2026-20349: error-checking",
           "bug, DoS (Aug)"], fill=BOX, stroke=ATTACK, line_size=11.5)
    s.badge(296, 442, "2")
    s.box(578, 442, 266, 124, "Outcome",
          ["Code runs as root in LINA, or", "the device crashes and reloads", "(199005 with no reload command)",
           "Fix shipped Sept 16"], fill=BOX, stroke=ATTACK, line_size=11.5)
    s.badge(578, 442, "3")
    s.badge(844, 442, "4")
    s.box(296, 578, 270, 124, "Login / AAA engine",
          ["Tunnel groups: LOCAL, LDAP,", "RADIUS, secondary auth, MFA", "-76418 secondary auth crash",
           "-131525 stale auth handle", "-131526 cancel a challenge"], fill=BOX, stroke=ATTACK, line_size=11.5)
    s.badge(296, 578, "5")
    s.badge(566, 640, "6")
    s.box(578, 578, 266, 124, "Pending logins / sessions",
          ["-131527 take over a login", "in progress", "-131529 take over a pending", "VPN session",
           "(Dec 16, not exploited)"], fill=BOX, stroke=ATTACK, line_size=11.5)
    s.badge(578, 578, "7")

    s.box(282, 722, 576, 112, "CLI, configuration, checkheaps, syslog engine",
          ["LINE VIPER ran CLI commands, harvested typed commands, bypassed AAA for actor",
           "devices, suppressed syslog IDs 302013 / 302014 / 609002 / 710005 in memory,",
           "disabled checkheaps, and rebooted the box when a core dump was attempted"],
          fill="#fff3e0", stroke=POST, line_size=11.5)
    s.badge(282, 722, "P1", color=POST, r=14)
    s.box(282, 848, 284, 160, "Packet path and captures",
          ["Packet captures and", "`show configuration` copied", "out (ArcaneDoor 2024;", "LINE VIPER 2025)",
           "Snort on FTD inspects", "transit traffic"], fill="#fff3e0", stroke=POST, line_size=11.5)
    s.badge(282, 848, "P2", color=POST, r=14)
    s.box(578, 848, 280, 160, "Device credentials",
          ["Local users, enable password,", "LDAP / RADIUS bind secrets,", "certificates and private keys,",
           "IKE pre-shared keys: all", "readable from root"], fill="#fff3e0", stroke=POST, line_size=11.5)
    s.badge(578, 848, "P3", color=POST, r=14)

    # Inside / management
    s.box(910, 96, 310, 150, "Inside network",
          ["Domain controllers, LDAP and", "RADIUS servers the ASA binds to,", "file servers, admin ports.",
           "VPN pool addresses land here"], fill=BOX)
    s.badge(910, 96, "P", color=POST)
    s.box(910, 266, 310, 300, "Secure Firewall Management Center",
          ["Manages FTD config, VPN and keys", "", "F1  CVE-2026-20079 auth bypass", "      (CVSS 10) and CVE-2026-20316",
           "      static credentials, both", "      exploited in 2026", "F2  root via planted license.tmp,",
           "      web shell, cmd.jar", "F3  config harvest, SOCKS / SSH", "      tunnel to AD, Qilin"],
          fill="#f3e5f5", stroke=FMCC, line_size=11.5, mono_lines=(2, 3, 4, 5, 6, 7, 8, 9))
    s.badge(910, 266, "F", color=FMCC)
    s.box(910, 586, 310, 150, "Syslog collector / SIEM",
          ["The ASA's own syslog is the main", "evidence: 199005, 716xxx, 113xxx,", "111008 / 111010, 725001,",
           "302013 / 302014. Silence matters"], fill=BOX, stroke=DEFEND, title_color=DEFEND)
    s.box(910, 756, 310, 120, "No public IOCs for 131524",
          ["No hashes, IPs or tooling", "published as of Dec 16, 2026.", "Hunt on behaviour and on",
           "device integrity"], fill=BOX, stroke=LINE, dash="5 4")

    # Attack path
    s.line(230, 160, 278, 350, color=ATTACK, sw=2.2)
    s.line(570, 394, 570, 438, color=ATTACK, sw=2.2)
    s.line(566, 504, 574, 504, color=ATTACK, sw=2.2)
    s.line(230, 296, 278, 360, color=LINE, sw=1.4)
    # Post-exploitation flows
    s.line(858, 760, 906, 180, color=POST, sw=1.6, dash="6 4")
    s.line(910, 420, 862, 420, color=FMCC, sw=1.6, dash="6 4")
    s.line(858, 790, 906, 660, color=DEFEND, sw=1.4, dash="3 3")
    s.text(910, 912, "Dashed orange: pivot inside", size=12, fill=POST)
    s.text(910, 932, "Dashed purple: FMC manages FTD", size=12, fill=FMCC)
    s.text(910, 952, "Dotted blue: syslog leaves the box", size=12, fill=DEFEND)
    s.save("asaftd-attack-overlay.svg")


# =========================================================================================
# 2. Attack stages 0-4
# =========================================================================================
def diagram_stages():
    s = SVG(1240, 540, "ASA and FTD VPN attack stages from scan to pivot")
    s.text(24, 38, "ASA / FTD VPN stages: what each one looks like and how you tell them apart", size=21, weight="bold")
    s.text(24, 62, "The ASA never logs the HTTP request that carries the exploit. The evidence is the box's "
                   "reaction: crashes, odd logins, and changes to itself.", size=13, fill=MUTED)
    cols = [
        ("0  Scan", "#eceff1", LINE,
         ["TLS handshakes to", "outside:443 (725001),", "portal paths in proxy", "logs, no login attempt",
          "", "Seen in: ASA syslog,", "flow logs"]),
        ("1  Exploit attempt", "#ffebee", ATTACK,
         ["Unplanned reload or", "fiber/heap fault after", "a source's contact;", "session with no auth;",
          "session from a new IP", "", "Seen in: ASA syslog"]),
        ("2a  Compromised", "#ffcdd2", ATTACK,
         ["checkheaps stalled,", "extra r-xp lina region,", "lina_cs, firmware_", "update.log, 302013/14",
          "suppressed", "", "Seen in: device CLI"]),
        ("3  Post-exploitation", "#fff3e0", POST,
         ["Logging / checkheaps", "/ core dump changes,", "captures, config", "copied, new accounts,",
          "AAA bypass", "", "Seen in: 111008/111010"]),
        ("4  Pivot", "#fbe9e7", POST,
         ["Firewall or FMC", "address hitting AD,", "SMB, WinRM; VPN pool", "to admin ports;",
          "tunnels, C2", "", "Seen in: EDR, flows"]),
    ]
    x, w, gap = 24, 222, 20
    for i, (title, fill, stroke, lines) in enumerate(cols):
        s.box(x, 92, w, 222, title, lines, fill=fill, stroke=stroke, title_size=15, line_size=12.5)
        if i < len(cols) - 1:
            s.line(x + w, 202, x + w + gap - 2, 202, color=INK, sw=1.8)
        x += w + gap
    s.box(266, 340, 222, 150, "2b  No evidence",
          ["Exposed and touched,", "nothing else found.", "NOT proof it failed:", "LINE VIPER lived in",
           "memory and hid itself"], fill="#f5f5f5", stroke=LINE, dash="5 4", title_size=15, line_size=12.5)
    s.line(377, 314, 377, 336, color=LINE, sw=1.6)
    s.box(530, 340, 686, 170, "Which query decides the stage",
          ["0       01_vpn_portal_scan_and_bursts, CrowdStrike/S1 Q4",
           "1       00_top1 (VPN-Reload, VPN-Fault), 02, 03, 04",
           "0 / 1   00_classify_asaftd_activity (per source IP)",
           "2a      scripts/asaftd_triage.py on show output; 06 silence",
           "3       05_admin_and_config_changes, 00_top1 DEV-Admin",
           "4       07 pivot, 08 IOCs, 09 FMC branch"],
          fill=BOX, stroke=DEFEND, title_color=DEFEND, mono_lines=(0, 1, 2, 3, 4, 5), line_size=11.5)
    s.save("attack-stages.svg")


# =========================================================================================
# 3. Telemetry coverage matrix
# =========================================================================================
def diagram_coverage():
    steps = [
        ("1", "TLS session to the VPN service", ATTACK),
        ("2", "Crafted HTTP to the VPN web server", ATTACK),
        ("3", "Code runs as root in LINA", ATTACK),
        ("4", "Crash and reload (failed exploit, DoS)", ATTACK),
        ("5", "AAA logic bugs: bypass, challenge cancel", ATTACK),
        ("7", "Login / session takeover", ATTACK),
        ("P", "Log suppression, captures, config theft", POST),
        ("P", "Boot / platform persistence", POST),
        ("P", "Pivot from firewall, FMC or VPN pool", POST),
        ("F", "FMC intrusion and tunnelling", FMCC),
    ]
    sources = ["ASA syslog\nlevel <= 5", "ASA syslog\nlevel 6", "IdP / RADIUS\n/ LDAP logs", "Flow logs\n/ NetFlow",
               "Device CLI\nchecks", "EDR on\ninside hosts", "FMC audit\n/ syslog", "Proxy / WAF\nin front"]
    grid = [
        ".G.G...P",
        ".......P",
        "....P...",
        "PG.PG...",
        ".GG.....",
        ".PP.....",
        "PP..G...",
        "....P...",
        ".P.G.G..",
        "...G.GP.",
    ]
    left, top, rowh, colw, labw = 24, 150, 44, 108, 360
    s = SVG(left + labw + colw * len(sources) + 24, top + rowh * len(steps) + 128,
            "Which telemetry sees each ASA and FTD VPN attack step")
    s.text(24, 38, "Which log or check sees each ASA / FTD step", size=21, weight="bold")
    s.text(24, 62, "Step 2 is the gap: nothing records the exploit request itself. Step 3 and boot persistence "
                   "show up only in on-box checks.", size=13, fill=MUTED)
    for j, src in enumerate(sources):
        cx = left + labw + j * colw + colw / 2
        for k, part in enumerate(src.split("\n")):
            s.text(cx, top - 34 + k * 16, part, size=12.5, weight="bold", anchor="middle")
    s.text(left, top - 18, "Attack step", size=12.5, weight="bold")
    for i, ((num, label, color), row) in enumerate(zip(steps, grid)):
        y = top + i * rowh
        s.rect(left, y, labw + colw * len(sources), rowh, fill="#ffffff" if i % 2 else "#fafbfc",
               stroke="#e4e7eb", rx=0, sw=1)
        s.badge(left + 18, y + rowh / 2, num, color=color, r=12)
        s.text(left + 42, y + rowh / 2 + 4.5, label, size=13)
        s._check(label, 13, labw - 48, False, "coverage label")
        for j, c in enumerate(row):
            fill = {"G": GOOD, "P": PARTIAL, ".": BLIND}[c]
            cx = left + labw + j * colw
            s.rect(cx + 8, y + 7, colw - 16, rowh - 14, fill=fill, stroke="none", rx=6)
            word = {"G": "sees it", "P": "partial", ".": "-"}[c]
            s.text(cx + colw / 2, y + rowh / 2 + 4.5, word, size=12, weight="bold",
                   fill="#ffffff" if c in "GP" else MUTED, anchor="middle")
    ly = top + rowh * len(steps) + 30
    for k, (fill, word, note) in enumerate([(GOOD, "sees it", "shows the step directly"),
                                             (PARTIAL, "partial", "indirectly or only in some setups"),
                                             (BLIND, "-", "cannot see this step")]):
        x = left + k * 320
        s.rect(x, ly - 14, 64, 22, fill=fill, stroke="none", rx=6)
        s.text(x + 32, ly + 2, word, size=12, weight="bold", fill="#ffffff" if word != "-" else MUTED, anchor="middle")
        s.text(x + 74, ly + 2, note, size=12.5, fill=MUTED)
    s.text(left, ly + 36, "Level 6 (informational) carries 725001, 716038/716039, 113039, 199005 and 302013/302014. "
                          "Many sites log at level 5 or lower and lose most of these.", size=12, fill=MUTED)
    s.text(left, ly + 56, "IdP / RADIUS logs are the cross-check for step 5: every VPN session should match a "
                          "successful authentication there.", size=12, fill=MUTED)
    s.text(left, ly + 76, "A proxy or WAF only helps if something in front terminates TLS before the ASA, "
                          "which is rare for VPN.", size=12, fill=MUTED)
    s.save("telemetry-coverage.svg")


# =========================================================================================
# 4. Defensive reference architecture
# =========================================================================================
def diagram_defense():
    s = SVG(1240, 920, "Defensive reference architecture for ASA and FTD VPN head ends")
    s.text(24, 38, "Reference architecture: controls that break or expose each step", size=21, weight="bold")
    s.text(24, 62, "Blue C markers are controls. 'Control -> steps' uses the step numbers from the overlay diagram.",
           size=13, fill=MUTED)
    s.rect(24, 90, 230, 800, fill="#f5f7fa", stroke="none", rx=10)
    s.text(40, 114, "INTERNET", size=12, weight="bold", fill=MUTED)
    s.rect(272, 90, 400, 800, fill="#eef4fb", stroke="none", rx=10)
    s.text(288, 114, "VPN HEAD END (ASA / FTD)", size=12, weight="bold", fill=MUTED)
    s.rect(690, 90, 270, 800, fill="#fffaf0", stroke="none", rx=10)
    s.text(706, 114, "MANAGEMENT PLANE", size=12, weight="bold", fill=MUTED)
    s.rect(978, 90, 238, 800, fill="#f3f8f3", stroke="none", rx=10)
    s.text(994, 114, "INSIDE / SOC", size=12, weight="bold", fill=MUTED)

    s.box(40, 140, 198, 104, "Users and scanners",
          ["Constant ASA portal", "scanning; surges come", "before disclosures"], fill="#ffffff")

    s.box(288, 140, 368, 152, "C1  Patch to the December builds",
          ["ASA 9.20.4.54 / 9.22.3.50 / 9.24.10.3", "FTD 7.4.12-HZ-3, 7.6.10-ES-1, 10.1.1 hot fixes",
           "Migrate 9.16-9.19, 9.23, FTD 7.0-7.3, 7.7, 10.0", "Hot fix builds from August are NOT fixed",
           "Retire 5500-X (no Secure Boot)"], stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(288, 140, "C1", color=DEFEND, r=14)
    s.box(288, 308, 368, 140, "C2  Shrink the VPN surface",
          ["Turn off webvpn / client-services if unused", "Certificate-only tunnel groups, SCEP off,",
           "including DefaultWEBVPNGroup", "no tunnel-group-list enable where possible"],
          stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(288, 308, "C2", color=DEFEND, r=14)
    s.box(288, 464, 368, 116, "C3  Strong VPN authentication",
          ["Certificate + SAML / MFA, not LOCAL", "Keep secondary auth only where needed",
           "(it was the trigger for CVE-2026-76418)"], stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(288, 464, "C3", color=DEFEND, r=14)
    s.box(288, 596, 368, 128, "C4  RAVPN threat detection",
          ["threat-detection service invalid-vpn-access", "  ... remote-access-client-initiations",
           "  ... remote-access-authentication", "Shun repeat scanners"],
          stroke=DEFEND, title_color=DEFEND, line_size=12, mono_lines=(0, 1, 2))
    s.badge(288, 596, "C4", color=DEFEND, r=14)
    s.box(288, 740, 368, 132, "C5  Management only from inside",
          ["No http / ssh / telnet on outside", "ASDM and SSH from a jump host range",
           "AAA for admins, unique local fallback", "Change records for every 111010"],
          stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(288, 740, "C5", color=DEFEND, r=14)

    s.box(706, 140, 238, 196, "C6  FMC off the internet",
          ["FMC web UI on a mgmt", "VLAN only; hot fixes for", "20079 / 20316; Sept", "hardening release;",
           "egress from FMC denied", "by default"], stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(706, 140, "C6", color=DEFEND, r=14)
    s.box(706, 356, 238, 220, "C7  Integrity checks",
          ["Weekly, and after any", "crash: show checkheaps x5,", "show memory region,", "show kernel process,",
           "dir disk0:, show version", "-> asaftd_triage.py", "Config diff vs backup"],
          stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(706, 356, "C7", color=DEFEND, r=14)

    s.box(994, 140, 206, 230, "C8  Syslog pipeline",
          ["logging trap informational", "to 2 collectors; keep", "302013/302014, 725001,", "716xxx, 113xxx, 111008/",
           "111010, 199xxx; NTP;", "alert on silence (06)"], stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(994, 140, "C8", color=DEFEND, r=14)
    s.box(994, 390, 206, 220, "C9  Segment the box",
          ["Firewall inside IPs and", "FMC may reach only the", "LDAP / RADIUS / syslog", "servers they need.",
           "Alert on anything else", "(07, 09). VPN pool gets", "least access"],
          stroke=DEFEND, title_color=DEFEND, line_size=12)
    s.badge(994, 390, "C9", color=DEFEND, r=14)
    s.box(994, 630, 206, 140, "Directory / IdP",
          ["Cross-check every VPN", "session against an IdP", "or RADIUS success"], fill="#ffffff")

    s.line(238, 192, 284, 192, color=INK, sw=1.8)
    s.line(656, 790, 990, 700, color=POST, sw=1.6, dash="6 4")
    s.text(770, 770, "pivot", size=11.5, fill=POST)

    s.box(40, 270, 198, 420, "Control -> steps",
          ["C1  removes 2-7", "C2  removes 5-7, cuts 1", "C3  limits 5-7", "C4  slows 1 and 5",
           "C5  limits P1-P3", "C6  closes F", "C7  finds 3, P1, P4", "C8  makes 1, 4-7, P1", "      huntable",
           "C9  limits P and F", "", "Steps use the same", "numbers as the", "overlay diagram."],
          fill="#ffffff", line_size=12.5)
    s.save("defensive-architecture.svg")


# =========================================================================================
# 5. Timeline July-December 2026
# =========================================================================================
def diagram_timeline():
    s = SVG(1240, 680, "ASA FTD and FMC exploitation and fixes, July to December 2026")
    s.text(24, 38, "2026: every exploited ASA / FTD / FMC bug, and when the fix shipped", size=21, weight="bold")
    s.text(24, 62, "Red = exploited in the wild. Grey = disclosed, not exploited. Blue = fix or federal deadline.",
           size=13, fill=MUTED)
    months = ["Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    x0, x1, axis_y = 60, 1200, 300
    span = (x1 - x0) / 6

    def mx(month, day):          # month index 0 = July
        return x0 + month * span + (day - 1) / 31 * span
    s.line(x0, axis_y, x1, axis_y, color=INK, sw=2, arrow=False)
    for i, m in enumerate(months):
        x = x0 + i * span
        s.line(x, axis_y - 6, x, axis_y + 6, color=INK, sw=1.4, arrow=False)
        s.text(x + span / 2, axis_y + 24, m, size=13, weight="bold", anchor="middle")

    events = [  # (month, day, up?, colour, title, lines)
        (0, 29, True, ATTACK, "Jul 29  FMC", ["CVE-2026-20316 static", "creds, exploited;", "KEV due Aug 1"]),
        (1, 11, False, ATTACK, "Aug 11  ASA/FTD", ["CVE-2026-20349 VPN DoS,", "exploited; hot fixes;", "KEV due Aug 14"]),
        (2, 9, True, ATTACK, "Sep 9  FMC", ["CVE-2026-20079 (CVSS 10)", "exploited since Aug;", "Talos: 3 clusters"]),
        (2, 16, False, DEFEND, "Sep 16  Hardening", ["8 CVE groups fixed;", "silently fixes 131524;", "Aug hot fixes still bad"]),
        (3, 28, True, ATTACK, "Oct 28  ASA/FTD", ["CVE-2026-76418 DoS via", "secondary auth, exploited;", "KEV due Nov 1"]),
        (4, 10, False, ATTACK, "Nov  ASA/FTD", ["Cisco learns 131524 is", "exploited (TAC case);", "no CVE yet"]),
        (5, 16, True, ATTACK, "Dec 16  ASA/FTD", ["CVE-2026-131524 RCE", "CVSS 10 disclosed;", "KEV due Dec 19"]),
        (5, 16, False, LINE, "Dec 16  SSL VPN", ["131525/26/27/29 auth", "bypass + hijack; not", "fixed by Sept builds"]),
    ]
    for month, day, up, color, title, lines in events:
        x = mx(month, day)
        bw = 200
        bx = min(max(x - bw / 2, 20), 1240 - bw - 20)
        if up:
            by = 96
            s.line(x, by + 116, x, axis_y - 8, color=color, sw=1.6, arrow=False)
        else:
            by = axis_y + 44
            s.line(x, axis_y + 8, x, by, color=color, sw=1.6, arrow=False)
        s.parts.append(f'<circle cx="{x:.1f}" cy="{axis_y}" r="7" fill="{color}"/>')
        fill = {ATTACK: "#ffebee", DEFEND: "#e3f2fd", LINE: "#f5f5f5"}[color]
        s.box(bx, by, bw, 112, title, lines, fill=fill, stroke=color, title_size=13, line_size=11.5,
              title_color=color if color != LINE else INK)
    s.box(24, 486, 1192, 166, "Background: the same product line, earlier campaigns",
          ["2024  ArcaneDoor (UAT-4356): LINE DANCER in-memory loader and LINE RUNNER persistence on ASA",
           "2025  Sept: CVE-2025-20333 / -20362 exploited; RayInitiator bootkit + LINE VIPER; CISA ED 25-03 (core dumps)",
           "2026  Apr 23: FIRESTARTER persistence (lina_cs) on Firepower FXOS survives the 2025 patches; ED 25-03 V1",
           "Pattern: every 2026 ASA/FTD bug above sits in the remote access VPN service. Three of them crash the",
           "box; 131524 can run code as root. Patching closes the bug; it doesn't remove an implant or bring back",
           "stolen credentials. Hunt window for this repo: 2026-09-01 forward (2026-08-01 to include 20349)."],
          fill=BOX, stroke=DEFEND, title_color=DEFEND, line_size=12, mono_lines=(0, 1, 2))
    s.save("timeline-2026.svg")


# =========================================================================================
# 6. The hot fix numbering trap
# =========================================================================================
def diagram_version_trap():
    s = SVG(1240, 560, "Why a higher ASA build number can still be vulnerable")
    s.text(24, 38, "The version trap: a higher ASA build number is not always a newer fix", size=21, weight="bold")
    s.text(24, 62, "ASA interim and hot fix builds use a separate number series (.1xx / .2xx). Cisco lists the "
                   "August hot fixes as affected by the September group.", size=13, fill=MUTED)

    def track(y, train, marks):
        """Builds drawn in order, evenly spaced, with a break between the normal series
        (under .100) and the interim / hot fix series (.100 and up)."""
        s.text(24, y + 5, train, size=15, weight="bold")
        low = sorted(m for m in marks if m[0] < 100)
        high = sorted(m for m in marks if m[0] >= 100)
        s.line(150, y, 620, y, color=INK, sw=2, arrow=False)
        s.line(700, y, 1200, y, color=INK, sw=2, arrow=False)
        s.text(660, y + 5, "//", size=16, weight="bold", fill=MUTED, anchor="middle")
        s.text(385, y + 58, "normal series (under .100)", size=11.5, fill=MUTED, anchor="middle")
        s.text(950, y + 58, "interim / hot fix series (.100 and up)", size=11.5, fill=MUTED, anchor="middle")
        for group, xa, xb in ((low, 150, 620), (high, 700, 1200)):
            n = len(group)
            for k, (build, color, label, status) in enumerate(group):
                x = xa + (k + 1) * (xb - xa) / (n + 1)
                s.parts.append(f'<circle cx="{x:.1f}" cy="{y}" r="8" fill="{color}"/>')
                s.text(x, y - 18, label, size=12, weight="bold", fill=color, anchor="middle")
                s.text(x, y + 28, status, size=11.5, weight="bold", fill=color, anchor="middle")
                for t in (label, status):
                    s._check(t, 12, (xb - xa) / (n + 1) - 8, False, "version trap label")
    track(130, "9.20.4", [(49, GOOD, ".49", "Sept fix"), (50, GOOD, ".50", "Oct fix"),
                          (54, GOOD, ".54", "Dec fix (all)"), (235, ATTACK, ".235", "Aug hot fix: AFFECTED")])
    track(250, "9.22.3", [(26, GOOD, ".26", "Sept fix"), (50, GOOD, ".50", "Dec fix (all)"),
                          (191, ATTACK, ".191", "Aug hot fix: AFFECTED"), (200, PARTIAL, ".200", "Oct fix; rest VERIFY")])
    s.box(24, 350, 1192, 180, "How to read your build (scripts/asaftd_triage.py applies these rules)",
          ["Builds Cisco names as affected hot fixes (9.18.4.135, 9.20.4.235, 9.22.3.191, 9.23.1.195, 9.23.1.211,",
           "9.24.1.155, 9.24.1.221) are AFFECTED by everything from September on, however high the number.",
           "Same series (both under .100, or both .1xx): higher or equal to the first fixed build = fixed.",
           "Different series (9.22.3.50 vs the Oct fix 9.22.3.200): treat as unknown and confirm in Cisco's",
           "Software Checker. The triage script reports VERIFY, never FIXED, for these.",
           "Trains Cisco marks 'migrate' are AFFECTED on every build. FTD hot-fix-only fixes are VERIFY until",
           "FMC shows the hot fix installed (FTD show version doesn't list hot fixes)."],
          fill=BOX, stroke=DEFEND, title_color=DEFEND, line_size=12.5)
    s.save("version-trap.svg")


# =========================================================================================
# 7. Secure FMC intrusion chain (Talos, Sept 2026)
# =========================================================================================
def diagram_fmc():
    s = SVG(1240, 720, "Secure FMC intrusion chain from Talos reporting")
    s.text(24, 38, "Secure FMC branch: how the 2026 FMC intrusions ran, and where this repo catches them",
           size=21, weight="bold")
    s.text(24, 62, "From Cisco Talos (Sept 9, 2026): three clusters used CVE-2026-20079 and CVE-2026-20316. "
                   "FMC manages every FTD, so it holds their configs.", size=13, fill=MUTED)
    w, gap = 270, 30
    xs = [24 + i * (w + gap) for i in range(4)]
    row1 = [
        ("F1  Reach the FMC web UI", ["Internet-facing or flat", "management network", "Scanner seen:",
                                     "104.218.165[.]253"]),
        ("F1  Get in", ["CVE-2026-20079 auth bypass,", "scripts as root (CVSS 10)", "or CVE-2026-20316",
                        "static low-priv credentials"]),
        ("F2  Run as root", ["Plant /var/tmp/license.tmp", "(Makeself package), run via", "package_info.pl --lsm",
                             "or home.jsp web shell"]),
        ("F2  Collect", ["cmd.jar + OmniQuery.pl", "dumps user auth data;", "managed-device configs;",
                         "AD and MySQL creds"]),
    ]
    for x, (title, lines) in zip(xs, row1):
        s.box(x, 96, w, 140, title, lines, fill="#f3e5f5", stroke=FMCC, title_color=FMCC)
    for i in range(3):
        s.line(xs[i] + w, 166, xs[i + 1] - 4, 166, color=FMCC, sw=2.2)
    row2 = [
        ("F3  Hold on", ["Netcat reverse shell to", "port 3090; Cyclops Blink", "variant in /etc/init.d/",
                         "(UAT-11823, Sandworm overlap)"]),
        ("F3  Tunnel inside", ["socks5.py + reverse SSH", "to 389, 636, 88, 445,", "135, 5985", "(UAT-11988)"]),
        ("F3  Move and encrypt", ["Impacket, Invoke-TheHash,", "custom AV killers,", "then Qilin ransomware",
                                  "on chosen endpoints"]),
        ("Why it matters here", ["An FMC that pushes FTD", "VPN config, certificates", "and keys is a second way",
                                 "to the same firewalls"]),
    ]
    for x, (title, lines) in zip(reversed(xs), row2):
        s.box(x, 290, w, 150, title, lines, fill="#fff3e0", stroke=POST)
    s.line(xs[3] + w / 2, 236, xs[3] + w / 2, 286, color=FMCC, sw=2.2)
    for i in (3, 2, 1):
        s.line(xs[i], 365, xs[i - 1] + w + 4, 365, color=POST, sw=2.2)
    s.box(24, 468, 1192, 192, "Where the queries in this repo catch each step",
          ["Step  Signal       Queries",
           "F1    NET-IOC      KQL 08, SPL 08, CrowdStrike Q7, SentinelOne Q7, Sigma net_connection_fmc_talos_iocs",
           "F2    FMC-Exec     KQL 09 A, SPL 09 A, CrowdStrike Q8, SentinelOne Q8, Sigma proc_creation_lnx_fmc_*",
           "F2    files        Sigma file_event_lnx_fmc_intrusion_artifacts, iocs/iocs.csv hashes",
           "F3    NET-IOC      reverse shell / Cyclops Blink C2 IPs as above",
           "F3    FMC-Tunnel   KQL 09 B, SPL 09 B, CrowdStrike Q9, SentinelOne Q9 (FMC to 10+ hosts on AD ports)",
           "F3    NET-Pivot    KQL 07, SPL 07, CrowdStrike Q6, SentinelOne Q6",
           "Fix: FMC hot fixes for 20079 / 20316, then the Sept 16 hardening release. FMC isn't affected by 131524."],
          fill=BOX, stroke=DEFEND, title_color=DEFEND, mono_lines=tuple(range(7)), line_size=11.5)
    s.text(24, 690, "Source: Cisco Talos, 'fmc-ongoing-exploitation' (published Sept 9, updated Sept 21, 2026).",
           size=12, fill=MUTED)
    s.save("fmc-pivot-chain.svg")


if __name__ == "__main__":
    import sys
    diagram_architecture()
    diagram_stages()
    diagram_coverage()
    diagram_defense()
    diagram_timeline()
    diagram_version_trap()
    diagram_fmc()
    if WARNINGS:
        print("\nLAYOUT WARNINGS:")
        for w in WARNINGS:
            print("  " + w)
        sys.exit(1)
    print("\nNo layout warnings.")
