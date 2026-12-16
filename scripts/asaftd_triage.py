#!/usr/bin/env python3
"""
asaftd_triage.py - read-only triage for Cisco Secure Firewall ASA and FTD VPN head ends.

It never connects to a device. You collect the command output yourself (see
docs/response.md#1-collect-before-you-touch-anything for the order) and point this script at
the saved text files. It then answers three questions:

  1. EXPOSURE   - Is this release fixed for each of the 2026 ASA/FTD VPN advisories
                  (September hardening release incl. CVE-2026-131524, CVE-2026-76418, and the
                  December SSL VPN group CVE-2026-131525/-26/-27/-29)? Is the vulnerable
                  feature actually configured?
  2. INTEGRITY  - Do the device-side checks Cisco and CISA published for ASA implants show
                  anything (checkheaps stopped, extra executable lina memory region, lina_cs
                  process, firmware_update.log, suppressed syslog IDs)?
  3. LOGS       - Do the syslog files show unplanned reloads, crash/heap errors, VPN sessions
                  that started without a successful authentication, session hand-offs between
                  IPs, or configuration changes that touch logging, accounts or captures?

Inputs (all optional, give whatever you have):
  --dir FOLDER        A folder of saved outputs. Files are recognised by their content, so the
                      names don't matter. One file may hold several commands.
  --syslog FILE ...   One or more syslog exports (raw lines containing %ASA-n-nnnnnn or
                      %FTD-n-nnnnnn). Lines without a parsable time are kept in file order.
  --json              Print the result as JSON instead of text.

Exit codes: 0 = nothing found, 1 = exposure or log findings that need action,
            2 = an integrity indicator (treat the device as possibly compromised).

Version comparison rules (see docs/version-check.md for why):
  * ASA builds 9.x.y.N in a different hundred-block from the first fixed build (for example
    9.20.4.235 vs 9.20.4.49) are interim/hot fix numbering. A higher number there does NOT
    mean fixed. Builds Cisco lists as affected hot fixes are AFFECTED; any other cross-block
    comparison is reported as VERIFY.
  * "migrate" trains are AFFECTED whatever the build.
  * FTD fixes that ship only as a hot fix are VERIFY on the hot fix base version, because
    `show version` on FTD doesn't list installed hot fixes. Check FMC.

Standard library only. Tested with Python 3.8+.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "data" / "fixed_releases.json").read_text(encoding="utf-8"))

# =============================================================================================
# 1. Version parsing and comparison
# =============================================================================================

# ASA prints versions as 9.20(4)49; advisories write 9.20.4.49. Accept both.
ASA_VER = re.compile(r"Adaptive Security Appliance Software Version\s+(\d+)\.(\d+)\((\d+)\)(\d+)?")
ASA_VER_DOTTED = re.compile(r"Adaptive Security Appliance Software Version\s+(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?")
# FTD: "Model : Cisco Firepower 2130 Threat Defense (77) Version 7.4.1 (Build 172)"
FTD_VER = re.compile(r"Threat Defense.*?Version\s+(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", re.I)


def parse_version(text):
    """Return ('asa'|'ftd', (major, minor, maint, build)) or (None, None)."""
    m = ASA_VER.search(text) or ASA_VER_DOTTED.search(text)
    if m:
        return "asa", tuple(int(x) if x else 0 for x in m.groups())
    m = FTD_VER.search(text)
    if m:
        return "ftd", tuple(int(x) if x else 0 for x in m.groups())
    return None, None


def vtuple(s):
    """'9.20.4.49' -> (9, 20, 4, 49). Missing parts become 0."""
    parts = [int(p) for p in s.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def vstr(t):
    return ".".join(str(x) for x in t)


def train_of(platform, ver):
    """The advisory 'train' key: '9.20' for ASA, '7.4' / '10.1' for FTD.
    Older trains fold into the oldest one Cisco lists ('9.16 and earlier', '7.0 and earlier')."""
    key = f"{ver[0]}.{ver[1]}"
    oldest = "9.16" if platform == "asa" else "7.0"
    if vtuple(key) < vtuple(oldest):
        return oldest
    return key


def compare_one(platform, ver, first_fixed):
    """Compare a running version with ONE first-fixed build. Returns FIXED/AFFECTED/VERIFY."""
    ff = vtuple(first_fixed)
    if ver[:3] == ff[:3]:
        if platform == "asa" and ver[3] // 100 != ff[3] // 100:
            # Same maintenance line, different hundred-block: interim / hot fix numbering.
            return "VERIFY"
        return "FIXED" if ver[3] >= ff[3] else "AFFECTED"
    return "FIXED" if ver[:3] > ff[:3] else "AFFECTED"


def judge(group_key, platform, ver):
    """Judge one advisory group for this version. Returns (status, reason)."""
    g = DATA["groups"][group_key]
    table = g.get(platform, {})
    train = train_of(platform, ver)
    # Hot fix builds Cisco lists as affected in the September advisory predate September, so
    # they can't contain the September, October or December fixes either.
    if platform == "asa" and vstr(ver) in DATA["groups"]["SEPT"].get("asa_affected_hotfix_builds", []):
        return "AFFECTED", (f"{vstr(ver)} is a pre-September hot fix build Cisco lists as affected; "
                            "install a first fixed release")
    if train not in table:
        return "VERIFY", f"train {train} not in the {g['label']} table; check the Cisco Software Checker"
    entry = table[train]
    if entry == "migrate":
        return "AFFECTED", f"no fix on train {train}; migrate to a fixed train"
    if isinstance(entry, dict):                       # FTD fix delivered as a hot fix
        rel, base, hf = entry.get("release"), entry.get("hotfix_on"), entry.get("hotfix")
        if rel and ver[:3] >= vtuple(rel)[:3]:
            return "FIXED", f"at or above {rel}"
        if ver[:3] == vtuple(base)[:3]:
            return "VERIFY", f"fixed only if hot fix {hf} is installed (check FMC; FTD show version doesn't list hot fixes)"
        if ver[:3] > vtuple(base)[:3] and not rel:
            return "VERIFY", f"newer than {base}; confirm in the Cisco Software Checker"
        return "AFFECTED", f"below {base}; upgrade to {rel or base} with hot fix {hf}"
    # A list of first-fixed builds (9.24 has two maintenance lines).
    same_line = [f for f in entry if vtuple(f)[:3] == ver[:3]]
    if same_line:
        status = compare_one(platform, ver, same_line[0])
        if status == "VERIFY":
            return status, (f"{vstr(ver)} and first fixed {same_line[0]} are in different build series; "
                            "a higher number is not proof of a fix - check the Cisco Software Checker")
        return status, f"first fixed {same_line[0]}"
    lower = [f for f in entry if vtuple(f)[:3] < ver[:3]]
    if lower:
        return "FIXED", f"later maintenance line than first fixed {max(lower, key=vtuple)}"
    return "AFFECTED", f"below first fixed {min(entry, key=vtuple)}"


# =============================================================================================
# 2. Running-config: is the vulnerable feature on?
# =============================================================================================

def parse_config(text):
    """Pull out only what the verdict needs. ASA config is indentation-based: a top-level
    line opens a section, indented lines belong to it."""
    cfg = {
        "ssl_vpn_interfaces": [], "ikev2_client_services": [], "tunnel_groups": {},
        "tunnel_group_list_enabled": None, "logging_hosts": [], "suppressed_ids": [],
        "mgmt_outside": [], "threat_detection_ravpn": [], "checkheaps_lines": [], "coredump_lines": [],
    }
    section = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith(("!", ":")):
            continue
        top = not line.startswith(" ")
        s = line.strip()
        if top:
            section = s
            m = re.match(r"crypto ikev2 enable (\S+) client-services", s)
            if m:
                cfg["ikev2_client_services"].append(m.group(1))
            m = re.match(r"tunnel-group (\S+) (general|webvpn|ipsec)-attributes", s)
            if m:
                cfg["tunnel_groups"].setdefault(m.group(1), {"auth": None, "secondary": False, "scep": False})
            m = re.match(r"tunnel-group (\S+) type", s)
            if m:
                cfg["tunnel_groups"].setdefault(m.group(1), {"auth": None, "secondary": False, "scep": False})
            m = re.match(r"logging host (\S+) (\S+)", s)
            if m:
                cfg["logging_hosts"].append(f"{m.group(1)} {m.group(2)}")
            m = re.match(r"no logging message (\d{6})", s)
            if m:
                cfg["suppressed_ids"].append(m.group(1))
            if re.match(r"(http|ssh|telnet) \S+ \S+ (outside|internet|untrust)\b", s, re.I):
                cfg["mgmt_outside"].append(s)
            if s.startswith("threat-detection service"):
                cfg["threat_detection_ravpn"].append(s)
            if "checkheaps" in s:
                cfg["checkheaps_lines"].append(s)
            if s.startswith(("coredump", "no coredump")):
                cfg["coredump_lines"].append(s)
            continue
        # indented line: belongs to `section`
        if section == "webvpn":
            m = re.match(r"enable (\S+)", s)
            if m:
                cfg["ssl_vpn_interfaces"].append(m.group(1))
            if s == "tunnel-group-list enable":
                cfg["tunnel_group_list_enabled"] = True
            if s == "no tunnel-group-list enable":
                cfg["tunnel_group_list_enabled"] = False
        m = re.match(r"tunnel-group (\S+) (general|webvpn|ipsec)-attributes", section or "")
        if m:
            tg = cfg["tunnel_groups"].setdefault(m.group(1), {"auth": None, "secondary": False, "scep": False})
            if s.startswith("secondary-authentication-server-group"):
                tg["secondary"] = True
            am = re.match(r"authentication (aaa certificate|certificate aaa|certificate|aaa|saml)\b", s)
            if am:
                tg["auth"] = am.group(1)
            if s.startswith("scep-enrollment enable"):
                tg["scep"] = True
    # DefaultWEBVPNGroup always exists; with no explicit lines it uses AAA against LOCAL.
    cfg["tunnel_groups"].setdefault("DefaultWEBVPNGroup", {"auth": None, "secondary": False, "scep": False})
    return cfg


def config_exposure(cfg):
    """Which advisory groups does the configuration expose? Returns {group: (bool, reason)}."""
    ssl = bool(cfg["ssl_vpn_interfaces"])
    ike = bool(cfg["ikev2_client_services"])
    out = {}
    out["SEPT"] = (ssl or ike, "SSL VPN on " + ",".join(cfg["ssl_vpn_interfaces"]) if ssl else
                   ("IKEv2 client services on " + ",".join(cfg["ikev2_client_services"]) if ike else
                    "no SSL VPN and no IKEv2 client services"))
    sec = [n for n, t in cfg["tunnel_groups"].items() if t["secondary"]]
    out["OCT"] = (ssl and bool(sec), ("secondary authentication on " + ",".join(sec)) if ssl and sec else
                  "needs SSL VPN plus secondary-authentication-server-group")
    interactive = [n for n, t in cfg["tunnel_groups"].items()
                   if t["auth"] != "certificate" or t["scep"]]
    out["DEC"] = (ssl and bool(interactive), ("interactive auth (AAA/LDAP/RADIUS/LOCAL or SCEP) on "
                  + ",".join(sorted(interactive))) if ssl and interactive else
                  "needs SSL VPN plus a tunnel group that isn't certificate-only")
    return out


# =============================================================================================
# 3. Integrity checks (from Cisco's ArcaneDoor detection guide and FIRESTARTER advisory)
# =============================================================================================

def integrity(texts):
    findings = []
    joined = "\n".join(texts)
    runs = [int(x) for x in re.findall(r"Total number of runs\s*:\s*(\d+)", joined)]
    if len(runs) >= 2:
        if runs[-1] <= runs[0]:
            findings.append(("CRITICAL", "checkheaps counter did not increase across samples "
                             f"({runs[0]} -> {runs[-1]}): Cisco treats this as possible tampering"))
    elif len(runs) == 1:
        findings.append(("INFO", "only one 'show checkheaps' sample; take one a minute for five minutes"))
    # show memory region | include lina  ->  count executable lina regions, flag 0x1000-sized ones
    rx = re.findall(r"(0x[0-9a-fA-F]+)-(0x[0-9a-fA-F]+)\s+r-xp\b[^\n]*lina", joined)
    if rx:
        if len(rx) > 1:
            findings.append(("CRITICAL", f"{len(rx)} executable (r-xp) lina memory regions; expected one"))
        for a, b in rx:
            if int(b, 16) - int(a, 16) == 0x1000:
                findings.append(("CRITICAL", f"executable lina region exactly 0x1000 bytes ({a}-{b})"))
    if re.search(r"^\s*\d+\s+\d+.*\blina_cs\s*$", joined, re.M):
        findings.append(("CRITICAL", "lina_cs process present (FIRESTARTER indicator; Cisco notes a stuck "
                         "legitimate lina_cs can appear on ASA - open a TAC case either way)"))
    for name in ("firmware_update.log", "svc_samcore.log"):
        if re.search(rf"\b{re.escape(name)}\b", joined):
            findings.append(("CRITICAL", f"{name} present on disk"))
    return findings


# =============================================================================================
# 4. Syslog analysis
# =============================================================================================

MSG = re.compile(r"%(?P<plat>ASA|FTD)-(?P<sev>\d)-(?P<id>\d{6}):\s?(?P<text>.*)")
# Common timestamp shapes in syslog exports.
TS_FORMATS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"), ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"]),
    (re.compile(r"([A-Z][a-z]{2} +\d{1,2} \d{4} \d{2}:\d{2}:\d{2})"), ["%b %d %Y %H:%M:%S"]),
    (re.compile(r"([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})"), ["%b %d %H:%M:%S"]),
]
# Messages Cisco documents as serious internal errors (fiber scheduler / heap).
ERROR_IDS = {"199010", "199011", "716505", "716507", "716508", "716509", "716510",
             "716515", "716516", "716519", "716522", "716528"}
# Messages the ArcaneDoor actor suppressed in memory (Cisco detection guide).
SUPPRESSED_BY_ACTOR = {"302013", "302014", "609002", "710005"}
# Config / admin commands worth a human look. Same pattern as the queries (P-ADMIN).
ADMIN_RE = re.compile(
    r"(no logging|logging message \d+ level|logging (trap|buffered|host) |checkheaps|coredump|"
    r"username \S+ (password|privilege)|enable password|aaa (authentication|authorization)|"
    r"\bcapture \S+|copy \S+ (tftp|ftp|scp|http|https|smb):|boot system|config-register|"
    r"(http|ssh|telnet) \S+ \S+ (outside|internet|untrust))", re.I)
SESSION_START = {"716001", "113039"}       # WebVPN / AnyConnect session started (user + IP)
AUTH_OK_IP = {"716038"}                    # authentication successful (user + IP)
AUTH_OK_USER = {"113004", "113012"}        # AAA success (user only)
AUTH_FAIL = {"716039", "113005", "113015"} # rejected


def _ts(line, last):
    for rx, fmts in TS_FORMATS:
        m = rx.search(line)
        if not m:
            continue
        for f in fmts:
            try:
                t = datetime.strptime(m.group(1).replace("  ", " "), f)
                if t.year == 1900:                      # no year in the stamp
                    t = t.replace(year=(last.year if last else datetime.now().year))
                return t
            except ValueError:
                pass
    return None


def _field(text, name):
    m = re.search(rf"\b{name}\s*[=:]?\s*<?([^>\s:,]+)>?", text, re.I)
    return m.group(1) if m else None


def _user_ip(text):
    """Pull user and client IP out of 716xxx / 113xxx text."""
    u = re.search(r"User\s*<?([^>\s]+?)>?\s+IP\s*<?([0-9a-fA-F.:]+)>?", text)
    if u:
        return u.group(1), u.group(2)
    user = re.search(r"user\s*=\s*([^\s:]+)", text, re.I)
    ip = re.search(r"user IP\s*=\s*([0-9a-fA-F.:]+)", text, re.I)
    return (user.group(1) if user else None), (ip.group(1) if ip else None)


def analyze_syslog(lines):
    events = []
    last = None
    for i, line in enumerate(lines):
        m = MSG.search(line)
        if not m:
            continue
        t = _ts(line, last) or (last + timedelta(seconds=1) if last else datetime(1970, 1, 1) + timedelta(seconds=i))
        last = t
        events.append((t, m.group("id"), m.group("text"), line.strip()))
    events.sort(key=lambda e: e[0])
    f = {"unplanned_reloads": [], "errors": [], "admin": [], "auth_bypass": [], "handoff": [],
         "suppressed_ids_missing": [], "counts": {}}
    ids_seen = {}
    for e in events:
        ids_seen[e[1]] = ids_seen.get(e[1], 0) + 1
    f["counts"] = {"events": len(events), "distinct_ids": len(ids_seen)}

    # --- unplanned reload: startup (199005) with no reload command (199001, or 111008/111010
    #     'reload') and no failover switch (104001/104002) in the 60 minutes before.
    for t, mid, text, raw in events:
        if mid != "199005":
            continue
        planned = any(t - timedelta(minutes=60) <= t2 <= t and
                      (m2 in ("199001", "104001", "104002") or
                       (m2 in ("111008", "111010") and re.search(r"\breload\b", tx2)))
                      for t2, m2, tx2, _ in events)
        if not planned:
            f["unplanned_reloads"].append(raw)

    for t, mid, text, raw in events:
        if mid in ERROR_IDS:
            f["errors"].append(raw)
        if mid in ("111008", "111010") and ADMIN_RE.search(text):
            f["admin"].append(raw)

    # --- auth bypass pattern: a session starts for (user, IP) with no authentication success
    #     for that user or IP in the 10 minutes before. Stronger when a reject from the same IP
    #     came first (CVE-2026-131525 shape). Also matches LINE VIPER-style AAA bypass.
    window = timedelta(minutes=10)
    for t, mid, text, raw in events:
        if mid not in SESSION_START:
            continue
        user, ip = _user_ip(text)
        prior = [(t2, m2, tx2) for t2, m2, tx2, _ in events if t - window <= t2 <= t]
        ok = False
        rejected_first = False
        for t2, m2, tx2 in prior:
            u2, ip2 = _user_ip(tx2)
            if m2 in AUTH_OK_IP and (ip2 == ip or u2 == user):
                ok = True
            if m2 in AUTH_OK_USER and u2 == user:
                ok = True
            if m2 in AUTH_FAIL and ip2 == ip:
                rejected_first = True
        if not ok:
            tag = "after a reject from the same IP" if rejected_first else "no auth success seen"
            f["auth_bypass"].append(f"{tag}: {raw}")
        # --- hand-off: this user authenticated from a DIFFERENT IP in the last 2 minutes and
        #     not from this one (CVE-2026-131527 / -131529 shape).
        recent = [(t2, _user_ip(tx2)) for t2, m2, tx2 in prior
                  if m2 in AUTH_OK_IP and t - t2 <= timedelta(minutes=2)]
        if user and ip and any(u2 == user and ip2 and ip2 != ip for _, (u2, ip2) in recent) \
                and not any(u2 == user and ip2 == ip for _, (u2, ip2) in recent):
            f["handoff"].append(raw)

    # --- suppression: connection messages absent while the device is clearly logging.
    if len(events) >= 200:
        missing = [i for i in ("302013", "302014") if i not in ids_seen]
        if missing:
            f["suppressed_ids_missing"] = missing
    return f


# =============================================================================================
# 5. Main
# =============================================================================================

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dir", help="folder of saved command outputs")
    ap.add_argument("--syslog", nargs="*", default=[], help="syslog export files")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    texts = []
    if a.dir:
        for p in sorted(Path(a.dir).glob("*")):
            if p.is_file():
                texts.append(p.read_text(encoding="utf-8", errors="replace"))
    joined = "\n".join(texts)
    platform, ver = parse_version(joined)

    result = {"platform": platform, "version": vstr(ver) if ver else None, "exposure": {},
              "config": {}, "integrity": [], "syslog": {}, "verdict": None}
    cfg = parse_config(joined) if re.search(r"^webvpn\b|^tunnel-group |^crypto ikev2", joined, re.M) else None
    cexp = config_exposure(cfg) if cfg else {}
    if cfg:
        result["config"] = {
            "ssl_vpn_interfaces": cfg["ssl_vpn_interfaces"], "ikev2_client_services": cfg["ikev2_client_services"],
            "tunnel_groups": cfg["tunnel_groups"], "logging_hosts": cfg["logging_hosts"],
            "suppressed_ids": cfg["suppressed_ids"], "mgmt_outside": cfg["mgmt_outside"],
            "threat_detection_ravpn": cfg["threat_detection_ravpn"],
            "checkheaps_lines": cfg["checkheaps_lines"], "coredump_lines": cfg["coredump_lines"]}
    for g in ("SEPT", "OCT", "DEC"):
        entry = {"label": DATA["groups"][g]["label"], "cves": DATA["groups"][g]["cves"]}
        if ver:
            entry["release"], entry["release_reason"] = judge(g, platform, ver)
        if g in cexp:
            entry["configured"], entry["config_reason"] = cexp[g]
        result["exposure"][g] = entry
    result["integrity"] = integrity(texts)
    if cfg:
        hits = [i for i in cfg["suppressed_ids"] if i in SUPPRESSED_BY_ACTOR]
        if hits:
            result["integrity"].append(("WARN", "running-config disables syslog IDs the ArcaneDoor actor "
                                        f"suppressed: {', '.join(hits)} (the actor did it in memory; config "
                                        "lines may also be an admin's choice - confirm)"))
    lines = []
    for s in a.syslog:
        lines += Path(s).read_text(encoding="utf-8", errors="replace").splitlines()
    if lines:
        result["syslog"] = analyze_syslog(lines)

    # ---- verdict ------------------------------------------------------------------------
    crit = any(sev == "CRITICAL" for sev, _ in result["integrity"])
    exposed = [g for g, e in result["exposure"].items()
               if e.get("release") in ("AFFECTED", "VERIFY") and e.get("configured", True)]
    sl = result["syslog"]
    log_hits = bool(sl) and any(sl.get(k) for k in ("unplanned_reloads", "errors", "auth_bypass", "handoff", "admin"))
    if crit:
        result["verdict"] = "2a-Compromised? Integrity indicator present. Preserve evidence, open a TAC case, follow docs/response.md"
        code = 2
    elif log_hits:
        result["verdict"] = "1-ExploitAttempt or worse: log findings need review (see syslog section)"
        code = 1
    elif exposed:
        result["verdict"] = "Exposed: patch now and hunt from 2026-09-16 (see docs/version-check.md)"
        code = 1
    else:
        result["verdict"] = "Nothing found in what was supplied. Not proof of a clean device: in-memory implants leave little."
        code = 0

    if a.json:
        print(json.dumps(result, indent=2, default=str))
        return code
    print(f"Platform / version : {platform or '?'} {result['version'] or '(no show version supplied)'}")
    print("\nEXPOSURE")
    for g, e in result["exposure"].items():
        rel = e.get("release", "n/a")
        cf = e.get("configured")
        cft = "" if cf is None else ("  | config: EXPOSED - " if cf else "  | config: not exposed - ") + e["config_reason"]
        print(f"  {e['label']:<36} release: {rel:<8} {e.get('release_reason', '')}{cft}")
    if cfg:
        if cfg["mgmt_outside"]:
            print("  management open on an outside interface: " + " ; ".join(cfg["mgmt_outside"]))
        if not cfg["threat_detection_ravpn"]:
            print("  no 'threat-detection service' lines for remote access VPN (see docs/architecture-guide.md C4)")
        if not cfg["logging_hosts"]:
            print("  no 'logging host' configured: nothing leaves the box for the queries in this repo")
    print("\nINTEGRITY")
    for sev, msg in result["integrity"] or [("OK", "no integrity indicator in the supplied output")]:
        print(f"  [{sev}] {msg}")
    if sl:
        print("\nSYSLOG")
        print(f"  {sl['counts']['events']} events, {sl['counts']['distinct_ids']} distinct message IDs")
        for k, title in (("unplanned_reloads", "Unplanned reloads (startup with no reload command or failover before it)"),
                         ("errors", "Serious internal errors (fiber / heap)"),
                         ("auth_bypass", "VPN sessions without a matching successful authentication"),
                         ("handoff", "Session started from a different IP than the one that just authenticated"),
                         ("admin", "Admin commands touching logging, accounts, captures, copies or management access")):
            items = sl.get(k) or []
            print(f"  {title}: {len(items)}")
            for it in items[:10]:
                print(f"     {it}")
        if sl.get("suppressed_ids_missing"):
            print(f"  Connection messages absent while the device logs other traffic: {sl['suppressed_ids_missing']}")
    print(f"\nVERDICT: {result['verdict']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
