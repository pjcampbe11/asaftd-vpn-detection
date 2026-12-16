#!/usr/bin/env python3
"""
test_triage.py - behaviour tests for scripts/asaftd_triage.py.

Covers the parts that are easy to get wrong:
  * version comparison, including the hot fix trap (9.20.4.235 looks newer than 9.20.4.49
    but Cisco lists it as affected) and cross-series builds (9.22.3.50 vs 9.22.3.200)
  * FTD fixes that only exist as hot fixes (VERIFY, not FIXED)
  * config exposure: SSL VPN, IKEv2 client services, secondary auth, certificate-only groups
  * integrity: checkheaps not advancing, extra r-xp lina region, lina_cs, firmware_update.log
  * syslog: planned vs unplanned reload, auth-bypass shape, IP hand-off, admin commands

All inputs are synthetic (tests/fixtures). No exploit content.
Run:  python3 scripts/test_triage.py      Exit 0 = all pass.
"""
import importlib.util
import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("triage", ROOT / "scripts" / "asaftd_triage.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
FX = ROOT / "tests" / "fixtures"

passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
    else:
        failed += 1
        print(f"FAIL {name}: got {got!r}, want {want!r}")


# ---- version comparison -------------------------------------------------------------------
V = T.vtuple
cases = [
    # (group, platform, version, expected status)
    ("SEPT", "asa", "9.20.4.49", "FIXED"),
    ("SEPT", "asa", "9.20.4.48", "AFFECTED"),
    ("SEPT", "asa", "9.20.4.235", "AFFECTED"),     # listed affected hot fix build
    ("SEPT", "asa", "9.18.4.135", "AFFECTED"),     # listed, numerically above 9.18.4.94
    ("SEPT", "asa", "9.20.4.150", "VERIFY"),       # unlisted, different hundred-block
    ("OCT", "asa", "9.20.4.235", "AFFECTED"),      # listed hot fix predates October too
    ("DEC", "asa", "9.22.3.191", "AFFECTED"),      # listed hot fix predates December too
    ("SEPT", "asa", "9.20.5.1", "FIXED"),          # later maintenance line
    ("SEPT", "asa", "9.12.4.72", "AFFECTED"),      # folds into '9.16 and earlier'
    ("SEPT", "asa", "9.19.1.20", "AFFECTED"),      # migrate train
    ("SEPT", "ftd", "7.4.8", "FIXED"),
    ("SEPT", "ftd", "7.4.7", "AFFECTED"),
    ("SEPT", "ftd", "6.6.7", "AFFECTED"),          # folds into '7.0 and earlier'
    ("OCT", "asa", "9.22.3.200", "FIXED"),
    ("OCT", "asa", "9.22.3.50", "VERIFY"),         # Dec first-fixed is in another series
    ("OCT", "asa", "9.24.10.3", "FIXED"),
    ("OCT", "asa", "9.24.1.26", "AFFECTED"),
    ("DEC", "asa", "9.24.10.3", "FIXED"),
    ("DEC", "asa", "9.24.1.30", "AFFECTED"),       # 9.24.1.x line has no December fix
    ("DEC", "asa", "9.23.1.47", "AFFECTED"),       # migrate
    ("DEC", "asa", "9.20.4.54", "FIXED"),
    ("DEC", "ftd", "7.4.12", "VERIFY"),            # fixed only with hot fix HZ-3
    ("DEC", "ftd", "7.4.13", "FIXED"),
    ("DEC", "ftd", "7.4.11", "AFFECTED"),
    ("DEC", "ftd", "7.6.10", "VERIFY"),
    ("DEC", "ftd", "10.0.2", "AFFECTED"),          # migrate
    ("DEC", "ftd", "10.1.1", "VERIFY"),
]
for g, p, v, want in cases:
    check(f"judge {g} {p} {v}", T.judge(g, p, V(v))[0], want)

# ---- version parsing -----------------------------------------------------------------------
check("parse ASA paren form", T.parse_version("Cisco Adaptive Security Appliance Software Version 9.20(4)235"),
      ("asa", (9, 20, 4, 235)))
check("parse ASA dotted form", T.parse_version("Cisco Adaptive Security Appliance Software Version 9.24.10.3"),
      ("asa", (9, 24, 10, 3)))
check("parse FTD", T.parse_version("Model : Cisco Secure Firewall 3110 Threat Defense (80) Version 7.4.12 (Build 66)"),
      ("ftd", (7, 4, 12, 0)))
check("parse nothing", T.parse_version("hello"), (None, None))

# ---- config exposure -------------------------------------------------------------------------
cfg = T.parse_config((FX / "asa_exposed" / "show_running_config.txt").read_text())
exp = T.config_exposure(cfg)
check("exposed SEPT", exp["SEPT"][0], True)
check("exposed OCT (secondary auth)", exp["OCT"][0], True)
check("exposed DEC (aaa + implicit DefaultWEBVPNGroup)", exp["DEC"][0], True)
check("ikev2 client services parsed", cfg["ikev2_client_services"], ["outside"])
check("mgmt outside parsed", len(cfg["mgmt_outside"]), 1)
check("suppressed id parsed", cfg["suppressed_ids"], ["302013"])

cfg2 = T.parse_config((FX / "asa_fixed_certonly" / "show_running_config.txt").read_text())
exp2 = T.config_exposure(cfg2)
check("cert-only SEPT still exposed (SSL VPN on)", exp2["SEPT"][0], True)
check("cert-only OCT not exposed", exp2["OCT"][0], False)
check("cert-only DEC not exposed", exp2["DEC"][0], False)
check("threat-detection lines parsed", len(cfg2["threat_detection_ravpn"]), 3)

cfg3 = T.parse_config("hostname x\nlogging enable\n")
exp3 = T.config_exposure(cfg3)
check("no VPN, SEPT not exposed", exp3["SEPT"][0], False)

# ---- integrity -------------------------------------------------------------------------------
ind = T.integrity([(FX / "asa_compromised" / "forensics.txt").read_text()])
sev_msgs = " | ".join(m for s, m in ind if s == "CRITICAL")
check("checkheaps stalled", "checkheaps counter did not increase" in sev_msgs, True)
check("extra r-xp region", "executable (r-xp) lina memory regions" in sev_msgs, True)
check("0x1000 region", "exactly 0x1000" in sev_msgs, True)
check("lina_cs", "lina_cs process present" in sev_msgs, True)
check("firmware_update.log", "firmware_update.log present" in sev_msgs, True)
clean = T.integrity(["Total number of runs : 10\nTotal number of runs : 15\n"
                     "0x0000000000400000-0x0000000003f71000 r-xp 00000000 08:01 393295  /asa/bin/lina\n"])
check("clean integrity", [s for s, _ in clean if s == "CRITICAL"], [])

# ---- syslog ----------------------------------------------------------------------------------
sl = T.analyze_syslog((FX / "syslog_synthetic.log").read_text().splitlines())
check("one unplanned reload (planned one ignored)", len(sl["unplanned_reloads"]), 1)
check("unplanned reload is the Dec 02 one", "Dec 02" in sl["unplanned_reloads"][0], True)
check("fiber error caught", len(sl["errors"]), 1)
check("auth bypass: bob after reject", any("bob" in x and "after a reject" in x for x in sl["auth_bypass"]), True)
check("auth bypass: alice not flagged", any("alice" in x for x in sl["auth_bypass"]), False)
check("hand-off: carol", any("carol" in x for x in sl["handoff"]), True)
check("admin: logging + capture flagged, ACL not", len(sl["admin"]), 2)

# ---- end to end ------------------------------------------------------------------------------
for folder, want_code in (("asa_compromised", 2), ("asa_exposed", 1), ("asa_fixed_certonly", 0), ("ftd_hotfix", 1)):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = T.main(["--dir", str(FX / folder), "--json"])
    out = json.loads(buf.getvalue())
    check(f"exit code {folder}", code, want_code)
buf = io.StringIO()
with redirect_stdout(buf):
    T.main(["--dir", str(FX / "asa_fixed_certonly"), "--json"])
o = json.loads(buf.getvalue())
check("9.24.10.3 SEPT fixed", o["exposure"]["SEPT"]["release"], "FIXED")
check("9.24.10.3 DEC fixed", o["exposure"]["DEC"]["release"], "FIXED")

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
