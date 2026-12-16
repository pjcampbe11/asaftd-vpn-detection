# Triage model: scan, attempt, compromise, post-exploitation, pivot

Every query in this repo labels its rows with one of these stages, so results from different platforms line up. The model is built around one hard fact: **the ASA doesn't log the HTTP request that carries the exploit.** Nothing in front of it can see inside the VPN TLS session either. So stages are decided by what the firewall did, not by what was sent to it.

![ASA / FTD VPN stages](images/attack-stages.svg)

## Contents

- [Stages](#stages)
- [Evidence per stage](#evidence-per-stage)
- [The top 3 queries](#the-top-3-queries)
- [How to read a crash](#how-to-read-a-crash)
- [Common false positives](#common-false-positives)

## Stages

| Stage | Means | Decided by |
| --- | --- | --- |
| `0-Scan` | TLS handshakes or portal requests, no login attempt | ASA syslog (725001), flow logs, proxy logs if any |
| `1-AuthAttempt` | Rejected logins only, including spray | ASA syslog (716039, 113005, 113015) |
| `1-ExploitAttempt` | The firewall reacted: an unplanned reload, a serious internal fault, a session that started without authentication, a session that started from a different IP than the one that authenticated | ASA syslog |
| `2a-Compromised` | An integrity check failed on the device itself | `show` output via `scripts/asaftd_triage.py`; missing connection messages (06) |
| `2b-NoEvidence` | Exposed and contacted, nothing else found. **Not proof of a clean box.** LINE VIPER lived in memory and hid its own log lines | Absence of everything above |
| `3-PostExploitation` | The device was changed or used: logging, checkheaps or core dump settings, captures, copies off the box, new accounts, AAA changes | ASA syslog 111008 / 111010, config diffs |
| `4-Pivot` | The firewall, the FMC or the VPN pool reaching admin and directory ports inside; IOC matches | EDR on inside hosts, flow logs |

A `?` after the label (for example `3-PostExploitation?`) means "this matches the shape, confirm it". Admin commands and management logins are often legitimate.

## Evidence per stage

| Evidence | Message IDs / check | Stage | Signal |
| --- | --- | --- | --- |
| TLS handshake burst from one source | 725001 | 0 | `VPN-Scan` |
| Portal paths in proxy / WAF logs | `/+CSCOE+/`, `/+CSCOU+/`, `/+webvpn+/`, `/CACHE/sdesktop` | 0 | `VPN-Scan` |
| Startup with no reload command / failover before it | 199005 without 199001 / 104001 / 104002 / `reload` in 111008 | 1 | `VPN-Reload` |
| Serious fiber or heap error | 199010, 199011, 716505, 716507-716510, 716515, 716516, 716519, 716522, 716528 | 1 | `VPN-Fault` |
| Session start without authentication success | 716001 / 113039 with no 716038 / 113004 / 113012 in 10 min | 1 | `VPN-NoAuth` |
| Same, after a reject from the same IP | plus 716039 / 113005 / 113015 | 1 | `VPN-NoAuth` (131525 shape) |
| Session from an IP that didn't authenticate, right after the user did elsewhere | 716038 from A, 716001 / 113039 from B within 2 min | 1 | `VPN-Handoff` |
| Many users rejected from one IP | 716039 / 113005 / 113015 | 1 | `VPN-Spray` |
| Rejects for a user from other IPs while they log in | same | 1? | `VPN-Disrupt` (131526 shape) |
| checkheaps counter not increasing | `show checkheaps` x5, one a minute | 2a | triage script |
| More than one `r-xp` lina region, or one exactly 0x1000 bytes | `show memory region \| include lina` | 2a | triage script |
| `lina_cs` process | `show kernel process \| include lina_cs` | 2a | triage script |
| `firmware_update.log` on disk0: | `dir disk0:` | 2a | triage script |
| Connection messages stop while other logging continues | 302013 / 302014 | 2a? | `DEV-Silence` |
| Logging, checkheaps, core dump, account, AAA, capture, copy, boot, outside-management commands | 111008 / 111010 | 3? | `DEV-Admin` |
| Management login from outside the management ranges | 605005, 502103, 611101 | 3? | `DEV-Login` |
| Firewall or FMC address on admin / directory ports inside | EDR inbound accepts, flows | 4 | `NET-Pivot` |
| VPN pool on admin ports | EDR, flows | 4? | `NET-Pool` |
| Talos FMC IOCs | iocs/iocs.csv | 4 | `NET-IOC` |
| FMC intrusion tooling, FMC fan-out | FMC / audit syslog, EDR | 3, 4 | `FMC-Exec`, `FMC-Tunnel` |

Message texts are in Cisco's [ASA syslog guide](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog.html). Level 6 (informational) carries most of the stage 0-1 evidence. If you log at level 5 or below you'll lose 725001, 716038, 716039, 113039, 199005 and 302013/302014. Raise just those IDs with `logging message <id> level <n>` (see [architecture guide C8](architecture-guide.md#c8-syslog-pipeline)).

## The top 3 queries

| Rank | Query | Why |
| --- | --- | --- |
| 1 | `00_top1_vpn_headend_integrity` (KQL, SPL, CrowdStrike Q1, SentinelOne Q1) | Unplanned reloads, internal faults and risky admin commands. Catches failed 131524 attempts, the exploited DoS bugs, and the on-box tampering earlier ASA implants did. It keeps working for the next VPN bug |
| 2 | `00_classify_asaftd_activity` (KQL, SPL) | Labels every outside source: scan, rejects, session without auth, or **last contact before a crash**. A source that keeps showing up right before reloads is your best lead for 131524 |
| 3 | `03_auth_bypass_and_session_handoff` (KQL, SPL, CrowdStrike Q2-Q3, SentinelOne Q2-Q3) | Sessions that don't line up with a successful login. Covers the December group and LINE VIPER-style AAA bypass |

Then run `scripts/asaftd_triage.py` against `show` output from every exposed device. That's the only way to see stage 2a.

## How to read a crash

An unplanned reload during the hunt window on an exposed, unpatched VPN head end is a `1-ExploitAttempt` until shown otherwise:

1. Pull `show crashinfo` before anything else overwrites it, plus `show tech-support`. Open a TAC case. The crash signature is what tells 131524 apart from 20349, 76418 or an unrelated bug.
2. Run classifier query 00 or 02 for the 5 minutes before the crash. List the outside sources that opened TLS sessions.
3. Look for the same sources before other crashes, on this device and others.
4. Treat a device with repeated unexplained reloads and an unpatched window as possibly compromised. Collect integrity evidence ([response.md](response.md#1-collect-before-you-touch-anything)).

## Common false positives

- **Reloads**: power events, hardware watchdogs, upgrades run from FMC (FTD reboots after a deploy that needs it), and failover pairs where only one unit's logs reach the SIEM. Fill the exclusion lists after a 30-day baseline.
- **VPN-NoAuth**: certificate-only and SAML tunnel groups don't write 716038 / 113004 for every login. Exclude them by group name. Session resumption after a network change logs 716059, which isn't counted.
- **VPN-Handoff**: users behind carrier NAT or dual-stack networks can show two IPs for one login. Check whether both IPs belong to the same provider.
- **DEV-Admin**: planned changes. The query has no way to know your change calendar; join it to one if you can.
- **DEV-Silence**: collector outages, log rate limits (`logging rate-limit`), and admins who removed 302013/302014 to save volume. The triage script flags those IDs in `no logging message` lines so you can check which it was.
