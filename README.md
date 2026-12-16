# Cisco ASA / FTD VPN (CVE-2026-131524) Detection Pack

Hunt and detection content for the Cisco Secure Firewall ASA and FTD remote access VPN bugs of late 2026. The headline is **CVE-2026-131524**, an unauthenticated heap overflow in the VPN web server (CVSS 10.0) that runs code as root. Cisco learned it was being exploited in November and disclosed it on December 16, 2026. The fix had already shipped, without its own CVE, in the September 16 hardening release.

Also covered, because they hit the same service on the same boxes in the same months: CVE-2026-20349 (exploited DoS, August), the September hardening release, CVE-2026-76418 (exploited DoS, October), the December SSL VPN group CVE-2026-131525 / -131526 / -131527 / -131529, and the Secure FMC intrusions through CVE-2026-20079 and CVE-2026-20316.

Inside: a breakdown of each bug drawn on the ASA / FTD architecture with each attack step marked; what root-level ASA implants did after getting in; a version checker that handles Cisco's hot fix numbering trap; a read-only triage script for device output and syslog; a defensive reference architecture and logging guide; and detections for Microsoft Sentinel / Defender XDR (KQL), Splunk (SPL), CrowdStrike Falcon (CQL), SentinelOne (PowerQuery) and Sigma.

> Status as of 2026-12-16. Cisco has published **no IOCs** for CVE-2026-131524: no attribution, no victim count, no tooling. Everything here for that bug is behaviour-based. The ASA never logs the HTTP request that carries the exploit, so the evidence is the firewall's reaction: crashes, logins that don't add up, missing log lines, and changes to itself.

## Contents

- [About these bugs](#about-these-bugs)
  - [At a glance](#at-a-glance)
  - [Timeline](#timeline)
  - [How the attack works](#how-the-attack-works)
  - [Who is exposed](#who-is-exposed)
  - [The version trap](#the-version-trap)
  - [Why patching is not enough](#why-patching-is-not-enough)
  - [What you can see, and where](#what-you-can-see-and-where)
  - [How to defend it](#how-to-defend-it)
  - [Secure FMC branch](#secure-fmc-branch)
- [If you only run one query (top 3)](#if-you-only-run-one-query-top-3)
- [Scan vs. attempt vs. compromise vs. post-exploitation](#scan-vs-attempt-vs-compromise-vs-post-exploitation)
- [Signal codes](#signal-codes)
- [Repo layout](#repo-layout)
- [Query index](#query-index)
- [Where to start](#where-to-start)
- [Detection coverage](#detection-coverage)
- [Telemetry you need](#telemetry-you-need)
- [Testing and tuning notes](#testing-and-tuning-notes)
- [Sources](#sources)
- [License](#license)

Deeper docs:

- [How it works: every bug, August to December](docs/how-it-works.md)
- [Version check: fixed releases and the hot fix trap](docs/version-check.md)
- [Architecture guide: ASA / FTD internals, attack overlay, reference architecture, logging](docs/architecture-guide.md)
- [Triage model: scan, attempt, compromise, post-exploitation, pivot](docs/triage-model.md)
- [Post-exploitation and ATT&CK mapping](docs/post-exploitation.md)
- [Response and remediation](docs/response.md)
- [Secure FMC branch: CVE-2026-20079 / -20316, Talos clusters, detections](docs/fmc-branch.md)

## About these bugs

Every exploited ASA / FTD bug of 2026 sits in the remote access VPN service. That service is a TLS listener on the outside interface, served by LINA, the single root process that also runs the firewall's data plane, AAA, CLI and syslog. Three of the bugs crash it. CVE-2026-131524 can run code in it.

### At a glance

| Item | Detail |
| --- | --- |
| Main CVE | CVE-2026-131524, CWE-122 heap overflow, CVSS 10.0 ([Cisco](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV)), bug CSCwu17860 |
| Component | VPN web server in Secure Firewall ASA and FTD software |
| Auth needed | None. Crafted HTTP requests |
| Outcome | Root code execution, or a crash and reload |
| Preconditions | SSL VPN (`webvpn` + `enable <if>`) or IKEv2 remote access with client services. No workaround |
| Affected | 133 ASA and 60 FTD releases in the CVE record, back to ASA 9.16.1 and FTD 7.0.0 |
| Not affected | Secure FMC, cloud-delivered firewall, cdFMC |
| Fixed in | September 16 hardening release builds (ASA 9.20.4.49, FTD 7.4.8 and so on) |
| Exploited | Cisco PSIRT became aware in November 2026; found during a TAC case |
| CISA KEV | Added 2026-12-16, federal due date 2026-12-19, forensic triage required |
| Same-day disclosure | CVE-2026-131525 (7.4), -131527 (6.8), -131526 (5.3), -131529 (5.3): SSL VPN auth bypass and session takeover. Not known exploited. **Not fixed by the September builds** |
| Also exploited in 2026 | CVE-2026-20349 (ASA/FTD VPN DoS, Aug), CVE-2026-76418 (ASA/FTD VPN DoS via secondary auth, Oct), CVE-2026-20316 and CVE-2026-20079 (Secure FMC) |

### Timeline

![2026: every exploited ASA / FTD / FMC bug, and when the fix shipped](docs/images/timeline-2026.svg)

| Date (2026) | Event |
| --- | --- |
| Apr 23 | Talos and Cisco disclose FIRESTARTER: persistence on Firepower FXOS (`lina_cs`) by the ArcaneDoor actor that survived the 2025 patches. CISA updates ED 25-03 |
| Jul 29 | Secure FMC CVE-2026-20316 (static credentials) disclosed as exploited. KEV, due Aug 1 |
| Aug 11 | ASA/FTD CVE-2026-20349, Remote Access SSL VPN DoS, exploited. Hot fixes. KEV, due Aug 14 |
| Sep 9 | Secure FMC CVE-2026-20079 (CVSS 10) confirmed exploited since August. Talos details three clusters: a web-shell cluster, one overlapping with Sandworm tooling, and a Qilin affiliate. KEV, due Sep 12 |
| Sep 16 | Hardening release for ASA, FTD and FMC (CVE-2026-20329 to -20336). It also fixes what becomes CVE-2026-131524. August hot fix builds are listed as affected |
| Oct 28 | ASA/FTD CVE-2026-76418, SSL VPN DoS through secondary authentication, exploited since October. KEV Oct 29, due Nov 1 |
| Nov | Cisco PSIRT becomes aware that CVE-2026-131524 is being exploited |
| Dec 16 | Cisco discloses CVE-2026-131524 (CVSS 10) and the four SSL VPN flaws. CISA adds 131524 to KEV, due Dec 19 |

Background from the same product line: ArcaneDoor in 2024 (LINE DANCER, LINE RUNNER), and the September 2025 zero-days CVE-2025-20333 / -20362 with the RayInitiator bootkit and LINE VIPER, which led to CISA Emergency Directive 25-03.

### How the attack works

The diagram puts each bug on the appliance's architecture. Red markers 1-7 are the VPN bugs. Orange **P** markers are what root-level ASA implants did in earlier campaigns. Purple **F** is the Secure FMC branch.

![Where the 2026 ASA / FTD VPN bugs act inside the firewall](docs/images/asaftd-attack-overlay.svg)

| # | Where | What happens |
| --- | --- | --- |
| 1 | TLS listener on outside:443 | Open to anyone when SSL VPN or IKEv2 client services are on. 725001 logs each handshake |
| 2 | VPN web server | CVE-2026-131524: crafted HTTP requests mishandle an internal heap buffer. CVE-2026-20349: insufficient error checking, crash only |
| 3 | Outcome | Root code execution inside LINA |
| 4 | Reload | A failed overflow, 20349 or 76418 crashes the device: `199005` startup with no reload command before it |
| 5 | AAA engine | CVE-2026-76418 secondary auth logic error (crash). CVE-2026-131525 stale auth handle reused to connect without authenticating |
| 6 | AAA challenge | CVE-2026-131526 cancel another user's password or MFA challenge |
| 7 | Logins and sessions | CVE-2026-131527 take over a login in progress; CVE-2026-131529 take over a pending VPN session |
| P1 | CLI, checkheaps, syslog | Earlier implants ran CLI commands, harvested typed commands, bypassed AAA for the actor's devices, suppressed syslog IDs 302013 / 302014 / 609002 / 710005 in memory, disabled checkheaps, rebooted on core dump |
| P2 | Packet path | Packet captures and `show configuration` copied out |
| P3 | Device credentials | Local users, enable password, LDAP / RADIUS secrets, certificate keys, IKE PSKs, all readable from root |
| P4 | Boot / platform | RayInitiator patched GRUB on 5500-X; FIRESTARTER edited FXOS's mount list |
| F | Secure FMC | CVE-2026-20079 / -20316, root via planted `license.tmp`, config harvesting, SOCKS tunnels to AD, Qilin |

Step-by-step detail: [docs/how-it-works.md](docs/how-it-works.md). Component mapping: [docs/architecture-guide.md](docs/architecture-guide.md#2-where-each-bug-acts-in-that-model).

### Who is exposed

Any ASA or FTD on an affected release with a remote access VPN head end:

| Configuration | CVE-2026-131524 and Sept group | CVE-2026-76418 | Dec SSL VPN group |
| --- | --- | --- | --- |
| SSL VPN (`webvpn` / `enable outside`) | Yes | If any tunnel group uses `secondary-authentication-server-group` | If any tunnel group (incl. `DefaultWEBVPNGroup`) uses LDAP / RADIUS / LOCAL, or SCEP |
| IKEv2 RA with `client-services` only | Yes | No | No |
| FTD with ZTNA (`zero-trust enable`) | CVE-2026-20349 only | No | No |
| Certificate-only on every group, SCEP off | Yes | If secondary auth | No |
| No remote access VPN | No | No | No |

ASA 5500-X models without Secure Boot carry extra risk: that's where the RayInitiator bootkit was flashed in 2025.

### The version trap

ASA interim and hot fix builds use a separate number series. Cisco lists the August hot fixes (9.20.4.235 and others) as **affected**, even though their numbers are higher than the September first fixed release (9.20.4.49). Three advisory tables apply and a build can be fixed for one and not another.

![The version trap](docs/images/version-trap.svg)

| Train | Sept (131524) | Oct (76418) | Dec (131525 group) |
| --- | --- | --- | --- |
| ASA 9.20 | 9.20.4.49 | 9.20.4.50 | **9.20.4.54** |
| ASA 9.22 | 9.22.3.26 | 9.22.3.200 | **9.22.3.50** |
| ASA 9.24 | 9.24.1.26 | 9.24.1.27 / 9.24.10.1 | **9.24.10.3** |
| ASA 9.16, 9.18, 9.23 | 9.16.4.103, 9.18.4.94, 9.23.1.47 | 9.16.4.104, 9.18.4.96, 9.23.1.48 | Migrate |
| FTD 7.4 / 7.6 | 7.4.8 / 7.6.6 | 7.4.9 / 7.6.7 | Hot fix 7.4.12-HZ-3 / 7.6.10-ES-1 |
| FTD 7.0, 7.2, 7.7, 10.0 | 7.0.10, 7.2.12, 7.7.13, 10.0.2 | 7.0.11, 7.2.13, 7.7.14, 10.0.3 | Migrate |
| FTD 10.1 | 10.1.0 | 10.1.1 | Hot fix 10.1.1-F-2 / -E-1 |

Full tables and rules: [docs/version-check.md](docs/version-check.md). `scripts/asaftd_triage.py` applies them to your `show version` output.

### Why patching is not enough

The upgrade closes the bug. It doesn't undo what happened while the device was exposed:

- **Every secret on the box is exposed.** Root in LINA reads local passwords, the enable password, LDAP and RADIUS secrets, certificate private keys and IKE pre-shared keys. Rotate them ([docs/response.md](docs/response.md#4-rotate)).
- **Implants have survived upgrades before.** RayInitiator survived upgrades; FIRESTARTER survived the 2025 patches. CISA said applying Cisco's updates doesn't necessarily remove an actor already on the device.
- **Accounts and sessions the attacker set up keep working** if they're based on stolen credentials.
- **Captures and config copies are already gone.**
- **The exposure window is long.** The fix shipped Sept 16 without a CVE, so many teams had no reason to prioritise it until December.

### What you can see, and where

The ASA doesn't log HTTP requests and nothing in front of it can see inside the VPN TLS session. The evidence is what the firewall does next.

![ASA / FTD VPN attack stages](docs/images/attack-stages.svg)

No single source covers the chain:

![Which telemetry sees each ASA / FTD step](docs/images/telemetry-coverage.svg)

### How to defend it

![Defensive reference architecture](docs/images/defensive-architecture.svg)

Each control (C1-C9) has configuration examples in the [architecture guide](docs/architecture-guide.md#3-defensive-reference-architecture). The short list:

1. **Collect, then patch**: integrity output and syslog first ([response](docs/response.md#1-collect-before-you-touch-anything)), then the December builds. An August hot fix build isn't fixed.
2. **Hunt** with the queries here from **2026-09-01** forward (2026-08-01 for CVE-2026-20349).
3. **Check integrity** on every exposed device with the triage script: checkheaps, LINA memory regions, `lina_cs`, `disk0:`.
4. **Rotate** everything the firewall held. Rebuild anything with a stage 2a-4 finding.
5. **Shrink and harden**: SSL VPN off where unused, certificate-only tunnel groups, RAVPN threat detection, no management on outside, FMC off the internet.
6. **Watch**: keep the top 1 query, the admin-command query and the silence query running. They'll catch the next VPN-service bug too.

### Secure FMC branch

Secure FMC isn't affected by 131524, but it manages FTD. Talos reported three clusters exploiting CVE-2026-20079 and CVE-2026-20316 in August and September 2026. They planted a `license.tmp` executed as root by `package_info.pl`, a JSP web shell, and a Cyclops Blink variant. They harvested managed-device configurations and tunnelled from FMC to LDAP, Kerberos, SMB and WinRM before deploying Qilin ransomware.

![Secure FMC intrusion chain](docs/images/fmc-pivot-chain.svg)

| Signal | Catches | Where |
| --- | --- | --- |
| FMC-Exec | `package_info.pl` + `license.tmp`, `mkfifo` / `nc` reverse shell, `cmd.jar` + `OmniQuery.pl`, `socks5.py`, the web shell parameter | KQL 09 A, SPL 09 A, CrowdStrike Q8, SentinelOne Q8, Sigma `proc_creation_lnx_fmc_*` |
| FMC-Tunnel (hunt) | One FMC address reaching 10+ inside hosts on directory / admin ports in an hour | KQL 09 B, SPL 09 B, CrowdStrike Q9, SentinelOne Q9 |
| NET-IOC | Talos FMC IPs and hashes | KQL / SPL 08, CrowdStrike / S1 Q7, Sigma, `iocs/iocs.csv` |

Details: [docs/fmc-branch.md](docs/fmc-branch.md).

## If you only run one query (top 3)

| Rank | Query | Why | Files |
| --- | --- | --- | --- |
| 1 | **VPN head-end integrity**: unplanned reloads, serious internal faults, and risky admin commands | Catches failed CVE-2026-131524 attempts, the exploited DoS bugs, and the on-box tampering earlier ASA implants did. Keeps working for the next bug in this service | `queries/kql/00_top1_vpn_headend_integrity.kql`, `queries/spl/00_top1_vpn_headend_integrity.spl`, CrowdStrike Q1, SentinelOne Q1 |
| 2 | **Stage classifier**: labels every outside source `0-Scan`, `1-AuthAttempt`, `1-ExploitAttempt` or `2b-NoEvidence`, including **last contact before a crash** | Gives you the sources to block and scope, and the best lead for who's going after 131524 | `queries/kql/00_classify_asaftd_activity.kql`, `queries/spl/00_classify_asaftd_activity.spl` |
| 3 | **Sessions without authentication, and hand-offs** | The December auth bypass / takeover shapes, and LINE VIPER-style AAA bypass | KQL / SPL `03`, CrowdStrike Q2-Q3, SentinelOne Q2-Q3 |

Then run `scripts/asaftd_triage.py` on `show` output from every exposed device. Stage 2a (compromised) only shows up on the box.

## Scan vs. attempt vs. compromise vs. post-exploitation

Full definitions and evidence: [docs/triage-model.md](docs/triage-model.md).

| Stage | Means | Decided by |
| --- | --- | --- |
| `0-Scan` | TLS handshakes or portal requests, no login attempt | ASA syslog (725001), flows |
| `1-AuthAttempt` | Rejected logins only | ASA syslog (716039, 113005, 113015) |
| `1-ExploitAttempt` | Unplanned reload, internal fault, session without authentication, session from an IP that didn't authenticate | ASA syslog |
| `2a-Compromised` | Integrity check failed on the device, or connection messages suppressed | Device CLI via the triage script; query 06 |
| `2b-NoEvidence` | Exposed and contacted, nothing else. Not proof: in-memory implants hide themselves | Absence of the above |
| `3-PostExploitation` | Logging / checkheaps / core dump changes, captures, copies off the box, new accounts, AAA changes | 111008 / 111010 |
| `4-Pivot` | Firewall, FMC or VPN pool on admin / directory ports inside; IOC matches | EDR on inside hosts, flows |

## Signal codes

| Signal | Meaning | Stage |
| --- | --- | --- |
| `VPN-Scan` | TLS handshake burst or portal probing from one source | 0 |
| `VPN-Reload` | Startup (199005) with no reload command or failover in the hour before | 1 |
| `VPN-Fault` | Serious fiber / heap error (199010, 199011, 716505-716528 set) | 1 |
| `VPN-NoAuth` | Session start with no authentication success before it; with a reject first it's the 131525 shape | 1 |
| `VPN-Handoff` | Session from a different IP than the one that just authenticated (131527 / 131529 shape) | 1 |
| `VPN-Spray` / `VPN-Disrupt` | Spray from one source; rejects for a user from other IPs while they log in (131526 shape) | 1 |
| `DEV-Admin` | Logging, checkheaps, core dump, account, AAA, capture, copy, boot or outside-management commands | 3 |
| `DEV-Login` | Management login from outside the management ranges | 3 |
| `DEV-Silence` | Connection messages stop while other logging continues, or the device stops logging | 2a |
| `NET-Pivot` / `NET-Pool` | Firewall or FMC (or VPN pool) addresses on admin / directory ports inside | 4 |
| `NET-IOC` | Published IOC match | 4 |
| `FMC-Exec` / `FMC-Tunnel` | Talos FMC intrusion tooling; FMC fan-out to AD ports | 3, 4 |
| `INV-Exposed` | Inventory of Cisco devices and open 2026 CVEs | n/a |

## Repo layout

```
asaftd-vpn-detection/
├── README.md
├── docs/
│   ├── how-it-works.md          Every bug Aug-Dec 2026, what's public and what isn't
│   ├── version-check.md         Fixed releases, three tables, the hot fix trap
│   ├── architecture-guide.md    ASA/FTD internals, attack overlay, controls C1-C9, logging
│   ├── triage-model.md          Stage definitions, evidence, the top 3 queries
│   ├── post-exploitation.md     What ASA implants did, ATT&CK v20 map, on-box checks
│   ├── response.md              Collect, patch, rotate, rebuild
│   ├── fmc-branch.md            Secure FMC CVE-2026-20079 / -20316, Talos clusters
│   └── images/                  Diagrams (SVG), regenerated by scripts/build_diagrams.py
├── queries/
│   ├── kql/                     Sentinel + Defender XDR (00_* = top 1 and classifier)
│   ├── spl/                     Splunk
│   ├── crowdstrike/             Falcon NG-SIEM / Advanced Event Search (CQL)
│   └── sentinelone/             Singularity Data Lake PowerQuery
├── rules/
│   └── sigma/                   Sigma rules (ASA syslog, Linux process / file for FMC, firewall)
├── iocs/
│   └── iocs.csv                 Public IOCs, bug IDs, Snort SIDs, on-box artifacts
├── data/
│   └── fixed_releases.json      Fixed-release tables used by the triage script
├── scripts/
│   ├── asaftd_triage.py         Read-only triage of saved show output and syslog
│   ├── test_triage.py           Behaviour tests for the triage script
│   ├── test_patterns.py         Shared-regex behaviour + cross-platform consistency tests
│   ├── validate_queries.py      Regex compile + bracket checks for SPL, CQL, PowerQuery
│   ├── validate_kql.js          KQL parse + schema check with Microsoft's Kusto parser
│   ├── check_docs.py            Checks every markdown link and anchor
│   └── build_diagrams.py        Regenerates docs/images/*.svg
├── tests/fixtures/              Synthetic device output and syslog for the tests
├── CHANGELOG.md
└── LICENSE                      MIT
```

## Query index

Stage labels follow [docs/triage-model.md](docs/triage-model.md). "Detection" = safe to schedule after tuning. "Hunt" = run by hand.

**Microsoft Sentinel / Defender XDR (KQL)**

| File | What it finds | Stages | Type |
| --- | --- | --- | --- |
| [00_top1_vpn_headend_integrity.kql](queries/kql/00_top1_vpn_headend_integrity.kql) | Top 1: unplanned reloads, internal faults, risky admin commands | 1, 3 | Detection |
| [00_classify_asaftd_activity.kql](queries/kql/00_classify_asaftd_activity.kql) | Every outside source labeled, incl. last contact before a crash | 0, 1, 2b | Hunt |
| [01_vpn_portal_scan_and_bursts.kql](queries/kql/01_vpn_portal_scan_and_bursts.kql) | Handshake bursts; portal paths in proxy / WAF CEF | 0 | Hunt |
| [02_unplanned_reload_and_crash.kql](queries/kql/02_unplanned_reload_and_crash.kql) | Each unplanned reload with the 5 minutes before it | 1 | Detection |
| [03_auth_bypass_and_session_handoff.kql](queries/kql/03_auth_bypass_and_session_handoff.kql) | Sessions without auth success; IP hand-offs | 1 | Detection (after tuning) |
| [04_auth_spray_and_mfa_disruption.kql](queries/kql/04_auth_spray_and_mfa_disruption.kql) | Spray; rejects for a user from other IPs while they log in | 1 | Hunt |
| [05_admin_and_config_changes.kql](queries/kql/05_admin_and_config_changes.kql) | Risky CLI commands; management logins from outside mgmt ranges | 3 | Detection |
| [06_syslog_silence_and_suppression.kql](queries/kql/06_syslog_silence_and_suppression.kql) | 302013 / 302014 stop while other logs continue; device silence | 2a | Hunt |
| [07_pivot_from_firewall_and_vpn_pool.kql](queries/kql/07_pivot_from_firewall_and_vpn_pool.kql) | Firewall, FMC, VPN pool on admin / directory ports (Defender) | 4 | Hunt |
| [08_network_iocs.kql](queries/kql/08_network_iocs.kql) | Talos FMC IPs in firewall and Defender data | 4 | Hunt |
| [09_fmc_branch.kql](queries/kql/09_fmc_branch.kql) | FMC intrusion tooling in syslog; FMC fan-out | 3, 4 | Detection / Hunt |
| [10_exposure_inventory.kql](queries/kql/10_exposure_inventory.kql) | Cisco devices Defender knows, with open 2026 CVEs | n/a | Inventory |

**Splunk (SPL)**: same numbering, [queries/spl](queries/spl). The message ID is extracted with `rex`, so it works with or without the Cisco ASA add-on's fields. `07` and `08` use the CIM `Network_Traffic` data model; `01` part B uses CIM `Web`.

| File | What it finds | Stages | Type |
| --- | --- | --- | --- |
| [00_top1_vpn_headend_integrity.spl](queries/spl/00_top1_vpn_headend_integrity.spl) | Top 1 | 1, 3 | Detection |
| [00_classify_asaftd_activity.spl](queries/spl/00_classify_asaftd_activity.spl) | Per-source labels, crash proximity via reverse streamstats | 0, 1, 2b | Hunt |
| [01_vpn_portal_scan_and_bursts.spl](queries/spl/01_vpn_portal_scan_and_bursts.spl) | Handshake bursts; portal paths (CIM Web) | 0 | Hunt |
| [02_unplanned_reload_and_crash.spl](queries/spl/02_unplanned_reload_and_crash.spl) | Unplanned reloads with context | 1 | Detection |
| [03_auth_bypass_and_session_handoff.spl](queries/spl/03_auth_bypass_and_session_handoff.spl) | No-auth sessions; hand-offs | 1 | Detection (after tuning) |
| [04_auth_spray_and_mfa_disruption.spl](queries/spl/04_auth_spray_and_mfa_disruption.spl) | Spray; disruption | 1 | Hunt |
| [05_admin_and_config_changes.spl](queries/spl/05_admin_and_config_changes.spl) | Risky commands; outside management logins | 3 | Detection |
| [06_syslog_silence_and_suppression.spl](queries/spl/06_syslog_silence_and_suppression.spl) | Silence and suppression | 2a | Hunt |
| [07_pivot_from_firewall_and_vpn_pool.spl](queries/spl/07_pivot_from_firewall_and_vpn_pool.spl) | Pivots (CIM Network_Traffic) | 4 | Hunt |
| [08_network_iocs.spl](queries/spl/08_network_iocs.spl) | IOC matches | 4 | Hunt |
| [09_fmc_branch.spl](queries/spl/09_fmc_branch.spl) | FMC tooling; FMC fan-out | 3, 4 | Detection / Hunt |
| [10_exposure_inventory.spl](queries/spl/10_exposure_inventory.spl) | Last reported software version per device | n/a | Inventory |

**CrowdStrike Falcon** ([asaftd_hunts.cql](queries/crowdstrike/asaftd_hunts.cql)) and **SentinelOne** ([asaftd_hunts.pq](queries/sentinelone/asaftd_hunts.pq)) use the same numbering in one file each. Q1-Q5 and Q8 need firewall / FMC syslog in NG-SIEM or SDL. Q6, Q7 and Q9 use sensor network events on your inside hosts.

| Query | What it finds | Stages |
| --- | --- | --- |
| Q1 | Top 1: unplanned reloads (hour buckets), faults, risky admin commands | 1, 3 |
| Q2 | `VPN-NoAuth`: session without auth success (10-minute buckets) | 1 |
| Q3 | `VPN-Handoff`: one login, two client IPs (2-minute buckets) | 1 |
| Q4 | `VPN-Scan`: handshake bursts | 0 |
| Q5 | `DEV-Silence`: hours with no connection messages | 2a |
| Q6 | `NET-Pivot`: firewall / FMC addresses on admin ports | 4 |
| Q7 | `NET-IOC`: Talos FMC IPs | 4 |
| Q8 | `FMC-Exec`: FMC intrusion tooling | 3 |
| Q9 | `FMC-Tunnel`: FMC fan-out to AD ports | 4 |

**Sigma** ([rules/sigma](rules/sigma)). ASA rules use a custom `product: cisco, service: asa` log source with two fields, `MessageId` and `Message`; map them in your pipeline.

| Rule | Stage | Level |
| --- | --- | --- |
| [net_cisco_asa_internal_fault.yml](rules/sigma/net_cisco_asa_internal_fault.yml) | 1 | high |
| [net_cisco_asa_startup_after_reload.yml](rules/sigma/net_cisco_asa_startup_after_reload.yml) | 1 (building block) | low |
| [net_cisco_asa_logging_or_integrity_tamper.yml](rules/sigma/net_cisco_asa_logging_or_integrity_tamper.yml) | 3 | high |
| [net_cisco_asa_capture_or_copy_off_box.yml](rules/sigma/net_cisco_asa_capture_or_copy_off_box.yml) | 3 | high |
| [net_cisco_asa_account_or_aaa_change.yml](rules/sigma/net_cisco_asa_account_or_aaa_change.yml) | 3 | medium |
| [net_cisco_asa_mgmt_opened_on_outside.yml](rules/sigma/net_cisco_asa_mgmt_opened_on_outside.yml) | 3 | high |
| [proc_creation_lnx_fmc_license_tmp_package_info.yml](rules/sigma/proc_creation_lnx_fmc_license_tmp_package_info.yml) | 3 | critical |
| [proc_creation_lnx_fmc_reverse_shell_mkfifo.yml](rules/sigma/proc_creation_lnx_fmc_reverse_shell_mkfifo.yml) | 3 | high |
| [proc_creation_lnx_fmc_cmd_jar_user_db_query.yml](rules/sigma/proc_creation_lnx_fmc_cmd_jar_user_db_query.yml) | 3 | critical |
| [proc_creation_lnx_fmc_socks_proxy_tunnel.yml](rules/sigma/proc_creation_lnx_fmc_socks_proxy_tunnel.yml) | 4 | high |
| [file_event_lnx_fmc_intrusion_artifacts.yml](rules/sigma/file_event_lnx_fmc_intrusion_artifacts.yml) | 3 | high |
| [net_connection_fmc_talos_iocs.yml](rules/sigma/net_connection_fmc_talos_iocs.yml) | 4 | high |

**Other:** [IOC list](iocs/iocs.csv) · [Fixed releases](data/fixed_releases.json) · [Triage script](scripts/asaftd_triage.py) · [Triage tests](scripts/test_triage.py) · [Pattern tests](scripts/test_patterns.py) · [Query validator](scripts/validate_queries.py) · [KQL validator](scripts/validate_kql.js) · [Link checker](scripts/check_docs.py) · [Diagram generator](scripts/build_diagrams.py) · [Changelog](CHANGELOG.md) · [License](LICENSE)

## Where to start

1. **Inventory** every ASA and FTD with SSL VPN or IKEv2 client services (`show running-config webvpn`, `show running-config crypto ikev2`, FMC > Devices > VPN > Remote Access). KQL `10` helps if Defender has discovered them.
2. **Collect before you patch**: save the read-only `show` output from [docs/response.md](docs/response.md#1-collect-before-you-touch-anything) and run `scripts/asaftd_triage.py` on it. Exit code 2 = integrity indicator: preserve and call TAC.
3. **Patch** to the December builds. Check the result with the triage script; watch for the hot fix trap.
4. **Hunt** from **2026-09-01**: top 1, classifier, `03`, `05`, `06` for your platform.
5. **Hunt the inside**: `07`, `08`, `09` (CrowdStrike / SentinelOne Q6-Q9). Fill in the firewall, FMC and VPN pool addresses first.
6. **Rotate** what the firewalls held. Rebuild anything with a stage 2a-4 finding.
7. **Schedule** the "detection" queries; keep the "hunt" ones as hunts.

## Detection coverage

| # | Behavior | Type | KQL | SPL | CrowdStrike | SentinelOne | Sigma |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Unplanned reload (startup with no reload command / failover) | Detection | Yes | Yes | Yes* | Yes* | Partial (building block) |
| 2 | Serious fiber / heap fault messages | Detection | Yes | Yes | Yes | Yes | Yes |
| 3 | Source's last contact before a crash | Hunt | Yes | Yes | n/a | n/a | n/a |
| 4 | TLS handshake bursts to the VPN service | Hunt | Yes | Yes | Yes | Yes | n/a |
| 5 | Portal path probing in proxy / WAF logs | Hunt | Yes | Yes | n/a | n/a | n/a |
| 6 | VPN session with no authentication success (131525 shape, AAA bypass) | Detection | Yes | Yes | Yes* | Yes* | n/a |
| 7 | Session from an IP that didn't authenticate (131527 / 131529 shape) | Detection | Yes | Yes | Yes* | Yes* | n/a |
| 8 | Password spray; challenge disruption (131526 shape) | Hunt | Yes | Yes | n/a | n/a | n/a |
| 9 | Logging / checkheaps / core dump changes | Detection | Yes | Yes | Yes | Yes | Yes |
| 10 | Captures and copies off the box | Detection | Yes | Yes | Yes | Yes | Yes |
| 11 | Account, enable password, AAA changes | Detection | Yes | Yes | Yes | Yes | Yes |
| 12 | Management opened on outside; boot changes | Detection | Yes | Yes | Yes | Yes | Yes |
| 13 | Management login from outside the management ranges | Detection | Yes | Yes | n/a | n/a | n/a |
| 14 | Connection messages suppressed / device silence | Hunt | Yes | Yes | Yes* | Yes* | n/a |
| 15 | Firewall / FMC / VPN pool on admin ports inside | Hunt | Yes | Yes | Yes | Yes | n/a |
| 16 | Talos FMC IOCs | Hunt | Yes | Yes | Yes | Yes | Yes |
| 17 | FMC intrusion tooling (license.tmp, reverse shell, cmd.jar, socks5.py) | Detection | Yes | Yes | Yes | Yes | Yes |
| 18 | FMC fan-out to directory / admin ports | Hunt | Yes | Yes | Yes | Yes | n/a |
| 19 | Exposure inventory / version check | Inventory | Yes | Yes | n/a | n/a | n/a |
| 20 | On-box integrity (checkheaps, LINA memory, lina_cs, firmware_update.log) | Triage | triage script | triage script | triage script | triage script | n/a |

\*CrowdStrike and SentinelOne versions correlate in fixed time buckets because neither language has a sliding-window join. Expect a few more results at bucket edges. "n/a" means the platform doesn't see that data by default or the logic needs a join it can't express cleanly.

## Telemetry you need

| Source | Why | How to get it |
| --- | --- | --- |
| ASA / FTD syslog at level 6 (informational), or the listed IDs raised | Every stage 0-3 signal | `logging trap informational` + `logging host`, or `logging message <id> level <n>` for 725001, 716001, 716038, 716039, 113039, 199005, 302013, 302014 ([C8](docs/architecture-guide.md#c8-syslog-pipeline)). Sentinel: Cisco ASA connector (CEF) or Syslog. Splunk: Cisco ASA add-on |
| Two syslog collectors and NTP | Silence detection needs a baseline; time order matters for every join | `logging host` x2, `ntp server` |
| IdP / RADIUS / LDAP logs | Cross-check that each VPN session matches a successful login | Your IdP connector |
| EDR on inside hosts | Pivots from the firewall, FMC, VPN pool | Defender, Falcon, SentinelOne network events |
| Flow logs / NetFlow | Scans and pivots without EDR | Firewall flows, NetFlow, CIM Network_Traffic |
| Device CLI output | The only view of stage 2a | Scheduled collection + `scripts/asaftd_triage.py` |
| FMC audit / process logs | FMC intrusion tooling | FMC syslog forwarding |

## Testing and tuning notes

What has been checked, and how to rerun it:

| Check | Result | Rerun |
| --- | --- | --- |
| KQL parse, column and type check with Microsoft's Kusto.Language 12.4.1 (JS build), all 12 files against the CommonSecurityLog, Syslog, DeviceNetworkEvents, DeviceInfo and DeviceTvmSoftwareVulnerabilities schemas | 12 of 12 pass. Self-test: a planted misspelled column, syntax error and type mismatch are all caught | `npm install --no-save @kusto/language-service-next@12.4.1` then `node scripts/validate_kql.js --self-test` |
| Shared regexes (admin commands, FMC tooling, user/IP and source-IP extraction) against positive and look-alike negative log lines; every platform copy identical; every fault-ID list complete | 70 of 70 pass | `python3 scripts/test_patterns.py` |
| Triage script: version rules (incl. hot fix trap, cross-series, migrate trains, FTD hot fixes), config exposure, integrity checks, syslog logic, end-to-end exit codes on synthetic fixtures | 61 of 61 pass | `python3 scripts/test_triage.py` |
| Every regex in the SPL, CrowdStrike and SentinelOne files compiles in a PCRE-compatible engine; brackets and quotes balance | 92 of 92 pass | `pip install regex` then `python3 scripts/validate_queries.py` |
| Sigma rules parse, pass pySigma's validators (ATT&CK v20.1 tags) and convert with the Splunk backend | 12 of 12 pass, 0 issues (pySigma 2.5.0) | `sigma check rules/sigma` |
| Markdown links and table-of-contents anchors | All pass | `python3 scripts/check_docs.py` |
| Diagrams: every label fits its box | No layout warnings | `python3 scripts/build_diagrams.py` |

Not checkable offline: whether each query returns the right rows in your environment. SPL, CQL and PowerQuery have no offline parser, so those files are checked for regex and bracket correctness only. Field names follow the vendor schemas and default add-ons; check them against your data before scheduling anything. All test inputs are synthetic.

Tuning:

- **Reloads**: power events, hardware watchdogs and FMC deploys that need a reboot. Fill `ExcludedDevices` from a 30-day baseline. Ship both units of a failover pair so failover messages are seen.
- **VPN-NoAuth**: certificate-only and SAML groups don't always log 716038 / 113004 per login. Put them in `ExcludedGroups` (KQL) or the `NOT tunnel_group IN (...)` line (SPL).
- **VPN-Handoff**: carrier NAT and dual-stack users can show two IPs for one login.
- **DEV-Admin**: planned changes. Join to your change calendar if you can.
- **DEV-Silence**: collector outages and log rate limits. If an admin removed 302013 / 302014 on purpose, the triage script reports the `no logging message` lines.
- **Pivots**: fill `FirewallIPs`, `FmcIPs` and `VpnPools`; nothing returns until you do. LDAP / RADIUS to the servers the firewall is configured for is normal: exclude those pairs.

## Sources

- Cisco, CVE-2026-131524 advisory: <https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV>
- Cisco, SSL VPN vulnerabilities (CVE-2026-131525/-26/-27/-29): <https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x>
- Cisco, September 2026 hardening release: <https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hardening-asaftdfmc-uvpPROhN>
- Cisco, CVE-2026-76418: <https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75>
- Cisco, CVE-2026-20349: <https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-vpn-dos-dzv4mQFF.html>
- Cisco, FIRESTARTER persistence advisory: <https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-persist-CISAED25-03>
- Cisco, detection guide for continued attacks (ArcaneDoor actor): <https://sec.cloudapps.cisco.com/security/center/resources/detection_guide_for_continued_attacks>
- Cisco, event response: <https://sec.cloudapps.cisco.com/security/center/resources/asa_ftd_continued_attacks>
- Cisco Talos, FMC ongoing exploitation: <https://blog.talosintelligence.com/fmc-ongoing-exploitation>
- Cisco Talos, UAT-4356 FIRESTARTER: <https://blog.talosintelligence.com/uat-4356-firestarter/>
- Cisco Talos, ArcaneDoor (2024): <https://blog.talosintelligence.com/arcanedoor-new-espionage-focused-campaign-found-targeting-perimeter-network-devices/>
- UK NCSC, RayInitiator and LINE VIPER: <https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf>
- CISA, ED 25-03: <https://cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices>
- Rapid7, CVE-2026-131524 emergent threat response: <https://www.rapid7.com/blog/post/etr-cve-2026-131524-critical-rce-vulnerability-in-cisco-asa-and-ftd/>
- Field Effect: <https://fieldeffect.com/blog/active-exploit-of-cisco-asa-and-ftd-vpn-vulnerability>
- The Hacker News: <https://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html>, <https://thehackernews.com/2026/10/cisco-patches-actively-exploited-asa.html>
- BleepingComputer, FMC CVE-2026-20079 exploited: <https://www.bleepingcomputer.com/news/security/cisco-confirms-cve-2026-20079-secure-fmc-flaw-exploited-in-attacks/>
- Cloud Security Alliance, FMC to Qilin research note: <https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/09/CSA_research_note_cisco-fmc-qilin-ransomware_20260918-csa-styled.pdf>
- GreyNoise, ASA scanning surges ahead of disclosures: <https://www.greynoise.io/blog/scanning-surge-cisco-asa-devices>
- Cisco documentation used for the architecture and controls: full list in [docs/architecture-guide.md](docs/architecture-guide.md#6-references)

This repo holds detection content only. It has no exploit code and no request strings.

## License

[MIT](LICENSE). Use, change and share the rules freely, including in commercial tools. Keep the copyright notice. The IOCs and research summaries credit the original sources linked under [Sources](#sources).
