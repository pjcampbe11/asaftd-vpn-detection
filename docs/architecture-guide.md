# Architecture guide: ASA / FTD internals, attack overlay, reference architecture, logging

## Contents

- [1. How an ASA / FTD VPN head end is built](#1-how-an-asa--ftd-vpn-head-end-is-built)
- [2. Where each bug acts in that model](#2-where-each-bug-acts-in-that-model)
- [3. Defensive reference architecture](#3-defensive-reference-architecture)
  - [C1 Patch to the December builds](#c1-patch-to-the-december-builds)
  - [C2 Shrink the VPN surface](#c2-shrink-the-vpn-surface)
  - [C3 Strong VPN authentication](#c3-strong-vpn-authentication)
  - [C4 RAVPN threat detection](#c4-ravpn-threat-detection)
  - [C5 Management only from inside](#c5-management-only-from-inside)
  - [C6 FMC off the internet](#c6-fmc-off-the-internet)
  - [C7 Integrity checks](#c7-integrity-checks)
  - [C8 Syslog pipeline](#c8-syslog-pipeline)
  - [C9 Segment the box](#c9-segment-the-box)
- [4. Logging architecture](#4-logging-architecture)
- [5. Product notes](#5-product-notes)
- [6. References](#6-references)

## 1. How an ASA / FTD VPN head end is built

![Where the 2026 ASA / FTD VPN bugs act inside the firewall](images/asaftd-attack-overlay.svg)

| Layer | What it is | Why it matters here |
| --- | --- | --- |
| Boot chain | ROMMON, the bootloader (GRUB) and, on newer hardware, Secure Boot | RayInitiator patched GRUB on ASA 5500-X models without Secure Boot. Cisco saw no compromise on Secure Boot models |
| Platform OS | FXOS on Firepower and Secure Firewall hardware; a Linux base under ASA and FTD | FIRESTARTER persisted by editing FXOS's CSP_MOUNT_LIST |
| LINA | One process that is the ASA: data plane, VPN head end, AAA, CLI, syslog. On FTD it's the same engine with Snort alongside | Runs as root. Code here owns the device. Talos describes FIRESTARTER as running inside LINA |
| VPN web server | Inside LINA. Serves the portal, Secure Client downloads and the login flow on the TLS listener | CVE-2026-131524 and CVE-2026-20349 are here |
| AAA engine | Tunnel groups and their authentication: LOCAL, LDAP, RADIUS, SAML, certificate, secondary auth, MFA challenges | CVE-2026-76418 and the December group are here |
| Session store | Pending logins and established VPN sessions | CVE-2026-131527 and -131529 are here |
| Snort (FTD only) | Inspection engine for traffic passing through | Cisco publishes Snort rules for some of these bugs. They help when another Cisco IPS sits in front of the head end |
| Management | ASDM / CLI for ASA; FDM or FMC for FTD | FMC was attacked in 2026 through CVE-2026-20079 and CVE-2026-20316 |

Two features open the VPN web server on an interface: SSL VPN (`webvpn` + `enable <if>`) and IKEv2 remote access with client services (`crypto ikev2 enable <if> client-services port <n>`). Cisco says either one makes the device open SSL listen sockets.

## 2. Where each bug acts in that model

| Marker | Component | Bug or behaviour | Status |
| --- | --- | --- | --- |
| 1 | TLS listener on outside:443 | Reachable without authentication when SSL VPN or IKEv2 client services are on | Precondition |
| 2 | VPN web server HTTP handling | CVE-2026-131524 heap overflow (root RCE); CVE-2026-20349 error checking (DoS) | Both exploited |
| 3 | Outcome | Code as root in LINA, or a crash | 131524 |
| 4 | Device reload | Unplanned reload (199005 with no reload command) | 131524 (failed), 20349, 76418 |
| 5 | AAA engine | CVE-2026-76418 secondary auth crash (exploited); CVE-2026-131525 stale auth handle | 76418 exploited; 131525 not known exploited |
| 6 | AAA engine, challenge step | CVE-2026-131526 cancel another user's password / MFA challenge | Not known exploited |
| 7 | Pending logins / sessions | CVE-2026-131527 take over a login in progress; CVE-2026-131529 take over a pending session | Not known exploited |
| P1 | CLI, config, checkheaps, syslog | Commands run for the attacker, typed commands harvested, AAA bypass, syslog IDs suppressed in memory, checkheaps disabled, reboot on core dump | ArcaneDoor actor, 2024-2026 |
| P2 | Packet path | Packet captures, config copied out | ArcaneDoor 2024, LINE VIPER 2025 |
| P3 | Device credentials | Local users, enable password, LDAP / RADIUS secrets, certificate keys, IKE PSKs readable from root | Consequence of root |
| P4 | Boot / platform | RayInitiator (GRUB), FIRESTARTER (CSP_MOUNT_LIST) | 2025, 2026 |
| F | Secure FMC | F1 CVE-2026-20079 / -20316 access; F2 root execution and collection; F3 persistence, tunnels, ransomware | Exploited, see [fmc-branch.md](fmc-branch.md) |

Step-by-step detail per CVE: [how-it-works.md](how-it-works.md).

## 3. Defensive reference architecture

![Defensive reference architecture](images/defensive-architecture.svg)

### C1 Patch to the December builds

Patch to builds that cover the September, October and December advisories. Full tables and the hot fix trap: [version-check.md](version-check.md).

- ASA: 9.20.4.54, 9.22.3.50, 9.24.10.3. Migrate off 9.16, 9.18, 9.19, 9.23.
- FTD: 7.4.12 + HZ-3, 7.6.10 + ES-1, 10.1.1 + F-2 / E-1. Migrate off 7.0, 7.2, 7.3, 7.7, 10.0.
- An August hot fix build isn't fixed. Cisco says so in the September advisory.
- Replace ASA 5500-X hardware. It has no Secure Boot, and it's what RayInitiator was flashed to.

Steps closed: 2-7.

### C2 Shrink the VPN surface

If you don't use SSL VPN on an interface, turn it off. If you only need IKEv2 for site-to-site, re-enter `crypto ikev2 enable outside` without `client-services`. Cisco calls turning these off a temporary mitigation for 131524, not a fix.

```
webvpn
 no enable outside
```

Taking yourself out of scope for the December group means every tunnel group uses certificate-only authentication with SCEP enrollment off, `DefaultWEBVPNGroup` included:

```
tunnel-group DefaultWEBVPNGroup webvpn-attributes
 authentication certificate
webvpn
 no tunnel-group-list enable
```

Steps closed or cut: 1, 5-7.

### C3 Strong VPN authentication

- Prefer certificate plus SAML or RADIUS with MFA over LOCAL.
- Use secondary authentication only where you need it. It was the trigger for CVE-2026-76418 until patched.
- Lock down `DefaultWEBVPNGroup` so a user who lands in it gets nothing useful.
- Cross-check every VPN session against your IdP or RADIUS server ([C8](#c8-syslog-pipeline), query 03). A session with no matching success there is the `VPN-NoAuth` signal from the other side.

### C4 RAVPN threat detection

Cisco added remote access VPN threat-detection services to ASA and FTD after the 2024 password-spray wave. From Cisco's [configuration guide](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-asa/222315-configure-threat-detection-services-for.html):

```
threat-detection service invalid-vpn-access
threat-detection service remote-access-client-initiations hold-down 10 threshold 20
threat-detection service remote-access-authentication hold-down 10 threshold 20
```

Check them with `show threat-detection service`. On FTD, deploy the same lines with a FlexConfig object. They slow scanning and spray (steps 1, 5). They don't stop a single-request exploit.

### C5 Management only from inside

No ASDM, SSH or Telnet on outside. Management from a jump-host range, with AAA for admins and a unique local fallback account:

```
http server enable
http 10.20.0.0 255.255.255.0 inside
ssh 10.20.0.0 255.255.255.0 inside
aaa authentication ssh console ADMIN-RADIUS LOCAL
```

Tie every 111010 configuration message to a change record. Query 05 assumes you'll do that.

### C6 FMC off the internet

- FMC web UI on a management network only. Cisco notes that doing this reduces exposure to CVE-2026-20079 but doesn't remediate it.
- Install the 20079 / 20316 hot fixes and the September hardening release.
- Deny FMC outbound traffic by default; allow only Cisco update services and the hosts it manages.

### C7 Integrity checks

Weekly, and after any crash, collect and run the triage script:

```
show version
show running-config
show checkheaps           (five times, a minute apart)
show memory region | include lina
show kernel process | include lina_cs
dir disk0:
```

```
python3 scripts/asaftd_triage.py --dir saved/<device>
```

Compare the running-config with your last known-good backup.

### C8 Syslog pipeline

Most of the evidence in this repo is in informational (level 6) messages. Send at least that level to two collectors, with timestamps and NTP:

```
logging enable
logging timestamp
logging trap informational
logging host inside 10.20.0.15
logging host inside 10.20.0.16
ntp server 10.20.0.1
```

If volume forces you to a lower level, raise the messages this repo needs instead of the whole level. The `logging message <id> level <level>` command comes from Cisco's own ArcaneDoor detection guide:

```
logging trap notifications
logging message 725001 level notifications
logging message 716038 level notifications
logging message 716039 level notifications
logging message 113039 level notifications
logging message 716001 level notifications
logging message 199005 level notifications
logging message 302013 level notifications
logging message 302014 level notifications
```

Then alert when a device goes quiet or when 302013 / 302014 stop (query 06). The ArcaneDoor actor suppressed those IDs in memory, so the config still looked normal.

On FTD, set syslog in FMC (Devices > Platform Settings > Syslog).

### C9 Segment the box

The firewall's inside addresses and the FMC should reach only what they need: the LDAP or RADIUS servers they bind to, syslog, NTP, DNS. Deny the rest and alert on it (queries 07 and 09). Talos saw an FMC intrusion tunnel straight to LDAP, LDAPS, Kerberos, SMB, RPC and WinRM. Give the VPN pool least access too.

## 4. Logging architecture

| Source | Carries | How to get it into this repo's queries |
| --- | --- | --- |
| ASA / FTD syslog | Everything in [the triage model](triage-model.md#evidence-per-stage) | Sentinel: Cisco ASA connector (CEF into `CommonSecurityLog`) or plain syslog into `Syslog`. Splunk: Splunk Add-on for Cisco ASA (`cisco:asa`) or the FTD syslog sourcetype. CrowdStrike NG-SIEM / SentinelOne SDL: a syslog data connector; the queries parse the message ID themselves |
| IdP / RADIUS / LDAP logs | Authentication success for each VPN login | Your IdP's connector; join on user and time |
| Flow logs / NetFlow | Scans, the firewall and FMC talking inside | CIM `Network_Traffic` in Splunk; firewall `CommonSecurityLog` in Sentinel |
| EDR on inside hosts | Inbound connections from the firewall, FMC and VPN pool | Defender `DeviceNetworkEvents`, Falcon `NetworkReceiveAcceptIP4`, S1 `IP Connect` inbound |
| FMC audit and process logs | FMC-side intrusion commands | FMC syslog / audit log forwarding |
| Device CLI | Integrity: checkheaps, memory regions, `lina_cs`, `disk0:` | Scheduled collection + `scripts/asaftd_triage.py` |

## 5. Product notes

- **FTD vs ASA**: FTD runs LINA too, so the message IDs are the same with a `%FTD-` prefix. Every query here accepts both.
- **FTD hot fixes**: FTD's `show version` doesn't list hot fixes. Check FMC for HZ-3 / ES-1 / F-2 / E-1.
- **Failover pairs**: a reload on the active unit usually shows a failover message (104001 / 104002) on the peer. The reload logic counts those as planned. Ship both units' logs.
- **Clusters**: same logic, per unit.
- **Cloud-delivered Firewall, cdFMC, Secure Access**: Cisco lists them as not affected (Secure Access was fixed in the cloud).

## 6. References

Cisco advisories and guidance:

- [CVE-2026-131524: VPN Web Server RCE (cisco-sa-asaftd-vpn-rce-r4rHZ4QV)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV)
- [SSL VPN vulnerabilities, Dec 2026 (cisco-sa-asaftd-authbypass-h79qD82x)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x)
- [September 2026 hardening release (cisco-sa-hardening-asaftdfmc-uvpPROhN)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hardening-asaftdfmc-uvpPROhN)
- [CVE-2026-76418: SSL VPN tunnel DoS (cisco-sa-asaftd-tunnel-dos-s6mgkb75)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75)
- [CVE-2026-20349: Remote Access SSL VPN DoS (cisco-sa-asaftd-vpn-dos-dzv4mQFF)](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-vpn-dos-dzv4mQFF.html)
- [Continued Evolution of Persistence Mechanism (FIRESTARTER, cisco-sa-asaftd-persist-CISAED25-03)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-persist-CISAED25-03)
- [Event response: Continued attacks against Cisco firewalls](https://sec.cloudapps.cisco.com/security/center/resources/asa_ftd_continued_attacks)
- [Detection guide for continued attacks (ArcaneDoor actor)](https://sec.cloudapps.cisco.com/security/center/resources/detection_guide_for_continued_attacks)
- [ASA forensic data collection procedures](https://sec.cloudapps.cisco.com/security/center/resources/forensic_guides/asa_forensic_investigation.html)
- [Cisco Software Checker](https://sec.cloudapps.cisco.com/security/center/softwarechecker.x)
- [Cisco Secure Firewall ASA Series Syslog Messages](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog.html)
- [Configure threat detection for remote access VPN on ASA](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-asa/222315-configure-threat-detection-services-for.html)
- [Recommendations against password spray on RAVPN](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-threat-defense/221806-password-spray-attacks-impacting-custome.html)

Government and research:

- [CISA ED 25-03](https://cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices) and [core dump and hunt instructions](https://www.cisa.gov/news-events/directives/supplemental-direction-ed-25-03-core-dump-and-hunt-instructions)
- [NCSC: RayInitiator and LINE VIPER](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf)
- [Cisco Talos: ArcaneDoor (2024)](https://blog.talosintelligence.com/arcanedoor-new-espionage-focused-campaign-found-targeting-perimeter-network-devices/)
- [Cisco Talos: UAT-4356 FIRESTARTER (2026)](https://blog.talosintelligence.com/uat-4356-firestarter/)
- [Cisco Talos: FMC ongoing exploitation (2026)](https://blog.talosintelligence.com/fmc-ongoing-exploitation)
