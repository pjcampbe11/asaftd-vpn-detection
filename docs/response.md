# Response and remediation

Order matters on a firewall. A reboot or upgrade clears in-memory implants and the evidence they leave, and LINE VIPER rebooted the box when someone tried to take a core dump. Collect first, then patch.

## Contents

- [1. Collect before you touch anything](#1-collect-before-you-touch-anything)
- [2. Decide what you're dealing with](#2-decide-what-youre-dealing-with)
- [3. Patch](#3-patch)
- [4. Rotate](#4-rotate)
- [5. Rebuild if compromised](#5-rebuild-if-compromised)
- [6. Hunt the inside](#6-hunt-the-inside)
- [7. Keep watching](#7-keep-watching)

## 1. Collect before you touch anything

On every exposed ASA / FTD VPN head end, from a console or SSH session, saved to a file per device. These commands are read-only.

```
show version
show running-config
show checkheaps                       (repeat once a minute, five times in total)
show memory region | include lina
show kernel process | include lina_cs
dir disk0:
show crashinfo
show logging
show vpn-sessiondb summary
show vpn-sessiondb anyconnect
show threat-detection service
show tech-support                     (large; save it for TAC)
```

On FTD, run them from the FTD CLI (`>`); `show running-config` there shows the LINA configuration. Some commands need `system support diagnostic-cli`.

Then:

1. Save the output and run `python3 scripts/asaftd_triage.py --dir <folder> --syslog <export>`. Exit code 2 means an integrity indicator: stop and go to step 5 with TAC.
2. Export syslog for the device from your SIEM from **2026-09-01** forward (2026-08-01 to include CVE-2026-20349).
3. If anything is suspicious, follow Cisco's [ASA forensic data collection procedure](https://sec.cloudapps.cisco.com/security/center/resources/forensic_guides/asa_forensic_investigation.html) and CISA's [core dump and hunt instructions](https://www.cisa.gov/news-events/directives/supplemental-direction-ed-25-03-core-dump-and-hunt-instructions) before reloading. Expect the device might reboot during a core dump. That's itself a finding.
4. Open a TAC case for any crash in the window, any integrity finding, or anything the scripts can't explain. Use the ArcaneDoor keyword if the integrity checks fail.

## 2. Decide what you're dealing with

| What you found | Stage | Action |
| --- | --- | --- |
| Fixed release, feature off, nothing in logs | none | Patch any remaining groups, keep watching |
| Exposed, unpatched, nothing in logs | 2b | Patch now, rotate VPN-facing secrets, keep hunting. No evidence isn't proof |
| Unplanned reloads or internal faults in the window | 1 | TAC case with crashinfo; treat as exploit attempts; rotate everything the device held; consider rebuild |
| Sessions without auth, hand-offs | 1 | Identify the accounts, kill sessions (`vpn-sessiondb logoff`), reset passwords, check what they touched inside |
| Risky admin commands nobody owns | 3 | Treat as compromise. Rebuild |
| Integrity check failed | 2a | Treat as compromise. Preserve, TAC, rebuild |
| Firewall / FMC addresses on admin ports inside | 4 | Incident response for the inside network, plus rebuild of the device |

## 3. Patch

See [version-check.md](version-check.md) for the full tables and the hot fix trap. In short:

- ASA to 9.20.4.54, 9.22.3.50 or 9.24.10.3 (covers September and December). Trains 9.16, 9.18, 9.19 and 9.23 have no December fix: migrate.
- FTD 7.4 to 7.4.12 with hot fix HZ-3; 7.6 to 7.6.10 with ES-1; 10.1.1 with F-2 or E-1. FTD 7.0, 7.2, 7.3, 7.7 and 10.0: migrate.
- An August hot fix build (9.20.4.235 and similar) is **not** fixed, whatever the number says.
- If you can't patch today: turn off SSL VPN and IKEv2 client services where they aren't needed. That's a temporary mitigation for 131524. For 76418, apply Cisco's tunnel-group-list or secondary-auth mitigation. For the December group, certificate-only tunnel groups with SCEP off (including `DefaultWEBVPNGroup`) take you out of scope.
- FMC: install the CVE-2026-20079 / CVE-2026-20316 hot fixes and the September hardening release.
- End-of-support hardware (ASA 5500-X without Secure Boot) can't be fixed properly. Replace it.

## 4. Rotate

Anything the firewall held should be considered exposed on a device that was vulnerable during the window, and must be rotated on one with any stage 1-4 finding:

- Local user passwords and the enable password
- LDAP bind accounts and RADIUS shared secrets the ASA uses (and check those directory accounts for logons from unusual places)
- Identity certificates and their private keys (re-enroll; revoke the old ones)
- IKE pre-shared keys for site-to-site tunnels
- SNMP communities / SNMPv3 credentials
- VPN users who connected during suspicious windows
- On FMC: admin accounts, any AD service account FMC uses, MySQL credentials, managed-device registration keys

## 5. Rebuild if compromised

Cisco's guidance when compromise is suspected:

1. Treat all configuration on the device as untrusted.
2. Upgrade to a fixed release.
3. Reset to factory defaults (`configure factory-default`, or `write erase` then `reload` on ASA).
4. Rebuild from a known-good configuration, with new passwords, certificates and keys.
5. For FIRESTARTER, Talos' main mitigation is a reimage. A hard power-off removes its transient persistence; a graceful reload doesn't.
6. Before putting it back, run the integrity checks again and compare with your baseline.

## 6. Hunt the inside

A root implant on the firewall has the inside network one hop away, and FMC intrusions in 2026 went straight for AD.

- Run KQL / SPL `07` and CrowdStrike / SentinelOne `Q6`: firewall and FMC addresses on admin and directory ports.
- Run `09` and `Q8` / `Q9` for the FMC branch.
- Check the LDAP / RADIUS bind accounts for use from anywhere other than the firewalls.
- Check the VPN pool for sessions that line up with the `VPN-NoAuth` and `VPN-Handoff` results, and what those addresses reached.
- Look for the Talos FMC IOCs (`08`, `iocs/iocs.csv`).

## 7. Keep watching

- Schedule `00_top1_vpn_headend_integrity` and `05` as detections. They'll catch the next VPN-service bug too.
- Schedule `06` (silence) hourly once you've baselined it.
- Run the integrity checks weekly and after any crash ([architecture guide C7](architecture-guide.md#c7-integrity-checks)).
- Enable the RAVPN threat-detection services ([C4](architecture-guide.md#c4-ravpn-threat-detection)).
