# Secure FMC branch: CVE-2026-20079 and CVE-2026-20316

Secure Firewall Management Center isn't affected by the VPN bugs in this repo. It's here because it manages FTD: a compromised FMC holds every managed firewall's configuration and can push changes to them. In 2026 it was attacked by a state-linked cluster and a ransomware affiliate in the same months the ASA / FTD VPN bugs were.

![Secure FMC intrusion chain](images/fmc-pivot-chain.svg)

## Contents

- [The bugs](#the-bugs)
- [What Talos saw](#what-talos-saw)
- [Indicators](#indicators)
- [Detections](#detections)
- [Response](#response)

## The bugs

| CVE | CVSS | What | Timeline |
| --- | --- | --- | --- |
| CVE-2026-20316 | 5.3 | Static credentials for a low-privilege account let a remote attacker log in. Chained with other FMC flaws to escalate | Disclosed and flagged as exploited 2026-07-29; KEV due 2026-08-01 |
| CVE-2026-20079 | 10.0 | Web interface authentication bypass from an improperly created boot-time process. Unauthenticated scripts run as root | Fixed and disclosed March 2026; Cisco updated the advisory on 2026-09-09 to say it learned of exploitation in August; KEV 2026-09-09, due 2026-09-12 |

Cisco added the same `/var/tmp/license.tmp` indicator to both advisories in July, before it confirmed 20079 was exploited. Fixes: the FMC hot fixes for both, then the September 16 hardening release. Keeping the FMC interface off the internet reduces exposure but doesn't fix the bug.

## What Talos saw

From [Cisco Talos, published 2026-09-09](https://blog.talosintelligence.com/fmc-ongoing-exploitation):

| Cluster | Way in | What it did |
| --- | --- | --- |
| UAT-12197 | CVE-2026-20079 | JSP web shell `home.jsp` in the CSM Tomcat webroot (a Base64 parameter named `F6C1F0E7` carries a class name). Dropped `cmd.jar` to run commands with `/bin/sh -c`. Ran `OmniQuery.pl -db mdb` to pull user names and auth data |
| UAT-11823 (overlaps with Sandworm tooling) | CVE-2026-20079 or CVE-2026-20316 | Overwrote `license.tmp` with a Makeself package holding a Netcat reverse shell, run as root through `package_info.pl --lsm`. Two bash scripts harvested managed-device configurations into archives. Deployed a Cyclops Blink variant: `/etc/init.d/` persistence, DNS-over-HTTPS, file transfer, credential harvesting, scanning, packet sniffing |
| UAT-11988 (Qilin affiliate) | CVE-2026-20316 | Recon with built-in FMC tooling through a malicious `license.tmp`: host names, IPs, AD service-account and MySQL credentials, domain account info. Exfiltrated over HTTP GET. Tunnelled with `socks5.py` and reverse SSH to 389, 636, 88, 445, 135 and 5985. Then Impacket, Invoke-TheHash, custom AV killers and Qilin ransomware |

Talos listed Snort SIDs 66075-66080 (CVE-2026-20079), 66883 (CVE-2026-20316) and 66960-66961 (malware).

## Indicators

All in [`iocs/iocs.csv`](../iocs/iocs.csv):

- IPs: `208.123.119[.]215`, `89.34.96[.]56`, `91.214.78[.]118` (UAT-11823 C2), `104.218.165[.]253` (CVE-2026-20079 scanner), `43.204.2[.]142` (UAT-11988 source)
- SHA-256: `home.jsp` b037f45e..., `cmd.jar` db491181..., Cyclops Blink variant 6f98add5...
- Paths and commands: `/var/tmp/license.tmp`, `/usr/local/sf/bin/package_info.pl /var/tmp/license.tmp --lsm`, `mkfifo` / `nc` reverse shell to port 3090, `socks5.py`, `/etc/init.d/` scripts

Talos publishes the full set at [github.com/Cisco-Talos/IOCs](https://github.com/Cisco-Talos/IOCs).

## Detections

FMC is a hardened appliance that doesn't run third-party EDR, so most of what you'll see is on the network and on the hosts it talks to.

| Signal | What | Where |
| --- | --- | --- |
| `FMC-Exec` | The commands above in FMC or Linux audit syslog (if you forward it) | KQL 09 A, SPL 09 A, CrowdStrike Q8, SentinelOne Q8; Sigma `proc_creation_lnx_fmc_*` |
| files | `home.jsp`, `cmd.jar`, `socks5.py`, `/var/tmp/license.tmp` | Sigma `file_event_lnx_fmc_intrusion_artifacts` |
| `FMC-Tunnel` | One FMC address reaching 10+ inside hosts on directory and admin ports in an hour | KQL 09 B, SPL 09 B, CrowdStrike Q9, SentinelOne Q9 |
| `NET-Pivot` | FMC addresses on admin ports at all | KQL / SPL 07, CrowdStrike / SentinelOne Q6 |
| `NET-IOC` | Talos IPs anywhere | KQL / SPL 08, CrowdStrike / SentinelOne Q7, Sigma `net_connection_fmc_talos_iocs` |

The most reliable one is the inside view: an FMC has no business opening Kerberos, SMB or WinRM sessions to a domain controller. Fill the FMC address list in `07` and `09` and that becomes a quiet, high-signal detection.

## Response

1. Hot fixes for 20079 and 20316, then the September hardening release.
2. Check for the files and commands above (Cisco TAC can help with the appliance shell).
3. Treat managed-device configurations as disclosed: rotate VPN secrets, certificates and keys on every FTD the FMC manages.
4. Rotate the AD service accounts and database credentials FMC uses; check them for use elsewhere.
5. Hunt the inside network for the tunnelled ports and the Qilin precursors (Impacket, Invoke-TheHash, AV killers).
6. Put the FMC interface on a management network only, and deny its outbound traffic by default ([architecture guide C6](architecture-guide.md#c6-fmc-off-the-internet)).
