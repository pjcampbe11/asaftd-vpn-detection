# Version check: is this firewall fixed?

Three separate fixed-release tables apply to ASA and FTD VPN head ends in late 2026. A build can be fixed for one and not the others. Check each one, and confirm with Cisco's [Software Checker](https://sec.cloudapps.cisco.com/security/center/softwarechecker.x).

`scripts/asaftd_triage.py` applies everything on this page to a saved `show version` and `show running-config`. The tables live in [`data/fixed_releases.json`](../data/fixed_releases.json).

![The version trap](images/version-trap.svg)

## Contents

- [The three groups](#the-three-groups)
- [ASA first fixed releases](#asa-first-fixed-releases)
- [FTD first fixed releases](#ftd-first-fixed-releases)
- [The hot fix trap](#the-hot-fix-trap)
- [Is the vulnerable feature on?](#is-the-vulnerable-feature-on)
- [Running the check](#running-the-check)

## The three groups

| Group | CVEs | Exploited | Source |
| --- | --- | --- | --- |
| SEPT | CVE-2026-131524 (RCE), CVE-2026-20349 (DoS), CVE-2026-20329 to -20336 | 131524 since Nov, 20349 since Aug | [Sept 16 hardening](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hardening-asaftdfmc-uvpPROhN), [131524](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV), [20349](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-vpn-dos-dzv4mQFF.html) |
| OCT | CVE-2026-76418 (DoS) | Since Oct | [cisco-sa-asaftd-tunnel-dos-s6mgkb75](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75) |
| DEC | CVE-2026-131525, -131526, -131527, -131529 | No | [cisco-sa-asaftd-authbypass-h79qD82x](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x) |

## ASA first fixed releases

ASA prints versions as `9.20(4)49`. Advisories write `9.20.4.49`. They're the same build.

| Train | SEPT (131524, 20349) | OCT (76418) | DEC (131525 group) |
| --- | --- | --- | --- |
| 9.16 and earlier | 9.16.4.103 | 9.16.4.104 | Migrate |
| 9.18 | 9.18.4.94 | 9.18.4.96 | Migrate |
| 9.19 | Migrate (no fix listed) | not listed | Migrate |
| 9.20 | 9.20.4.49 | 9.20.4.50 | **9.20.4.54** |
| 9.22 | 9.22.3.26 | 9.22.3.200 | **9.22.3.50** |
| 9.23 | 9.23.1.47 | 9.23.1.48 | Migrate |
| 9.24 | 9.24.1.26 | 9.24.1.27 or 9.24.10.1 | **9.24.10.3** |

Builds Cisco lists as affected August hot fixes, so not fixed for SEPT whatever the number: 9.18.4.135, 9.20.4.235, 9.22.3.191, 9.23.1.195, 9.23.1.211, 9.24.1.155, 9.24.1.221.

## FTD first fixed releases

| Train | SEPT (131524, 20349) | OCT (76418) | DEC (131525 group) |
| --- | --- | --- | --- |
| 7.0 and earlier | 7.0.10 | 7.0.11 | Migrate |
| 7.2 | 7.2.12 | 7.2.13 | Migrate |
| 7.3 | Migrate (no fix listed) | not listed | Migrate |
| 7.4 | 7.4.8 | 7.4.9 | Hot fix 7.4.12-HZ-3, or 7.4.13 (January 2027) |
| 7.6 | 7.6.6 | 7.6.7 | Hot fix 7.6.10-ES-1, or 7.6.11 (January 2027) |
| 7.7 | 7.7.13 | 7.7.14 | Migrate |
| 10.0 | 10.0.2 | 10.0.3 | Migrate |
| 10.1 | 10.1.0 | 10.1.1 | Hot fix 10.1.1-F-2 (Secure Firewall 200 Series) or 10.1.1-E-1 (other platforms) |

FTD's `show version` doesn't list installed hot fixes. Confirm them in FMC.

**Where to land today** (Dec 16, 2026) if you want all three groups closed: ASA 9.20.4.54, 9.22.3.50 or 9.24.10.3; FTD 7.4.12 + HZ-3 or 7.6.10 + ES-1, or 10.1.1 with the hot fix for your platform. For 9.22.3.50 against the October fix 9.22.3.200, see the next section.

## The hot fix trap

ASA interim and hot fix builds use their own numbering: `.1xx` and `.2xx`. A higher number doesn't mean a newer fix:

- **Listed hot fix builds are affected.** The September advisory says anyone on one of the hot fix builds above must install the first fixed release, even where the hot fix number is higher (9.20.4.235 vs 9.20.4.49). Those hot fixes came out in August, before the September, October and December fixes, so the triage script treats them as affected for all three groups.
- **Cross-series comparisons are unknown.** The October fix for 9.22 is 9.22.3.200; the December fix is 9.22.3.50. The numbers alone don't tell you whether .50 contains the .200 fix. The triage script reports `VERIFY`, never `FIXED`, when the running build and the first fixed build are in different hundred-series on the same maintenance line. Check the Software Checker.
- **Same series is simple.** Both under .100, or both in the same .1xx block: equal or higher is fixed.
- **Later maintenance lines count as fixed.** 9.24.10.3 is above every 9.24.1.x fix.
- **"Migrate" trains are affected on every build.**

## Is the vulnerable feature on?

| Group | Exposed when | Look for in `show running-config` |
| --- | --- | --- |
| SEPT | SSL VPN or IKEv2 client services (20349 also: FTD ZTNA) | `webvpn` + `enable <if>`; `crypto ikev2 enable <if> client-services`; `zero-trust enable` |
| OCT | SSL VPN and secondary auth on any tunnel group, `DefaultWEBVPNGroup` included | `secondary-authentication-server-group` under `tunnel-group ... general-attributes` |
| DEC | SSL VPN and any tunnel group that isn't certificate-only with SCEP off | `authentication aaa` / no `authentication` line, LDAP / RADIUS / LOCAL server groups, `scep-enrollment enable` |

`DefaultWEBVPNGroup` always exists. If your config has no lines for it, it uses AAA against the local database, which counts as interactive authentication for DEC.

A feature being off lowers the risk now. It doesn't tell you whether the box was exposed earlier. Check config history and backups for the hunt window.

## Running the check

Collect read-only output from each device (see [response.md](response.md#1-collect-before-you-touch-anything)), save it as text, then:

```
python3 scripts/asaftd_triage.py --dir saved/vpn-edge-01 --syslog exports/vpn-edge-01.log
python3 scripts/asaftd_triage.py --dir saved/vpn-edge-01 --json > vpn-edge-01.json
```

Example output against the synthetic exposed fixture in `tests/fixtures/asa_exposed`:

```
EXPOSURE
  September 16 hardening release       release: AFFECTED 9.20.4.235 is a pre-September hot fix build Cisco lists as affected; ...
  CVE-2026-76418 (October 28)          release: AFFECTED ...  | config: EXPOSED - secondary authentication on CORP-VPN
  December 16 SSL VPN advisory         release: AFFECTED ...  | config: EXPOSED - interactive auth (...) on CORP-VPN,DefaultWEBVPNGroup
  management open on an outside interface: http 0.0.0.0 0.0.0.0 outside
```

Exit codes: 0 nothing found, 1 exposure or log findings, 2 an integrity indicator.
