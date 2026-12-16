# How the 2026 ASA / FTD VPN bugs work

This page goes through each bug from August to December 2026: what Cisco says is wrong, what an attacker needs, what happens when it works or fails, and what that leaves behind. It sticks to what Cisco, CISA, Talos and the reporting vendors have published. Where the public record stops, the page says so.

![Where the 2026 ASA / FTD VPN bugs act inside the firewall](images/asaftd-attack-overlay.svg)

## Contents

- [The common ground: one process, one listener](#the-common-ground-one-process-one-listener)
- [CVE-2026-131524: VPN web server heap overflow (exploited)](#cve-2026-131524-vpn-web-server-heap-overflow-exploited)
- [The September 16 hardening release](#the-september-16-hardening-release)
- [CVE-2026-20349: Remote Access SSL VPN DoS (exploited, August)](#cve-2026-20349-remote-access-ssl-vpn-dos-exploited-august)
- [CVE-2026-76418: secondary authentication DoS (exploited, October)](#cve-2026-76418-secondary-authentication-dos-exploited-october)
- [The December SSL VPN group: CVE-2026-131525, -131526, -131527, -131529](#the-december-ssl-vpn-group-cve-2026-131525--131526--131527--131529)
- [The FMC branch: CVE-2026-20079 and CVE-2026-20316](#the-fmc-branch-cve-2026-20079-and-cve-2026-20316)
- [What we don't know](#what-we-dont-know)

## The common ground: one process, one listener

On ASA, and inside FTD, almost everything runs in one process called LINA: the data plane, the VPN head end, AAA, the CLI and the syslog engine. Talos describes FIRESTARTER, the 2026 implant, as living inside LINA, which it calls a core part of both ASA and FTD.

Remote access VPN puts a TLS listener on the outside interface, normally on 443. Two configurations open it:

| Feature | Config line Cisco lists | Check |
| --- | --- | --- |
| SSL VPN (clientless portal and Secure Client over TLS) | `webvpn` with `enable <interface>` | `show running-config webvpn` |
| IKEv2 remote access with client services | `crypto ikev2 enable <interface> client-services port <port>` | `show running-config crypto ikev2` |

On FTD you enable the same thing in FMC (Devices > VPN > Remote Access) or FDM (Remote Access VPN).

Behind that listener is the VPN web server: it serves the portal, the Secure Client download and update paths, and the login flow. The login flow hands off to the AAA engine, which runs the tunnel group's authentication (LOCAL, LDAP, RADIUS, SAML, certificate) and any secondary authentication or MFA challenge. Every bug on this page sits somewhere on that path.

Two consequences shape all the detection in this repo:

1. **Nothing in front of the ASA sees the request.** The VPN TLS session ends on the ASA, so a WAF or proxy in front of it sees encrypted bytes. The ASA itself doesn't log HTTP request lines. The exploit request is invisible.
2. **Code that runs in LINA runs as root and owns the box.** It can read every key and password the firewall holds, change what it logs, and reach the inside network from the firewall's own addresses.

So the evidence is the firewall's reaction: crashes, odd login sequences, missing log messages, unexpected configuration changes, and connections from the firewall to places it shouldn't go.

## CVE-2026-131524: VPN web server heap overflow (exploited)

| Item | Detail |
| --- | --- |
| Advisory | [cisco-sa-asaftd-vpn-rce-r4rHZ4QV](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV), published 2026-12-16 |
| Score | CVSS 3.1 10.0, `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` |
| Weakness | CWE-122 heap-based buffer overflow. Cisco: "improper handling of an internal buffer" |
| Bug ID | CSCwu17860 |
| Auth needed | None. Crafted HTTP requests to the VPN web server |
| Outcome | Code execution as root, or a crash and reload (DoS) |
| Preconditions | Affected release plus SSL VPN or IKEv2 client services enabled |
| Workaround | None |
| Found | While resolving a Cisco TAC support case |
| Exploited | Cisco PSIRT became aware of exploitation in November 2026 |
| Fixed in | The September 16 hardening release builds. Not named in that advisory |
| Not affected | Secure FMC, cloud-delivered firewall, cdFMC |
| CISA KEV | Added 2026-12-16, federal due date 2026-12-19, with forensic triage required |

What the attacker does: sends HTTP requests to the VPN web server that make it mishandle an internal heap buffer. A heap overflow that lands gives code execution inside LINA as root. One that doesn't land corrupts memory and the process dies, which on ASA means the whole device reloads.

What that leaves behind:

- **On failure**: an unplanned reload. Syslog shows a `199005 Startup begin` with no `199001` reload command and no failover switch before it, and the device has a crash file (`show crashinfo`). You may see one of the serious internal error messages first (fiber scheduler or heap messages in the 716xxx range, or 199010 / 199011).
- **On success**: possibly nothing in the logs at all. What a root-level implant on ASA did in earlier campaigns (see [post-exploitation](post-exploitation.md)) is the guide: suppressed syslog IDs, checkheaps switched off, extra executable memory in LINA, CLI commands run on the attacker's behalf, AAA bypassed for the attacker's devices, captures and config copied out.

Why it matters that the fix came first: the bug was fixed in builds released September 16 as part of a hardening release with grouped CVEs. It had no CVE of its own until December. An ASA that wasn't upgraded to a September build or later has been exposed to an exploited, unauthenticated root RCE since at least November without a CVE to flag it. The hunt window for this repo starts at September 1 for that reason.

## The September 16 hardening release

[cisco-sa-hardening-asaftdfmc-uvpPROhN](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hardening-asaftdfmc-uvpPROhN) (rated Critical) fixes issues Cisco found through its own security review and testing, which it says included frontier AI models. It lists eight CWE groups as CVE-2026-20329 through CVE-2026-20336. The top score is 9.9 (`AV:N/AC:L/PR:L`, so those need a low-privilege login). The advisory names no bug IDs. Cisco says two exploited CWE-284 issues it covers are the separate FMC advisories (CVE-2026-20316 and CVE-2026-20079, below).

The detail that matters most for triage is in the ASA fixed-release table. Cisco lists August hot fix builds as **affected**, even where their build number is higher than the first fixed release. For example, 9.20.4.235 is affected and 9.20.4.49 is fixed. Anyone who installed an August hot fix for CVE-2026-20349 has to install the September release anyway. See [version-check.md](version-check.md).

## CVE-2026-20349: Remote Access SSL VPN DoS (exploited, August)

[cisco-sa-asaftd-vpn-dos-dzv4mQFF](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-asaftd-vpn-dos-dzv4mQFF.html), published 2026-08-11 and updated 2026-09-16. CVSS 8.6 (`A:H` only), CWE-244, bug CSCwv96220. Insufficient error checking when processing HTTP requests to the Remote Access SSL VPN service lets an unauthenticated attacker force a reload. Affected configurations: IKEv2 client services, SSL VPN, and on FTD also Zero Trust Network Access (`zero-trust enable`). Cisco became aware of exploitation in August, released hot fixes, then replaced them with the September releases. CISA KEV: added 2026-08-11, due 2026-08-14. Snort rules 46897 and 59654 are listed on the advisory.

Evidence: unplanned reloads, the same as a failed 131524 attempt. From the firewall's logs alone you can't tell the two apart.

## CVE-2026-76418: secondary authentication DoS (exploited, October)

[cisco-sa-asaftd-tunnel-dos-s6mgkb75](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75), published 2026-10-28. CVSS 8.6, CWE-690, bug CSCwx26625. Cisco's description: "logic errors when secondary authentication is configured on a tunnel group". An unauthenticated attacker sends a crafted request to the SSL VPN login and the device reloads. A successful login isn't needed to reach the code.

Vulnerable when SSL VPN is enabled and any tunnel group, including `DefaultWEBVPNGroup`, has `secondary-authentication-server-group`. Cisco's mitigations, which it says aren't true workarounds:

- If `DefaultWEBVPNGroup` doesn't use secondary authentication: `no tunnel-group-list enable` under `webvpn`. Users then need to know their connection profile name.
- If it does: `no secondary-authentication-server-group` on that group. Cisco notes this lowers the VPN's security.

Cisco became aware of exploitation in October. CISA KEV: added 2026-10-29, due 2026-11-01. Found by Eric Fernald while resolving a TAC case.

Its fixed builds (for example 9.20.4.50 and 9.22.3.200) are separate from both the September and December tables. That's why [version-check.md](version-check.md) checks each advisory on its own.

## The December SSL VPN group: CVE-2026-131525, -131526, -131527, -131529

[cisco-sa-asaftd-authbypass-h79qD82x](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x), published 2026-12-16, rated High. Cisco isn't aware of exploitation. The September builds do **not** fix these.

| CVE | CVSS | Bug | What goes wrong |
| --- | --- | --- | --- |
| CVE-2026-131525 | 7.4 | CSCww34305 | A failed password attempt can leave a stale authentication handle. The attacker reuses it later to connect without authenticating |
| CVE-2026-131527 | 6.8 (UI:R) | CSCwu42507 | An attacker references another user's staged authentication handle and takes over their login in progress |
| CVE-2026-131526 | 5.3 | CSCwu42507 | Predictable login request fields let an attacker cancel another user's password or MFA challenge (DoS) |
| CVE-2026-131529 | 5.3 | CSCwx84192 | Insufficient string comparison lets an attacker take over another user's pending VPN session |

Cisco lists CWE-1259, CWE-1294 and CWE-187 for the group without mapping each one. Credits: Ilyass El Hadi (Armadin) and Himanshu Anand (watchTowr).

Exposure: SSL VPN enabled and at least one tunnel group using an authentication method with interactive follow-up steps (LDAP, RADIUS, LOCAL). **Not affected** if every tunnel group, `DefaultWEBVPNGroup` included, uses certificate authentication with SCEP enrollment disabled. That exemption doesn't apply to 131524.

What they'd leave behind if someone uses them, and what this repo hunts for (`VPN-NoAuth`, `VPN-Handoff`, `VPN-Disrupt`):

- **131525**: a VPN session start (`716001` WebVPN, `113039` AnyConnect) for a user and IP with no authentication success (`716038`, `113004`, `113012`) before it, and often a reject (`716039`, `113005`, `113015`) from the same IP first.
- **131527 / 131529**: a user authenticates from one IP and, within moments, a session for that user starts from a different IP that never authenticated.
- **131526**: a user's login succeeds or keeps failing while other IPs collect rejects for the same user.

The same "session without authentication" shape is what LINE VIPER's "AAA bypass for actor devices" looks like from outside, so the `VPN-NoAuth` signal is worth running even where these four are patched.

## The FMC branch: CVE-2026-20079 and CVE-2026-20316

Secure Firewall Management Center isn't affected by any of the VPN bugs above. It manages FTD, though, so a compromised FMC holds every managed device's configuration and is a second way to the same firewalls. In 2026:

- **CVE-2026-20316** (CVSS 5.3): static credentials for a low-privilege FMC account. Disclosed and listed as exploited on 2026-07-29. CISA KEV due 2026-08-01.
- **CVE-2026-20079** (CVSS 10.0): FMC web interface authentication bypass, caused by "an improper system process" created at boot. It lets an unauthenticated attacker run scripts as root. Fixed and disclosed in March 2026. Cisco said on 2026-09-09 that it became aware of exploitation in August. CISA KEV added 2026-09-09, due 2026-09-12.

Talos describes three clusters using them. Details and detections are in [fmc-branch.md](fmc-branch.md).

## What we don't know

As of 2026-12-16:

- Who exploited CVE-2026-131524, how many devices were hit, and when it started. Cisco gives "November" for when it became aware, nothing more.
- Whether successful exploitation planted anything persistent. Cisco hasn't published indicators for this bug.
- The vulnerable code path in detail. There's no public write-up or proof of concept that this repo is aware of. This repo has no exploit code and no request strings.
- How exploitation relates to the GreyNoise-style scanning surges that came before past ASA disclosures. Scanning is constant, so it isn't evidence by itself.

Treat everything in the [post-exploitation](post-exploitation.md) page as "what root-level ASA implants have done before", not as confirmed 131524 tradecraft.
