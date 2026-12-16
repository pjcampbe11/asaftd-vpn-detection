// =====================================================================================
// Cisco ASA / FTD VPN (CVE-2026-131524 and the 2026 ASA/FTD/FMC set) - CrowdStrike Falcon hunts
// Platform : Falcon Next-Gen SIEM / Advanced Event Search (CrowdStrike Query Language, LogScale)
// Note     : The firewall itself has no Falcon sensor. Q1-Q5 and Q8 need ASA / FTD (and FMC)
//            syslog ingested into NG-SIEM through a data connector. The message ID is parsed
//            out of @rawstring here, so the queries don't depend on a specific parser. Device
//            name: this file uses observer.hostname; if your parser doesn't set it, swap in
//            the field it does set (host.name, @source, ...).
//            Q6, Q7 and Q9 use Falcon sensor network events on your internal hosts, which is
//            where a pivot from the firewall or FMC shows up.
//            LogScale has no sliding-window join, so time correlation is done in buckets.
//            Expect a few more false positives at bucket edges than the KQL/SPL versions.
// Each query is separated by a ===== banner. Run them one at a time.
// =====================================================================================


// ===== Q1 - TOP 1: VPN head-end integrity, labelled by stage (DETECTION) ===============
// VPN-Reload: a startup (199005) in an hour with no reload command (199001 / 'reload' in
// 111008/111010) and no failover switch (104001/104002). VPN-Fault: serious fiber / heap
// errors. DEV-Admin: commands touching logging, checkheaps, core dumps, accounts / AAA,
// captures, copies off the box, or management on outside.
@rawstring=/%(?<plat>ASA|FTD)-(?<sev>\d)-(?<msg_id>\d{6}):\s?(?<msg_text>.*)/
| msg_id=/^(199005|199001|104001|104002|111008|111010|199010|199011|7165(05|07|08|09|10|15|16|19|22|28))$/
| case {
    msg_id=/^(199010|199011|7165(05|07|08|09|10|15|16|19|22|28))$/ | Signal:="VPN-Fault";
    msg_id=/^(111008|111010)$/ msg_text=/(no logging|logging message \d+ level|logging (trap|buffered|host) |checkheaps|coredump|username \S+ (password|privilege)|enable password|aaa (authentication|authorization)|\bcapture \S+|copy \S+ (tftp|ftp|scp|http|https|smb):|boot system|config-register|(http|ssh|telnet) \S+ \S+ (outside|internet|untrust))/i | Signal:="DEV-Admin";
    msg_id=/^(111008|111010)$/ msg_text=/\breload\b/i | Signal:="reload-marker";
    msg_id=/^(199001|104001|104002)$/ | Signal:="reload-marker";
    msg_id="199005" | Signal:="startup";
    * | Signal:="";
  }
| Signal!=""
| bucket(span=1h, field=[observer.hostname], function=[collect([Signal, msg_text], limit=50), count()])
| Signal=/startup|VPN-Fault|DEV-Admin/
| case {
    Signal=/startup/ Signal!=/reload-marker/ | Stage:="1-ExploitAttempt: unplanned reload (crash) - check the previous hour for a reload command too";
    Signal=/VPN-Fault/ | Stage:="1-ExploitAttempt: serious internal error - pull crashinfo";
    Signal=/DEV-Admin/ | Stage:="3-PostExploitation?: risky admin command - confirm with the change record";
    * | Stage:="";
  }
| Stage!=""
| table([_bucket, observer.hostname, Stage, Signal, msg_text], limit=1000)


// ===== Q2 - VPN-NoAuth: session started without a successful authentication (DETECTION after tuning)
// 10-minute buckets per device and user. A bucket with a session start (716001 / 113039)
// and no success (716038 / 113004 / 113012) is the CVE-2026-131525 shape when it also has a
// reject (716039 / 113005 / 113015). Exclude certificate-only and SAML tunnel groups.
@rawstring=/%(?<plat>ASA|FTD)-(?<sev>\d)-(?<msg_id>\d{6}):\s?(?<msg_text>.*)/
| msg_id=/^(716001|113039|716038|113004|113012|716039|113005|113015)$/
| case {
    msg_text=/User\s*<?(?<vpn_user>[^>\s]+?)>?\s+IP\s*<?(?<vpn_ip>[0-9a-fA-F.:]+)>?/ ;
    msg_text=/user = (?<vpn_user>[^\s:]+)/ ;
    * ;
  }
| vpn_user=*
| case {
    msg_id=/^(716001|113039)$/ | kind:="session";
    msg_id=/^(716038|113004|113012)$/ | kind:="auth_ok";
    * | kind:="reject";
  }
| bucket(span=10m, field=[observer.hostname, vpn_user], function=[collect([kind, vpn_ip], limit=20), count()])
| kind=/session/
| kind!=/auth_ok/
| case {
    kind=/reject/ | Stage:="1-ExploitAttempt: session after a reject, no auth success (CVE-2026-131525 shape)";
    * | Stage:="1-ExploitAttempt?: session without auth success (rule out cert/SAML groups)";
  }
| Signal:="VPN-NoAuth"
| table([_bucket, observer.hostname, vpn_user, vpn_ip, Stage, Signal, kind], limit=1000)


// ===== Q3 - VPN-Handoff: one login, two client IPs (HUNT) ================================
// 2-minute buckets per device and user that hold an authentication success (716038) and a
// session start, from 2+ different client IPs. Roaming clients resume with 716059, which is
// left out. The CVE-2026-131527 / -131529 shape.
@rawstring=/%(?<plat>ASA|FTD)-(?<sev>\d)-(?<msg_id>\d{6}):\s?(?<msg_text>.*)/
| msg_id=/^(716038|716001|113039)$/
| case {
    msg_text=/User\s*<?(?<vpn_user>[^>\s]+?)>?\s+IP\s*<?(?<vpn_ip>[0-9a-fA-F.:]+)>?/ ;
    msg_text=/user = (?<vpn_user>[^\s:]+)/ ;
    * ;
  }
| vpn_ip=*
| bucket(span=2m, field=[observer.hostname, vpn_user], function=[count(vpn_ip, distinct=true, as=ClientIPs), collect([vpn_ip, msg_id], limit=10)])
| test(ClientIPs >= 2)
| msg_id=/716038/
| msg_id=/716001|113039/
| Signal:="VPN-Handoff"
| Stage:="1-ExploitAttempt: session from a different IP than the one that authenticated?"
| table([_bucket, observer.hostname, vpn_user, ClientIPs, vpn_ip, Stage, Signal], limit=1000)


// ===== Q4 - VPN-Scan: TLS handshake bursts to the VPN service (HUNT) =====================
@rawstring=/%(?<plat>ASA|FTD)-(?<sev>\d)-(?<msg_id>\d{6}):\s?(?<msg_text>.*)/
| msg_id="725001"
| msg_text=/(with client|for) \S+?:(?<src_ip>[0-9a-fA-F.:]+)\//
| !cidr(src_ip, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
| bucket(span=10m, field=[src_ip], function=[count(as=Handshakes), collect([observer.hostname], limit=10)])
| test(Handshakes >= 30)
| Signal:="VPN-Scan"
| Stage:="0-Scan: handshake burst"
| table([_bucket, src_ip, Handshakes, observer.hostname, Stage, Signal], limit=1000)


// ===== Q5 - DEV-Silence: connection messages stop while other logging continues (HUNT) ==
// The ArcaneDoor actor suppressed 302013 / 302014 / 609002 / 710005 in memory.
@rawstring=/%(?<plat>ASA|FTD)-(?<sev>\d)-(?<msg_id>\d{6}):\s?(?<msg_text>.*)/
| case { msg_id=/^(302013|302014)$/ | conn:=1; * | conn:=0; }
| bucket(span=1h, field=[observer.hostname], function=[count(as=Total), sum(conn, as=Conn)])
| test(Total > 0)
| test(Conn == 0)
| Signal:="DEV-Silence"
| Stage:="2a-Compromised?: no connection messages this hour - compare with the hours around it"
| table([_bucket, observer.hostname, Total, Conn, Stage, Signal], limit=1000)


// ===== Q6 - NET-Pivot: the firewall or FMC reaching admin / directory ports (HUNT) =======
// Inbound accepts on your Falcon hosts from the firewall's own addresses or the FMC.
// Fill in the two address lists.
#event_simpleName=NetworkReceiveAcceptIP4
| in(field=RemoteAddressIP4, values=["192.0.2.1","192.0.2.2"])          // firewall inside/mgmt IPs, FMC IPs
| LocalPort=/^(22|88|135|139|389|445|636|3268|3389|5985|5986)$/
| groupBy([RemoteAddressIP4, LocalPort], function=[count(ComputerName, distinct=true, as=Hosts), collect([ComputerName], limit=50)])
| Signal:="NET-Pivot"
| Stage:="4-Pivot: firewall / FMC address reaching admin or directory ports"
| table([RemoteAddressIP4, LocalPort, Hosts, ComputerName, Stage, Signal], limit=1000)


// ===== Q7 - NET-IOC: published IOC matches (HUNT) ======================================
// Talos FMC intrusion IPs (Sept 2026). No IOCs were published for CVE-2026-131524.
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
| in(field=RemoteAddressIP4, values=["208.123.119.215","89.34.96.56","91.214.78.118","104.218.165.253","43.204.2.142"])
| Signal:="NET-IOC"
| Stage:="4-Pivot: published IOC match"
| table([@timestamp, ComputerName, #event_simpleName, RemoteAddressIP4, RemotePort, LocalPort, ContextProcessId, Stage, Signal], limit=1000)
// Firewall syslog side:
// @rawstring=/(208\.123\.119\.215|89\.34\.96\.56|91\.214\.78\.118|104\.218\.165\.253|43\.204\.2\.142)/


// ===== Q8 - FMC-Exec: Talos FMC intrusion tooling in FMC / Linux audit syslog (DETECTION) =
// package_info.pl running a planted license.tmp, the mkfifo / nc reverse shell, cmd.jar +
// OmniQuery.pl, socks5.py, the JSP web shell parameter. Needs FMC process or audit logging
// forwarded into NG-SIEM. See docs/fmc-branch.md.
@rawstring=/(package_info\.pl\s+\S*license\.tmp|license\.tmp\s+--lsm|mkfifo \/tmp\/\w+;\s*cat \/tmp\/\w+\s*\|\s*\/bin\/sh|OmniQuery\.pl\s+-db\s+mdb|java\s+-jar\s+\S*cmd\.jar|socks5\.py|F6C1F0E7)/i
| Signal:="FMC-Exec"
| Stage:="3-PostExploitation: FMC intrusion tooling (Talos)"
| table([@timestamp, @source, Stage, Signal, @rawstring], limit=1000)


// ===== Q9 - FMC-Tunnel: one FMC address fanning out to directory / admin ports (HUNT) ===
// Talos saw a SOCKS5 proxy and reverse-SSH tunnel from FMC to 389, 636, 88, 445, 135 and
// 5985 before Qilin ransomware. Port of KQL 09 Part B.
#event_simpleName=NetworkReceiveAcceptIP4
| in(field=RemoteAddressIP4, values=["192.0.2.2"])                      // FMC IPs
| LocalPort=/^(88|135|389|445|636|3268|5985)$/
| bucket(span=1h, field=[RemoteAddressIP4], function=[count(aid, distinct=true, as=Hosts), collect([LocalPort], limit=10)])
| test(Hosts >= 10)
| Signal:="FMC-Tunnel"
| Stage:="4-Pivot: FMC fanning out to directory/admin ports"
| table([_bucket, RemoteAddressIP4, Hosts, LocalPort, Stage, Signal], limit=1000)
