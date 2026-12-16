// =====================================================================================
// Cisco ASA / FTD VPN (CVE-2026-131524 and the 2026 ASA/FTD/FMC set) - SentinelOne hunts
// Platform : Singularity Data Lake, PowerQuery syntax
// Note     : The firewall has no SentinelOne agent. Q1-Q5 and Q8 need ASA / FTD (and FMC)
//            syslog ingested into SDL (raw text in `message`, device in `serverHost`; adjust
//            if your parser names them differently). The message ID is parsed on the fly.
//            Q6, Q7 and Q9 use Deep Visibility network events on your internal hosts.
//            Functions used (parse, timebucket, estimate_distinct, matches, ternary let,
//            array_agg_distinct) follow the PowerQuery reference; confirm against your SDL
//            version before scheduling. Time correlation is done in buckets.
// Each query is separated by a ===== banner. Paste one at a time.
// =====================================================================================


// ===== Q1 - TOP 1: VPN head-end integrity (DETECTION) ===================================
(message contains '%ASA-' or message contains '%FTD-')
| parse "%$plat$-$sev$-$msg_id$: $msg_text$" from message
| filter msg_id in ('199005','199001','104001','104002','111008','111010','199010','199011',
    '716505','716507','716508','716509','716510','716515','716516','716519','716522','716528')
| let fault = msg_id in ('199010','199011','716505','716507','716508','716509','716510','716515','716516','716519','716522','716528') ? 1 : 0
| let admin = (msg_id in ('111008','111010') and msg_text matches '(?i)(no logging|logging message \\d+ level|logging (trap|buffered|host) |checkheaps|coredump|username \\S+ (password|privilege)|enable password|aaa (authentication|authorization)|\\bcapture \\S+|copy \\S+ (tftp|ftp|scp|http|https|smb):|boot system|config-register|(http|ssh|telnet) \\S+ \\S+ (outside|internet|untrust))') ? 1 : 0
| let marker = (msg_id in ('199001','104001','104002') or (msg_id in ('111008','111010') and msg_text matches '(?i)\\breload\\b')) ? 1 : 0
| let startup = msg_id = '199005' ? 1 : 0
| let hour = timebucket(timestamp, '1h')
| group startups = sum(startup), markers = sum(marker), faults = sum(fault), admin_cmds = sum(admin)
    by serverHost, hour
| filter (startups > 0 and markers = 0) or faults > 0 or admin_cmds > 0
| let stage = (startups > 0 and markers = 0) ? '1-ExploitAttempt: unplanned reload (crash)'
            : faults > 0 ? '1-ExploitAttempt: serious internal error'
            : '3-PostExploitation?: risky admin command'
| sort -hour


// ===== Q2 - VPN-NoAuth: session without a successful authentication (DETECTION after tuning)
(message contains '%ASA-' or message contains '%FTD-')
| parse "%$plat$-$sev$-$msg_id$: $msg_text$" from message
| filter msg_id in ('716001','113039','716038','113004','113012','716039','113005','113015')
| parse "User $vpn_user$ IP $vpn_ip$ " from msg_text
| let tb = timebucket(timestamp, '10m')
| let is_session = msg_id in ('716001','113039') ? 1 : 0
| let is_ok = msg_id in ('716038','113004','113012') ? 1 : 0
| let is_rej = msg_id in ('716039','113005','113015') ? 1 : 0
| group sessions = sum(is_session), oks = sum(is_ok), rejects = sum(is_rej), ips = array_agg_distinct(vpn_ip)
    by serverHost, vpn_user, tb
| filter sessions > 0 and oks = 0
| let stage = rejects > 0 ? '1-ExploitAttempt: session after a reject, no auth success (CVE-2026-131525 shape)'
            : '1-ExploitAttempt?: session without auth success (rule out cert/SAML groups)'
| sort -tb


// ===== Q3 - VPN-Handoff: one login, two client IPs (HUNT) ================================
(message contains '%ASA-' or message contains '%FTD-')
| parse "%$plat$-$sev$-$msg_id$: $msg_text$" from message
| filter msg_id in ('716038','716001','113039')
| parse "User $vpn_user$ IP $vpn_ip$ " from msg_text
| let tb = timebucket(timestamp, '2m')
| group client_ips = estimate_distinct(vpn_ip), ips = array_agg_distinct(vpn_ip), n = count() by serverHost, vpn_user, tb
| filter client_ips >= 2
| let stage = '1-ExploitAttempt: session from a different IP than the one that authenticated?'
| sort -tb


// ===== Q4 - VPN-Scan: TLS handshake bursts (HUNT) =======================================
(message contains '%ASA-' or message contains '%FTD-')
| parse "%$plat$-$sev$-$msg_id$: $msg_text$" from message
| filter msg_id = '725001'
| parse "client $iface$:$src_ip$/" from msg_text
| filter not (src_ip matches '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)')
| let tb = timebucket(timestamp, '10m')
| group handshakes = count() by src_ip, tb
| filter handshakes >= 30
| let stage = '0-Scan: handshake burst'
| sort -handshakes


// ===== Q5 - DEV-Silence: connection messages stop while other logging continues (HUNT) ==
(message contains '%ASA-' or message contains '%FTD-')
| parse "%$plat$-$sev$-$msg_id$: $msg_text$" from message
| let conn = msg_id in ('302013','302014') ? 1 : 0
| let hour = timebucket(timestamp, '1h')
| group total = count(), conn_msgs = sum(conn) by serverHost, hour
| filter total > 0 and conn_msgs = 0
| let stage = '2a-Compromised?: no connection messages this hour - compare with the hours around it'
| sort -hour


// ===== Q6 - NET-Pivot: the firewall or FMC reaching admin / directory ports (HUNT) =======
event.type = 'IP Connect' and event.network.direction = 'INCOMING'
| filter src.ip.address in ('192.0.2.1','192.0.2.2')                   // firewall inside/mgmt IPs, FMC IPs
| filter dst.port.number in (22,88,135,139,389,445,636,3268,3389,5985,5986)
| group hosts = estimate_distinct(endpoint.name), sample = any(endpoint.name), ports = array_agg_distinct(dst.port.number)
    by src.ip.address
| let stage = '4-Pivot: firewall / FMC address reaching admin or directory ports'
| sort -hosts


// ===== Q7 - NET-IOC: published IOC matches (HUNT) ======================================
event.type = 'IP Connect'
  and (dst.ip.address in ('208.123.119.215','89.34.96.56','91.214.78.118','104.218.165.253','43.204.2.142') or src.ip.address in ('208.123.119.215','89.34.96.56','91.214.78.118','104.218.165.253','43.204.2.142'))
| columns event.time, endpoint.name, event.network.direction, src.ip.address, dst.ip.address, dst.port.number,
          src.process.name, src.process.cmdline
| sort -event.time


// ===== Q8 - FMC-Exec: Talos FMC intrusion tooling in FMC / Linux audit syslog (DETECTION) =
message matches '(?i)(package_info\\.pl\\s+\\S*license\\.tmp|license\\.tmp\\s+--lsm|mkfifo /tmp/\\w+;\\s*cat /tmp/\\w+\\s*\\|\\s*/bin/sh|OmniQuery\\.pl\\s+-db\\s+mdb|java\\s+-jar\\s+\\S*cmd\\.jar|socks5\\.py|F6C1F0E7)'
| columns timestamp, serverHost, message
| sort -timestamp


// ===== Q9 - FMC-Tunnel: one FMC address fanning out to directory / admin ports (HUNT) ===
event.type = 'IP Connect' and event.network.direction = 'INCOMING'
| filter src.ip.address in ('192.0.2.2')                               // FMC IPs
| filter dst.port.number in (88,135,389,445,636,3268,5985)
| let hour = timebucket(event.time, '1h')
| group hosts = estimate_distinct(endpoint.name), ports = array_agg_distinct(dst.port.number) by src.ip.address, hour
| filter hosts >= 10
| let stage = '4-Pivot: FMC fanning out to directory/admin ports'
| sort -hosts
