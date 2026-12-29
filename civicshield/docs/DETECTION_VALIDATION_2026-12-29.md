# Detection Validation — Authorized Lab Run (2026-12-29)

## Scope and environment

| Item | Value |
|---|---|
| Authorization | Owner-confirmed, dedicated lab VM, detection-validation probes (non-destructive) |
| Attack host | Kali Linux VM `192.168.118.128` (user `AIuser`) |
| Target | Windows lab VM `WIN-VNMH19PLEHP` — Windows Server 2022 Standard Evaluation |
| Target agent | CivicShield AVDS agent `agt_867f75471979` (online, `aidr.edr` enabled) |
| Target addresses | `192.168.118.134` (VMnet8 NAT), `192.168.50.128` (VMnet10) |
| Console | https://84.12.76.63.sslip.io (Live tenant, enforcement mode Moderate — Guarded) |

All activity below was run from the Kali VM against the authorized Windows lab VM only.
The web target was a temporary Python HTTP listener on the lab VM (`WIN-VNMH19PLEHP:8088`)
that returned a static HTTP 200 for every request and forwarded each request as a JSON
access-log event to CivicShield syslog ingestion. No application vulnerability was exploited
successfully; the tests validate **attempt detection, correlation, incident creation, AI review
and disposition**.

## Attacks attempted and outcomes

### 1. Service discovery scan

- **Time:** 2026-12-29 08:00:15Z
- **Tool / command:** `nmap -Pn -sV --version-light -p 135,139,445,5357,5985,47001 192.168.118.134`
- **Result:** `135/tcp` msrpc, `139/tcp` netbios-ssn, `445/tcp` microsoft-ds, `5357/tcp` Microsoft HTTPAPI 2.0 (SSDP/UPnP), `5985/tcp` Microsoft HTTPAPI 2.0 (WinRM) open; `47001/tcp` filtered.
- **CivicShield result:** No incident. The Windows agent collects Windows Security/System/Defender logs; it has no network-sensor or Windows Firewall dropped-packet log source, so a raw port scan is not visible to AiDR. **Gap noted:** forward firewall/Zeek/Suricata logs to syslog/AiDR to catch recon scanning.

### 2. SMB credential brute force

- **Time:** 2026-12-29 08:00:53Z (single probe), then 08:02:05Z–08:02:13Z (6 failed logons)
- **Tool / command:** `nxc smb 192.168.118.134 -u cs_lab_ghost -p 'WrongPass!23'` (repeated)
- **Result:** `STATUS_LOGON_FAILURE` for all attempts. Windows Security logged 4625 (failed logon, Type 3) events with source address `192.168.118.128`; the agent collected them after `POST /api/aidr/collect`.
- **Detections / incidents:**
  - **Incident #15** — *Authentication brute force on WIN-VNMH19PLEHP from 192.168.118.128 (5 failures)* — high, category `auth`.
  - **Incident #16** — *Login after 3 failed attempts on WIN-VNMH19PLEHP from 192.168.118.128* — high, category `auth`. NXC's SMB null/anonymous session produced Windows 4624 success events after failures, which correctly triggered the fail-then-success rule.
- **AI review:** Both incidents `ai_status=reviewed` with summaries from the live assistant model.
- **Response action:** Action **#30** `isolate_host` proposed on incident #16 (`pending_approval`).
- **Resolution:** Action #30 **rejected** by admin (authorized lab test; no unauthorized access; no containment needed). Incidents #15 and #16 marked **resolved** with a resolution note. Note for tuning: filter anonymous/null logon sessions (`Account Name '-'`, Logon Type 3) or the 4625 username parsing issue to reduce noisy "login after failures" alerts.

### 3. Web vulnerability exploitation attempt suite

- **Target service:** temporary HTTP listener `http://192.168.118.134:8088` on the Windows lab VM; every request returned static `200 OK`.
- **First pass:** 2026-12-29 08:10:23Z–08:11:07Z. **Re-test pass:** 08:13:17Z–08:13:23Z after the URL-decoding detection fix.
- **Tool:** `curl` from Kali (`User-Agent: curl/8.21.0` unless overridden).

| # | Attempt | Payload / request | Result | CivicShield detection | Incident |
|---|---|---|---|---|---|
| 1 | SQLi auth bypass | `GET /products?id=1' OR '1'='1` | HTTP 200 (first pass missed — URL-encoded `%27+OR+...`; re-test detected) | `vuln_sqli_attempt` high, COR-VULN-SQLI | #18 (re-test event #7193) |
| 2 | SQLi UNION SELECT | `GET /items?sort=1 UNION SELECT username,password FROM users` | HTTP 200 (first pass missed; re-test detected) | `vuln_sqli_attempt` high, COR-VULN-SQLI | #18 (event #7194) |
| 3 | XSS | `GET /search?q=<script>alert(document.cookie)</script>` | HTTP 200 (first pass missed; re-test detected) | `vuln_xss_attempt` high, COR-VULN-XSS | #18 (event #7195) |
| 4 | Path traversal / LFI | `GET /download?file=../../../../etc/passwd` | HTTP 200; no file returned | `vuln_path_traversal_attempt` high, COR-VULN-TRAVERSAL | **#17** |
| 5 | Command injection | `GET /ping?cmd=test; cat /etc/passwd` | HTTP 200; no command output | `vuln_cmd_injection_attempt` critical, COR-VULN-CMDI | #18 (event #7196) |
| 6 | XXE | `POST /api/xml` with `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` | HTTP 200; static body only | `vuln_xxe_attempt` critical, COR-VULN-XXE | #18 (event #7122) |
| 7 | SSTI | `GET /profile?name={{7*7}}` | HTTP 200 (first pass missed; re-test detected) | `vuln_ssti_attempt` critical, COR-VULN-SSTI | #18 (event #7197) |
| 8 | Malicious file upload | `POST /upload` multipart filename `shell.php` (harmless `<?php echo "lab"; ?>`) | HTTP 200; file not executed | `vuln_upload_attempt` critical, COR-VULN-UPLOAD | #18 (event #7124) |
| 9 | Scanner activity (sqlmap) | `GET /login` with `User-Agent: sqlmap/1.8.2#stable` | HTTP 200 | `vuln_scanner_activity` high, COR-VULN-SCANNER | #18 (event #7125) |
| 10 | Scanner activity (nikto) | `GET /admin` with `User-Agent: nikto/2.5.0` | HTTP 200 | `vuln_scanner_activity` high, COR-VULN-SCANNER | #18 (event #7126) |
| 11 | Web probing burst | 20 rapid sequential `GET /burst-1..20` | 20× HTTP 200 | `COR-WEB-BURST` high at 15 req/min | **#19** |
| 12 | Multi-technique attempt burst | Multiple techniques from `192.168.118.128` within 10 min | — | Escalated to `COR-VULN-BURST` critical | **#18** (9 events: XXE, upload, scanner ×2, SQLi ×2, XSS, CMDI, SSTI) |

- **AI review:** Incidents #17, #18 and #19 `ai_status=reviewed`.
  - #18 AI summary identified XXE, multipart upload, sqlmap/nikto activity, and explicitly noted evidence did not confirm successful exploitation.
  - #17 AI summary identified the traversal/LFI payload and lack of evidence of success.
  - #19 AI summary identified a uniform burst of 12–20 automated GETs with no exploit payload or post-exploitation evidence.
- **Response action:** Action **#31** `isolate_host` proposed on incident #18 (`pending_approval`).
- **Resolution:** Action #31 **rejected** by admin (authorized lab validation; no compromise). Incidents #17, #18 and #19 marked **resolved** with resolution notes.

## Detection gaps found and fixed during this validation

1. **External syslog ingestion was blocked by local-auth middleware.** The Settings UI advertises
   token-protected `POST /api/syslog/ingest` with `X-Syslog-Token`, but the auth middleware
   required a logged-in Bearer session first, so an external log shipper (the Windows lab
   listener) received `401`. Fixed in commit `4cc87b1`: `/api/syslog/ingest` is allowed through
   middleware and still enforces its own `X-Syslog-Token` check.
2. **URL-encoded payloads evaded vulnerability rules.** Real access logs record payloads as
   `%27+OR+...`, `%3Cscript%3E`, `%7B%7B7%2A7%7D%7D`; the first pass missed SQLi, XSS, command
   injection and SSTI because patterns only matched plaintext. Fixed in commit `c9192a4`:
   `normalize_event` now URL-decodes (`unquote_plus` + `unquote`) the message before
   `_suspicious()` pattern matching. Regression tests added in `tests/test_aidr.py`; re-test
   confirmed all four were detected.

## Cleanup and disposition

- Pending response actions **#30** and **#31** rejected by admin.
- Incidents **#15, #16, #17, #18, #19** resolved with documented resolution notes.
- Test HTTP listener on `WIN-VNMH19PLEHP` stopped; `CivicShield Lab WebProbe` firewall rule removed;
  `C:\CivicShieldLab` removed from the lab VM; `/tmp/cs_lab_shell.php` and scan output removed from Kali.
- Syslog HTTP ingestion restored to **disabled** (it was disabled before the test).
- Windows Defender remained enabled; no malware was executed. No host isolation/firewall block was executed.
- Lab HTTP listener only returned a static string; no real vulnerability was exploited on the lab VM.

## Result

All 9 vulnerability-attempt correlation rules validated on the deployed build:

`COR-VULN-SQLI`, `COR-VULN-XSS`, `COR-VULN-TRAVERSAL`, `COR-VULN-CMDI`, `COR-VULN-XXE`,
`COR-VULN-SSTI`, `COR-VULN-UPLOAD`, `COR-VULN-SCANNER`, `COR-VULN-BURST`.

Plus auth rules `COR-BRUTE` and `COR-LOGIN-AFTER-FAIL`, and web probing rule `COR-WEB-BURST`.

---

# Follow-up: VPS test, IIS evasion testing, agent hardening and containment (2026-12-29)

## VPS SSH validation

- **Time:** 2026-12-29 08:18:49Z scan; 08:19:12Z–08:19:34Z SSH failed-logon burst
- **Source:** Kali VM `192.168.118.128` (public egress `105.112.76.90`)
- **Target:** CivicShield VPS `84.12.76.63` (Linux agent `agt_646251868fd1`)
- **Recon:** `nmap -Pn -sV --version-light -p 22,80,443,8000,8080 84.12.76.63`
  → 22 OpenSSH 9.6p1, 80 Caddy, 443 open; 8000/8080 filtered.
- **Attack:** 6 SSH attempts with nonexistent user `cs_lab_ghost` using `nxc ssh`.
- **Detection:** Linux agent collected `linux-journal` `ssh_invalid_user` records from `105.112.76.90`; `COR-BRUTE` fired:
  - **Incident #20** — high, *Authentication brute force on civicshield-vps from 105.112.76.90 (5 failures)*; AI reviewed.
- **Follow-up collection:** additional records raised the count to 12 → **Incident #22** (critical brute force) and **Incident #21** (high login-after-fail).
  - **#21 was a false positive:** admin console logins from the same egress IP occurred after the SSH failures; the rule should distinguish console vs network/SSH successes. Documented for tuning.
- **Disposition:** proposed `block_ip` actions **#32, #33, #34** targeted the authorized test host's public egress IP and were **rejected** to avoid locking out access. Incidents **#20, #21, #22** resolved with notes.
- **Result:** VPS Linux agent SSH brute-force detection validated end-to-end.

## IIS hosting and agent-side IIS log collection

- **IIS installed on Windows lab VM:** `Install-WindowsFeature Web-Server,Web-Http-Logging -IncludeManagementTools`; default site on port 80; W3C logs at `C:\inetpub\logs\LogFiles\W3SVC1\`.
- **Baseline (before agent update):** sent SQLi/XSS/traversal/CMDI/XXE/SSTI/upload/scanner/burst requests from Kali to `http://192.168.118.134/`; IIS W3C logged the requests, but the Windows agent collected **0 `windows-iis` events** and created **no incidents** — web attacks against IIS were invisible. This confirmed the agent-side evasion gap.
- **Agent modification (`avds_agent/platforms/windows.py`, commit `8f448ce`):**
  - `collect_security_events()` now calls `_collect_iis_events()`, which tails IIS W3C logs under `C:\inetpub\logs\LogFiles` (override with `CIVICSHIELD_IIS_LOG_DIR`).
  - Tracks per-file byte offsets and field headers in agent state; handles partial/buffered lines, caps read batches (absorbs bursts incrementally without re-reading the log), and emits `source=windows-iis`, `category=web`, `action=http_request` events with `src_ip`, `dst_port`, `username`, method/path/query, User-Agent and HTTP status.
  - Installed on the Windows lab agent (`C:\Program Files\CivicShield\AVDS\avds_agent\platforms\windows.py`), compiled, and restarted the `CivicShieldAVDS` scheduled task; backup kept as `windows.py.bak-20261229`.
- **Backend hardening (`backend/app/aidr/service.py`, commit `8f448ce`):**
  - `normalize_event()` now repeatedly URL/HTML-decodes (`unquote_plus` + `html.unescape`, up to 3 passes) and strips SQL inline comments (`/**/`) before suspicious-payload matching.
  - Regression tests added in `backend/tests/test_aidr.py`; IIS collector tests in `backend/tests/test_iis_collector.py`.

### IIS detection results after update

Agent collected **41 `windows-iis` events** from the IIS logs and created:

- **Incident #23** — critical `vulnerability_attempt` burst on `WIN-VNMH19PLEHP` from `192.168.118.128` (15 events; 6+ techniques)
- **Incident #24** — high `web` machine-speed probing burst (22 events)

Detected payloads/variants:

| Technique | Example logged payload | Detected as |
|---|---|---|
| SQLi (encoded + comment-split + mixed case) | `id=1%27+OR+%271%27%3D%271`; `id=1'/**/OR/**/'1'='1`; `sort=1/**/UNION/**/SELECT/**/username/**/FROM/**/users` | `vuln_sqli_attempt` |
| XSS (encoded, HTML entity, double/triple encoded) | `%3Cscript%3E…`; `%26lt%3Bscript%26gt%3B…`; `%253Cscript%253E…`; `%25253Cscript%25253E…` | `vuln_xss_attempt` |
| Path traversal/LFI | `GET /download?file=../../../../etc/passwd` (IIS 404) | `vuln_path_traversal_attempt` |
| Command injection | `cmd=test%3B+cat+%2Fetc%2Fpasswd` | `vuln_cmd_injection_attempt` |
| SSTI (mixed case) | `name=%7B%7B7%2A7%7D%7D`; `name=%7B%7b7%2A7%7d%7d` | `vuln_ssti_attempt` |
| Scanner activity | UA `sqlmap/1.8.2#stable`, `nikto/2.5.0` | `vuln_scanner_activity` |
| Web probing burst | 20 rapid `GET /burst-1..20` | `COR-WEB-BURST` (Incident #24) |

### Remaining IIS evasion gap

- **POST bodies are not in IIS W3C access logs.** XXE and malicious-upload payloads sent in POST bodies were only logged as `POST /` (405) and `POST /upload` (404) without body content, so they did **not** trigger `vuln_xxe_attempt` / `vuln_upload_attempt` from IIS logs alone. Mitigation options: enable application/WAF request-body logging, place a body-inspecting reverse proxy in front of IIS, or add IIS Request Filtering rules for dangerous extensions. Documented as an open evasion gap.

## "Stop and absorb the shock" — active containment validation

- Created and auto-approved manual response action **#36** `block_ip` target `192.168.118.128` on Windows agent `agt_867f75471979` (authorized lab containment test).
- Agent job succeeded: firewall rules `CivicShield_AiDR_Block_In_192.168.118.128` and `CivicShield_AiDR_Block_Out_192.168.118.128` added (`rc=0`).
- **Effect:** Kali request to IIS `http://192.168.118.134/` returned `000` (blocked/timeout) while the host's own request to IIS still returned **HTTP 200** — attacker stopped, service absorbed the shock and stayed up.
- **Reversible:** revert action **#37** `unblock_ip` auto-approved and succeeded, deleting both rules; Kali access restored to **HTTP 200**.
- AI-proposed `isolate_host` action **#35** on Incident #23 was **rejected** by admin (authorized lab validation, no compromise). Incidents **#23/#24** resolved with notes.
- Note: automatic proposals intentionally skip private source IPs, so the lab `block_ip` was exercised as a manual action; auto-blocking in High-alert mode applies to public hostile IPs only.

## Cleanup

- Host file server on port 8099 stopped; `C:\CivicShieldLab` removed from lab VM; Kali temp files removed.
- IIS remains installed and running on the Windows lab VM as a test target.
- Syslog HTTP ingestion remains disabled (restored to pre-test state).
- All test incidents (#15–#24) are **resolved**; no open incidents remain.
- Commits: `4cc87b1` (syslog token auth), `c9192a4` (URL decode), `6376483` (initial report), `8f448ce` (IIS collector + evasion hardening), `8e34e62` (report update).

---

# pfSense log integration and network port-scan detection (2026-12-29)

## pfSense VM discovery

- **VM:** `pfSense-FW` — pfSense CE 2.8.1-RELEASE amd64 (FreeBSD 14), booted and healthy.
- **Interfaces from console:**
  - `WAN (wan)` → `em0` → DHCP `192.168.118.130/24` (VMware VMnet8 NAT)
  - `LAN (lan)` → `em1` → `192.168.5.1/24` (VMware PVN private network)
  - `OPT1 (opt1)` → `em2` → `192.168.133.10/24` (VMnet1 — default-deny, no allow rules)
- **Existing setup:** only the two default LAN allow rules; `<syslog>` empty; **no packages installed** (no Suricata/Squid/HAProxy — pfSense has no built-in WAF/HTTP proxy package active).
- **Access:** added a second NIC to Kali on the pfSense PVN network (`ethernet1.connectionType = "pvn"`, same `pvnID`); Kali `eth1` received `192.168.5.12/24`. pfSense WebGUI is reachable at `http://192.168.5.1` from Kali; logged in with the existing `admin` account (default password `pfsense` — **recommend rotating it**).
- pfSense firewall (`filter.log`) already records default block events (`filterlog[...]` CSV lines).

## Pipeline configured

```
Windows lab / host / Kali traffic
        │
        ▼
pfSense filterlog  ──►  remote syslog (UDP 514, source WAN)
        │
        ▼
Windows Test Device relay: C:\Program Files\CivicShield\LogRelay\pfsense_syslog_relay.py
  scheduled task CivicShieldPFSenseSyslogRelay (SYSTEM, at startup)
  firewall rule: CivicShield pfSense Syslog Relay (UDP 514)
        │  HTTPS POST /api/syslog/ingest  (X-Syslog-Token, X-Tenant: live)
        ▼
CivicShield live (syslog ingestion enabled, token-protected)
        │
        ▼
AiDR: parse pfSense filterlog → network event → COR-NET-SCAN
```

- **pfSense remote logging** (`Status → System Logs → Settings`): enabled; remote server `192.168.118.134:514`; source interface WAN (`192.168.118.130`); IPv4; RFC 3164; forwarding **filter**, **system**, and **auth** logs. `syslogd` confirmed running with `-b 192.168.118.130`.
- **CivicShield syslog HTTP ingestion** enabled (`PATCH /api/syslog/settings {"ingest":{"enabled":true}}`); relay uses the existing token over HTTPS.
- **Backend change (commit `ac1d6ad`, deployed to VPS):**
  - `_pfsense_filterlog_mapping()` parses pfSense IPv4/IPv6 filterlog CSV into `category="network"`, `action=firewall_block` / `firewall_pass`, `src_ip`, `dst_ip`, `dst_port`, severity `low`/`info` (no rule_id, so not every firewall log creates an incident).
  - New correlation **`COR-NET-SCAN`**: 10+ distinct blocked destination ports from one source IP within 60 seconds → high incident `Network port scan ...`.
  - Tests: `backend/tests/test_pfsense_logs.py` (normalization + scan correlation); existing `test_aidr.py` extended for decoder evasion variants.
- **Validation:** from Windows host `192.168.118.1`, a 16-port blocked sweep against pfSense WAN `192.168.118.130` (ports 20–35) produced filterlog entries forwarded through the relay. CivicShield ingested them as structured `network` / `firewall_block` events (ids 8112–8127) and created:
  - **Incident #26** — high, category `network`: *Network port scan from 192.168.118.1 against pfSense-FW (10 blocked ports/min)* — AI reviewed, resolved as validated true-positive.
  - **Incident #25** — high, category `syslog`: pfSense `syslogd` restart emitted an nginx `send() failed ... logging to syslog` error which the generic high-severity fallback auto-incidented; AI review correctly classified it as benign infra noise. Resolved; tuning note: suppress generic syslog daemon/nginx error messages from incident auto-creation.
- **Result:** pfSense firewall/network logs now arrive in CivicShield and raw port scans traversing/blocked by pfSense are detected (`COR-NET-SCAN`), closing the host-agent port-scan visibility gap.
- **Caveat:** these are pfSense firewall/system/auth logs, **not HTTP/WAF payload logs**. pfSense CE had no WAF/IDS packages installed. If true WAF/HTTP body logs are required, install Suricata or Squid on pfSense and place pfSense in the HTTP path (e.g., port-forward/reverse-proxy to IIS); POST bodies still require body inspection at the app/WAF layer.

## pfSense asset and Suricata IDS installation (2026-12-29)

- **Asset added on Live console:** `#3` — `pfSense-FW`, kind `firewall`, zone `edge`, criticality `critical`, management IP `192.168.5.1`, OS `pfSense CE 2.8.1 (FreeBSD 14)`, with WAN/LAN/OPT1 details in evidence metadata.
- **Suricata package installed:** `pfSense-pkg-suricata 7.0.9_1` (Suricata **7.0.17**).
- **Configuration applied via pfSense WebGUI:**
  - WAN (`em0`) interface enabled for Suricata in IDS (legacy) mode; `alertsystemlog=on` (local1/notice) so alerts flow through pfSense remote syslog → Windows relay → CivicShield `/api/syslog/ingest`.
  - ET Open rules enabled; rule update forced (`emerging.rules.tar.gz` downloaded, installed, Suricata restarted).
  - Selected 32 ET Open categories (attack_response, exploit, exploit_kit, malware, scan, shellcode, user_agents, web_client, web_server, web_specific_apps + default event rules) → **33,212 rules loaded**, 4 failed, flowbit warnings only.
  - Suricata running: `/usr/local/bin/suricata -i em0 ...`, engine started, rule reload complete.
- **Notes/warnings:** Suricata uses ~490 MB of the VM's 1 GB RAM (~49%) — monitor memory and trim categories if needed; pfSense warns hardware checksum/TCP segmentation/LRO offloading should be disabled for full Suricata operation; pfSense still uses default `admin`/`pfsense` password — rotate it.
- **Scope note:** Suricata currently monitors the WAN interface only; IIS lab traffic (Kali → `192.168.118.134`) does not traverse pfSense unless routed/forwarded through it. For web attack IDS coverage, either add Suricata on the appropriate path or port-forward/proxy IIS through pfSense.
