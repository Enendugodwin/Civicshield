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
