# ARTEX detection pack

CivicShield AiDR includes a detection pack for the **ARTEX** agentic offensive
framework and similar machine-speed intrusion tooling. ARTEX itself is noisy
and fast: default user agents and probe filenames are weak signals alone, so the
pack combines quick signatures with behavioral (volumetric) correlation rules
and file-scanning YARA rules.

## YARA rules (Detections / YARA)

Seeded automatically on startup and idempotently added to existing tenants:

| Rule | Severity | Detects |
| --- | --- | --- |
| `AIDR_ARTEX_Agent_Strings` | high | `artex-enrich/` and `norma/` user agents, `artex-probe-*` files, webhook/OAST callback domains |
| `AIDR_JSP_Webshell` | critical | JSP webshell execution primitives (`Runtime.getRuntime().exec`, `ProcessBuilder`, request params) |
| `AIDR_ASPX_Webshell` | critical | ASP.NET webshell command execution and upload primitives |
| `AIDR_SQL_Log_Webshell` | critical | MySQL `general_log_file` poisoning into a script file |
| `AIDR_Secret_Harvester` | high | Secret-file and cloud metadata credential theft primitives |
| `AIDR_WebRoot_Script_Drop` | high | Script files dropped under common web roots |

Existing rules (`AIDR_Webshell_Generic`, `AIDR_Reverse_Shell`,
`AIDR_CryptoMiner_Stratum`, `AIDR_Credential_Theft_Mimikatz`,
`AIDR_PowerShell_Download_Cradle`) remain enabled.

## Behavioral correlation rules (AiDR)

Visible in **AiDR → Detections**:

| ID | Name | Trigger |
| --- | --- | --- |
| `COR-ARTEX-MARKERS` | ARTEX default user agent / probe marker | `artex-enrich/`, `norma/` user agent or `artex-probe-*` filename |
| `COR-SPRAY` | Password spraying | 5+ failed auths from one source across 4+ distinct accounts in 10 minutes (8+ accounts → critical) |
| `COR-WEB-BURST` | Machine-speed web probing | 15+ web/HTTP requests from one source IP within 60 seconds (50+ → critical) |
| `COR-WEBSHELL` | ARTEX web shell behavior | Web server process spawning a shell/downloader, SQL `general_log` webshell writes, script drops in web roots |
| `COR-WEBHOOK-OAST` | Webhook / OAST callback egress | References to `webhook.site`, `interact.sh`, `oast.pro`, Burp Collaborator and similar callback services |
| `COR-SECRET-BURST` | Secret-file access burst | `.env`, `/etc/shadow`, SSH keys, cloud credentials, `wp-config.php`, `web.config`, `appsettings.json` reads; 3+ in 10 minutes → critical |

Also retained: `COR-BRUTE`, `COR-LOGIN-AFTER-FAIL`, `COR-YARA`, `COR-MALWARE`,
`COR-AUDIT-CLEAR`, `COR-SERVICE-INSTALL`, `COR-ACCOUNT-CHANGE`,
`COR-SUSPICIOUS-CMD`, `COR-IOC`.

## Response proposals

When a correlating event identifies a public attacker IP or web-root script,
AiDR proposes operator-approved containment actions (for example `block_ip` or
`quarantine_file`). In **High-alert** mode validated AI proposals execute
without approval as signed `RESPONSE_ACTION` jobs; private and control-plane IPs
are never auto-blocked and every action remains auditable and reversible.

## Scheduled YARA scans

`aidr.yara_scan_interval_seconds` (default **43200** = every 12h, `0` = off)
controls automatic YARA scans on online agents with `aidr.edr` enabled. The
worker queues read-only `YARA_SCAN` jobs and records the last scan; configure
the interval in **AiDR → Enforcement**. Scans can also be run on demand from
**AiDR → Detections**.

Default scan roots are `/tmp`, `/var/tmp`, `/var/www`, `/srv/www` and `/opt` on
Linux, and `C:\Users\Public`, `C:\Windows\Temp`, `C:\Temp` and
`C:\ProgramData` on Windows. The CivicShield source/install directories are
excluded so YARA rule text never matches its own source files.

## Tuning notes

- Web probing correlation expects web categories (`web`, `http`, `proxy`,
  `waf`) once an access-log/WAF connector is added. Until then it also accepts
  synthetic or agent-ingested events in those categories.
- Quick signatures can be spoofed; treat default user agents as leads and rely
  on the behavioral bursts and host-side signals for confirmation.
- Secret-file signatures target command/log text and can produce false
  positives on administrative backups — tune paths in `service.py` if needed.
