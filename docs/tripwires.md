# The Two Tripwires — Technical Detail

Wazuh-oriented implementation notes for the two NemesIIS tripwires. Rule
skeletons use placeholder IDs (`1005xx`) — assign IDs from your own local
range. Field names are the usual Wazuh decodings; verify against your own
decoder output before use.

**Status reminder:** tripwires/hunt procedures assembled from published
campaign reporting — not validated detections, not baselined. See
`README.md`.

## Telemetry prerequisites

| Tripwire | Minimum telemetry | Notes |
|---|---|---|
| 1 — Harness user-agent | IIS W3C logs collected from each web server (Wazuh `localfile` on the log directory is typical) | The rule below matches the **raw event**, so it does not depend on your decoder surfacing a user-agent field |
| 2 — Database service stops | Windows System log forwarded from the server (Wazuh agent Windows event log collection) | Requires knowing your database service names and your real maintenance windows |

---

## Tripwire 1 — `nemesiis-cve-2026-142748-poc`

### The indicator

Published in the Dec 15, 2026 campaign update's indicator table:

- **User agent:** `nemesiis-cve-2026-142748-poc`
- **Context:** exploit harness built on the public proof of concept
- **Attributed source in the post:** Infrawatch (via Cybersecurity News)

### Why match the raw line

IIS W3C logging records the user agent in the `cs(User-Agent)` field, but
whether your Wazuh decoding exposes that as a discrete, matchable field
depends on which decoder handles your log format — and in some pipelines
the decoded fields are a subset of the W3C fields. The string is long,
fixed, and unique; a match against the **full raw log line** has no
realistic false-positive surface and works regardless of decoder
completeness. Prefer the raw match.

### Example Wazuh rule skeleton (illustrative — adapt and test)

```xml
<group name="nemesiis,tripwire,">
  <!-- Exploit-harness user agent in IIS logs. Matches the raw event so
       it does not depend on decoded cs(User-Agent) availability.
       Placeholder ID: assign from your local range. -->
  <rule id="100540" level="12">
    <field name="full_log">nemesiis-cve-2026-142748-poc</field>
    <description>NemesIIS tripwire: public-PoC exploit harness user agent in IIS logs</description>
  </rule>
</group>
```

(If your Wazuh version's rule syntax prefers `<match>` for raw-log
matching in your local rules, use that form — the point is the raw string,
not the field plumbing.)

### Manual equivalent

```powershell
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -Pattern "nemesiis-cve-2026-142748-poc"
```

### Response notes

A hit is an attempt by a known-loud tool. Establish: source address, what
requests followed from the same source, whether the server was patched
*and rebooted* at the time, and whether any request returned a success
response that shouldn't have. Absence of this string across your estate
says nothing about quieter tooling — do not report it as "no exploitation
attempts."

---

## Tripwire 2 — SQL Server / MySQL service stops

### The behavior

From the Dec 15, 2026 update's account of the Sorry ransomware chain
(Unit 42, corroborated by Huntress and Sophos): the in-memory loader used
MSBuild to load the encryptor, **stopped SQL Server and MySQL**, and
encrypted files with a `.sorry` extension — with encryption able to begin
within seconds of entry. Stopping database services releases file locks so
the databases themselves can be encrypted.

### The event

Windows **System** log, **Service Control Manager, Event ID 7036** —
"<service> service entered the stopped state." Service names vary by
installation; the usual set:

- `MSSQLSERVER` (default SQL Server instance), `MSSQL$<InstanceName>` for
  named instances
- `MySQL`, `MySQL80`, and other versioned MySQL service names
- Also worth including: `SQLSERVERAGENT` and your backup agents'
  services — ransomware operators stop those too, for the same reason.

### Example Wazuh rule skeleton (illustrative — adapt and test)

```xml
<group name="ransomware_precursor,tripwire,">
  <!-- Database service entered the stopped state. Placeholder ID:
       assign from your local range. Tune against your maintenance
       windows before letting this page. -->
  <rule id="100541" level="10">
    <field name="data.win.system.eventID">^7036$</field>
    <field name="data.win.system.channel">System</field>
    <field name="data.win.eventdata.param1">(?i)(MSSQL|MySQL|SQLSERVERAGENT)</field>
    <field name="data.win.eventdata.param2">(?i)stopped</field>
    <description>Tripwire: database service stopped — verify against maintenance schedule</description>
  </rule>
</group>
```

(Field layout for 7036 varies by Windows version — `param1`/`param2` are
the common decoding; check a known service-stop event in your own manager
and adjust.)

### Tuning — this tripwire lives or dies on baseline

- **Suppress by schedule, not by service.** If patching stops the
  databases Sunday 02:00–04:00, suppress that window on those hosts. Do
  not suppress the service names — that deletes the signal.
- **Raise on correlation.** A 7036 database stop within minutes of
  `w3wp.exe` spawning unusual children (build tools, shells, scripting
  hosts) on the same host is the campaign's ransomware chain mid-flight;
  that combination should page immediately, at any hour, in any window.
- **Named instances are the blind spot.** Inventory your actual service
  names (`Get-Service | Where-Object Name -match 'MSSQL|MySQL'`) on every
  IIS/Exchange host and make sure the pattern covers them — a rule written
  for `MSSQLSERVER` alone misses every named instance.

### Manual equivalent

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7036; ProviderName='Service Control Manager'} |
    Where-Object { $_.Message -match 'MSSQL|MySQL' -and $_.Message -match 'stopped' } |
    Select-Object TimeCreated, Message -First 20
```

## Sources

- InsomniSec, "Update: NemesIIS Attacks Escalate to Ransomware, AI-Driven
  Breaches, and a Self-Spreading Worm" (Dec 15, 2026) —
  https://insomnisec.com/posts/2026-12-15-nemesiis-update-ransomware-artex-worm-cve-2026-142748_insomnisec_v1/
- Sorry ransomware chain: Palo Alto Networks Unit 42, Huntress, Sophos —
  as cited in the source post. Harness user-agent: Infrawatch via
  Cybersecurity News — as cited in the source post.
