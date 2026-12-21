# IIS Edge Tripwires — Two Small, Cheap Signals from the NemesIIS Campaign

Two small **tripwires** for IIS servers, drawn from the December 2026
**NemesIIS** campaign (CVE-2026-142748), written for security staff at
small organizations — in particular K-12 school district (PSU)
cybersecurity teams running IIS (Exchange, RD Web Access, WSUS, SharePoint)
with Wazuh.

These are deliberately narrow. They will not catch a NemesIIS intrusion by
themselves, and this package does not pretend otherwise. What they are is
nearly free to run and unusually precise when they fire:

1. **The exploit harness's user-agent string in your IIS logs.** The
   public proof-of-concept for NemesIIS was turned into an exploit
   harness, and that harness announces itself in the `User-Agent` header
   with a fixed string. Legitimate browsers never send it.
2. **SQL Server or MySQL services stopping on a web or mail server.**
   When the campaign escalated to ransomware in mid-December 2026, the
   encryptor stopped database services first — encryption could begin
   within seconds of that stop. On a server where databases stop only
   during planned maintenance, an unplanned stop is a
   drop-everything signal.

## Tripwire 1 — `nemesiis-cve-2026-142748-poc`

The December 15, 2026 campaign update published this indicator:

| Type | Indicator | Context | Source (as published) |
|---|---|---|---|
| User agent | `nemesiis-cve-2026-142748-poc` | Exploit harness built on the public proof of concept | Infrawatch (via Cybersecurity News) |

Where it lives: the `cs(User-Agent)` field of the IIS W3C logs — and, for
detection purposes, the **raw log line** works just as well, because the
string is distinctive enough that a plain text match has effectively no
false-positive surface. That rawness is also the practical route in Wazuh:
match the string in the raw event rather than depending on a decoded
user-agent field, since not every IIS decoding surfaces every W3C field.

What a hit means: something ran the public-PoC-based harness against your
server. That is, at minimum, an exploitation *attempt* by a tool that does
not probe politely. Treat the server as a patch-and-hunt priority: verify
both NemesIIS-era fixes on the host itself, and review the log lines
around the hit for what followed it.

What it does not mean: absence of the string means nothing. Plenty of
exploitation used other tooling. This tripwire catches one loud tool, not
the campaign.

## Tripwire 2 — Database services stopping unexpectedly

From the same December 15 update, describing the **Sorry** ransomware
deployment observed by Palo Alto Networks Unit 42 (and corroborated by
Huntress and Sophos):

> The injected code fetched a loader that ran entirely in memory, used
> Microsoft's own MSBuild tool to load the encryptor, **stopped SQL Server
> and MySQL**, and encrypted files with a `.sorry` extension. Encryption
> can begin within seconds.

Ransomware stops database services because running databases lock their
files; stopping the service makes them encryptable. Defenders can use the
same fact: on an IIS or Exchange server, **an unplanned stop of the SQL
Server or MySQL service is one of the last observable steps before
encryption starts** — which makes it a tripwire worth paging on, if your
environment's maintenance pattern is disciplined enough to keep it quiet.

Where it lives: the Windows **System** log, Service Control Manager
**Event 7036** (service entered the stopped state), for the database
service names in your environment — e.g. `MSSQLSERVER`, `MSSQL$<instance>`,
`MySQL`, and versioned MySQL service names. Review each hit against your
maintenance calendar; correlate with anything unusual from the web server
process (`w3wp.exe`) in the minutes before.

The honest caveat: this signal's value is entirely a function of your
baseline. If your databases restart ad hoc all week, the tripwire drowns.
If they stop only in a Sunday window, a Tuesday-afternoon stop is as loud
as signals get.

## What this package gives you

- **START-HERE.md** — both tripwires in plain language, including how to
  check your logs by hand today, before any tooling.
- **docs/tripwires.md** — the technical version: Wazuh rule skeletons for
  both, log-source prerequisites, and tuning notes.

## Honest status — read this before you rely on anything here

- These are **tripwires and hunt procedures, not validated detections.**
  The user-agent string is a published indicator from the cited reporting;
  the service-stop pattern is a published behavior from the cited vendor
  reporting. Neither has been validated against a live incident in the
  environment this package was written in, and neither is baselined
  against production traffic.
- Tripwire 1's shelf life is inherently short: harness strings change.
  Its value is catching the tooling that is loud *now*, cheaply.
- Neither tripwire substitutes for the actual NemesIIS work: both
  December fixes installed, a **full reboot**, machine-key rotation for
  anything that was exposed unpatched, and a real hunt. If you have not
  done those, do them before you tune tripwires.

## Sources

- InsomniSec, **"Update: NemesIIS Attacks Escalate to Ransomware,
  AI-Driven Breaches, and a Self-Spreading Worm"** (Dec 15, 2026) —
  https://insomnisec.com/posts/2026-12-15-nemesiis-update-ransomware-artex-worm-cve-2026-142748_insomnisec_v1/
  (user-agent indicator table; ransomware staging notes)
- Vendor reporting as cited in that post: Palo Alto Networks Unit 42,
  Huntress, and Sophos on the Sorry ransomware chain; Infrawatch (via
  Cybersecurity News) for the harness user-agent.

## License

See `LICENSE`. In short: free for personal, educational, and internal
defensive use; no redistribution or commercial use without permission.
