# Start Here — Two IIS Tripwires in Plain Language

Two checks, both cheap. You can run the first one by hand in a text editor
today; the second takes ten minutes to set up if your servers log to a
central place.

## The background, in one paragraph

In December 2026, a flaw in Microsoft's IIS web server (the NemesIIS
campaign) was exploited at scale, and within a week the break-ins
escalated to ransomware. Two details from the reporting are useful to
every IIS shop, even ones that patched in time — because they're the kind
of small, sharp signal a one-person team can actually watch.

## Tripwire 1 — A user-agent that should never appear

**What it is:** the tool built from the public NemesIIS proof-of-concept
identifies itself in every request it makes. In your IIS logs, its
User-Agent reads exactly:

```
nemesiis-cve-2026-142748-poc
```

No real browser, crawler, or health check sends that. Ever.

**Where to look:** your IIS log files (usually
`C:\inetpub\logs\LogFiles\W3SVC*\`), or wherever you forward them. Search
the raw text — the string is unique enough that you don't need fancy
parsing:

```powershell
Select-String -Path "C:\inetpub\logs\LogFiles\W3SVC1\*.log" -Pattern "nemesiis-cve-2026-142748-poc"
```

**What a hit means:** the public exploit tool was run against your server.
Whether it worked depends on your patch state — so a hit means: verify
the December IIS fixes on that host *itself* (not from a dashboard),
confirm the server was fully rebooted after them, and read the log lines
around the hit to see what the tool did next.

**What no hit means:** nothing much. Other tools were quieter. This
tripwire catches the loud one, for free.

## Tripwire 2 — Databases don't stop themselves

**What it is:** when the campaign's ransomware (a family called Sorry)
ran, it **stopped the SQL Server and MySQL services first**, then started
encrypting — sometimes within seconds. Attackers do this because running
databases lock their files. That makes the stop one of the last warning
signs you get.

**Where to look:** the Windows **System** log on your IIS and Exchange
servers, for **Service Control Manager Event 7036** saying a database
service "entered the stopped state" — services like `MSSQLSERVER` or
`MySQL`.

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7036; ProviderName='Service Control Manager'} |
    Where-Object { $_.Message -match 'MSSQL|MySQL' } |
    Select-Object TimeCreated, Message -First 20
```

**What a hit means:** depends entirely on your habits. If your databases
only ever stop in a planned maintenance window, an unplanned stop is a
drop-everything event: check the server immediately, look at what the web
server was doing in the minutes before, and be ready to isolate it. If
your databases bounce around ad hoc, fix that habit first — this signal
only works in a disciplined environment, and the discipline is worth
having anyway.

**The pairing that should scare you:** a database stop *and* anything
unusual from the web server process (`w3wp.exe`) just before it —
especially the web server launching build tools or shells. That
combination is the ransomware chain from the reporting, mid-flight.

## If a tripwire fires

1. **Don't reboot first.** Note the time and preserve the IIS logs —
   they're your timeline.
2. **Verify patch state on the host**, including the reboot.
3. **Isolate the server** if there's any sign the activity went beyond
   probing — database stops and post-exploit behavior count.
4. **Widen the look:** the same source address in other servers' logs,
   and the other indicators from the campaign reporting (the full post
   linked in `README.md` has the table).

## Where to go next

`docs/tripwires.md` has the technical version: Wazuh rule skeletons for
both tripwires, what has to be forwarded for them to work, and tuning
notes. Read the status notes in `README.md` first — these are tripwires,
not a detection program, and they don't replace patching, rebooting, and
rotating machine keys on anything that was exposed.
