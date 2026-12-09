# Audit NemesIIS Exposure

Checks a Windows device for **NemesIIS (CVE-2026-142748)**, remote code execution
through classic ASP.NET on IIS, and its companion flaw **iis2bleed
(CVE-2026-145705)** in HTTP.sys. It finds the IIS sites that NemesIIS can reach,
checks the December 2026 fixes and when they actually took effect, and looks for
signs that someone already attacked or left a way back in. Read-only: it changes
nothing on the device.

One script, two ways to run it:

| | Interactive | RMM |
|---|---|---|
| Who runs it | You, in an elevated PowerShell window | Your RMM or deployment tool, as SYSTEM, across many devices |
| Settings | Parameters (`-LookbackDays`) | Parameters or environment variables |
| Output | Progress and a colored verdict | Plain output with a one-line `Status:` at the end |
| Alerting | Exit code | Exit code 1 when action is needed, `Result: WARNING.` text for warnings |

The script picks the mode automatically. When it runs as SYSTEM or without an
interactive console, which is how RMM tools run scripts, it uses RMM mode; otherwise
it runs interactively. `-Mode Rmm` or `-Mode Interactive` forces one.

## The flaws in one paragraph

NemesIIS is reached through IIS whenever classic ASP.NET (ASP.NET 3.5 or 4.x on
the .NET Framework) is turned on. The default website alone is enough; no custom app is needed.
ASP.NET Core and .NET 5 or later are not affected. Published attacks send crafted
addresses that make ASP.NET compile attacker code and run it inside the IIS worker
process, `w3wp.exe`. Vendors believe the attack relies on legacy path handling,
but that is not confirmed, so the script reports turning it off as a possible
mitigation only. iis2bleed is a flaw in HTTP.sys that needs HTTP/2 or HTTP/3; the
probing the script looks for uses 8.3 short names (`WEB~1.CON`) followed by
partial content (206) replies. Microsoft fixed
NemesIIS in the .NET Framework update and iis2bleed in the Windows cumulative update
on 2026-12-08. Neither fix is active until the device restarts, or until every IIS
worker process has started since the install.

**NemesIIS, first fixed .NET builds** (file version of `System.Web.dll`):

| .NET Framework | First fixed build |
|---|---|
| 3.5 | 2.0.50727.8990 (Windows 10 1607, Server 2016), 2.0.50727.9077 (1809, Server 2019), 2.0.50727.9192 (all others) |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 4.8 | 4.8.4813.0 |
| 4.8.1 | 4.8.9366.0, or 4.8.10011.0 on Windows 11 26H2 |
| Windows Server 2012 and 2012 R2 | no fix |

**iis2bleed, first fixed Windows builds:** 17763.9623, 19044.7940, 19045.7940,
20348.6016, 26100.10248 (client), 26100.34029 (Server 2025), 26200.10248,
26300.10248 and 28000.3779. Hotpatch updates KB5135659 and KB5134633 also count.
Microsoft lists no iis2bleed fix for Server 2016, Server 2012 or Windows 11 23H2,
and the script never reports those as patched.

## Run it interactively

Open PowerShell with **Run as administrator** (it needs to read the IIS
configuration and the Security log), then:

```powershell
# Audit this server
.\Audit-NemesIISExposure.ps1

# Look back 30 days and save the results as JSON
.\Audit-NemesIISExposure.ps1 -LookbackDays 30 -ReportPath C:\Temp\nemesiis.json

# Get the results as an object
$result = .\Audit-NemesIISExposure.ps1 -PassThru
$result | Select-Object ComputerName, Result, NemesIISFix, Iis2bleedFix

# Audit remote servers (options by position: Mode, LookbackDays)
$servers = 'WEB01', 'WEB02'
Invoke-Command -ComputerName $servers -FilePath .\Audit-NemesIISExposure.ps1 -ArgumentList 'Interactive', 30
```

Pass `'Interactive'` when using `Invoke-Command`, because a remote session has no
interactive console and would otherwise be treated as an RMM run.

If the script is blocked because it was downloaded, run `Unblock-File
.\Audit-NemesIISExposure.ps1` first, or start PowerShell with `-ExecutionPolicy
Bypass` for that session.

| Parameter | Default | What it does |
|---|---|---|
| `-Mode` | `Auto` | `Auto` detects how it is running. `Rmm` or `Interactive` forces a mode. |
| `-LookbackDays` | 14 | Days of IIS logs, event logs and file changes to search, 1 to 90. |
| `-ReportPath` | none | Saves the results as JSON. |
| `-PassThru` | off | Also returns the results as an object. |

`Get-Help .\Audit-NemesIISExposure.ps1 -Full` shows the same details.

## Run it from an RMM

Add the script to your RMM as a PowerShell script that runs as **SYSTEM**, and paste
it in unchanged.

- **Timeout:** 60 minutes. A busy web server can use the full search limits: 15
  minutes for IIS logs plus up to 5 minutes for each event log search. A device
  without IIS finishes in seconds.
- **Settings:** pass `-LookbackDays` as a script argument, or set an environment
  variable named `LookbackDays` if your tool passes script variables that way.
  Arguments win over environment variables. An invalid value is ignored, the
  default is used, and the report says so.
- **Alerting:** exit code 1 means the device is vulnerable, shows signs of
  compromise, or the audit failed. Exit code 0 covers both clean and warning
  results; if your tool can match output text, alert on `Result: WARNING.` too.
- **Custom field:** the last line of output is `Status: ...`, one line of up to 255
  characters, ready to copy into a device custom field if your tool supports it.

Target IIS servers first, including Exchange Server and SharePoint Server hosts,
then sort by status for `FAIL:` first.

## What the results mean

| Result | Exit | Status line example |
|---|---|---|
| IIS started command tools, or attack code was compiled | 1 | `FAIL: NemesIIS fix needs restart \| IIS ran command tools \| attack code compiled \| 2026-12-09` |
| .NET fix missing on a server running classic ASP.NET | 1 | `FAIL: NemesIIS vulnerable \| KB5137299 missing \| 2026-12-09` |
| High confidence attack request before the fix took effect | 1 | `FAIL: NemesIIS fix needs restart \| 3 attack hits before fix \| 2026-12-09` |
| Fix waiting for a restart, iis2bleed fix missing, or signs to review | 0, warning | `WARN: iis2bleed KB5135566 missing \| 2026-12-09` |
| Patched, no signs of attack | 0 | `OK: patched, no attack signs \| 2026-12-09` |
| No site runs classic ASP.NET | 0 | `OK: no classic ASP.NET, no attack signs \| 2026-12-09` |
| IIS not installed | 0 | `OK: not affected, no IIS \| 2026-12-09` |
| Audit error | 1 | `FAIL: NemesIIS audit error \| see script output \| 2026-12-09` |

The report starts with the verdict, then explains each section in plain words:
Endpoint Information, Web Server and ASP.NET (each site, its bindings, legacy path
handling, hard-coded machine keys and plain-text passwords, by presence only),
Security Updates, Signs of Exploitation, Persistence, and What To Do. Repeated
items are grouped with a count and the first and last time. Every check says what
it searched when it finds nothing, and every search says when a limit stopped it
early.

**If you get FAILED with signs of compromise:** isolate the device, hunt `w3wp.exe`
child processes and new files in your EDR from the time shown, and rotate the
machine keys of every ASP.NET application, the application pool and service
account passwords, and any connection string passwords stored in `web.config`.

**If the .NET fix is missing:** install the update the report names and restart.
Patching is the only full fix. Until then, turning off legacy path handling may
reduce the risk (test it first), and blocking internet access to the sites does.
For iis2bleed, turning off HTTP/2 and HTTP/3 in HTTP.sys blocks it until the
Windows update is active; that needs a restart and breaks gRPC.

## How it works

1. **Reads IIS.** Finds every site and application in `applicationHost.config`
   and each `web.config`, and works out which ones run classic ASP.NET, whether
   legacy path handling is on, whether a machine key or connection string password
   is stored in the file (never printing either), and the HTTP/2 and 8.3 short
   name settings that iis2bleed probing relies on.
2. **Checks the fixes** against the `System.Web.dll` file version and the Windows
   build, not only the update history. It works out when each fix took effect
   from the update history, the .NET cumulative update, the file creation time and
   the hotfix list, compared with the last restart and the IIS worker start times.
3. **Searches the IIS and HTTP.sys error logs** for the published attack patterns
   (high confidence: can fail the audit; low confidence: warning only) and for
   iis2bleed probing: a 206 reply within 10 minutes after the same client's 8.3
   short name 404.
4. **Searches process and ASP.NET events**: Security event 4688 and Sysmon event 1
   for command tools started by `w3wp.exe` or by the .NET compilers it starts, and
   ASP.NET ViewState verification failures (event code 4009). Event logs are read
   newest first.
5. **Checks compiled pages, Temp and web folders**: App_Web files ASP.NET compiled
   from 120 seconds before to 60 seconds after an attack request, five or more
   compiles of one page, new files in Windows\Temp and each application pool's
   Temp folder (with their owner), and web files changed in the period.
6. **Checks for persistence**: new accounts (4720), members added to
   Administrators (4732), new services (7045) and scheduled tasks (4698), and IIS
   global modules outside the Windows, .NET Framework and IIS folders.

New tasks, services, accounts, Temp files and changed web files only warn when the
audit also finds an attack signal; otherwise they are listed for information,
because every patch cycle creates them. An IIS module outside the usual folders,
and Temp files named `gp.exe` or `o_` plus six letters or digits `.txt`, always
warn.

## Limitations

- Detecting IIS starting command tools needs process creation auditing with
  command lines (Security event 4688) or Sysmon. Before Windows 10 and Server 2016,
  event 4688 has no parent process, and the report says it could not check. Your
  EDR's threat hunting is the better place for a full hunt.
- A high confidence request means someone sent the published attack. It does not
  prove it worked, because many sites answer 200 to any address. Low confidence
  matches are often normal traffic. Clients behind a shared proxy can match the
  iis2bleed probe pattern by coincidence.
- The MSRC data gives a fixed build per update but no file list. When
  `System.Web.dll` is older but the update is installed and the device restarted
  since, the result is "could not be confirmed by file version", not a failure.
- .NET cumulative update KB numbers are not hard-coded because they could not be
  verified; an update titled "Cumulative Update for .NET Framework" installed on
  or after 2026-12-08 counts as install evidence.
- When Windows records only the install date and the restart was on that same day,
  the fix shows as "restart could not be confirmed".
- The App_Web file name pattern used for compiled pages comes from field data, not
  Microsoft documentation. The event ID for ASP.NET event code 4009 is not
  documented, so events are matched on the event code instead.
- Search limits: Windows Update history 60 seconds, IIS and HTTP.sys logs 15
  minutes, each event log search 5 minutes or 5,000 events, web files 200,000,
  Temp and ASP.NET temporary folders 100,000 files each, 100 distinct command
  lines per tool.
- Times are shown in the device's local time with its UTC offset.
- Requires Windows PowerShell 5.1 or later. The script relaunches itself as 64-bit
  when started from 32-bit PowerShell, and blocks overlapping runs.

## Sources

Verified 2026-12-09:

- Microsoft Security Response Center December 2026 security update data (CVRF
  2026-Dec), for the fixed builds, KB numbers and the platforms with no fix.
- Microsoft Learn, for `AppContextSwitchOverrides` and the legacy path handling
  switch, the HTTP.sys `EnableHttp2Tls` setting, the .NET 4.8.1 release key, event
  4688 fields, ASP.NET event code 4009 and the HTTPERR log location.
- Searchlight Cyber, Wiz and CERT-EU advisories (December 2026), for the attack
  patterns.

## License

Copyright 2026 Farid Lavasani. Licensed under the Apache License 2.0, see
[LICENSE](../../LICENSE) and [NOTICE](../../NOTICE). Provided as-is with no warranty.
Review and test it before running it on devices you manage.

Author: [Farid Lavasani](https://github.com/faridlav)
