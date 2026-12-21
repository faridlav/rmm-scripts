# Audit NemesIIS Exposure

Checks a Windows device for **NemesIIS (CVE-2026-142748)**, remote code execution
through classic ASP.NET on IIS, its companion flaw **iis2bleed (CVE-2026-145705)**
in HTTP.sys, and the IIS remote code execution flaw **CVE-2026-105519**. It finds
the IIS sites these can reach, checks the December 2026 fixes and when a restart
actually applied them, and looks for signs that someone already attacked or left a
way back in. Read-only: it changes nothing on the device.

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

## The flaws in brief

NemesIIS is reached through IIS whenever classic ASP.NET (ASP.NET 3.5 or 4.x on
the .NET Framework) is turned on. The default website alone is enough; no custom
app is needed. ASP.NET Core and .NET 5 or later are not affected. Published attacks
send crafted addresses that make ASP.NET compile attacker code and run it inside
the IIS worker process, `w3wp.exe`. Microsoft lists turning off legacy path
handling and removing `urlLinePragmas="true"` as interim steps, but vendors report
they block only part of the attack, so the script reports them as partial steps.

iis2bleed is a flaw in HTTP.sys that needs HTTP/2 or HTTP/3. Attackers use it to
read files such as `web.config`; with a hard-coded machine key in that file, it
leads to code execution, so the script treats that combination as critical. The
probing it looks for uses 8.3 short names (`WEB~1.CON`) followed by partial
content (206) replies.

CVE-2026-105519 is an IIS flaw fixed by an out-of-band Windows update on
2026-12-10. It needs an application that uses ASP.NET Forms authentication or URL
authorization. That update also contains the 2026-12-08 fixes.

Microsoft fixed NemesIIS in the .NET Framework update and iis2bleed in the Windows
cumulative update on 2026-12-08. **No fix is active until the device restarts.**
Restarting IIS or recycling application pools is not enough.

**NemesIIS, first fixed .NET builds** (file version of `System.Web.dll`):

| .NET Framework | First fixed build |
|---|---|
| 3.5 | 2.0.50727.8990 (Windows 10 1607, Server 2016), 2.0.50727.9077 (1809, Server 2019), 2.0.50727.9192 (all others) |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 4.8 | 4.8.4813.0 |
| 4.8.1 | 4.8.9366.0, or 4.8.10011.0 on Windows 11 26H2 |
| Windows Server 2012 and 2012 R2, Windows 11 23H2 and earlier | no fix |

**iis2bleed, first fixed Windows builds:** 17763.9623, 19044.7940, 19045.7940,
20348.6016, 26100.10248 (client), 26100.34029 (Server 2025), 26200.10248,
26300.10248 and 28000.3779. Hotpatch updates KB5135659 and KB5134633 also count.
Microsoft lists no iis2bleed fix for Server 2016, Server 2012 or Windows 11 23H2,
and the script never reports those as patched.

**CVE-2026-105519, first fixed Windows builds:** 14393.9784, 17763.9625,
19044.7943, 19045.7943, 20348.6019, 26100.10251 (client), 26100.34034 (Server
2025), 26200.10251, 26300.10251 and 28000.3782. Hotpatch updates KB5143587 and
KB5143588 also count.

KB numbers and builds were checked against Microsoft data on 2026-12-19. Any later
cumulative update also contains these fixes, and the build and file version
checks stay correct after it.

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
$result | Select-Object ComputerName, Result, NemesIISFix, Iis2bleedFix, IisRceFix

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

- **Timeout:** 60 minutes. Most servers finish in a few minutes, but the worst
  case on a large, busy server is about 40 minutes: 15 minutes for IIS logs, up to
  5 minutes for each of four event log searches, 1 minute for the update history,
  then the file scans. A device without IIS finishes in seconds, or about a
  minute when HTTP.sys serves HTTPS and the Windows updates are checked.
- **Settings:** pass `-LookbackDays` as a script argument, or set an environment
  variable named `LookbackDays` if your tool passes script variables that way.
  Arguments win over environment variables. An invalid value is ignored, the
  default is used, and the report says so.
- **Alerting:** exit code 1 means the device is vulnerable, shows signs of
  compromise, or the audit failed. Exit code 0 covers both clean and warning
  results; if your tool can match output text, alert on `Result: WARNING.` too.
- **Custom field:** the last line of output is `Status: ...`, one line of up to 255
  characters, ready to copy into a device custom field if your tool supports it.
  Reasons that do not fit are left out from the end, and it says
  `more in script output`.

Target IIS servers first, including Exchange Server and SharePoint Server hosts,
then sort by status for `FAIL:` first.

## What the results mean

| Result | Exit | Status line example |
|---|---|---|
| IIS started command tools, or attack code was compiled | 1 | `FAIL: NemesIIS fix needs restart \| IIS ran command tools \| attack code compiled \| 2026-12-19` |
| Microsoft Defender detected the attack, or a Microsoft-published artifact was found | 1 | `FAIL: Defender detected attack \| attack artifacts found \| 2026-12-19` |
| .NET fix missing on a server running classic ASP.NET | 1 | `FAIL: NemesIIS vulnerable \| KB5137299 missing \| 2026-12-19` |
| High confidence attack request before the fix took effect | 1 | `FAIL: 3 attack hits before fix \| 2026-12-19` |
| iis2bleed fix missing, HTTP/2 on and a hard-coded machine key | 1 | `FAIL: iis2bleed open with hard-coded key \| 2026-12-19` |
| CVE-2026-105519 fix missing and an app uses Forms sign-in or URL authorization | 1 | `FAIL: CVE-2026-105519 vulnerable \| 2026-12-19` |
| Fix waiting for a restart, a fix missing, logs unreadable, or signs to review | 0, warning | `WARN: iis2bleed KB5135566 missing \| logs unreadable \| 2026-12-19` |
| Patched, no signs of attack | 0 | `OK: patched, no attack signs \| 2026-12-19` |
| No sign found, but a source could not be read | 0 | `OK: patched, no attack signs \| some checks not possible \| 2026-12-19` |
| No IIS, HTTP.sys serves HTTPS, iis2bleed update missing | 0, warning | `WARN: iis2bleed KB5135566 missing \| 2026-12-19` |
| No site runs classic ASP.NET | 0 | `OK: no classic ASP.NET, no attack signs \| 2026-12-19` |
| IIS not installed and HTTP.sys serves no HTTPS | 0 | `OK: not affected, no IIS \| 2026-12-19` |
| Audit error | 1 | `FAIL: NemesIIS audit error \| see script output \| 2026-12-19` |

The report starts with the verdict, then explains each section in plain words:
Endpoint Information, Web Server and ASP.NET (each site, its bindings, legacy path
handling, `urlLinePragmas`, Forms sign-in, hard-coded machine keys and plain-text
passwords, by presence only), Security Updates, Signs of Exploitation,
Persistence, and What To Do. Repeated items are grouped with a count and the
first and last time. Every check says what it searched when it finds nothing, and
every search says when a limit stopped it early.

**If you get FAILED with signs of compromise:** isolate the device, hunt `w3wp.exe`
child processes and new files in your EDR from the time shown, and rotate the
machine keys of every ASP.NET application, the application pool and service
account passwords, and any connection string passwords stored in `web.config`.

**If a fix is missing:** install the update the report names, or a later
cumulative update, and restart. Patching is the only full fix. Until then,
turning off legacy path handling and removing `urlLinePragmas="true"` reduce the
risk (test first), and blocking internet access to the sites does. For iis2bleed,
turning off HTTP/2 and HTTP/3 in HTTP.sys blocks it until the Windows update is
active; that needs a restart and breaks gRPC.

## How it works

Without IIS, the script still checks the iis2bleed update when HTTP.sys is
listening on a port with an HTTPS binding, because other services use HTTP.sys
too. Otherwise it stops there.

1. **Reads IIS.** Finds every site and application in `applicationHost.config`
   and each `web.config`, and works out which ones run classic ASP.NET, whether
   legacy path handling is on (from the site, `machine.config`, the root
   `web.config` and the registry), whether `urlLinePragmas` is on, which apps use
   Forms sign-in or URL authorization, whether a machine key or connection string
   password is stored in the file (never printing either), and the HTTP/2, HTTP/3
   and 8.3 short name settings that iis2bleed relies on. When
   `applicationHost.config` cannot be read, it says the sites were not checked
   and still searches the default IIS log folder.
2. **Checks the fixes** (an uninstalled update does not count, and a Windows
   build newer than the fix data is reported as not checked) against the `System.Web.dll` file version and the Windows
   build, not only the update history. A .NET cumulative update counts as
   evidence only for the .NET versions its title names. It works out when each
   fix took effect: from the first restart after the install.
3. **Searches the HTTP.sys error logs, then the IIS logs newest first,** for the
   published attack patterns, including `..%20` traversal and repeated dot
   segment padding
   (high confidence: can fail the audit; low confidence: warning only), including
   the NemesIIS worm's `autohunt/` User-Agent, and for iis2bleed probing: a 206
   reply within 10 minutes after the same client's 8.3 short name 404. Each
   request is timed against the moment the fix took effect. A log file that
   cannot be read to the end is listed with its error and warns.
4. **Searches process and ASP.NET events**: Security event 4688 and Sysmon event 1
   for command tools, and programs run from Temp, `Users\Public` or Temporary
   ASP.NET Files, started by `w3wp.exe` or by the .NET compilers it starts. Other
   programs `w3wp.exe` started are listed for review. Passwords and tokens are
   removed from the printed command lines. It also searches
   ASP.NET ViewState verification failures (event code 4009), and System crashes
   with bugcheck 0x3B or 0x12E. Event logs are read newest first.
5. **Checks compiled pages, Temp and web folders**: App_Web files ASP.NET compiled
   from 120 seconds before to 60 seconds after an attack request to a classic
   ASP.NET site served by the pool that owns the file, five or more
   compiles of one page, new files in Windows\Temp and each application pool's
   Temp folder (with their owner), and web files changed in the period.
6. **Checks persistence, Defender and known artifacts**: new accounts (4720),
   members added to Administrators (4732), new services (7045) and scheduled tasks
   (4698), IIS global modules that are unsigned, or neither Microsoft signed nor
   in the Windows, .NET Framework or IIS folders, and `preStartInitList.web`
   changes. Microsoft Defender detections
   (IISNemes, IISMemLeak, IISLeak) and Defender exclusions that cover IIS or
   ASP.NET folders. Task, web shell, folder and account names published for
   NemesIIS attacks, at any date.

New tasks, services, accounts, Temp files and changed web files only warn when the
audit also finds an attack signal; otherwise they are listed for information,
because every patch cycle creates them. An unexpected IIS module, and Temp files
named `gp.exe` or `o_` plus six letters or digits `.txt`, always
warn.

## Limitations

- Detecting IIS starting command tools needs process creation auditing with
  command lines (Security event 4688) or Sysmon. Before Windows 10 and Server 2016,
  event 4688 has no parent process, and the report says it could not check. Your
  EDR's threat hunting is the better place for a full hunt.
- An `OK` result ending "Not checked: ..." means no sign was found, but the named
  sources could not be read. Turn on the missing logging and run it again.
- Password removal from command lines works by pattern. Read the report before
  sharing it.
- A high confidence request means someone sent the published attack. It does not
  prove it worked, because many sites answer 200 to any address. Low confidence
  matches are often normal traffic. Clients behind a shared proxy can match the
  iis2bleed probe pattern by coincidence.
- "Pages compiled again and again: none found" does not rule out an attack:
  ASP.NET deletes these files when a site recompiles, its `web.config` or bin
  folder changes, or .NET is updated.
- The MSRC data gives a fixed build per update but no file list. When
  `System.Web.dll` is older but the update is installed and the device restarted
  since, the result is "could not be confirmed by file version", not a failure.
- When Windows records only the install date and the restart was on that same day,
  the fix shows as "restart could not be confirmed".
- The App_Web file name pattern used for compiled pages is observed behavior, not
  Microsoft documentation. The event ID for ASP.NET event code 4009 is not
  documented, so events are matched on the event code instead.
- Search limits: Windows Update history 60 seconds, IIS and HTTP.sys logs 15
  minutes, each event log search 5 minutes or 5,000 events, web files 200,000,
  Temp, task and ASP.NET temporary folders 100,000 files each, 100 distinct
  command lines per tool. A log or event search that stops early warns, and the
  oldest entries are the ones not read.
- Times are shown in the device's local time with its UTC offset.
- Requires Windows PowerShell 5.1 or later. On older PowerShell (Server 2012 and
  2012 R2) it stops at once with FAILED when IIS is installed, because there is no
  NemesIIS fix for those versions. It relaunches itself as 64-bit when started
  from 32-bit PowerShell, and blocks overlapping runs.

## Check the patches only

`Check-NemesIISPatches.ps1` is a short, read-only check for the two December
2026 updates: the .NET Framework update for NemesIIS and the Windows update of
12-10-2026 for CVE-2026-105519 and iis2bleed. It picks the right KBs for the
Windows build and .NET version, then checks the build revision, the installed
hotfixes, the Windows Update history and the updates still being offered. An
update that was later uninstalled does not count.

```powershell
.\Check-NemesIISPatches.ps1
```

Run it as administrator or SYSTEM. It works on servers and workstations, with or
without IIS. Exit code 0 means the updates are in place, 1 means one or more
are missing or not found, that Microsoft lists no fix for the build, or that the
build is newer than the script's update list and was not checked. Searching
Windows Update can take a few minutes. A NOT FOUND update may have been
replaced by a newer one, so check the update history before patching.

## Collect evidence after an attack

When the audit fails with signs of compromise, run **`Export-NemesIISEvidence.ps1`**
from this folder before anyone patches, restarts, cleans up or rebuilds the server.
It saves the evidence an investigation needs into one folder, reads it for signs
of the attack, and lists the secrets to rotate. It changes nothing on the device
except creating that folder.

```powershell
# Collect 14 days of evidence into C:\IR\NemesIIS-<device>-<time>
.\Export-NemesIISEvidence.ps1

# Start from the first known attack time and also save a .zip
.\Export-NemesIISEvidence.ps1 -Since '2026-12-09 02:00' -Compress
```

| Parameter | Default | What it does |
|---|---|---|
| `-Mode` | `Auto` | Same as the audit. |
| `-LookbackDays` | 14 | Days of logs and file changes to collect, 1 to 90. |
| `-OutputPath` | `C:\IR\NemesIIS-<device>-<time>` | Evidence folder. Must be new or empty. |
| `-Since` | none | Start time in device local time. Overrides `-LookbackDays`. |
| `-SkipConfigCopy` | off | Does not copy `web.config`, `appsettings*.json` or the IIS configuration. |
| `-Compress` | off | Also saves the folder as a `.zip` beside it. |
| `-PassThru` | off | Also returns the results as an object. |

From an RMM, run it as SYSTEM with a timeout of **120 minutes**, and pass
settings as script arguments or as environment variables with the same names
(`LookbackDays`, `Since`, `OutputPath`, `SkipConfigCopy`, `Compress`). A device
without IIS finishes in seconds with `OK: no IIS, nothing to collect` and
creates nothing.

**What it collects**, most volatile first:

- Running processes with command lines, TCP connections with their program, and
  the DNS cache.
- Exports of the Security, System, Application, Task Scheduler, PowerShell,
  Sysmon, Microsoft Defender, IIS configuration, WMI, BITS and Remote Desktop
  session event logs, with locale data so they open on another computer.
- IIS logs and HTTP.sys error logs from the period, the IIS configuration
  folder, `machine.config` and the root `web.config`, and Temporary ASP.NET
  Files and Prefetch files from the period.
- PowerShell console history of every profile, including service profiles.
- Every `web.config`, `appsettings*.json` and `connectionStrings.config` under
  each site, plus copies of web files created or changed in the period.
- New programs, scripts and attack output files (`o_??????.txt`, `gp.exe`) from
  the Temp folders, as samples.
- CSV snapshots of sites, application pools, IIS modules, services, scheduled
  tasks, local users, Administrators, updates, Run keys, and Defender detections
  and exclusions.

**What it reports:** programs started by IIS (Security event 4688 and Sysmon
event 1), attack requests in the IIS logs grouped by client address, account,
service and task changes, unsigned or unexpected IIS modules, new files with owner
and SHA-256 hash,
Defender detections, outside connections grouped by program, and **Secrets To
Rotate**: config files that hold a fixed machine key or a plain-text password,
application pools that run as a named account, and a stored automatic logon
password. Secrets found in config files are never printed, and passwords and
tokens in printed command lines, service paths and task actions show as
`<removed>`. That removal works by pattern, so read a report before sharing it.
The copied logs, CSV snapshots and config files in the evidence folder are kept
unchanged and can contain secrets.

**Results:** exit code 1 and `FAIL:` when it finds signs of the attack (command
tools, or programs in drop folders such as Temp, started by IIS, attack requests, a NemesIIS Defender detection, attack
output files, or a published attack task name) or cannot run. `WARN:` when
evidence is incomplete, a search hit its limit, command lines are not recorded,
or there are changes to review. The verdict, `Findings.txt` and the last
`Status:` line all name the evidence folder.

**Protecting the evidence:** the folder is created readable only by
Administrators and SYSTEM, because copied config files and event logs can hold
secrets. The `.zip` gets the same permissions before any data is written.
`Evidence-Hashes.csv` records a SHA-256 hash of every file so later changes can
be detected. Copy the folder off the server to secure storage, and delete it
from the server once the investigation is closed.

**Limits:** IIS log search 15 minutes and 10,000 matching requests kept, newest
logs first, so a stop drops only the oldest (the report gives the earliest
match), event
searches 5 minutes and 5,000 events each, file searches 100,000 files per
folder, event log exports 10 minutes each, folder copies 30 minutes each,
hashing 30 minutes. It checks that the drive has room for the logs plus 1 GB
before copying. Each limit that is reached is named in the report. Children of
an application pool that runs as NetworkService or LocalSystem are found only
when `w3wp.exe` started them directly. Prefetch is off by default on Windows
Server. Microsoft Defender may quarantine the sample copies.

## Sources

Verified 2026-12-19:

- Microsoft Security Response Center update guide data and the Microsoft Security
  blog (2026-12-11, updated 2026-12-15), for the fixed builds, KB numbers, the
  platforms with no fix, the restart requirement, interim steps and Defender
  detection names.
- Microsoft Learn, for `AppContextSwitchOverrides` and the legacy path handling
  switch and registry value, the HTTP.sys `EnableHttp2Tls` and `EnableHttp3`
  settings, the .NET 4.8.1 release key, event 4688 fields, ASP.NET event code 4009
  and the HTTPERR log location.
- Searchlight Cyber, Huntress, Wiz, Beazley, Bitdefender and CERT-EU advisories
  (December 2026), for the attack patterns, artifacts and the limits of the
  interim steps.

## License

Copyright 2026 Farid Lavasani. Licensed under the Apache License 2.0, see
[LICENSE](../../LICENSE) and [NOTICE](../../NOTICE). Provided as-is with no warranty.
Review and test it before running it on devices you manage.

Author: [Farid Lavasani](https://github.com/faridlav)
