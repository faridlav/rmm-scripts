<#
.SYNOPSIS
    Collects incident response evidence from an IIS server after a suspected
    NemesIIS (CVE-2026-142748) or iis2bleed (CVE-2026-145705) attack.

.DESCRIPTION
    Saves what an investigation needs into one evidence folder that only
    Administrators and SYSTEM can open: IIS and HTTP.sys logs, event logs, IIS
    and site configuration, compiled ASP.NET files, new web files, attack
    output files, Prefetch, PowerShell history, and snapshots of processes,
    connections, services, tasks and accounts. Volatile data is taken first.

    It then reads that evidence for signs of the attack, lists the secrets to
    rotate, and records a SHA-256 hash of every file it saved. It changes
    nothing on the device except creating the evidence folder (and the .zip
    file when Compress is set).

    Runs two ways from the same file:
      Interactive  Run it yourself in an elevated PowerShell window. Shows
                   progress and a colored verdict.
      RMM          Run it from any RMM or deployment tool as SYSTEM. Plain
                   output, a one-line Status at the end for a custom field,
                   and exit code 1 when signs of the attack are found.

    Run Audit-NemesIISExposure.ps1 to check the fixes and for a deeper
    analysis. Run this script to preserve evidence before anyone cleans up,
    patches, restarts or rebuilds the server.

.PARAMETER Mode
    Auto (default) picks RMM mode when the script runs as SYSTEM or without
    an interactive console, otherwise Interactive. Rmm or Interactive forces
    a mode.

.PARAMETER LookbackDays
    Days of logs and file changes to collect and search, 1 to 90. Default 14.
    Ignored when Since is set.

.PARAMETER OutputPath
    Folder for the evidence. It must not exist yet or be empty. Default:
    <system drive>\IR\NemesIIS-<device>-<yyyyMMdd-HHmmss>.

.PARAMETER Since
    Start of the period to collect, in device local time, such as
    '2026-12-09 02:00'. Use the time of the first known attack request minus
    a margin. Overrides LookbackDays.

.PARAMETER SkipConfigCopy
    Does not copy web.config, appsettings and IIS configuration files. They
    are copied by default because they show what an attacker could read, and
    they can hold machine keys and passwords.

.PARAMETER Compress
    Also saves the evidence folder as a .zip file beside it, readable only by
    Administrators and SYSTEM.

.PARAMETER PassThru
    Also returns the results as an object, for use in a pipeline or with
    Invoke-Command across several servers.

.EXAMPLE
    .\Export-NemesIISEvidence.ps1

    Collects 14 days of evidence into C:\IR and prints the findings.

.EXAMPLE
    .\Export-NemesIISEvidence.ps1 -Since '2026-12-09 02:00' -Compress

    Collects evidence from the first known attack time and zips it.

.EXAMPLE
    $servers = 'WEB01', 'WEB02'
    $collector = '.\Export-NemesIISEvidence.ps1'
    $options = 'Interactive', 30
    Invoke-Command -ComputerName $servers -FilePath $collector -ArgumentList $options

    Collects 30 days of evidence on two remote servers into C:\IR on each.
    -ArgumentList passes options by position: Mode, LookbackDays, OutputPath.

.NOTES
    Settings in RMM mode come from parameters first, then from environment
    variables named LookbackDays, Since, OutputPath, SkipConfigCopy and
    Compress (true or false), then the defaults. An invalid value is ignored,
    the default is used, and the report says so.
    Needs PowerShell 5.1 and an elevated session or SYSTEM. On an older host it
    stops at once with FAILED. A device without IIS finishes in seconds with
    OK and creates nothing.

    The evidence folder is created with inheritance turned off and full
    control for Administrators (S-1-5-32-544) and SYSTEM (S-1-5-18) only,
    because the copied web.config files and event logs can hold secrets. The
    .zip file gets the same permissions before any data is written to it.
    Secrets are never printed: the report says only which files hold a fixed
    machine key or a connection string password, and whether Windows stores an
    automatic logon password.

    Collected, in order of volatility: running processes with command lines,
    TCP connections with their process, the DNS client cache; then exports of
    the Security, System, Application, Task Scheduler, PowerShell, Sysmon,
    Microsoft Defender, IIS configuration, WMI, BITS and Remote Desktop session
    event logs (wevtutil epl, with locale data from wevtutil al); then IIS W3C
    logs and HTTP.sys error logs changed in the period, the IIS configuration
    folder, machine.config and the root web.config of each .NET Framework,
    Temporary ASP.NET Files changed in the period, Prefetch files changed in
    the period, PowerShell console history of every profile, every web.config,
    appsettings*.json and connectionStrings.config under each site, web files
    created or changed in the period, and new programs, scripts and attack
    output files in the Temp folders.
    Snapshots saved as CSV: sites and applications, application pools and
    their identity (never their password), IIS global modules, services,
    scheduled tasks with their actions, local users, Administrators members,
    installed updates, Run and RunOnce keys, Defender detections and
    exclusions, and every file the report mentions.
    Robocopy copies the folders (exit codes 0 to 7 mean success, 8 or more a
    failure). Every external tool runs hidden, with a time limit, and its exit
    code is checked.

    Analysis, using the published NemesIIS attack patterns (Microsoft,
    Searchlight Cyber, Huntress, Wiz and CERT-EU, December 2026), the same ones
    Audit-NemesIISExposure.ps1 uses:
      Programs started by IIS: Security event 4688 where the account domain
      is IIS APPPOOL or the creator is w3wp.exe, and Sysmon event 1 where the
      parent is w3wp.exe. Command tools (cmd.exe, powershell.exe, whoami.exe
      and similar) started by IIS fail the run. Children of an application
      pool that runs as NetworkService or LocalSystem are found only when
      w3wp.exe itself started them.
      Attack requests in IIS logs: a quote followed by ,1), the ASP.NET admin
      page path, a WinSxS path to default.aspx, VB.NET code (Shared Sub New,
      Sub R(__ctrl), #Const P=1), a cookieless token with path traversal
      (including ".." followed by spaces), a
      GET for /o_ and six letters or digits .txt, and the User-Agent autohunt/
      of the NemesIIS worm. Any match fails the run. W3C log times are UTC and
      are shown in device local time.
      Microsoft Defender detections IISNemes, IISMemLeak and IISLeak fail the
      run; other detections in the period warn. Attack output files named o_
      and six letters or digits .txt, and gp.exe, in the Temp folders fail the
      run. Scheduled tasks named WinDefUpd or WinDefUpdBoot (published by
      Microsoft) fail the run.
      New accounts, group changes, new services, new scheduled tasks and IIS
      modules are listed. They warn only alongside a sign of the attack,
      because every patch cycle creates some. An IIS global module outside the
      Windows, .NET Framework and IIS folders that changed in the period always
      warns.
    Time and count limits: event log searches 5 minutes and 5,000 events
    each, IIS log search 15 minutes and 10,000 matching requests kept, file
    searches 100,000 files per folder, event log exports 10 minutes each,
    folder copies 30 minutes each, hashing 30 minutes. Every search says in
    the output when it stops early. Before copying, the script checks that
    the evidence drive has room for the logs plus 1 GB.
    Process creation auditing with command lines, or Sysmon, must have been
    on before the attack for programs started by IIS to show up. The report
    shows whether it is on.
    All times are device local time with the UTC offset, yyyy-MM-dd HH:mm.
    Exit 1 when signs of the attack are found or the collection cannot run.
    Exit 0 otherwise. Warnings print "Result: WARNING". The last line is
    "Status: OK:|WARN:|FAIL: ... | yyyy-MM-dd", at most 255 characters, for an
    RMM custom field.

    Author: Farid Lavasani (https://github.com/faridlav)

    Copyright 2026 Farid Lavasani

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.

    Review and test it before running it on endpoints you manage.

.LINK
    https://github.com/faridlav/rmm-scripts
#>

[CmdletBinding()]
param(
    [ValidateSet('Auto', 'Rmm', 'Interactive')]
    [string]$Mode = 'Auto',

    [ValidateRange(1, 90)]
    [int]$LookbackDays = 14,

    [string]$OutputPath = '',

    [string]$Since = '',

    [switch]$SkipConfigCopy,

    [switch]$Compress,

    [switch]$PassThru
)

$ProgressPreference = 'SilentlyContinue'

# Stop with a clear result before PowerShell 5 features are used.
if ($PSVersionTable.PSVersion.Major -lt 5) {
    $legacyVersion = $PSVersionTable.PSVersion.ToString()
    $legacyStamp = Get-Date -Format 'yyyy-MM-dd'
    Write-Host '=== NemesIIS Evidence Collection ==='
    Write-Host 'Result: FAILED. PowerShell is too old to collect evidence (found'
    Write-Host "        $legacyVersion, needs 5.1). Collect the IIS logs and event"
    Write-Host '        logs by hand.'
    Write-Host ''
    Write-Host "Status: FAIL: PowerShell $legacyVersion too old | $legacyStamp"
    exit 1
}

# Relaunch under 64-bit PowerShell so the registry and System32 are not redirected.
$isWow64Session = [Environment]::Is64BitOperatingSystem -and
    -not [Environment]::Is64BitProcess
if ($isWow64Session -and -not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
    $nativeRelativePath = 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $nativePowerShell = Join-Path $env:WINDIR $nativeRelativePath
    if (Test-Path -LiteralPath $nativePowerShell) {
        $forwardArgs = [System.Collections.Generic.List[string]]::new()
        foreach ($entry in $PSBoundParameters.GetEnumerator()) {
            if ($entry.Value -is [System.Management.Automation.SwitchParameter]) {
                if ($entry.Value.IsPresent) {
                    $forwardArgs.Add("-$($entry.Key)")
                }
                continue
            }
            $forwardArgs.Add("-$($entry.Key)")
            $forwardArgs.Add([string]$entry.Value)
        }
        $relaunchArgs = @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath
        )
        & $nativePowerShell @relaunchArgs @forwardArgs
        exit $LASTEXITCODE
    }
}

# Decide the run mode: RMM tools run scripts as SYSTEM or without a console.
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$looksUnattended = $currentIdentity.IsSystem -or -not [Environment]::UserInteractive
switch ($Mode) {
    'Rmm' {
        $script:IsRmm = $true
    }
    'Interactive' {
        $script:IsRmm = $false
    }
    default {
        $script:IsRmm = $looksUnattended
    }
}

# Settings and constants.
$ComponentTitle = 'NemesIIS Evidence Collection'
$MutexName = 'Global\NemesIISEvidenceCollection'
$NemesCve = 'CVE-2026-142748'
$BleedCve = 'CVE-2026-145705'
$MaxLineLength = 80
$FieldWidth = 21
$EventBudgetSeconds = 300
$EventListLimit = 5000
$LogScanBudgetSeconds = 900
$RequestKeepLimit = 10000
$FolderScanLimit = 100000
$ExportTimeoutSeconds = 600
$LocaleTimeoutSeconds = 120
$CopyTimeoutSeconds = 1800
$AuditPolicyTimeoutSeconds = 60
$HashBudgetSeconds = 1800
$MaxReadFailures = 50
$CopyFileSizeLimit = 50MB
$ConfigFileSizeLimit = 5MB
$SuspectCopyLimit = 200
$CommandLinesShown = 20
$FilesListedPerFolder = 10
$WebFilesListed = 50
$SpareBytes = 1GB
$PathBreaks = [char[]]@('\', '/')
$BreakCharacters = [char[]]@('_', '.', '-', ',', ':')
# A 32-bit host sees SysWOW64 under System32; Sysnative reaches the real folder.
$NativeSystem32 = Join-Path -Path $env:windir -ChildPath 'System32'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $NativeSystem32 = Join-Path -Path $env:windir -ChildPath 'Sysnative'
}
$AdministratorsSid = 'S-1-5-32-544'
$SystemSid = 'S-1-5-18'
$ProcessCreationGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$EventLogNames = @('Security', 'System', 'Application',
    'Microsoft-Windows-TaskScheduler/Operational',
    'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell',
    'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-IIS-Configuration/Operational',
    'Microsoft-Windows-WMI-Activity/Operational',
    'Microsoft-Windows-Bits-Client/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')
$CommandTools = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'net.exe',
    'net1.exe', 'nltest.exe', 'nslookup.exe', 'systeminfo.exe', 'ipconfig.exe',
    'tasklist.exe', 'quser.exe', 'query.exe', 'certutil.exe', 'bitsadmin.exe',
    'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'cscript.exe', 'wscript.exe',
    'wmic.exe', 'curl.exe', 'reg.exe', 'sc.exe', 'schtasks.exe', 'hostname.exe',
    'ping.exe', 'dsquery.exe', 'netstat.exe', 'route.exe', 'findstr.exe', 'arp.exe',
    'msbuild.exe', 'appcmd.exe', 'aspnet_regiis.exe', 'wevtutil.exe',
    'installutil.exe', 'certreq.exe', 'iis.exe', 'iisadmin.exe', 'iisadmin.exe.exe',
    'dll.exe')
# A program IIS starts from one of these folders is treated like a command tool.
$DropFolderPattern = ('\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|' +
    '\\Temporary ASP\.NET Files\\')
# Programs IIS starts on its own when it compiles pages or reports a crash.
$ExpectedChildren = @('csc.exe', 'vbc.exe', 'cvtres.exe', 'conhost.exe',
    'werfault.exe', 'aspnet_compiler.exe', 'wermgr.exe', 'dotnet.exe',
    'php-cgi.exe', 'dllhost.exe')
$WorkerPattern = '\\inetsrv\\w3wp\.exe$'
$ConfigNamePattern = ('^(?:web\.config|appsettings(?:\.[\w-]+)?\.json|' +
    'connectionstrings\.config)$')
$WebFileExtensions = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config',
    '.dll', '.asp', '.cshtml', '.vbhtml', '.exe', '.bat', '.cmd', '.ps1')
$ProgramExtensions = @('.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta',
    '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.scr', '.msi')
$OutputFileNamePattern = '(?-i)^o_[a-z0-9]{6}\.txt$'
$DropperNamePattern = '^gp\.exe$'
$PasswordPattern = '(?i)(?:^|[;"''\s])(?:password|pwd)\s*=\s*[^;"''\s]'

# Request patterns from the published NemesIIS attack traffic.
$QuoteText = '[\u201C\u201D\uFF02]|%E2%80%9[CD]|%EF%BC%82|(?<!%80)%9[34]'
$GapText = '(?:\+|%20|\s)*'
$AttackPatterns = [ordered]@{
    'a quote followed by ,1)'                = ("(?:$QuoteText|`"|%22)$GapText(?:,|%2C)" +
        "${GapText}1$GapText(?:\)|%29)")
    'the ASP.NET admin page path'            = 'aspnet_webadmin'
    'a WinSxS path to default.aspx'          = ('WinSxS(?:/|\\|%2F|%5C)[^ ]*?' +
        'default\.aspx')
    'VB.NET code'                            = ('Shared(?:\+|%20| )Sub(?:\+|%20| )New|' +
        'Sub(?:\+|%20| )R(?:\(|%28)__ctrl(?:\)|%29)|' +
        '(?:#|%23)Const(?:\+|%20| )P(?:=|%3D)1')
    'a cookieless token with path traversal' = ('\([A-Z]\([^)]*\)\).*' +
        '(?:\.\.[\\/]|\.\.(?:%20|\+)+[\\/]|/\.\.\./|%2E%2E|\.\.(?:\?| |$))')
    'a request for an o_ output file'        = '(?-i)/o_[a-z0-9]{6}\.txt(?: |$)'
    'the NemesIIS Autohunt worm User-Agent'  = 'autohunt/'
}

# Command line text that only the published exploit tooling produces.
$CommandMarkers = [ordered]@{
    'output sent to C:\Windows\Temp\o_??????.txt' = '\\Windows\\Temp\\o_[a-z0-9]{6}\.txt'
    'the text NEMESIIS-RCE:'                      = 'NEMESIIS-RCE:'
    'set /a with an 8 digit number minus 1'       = 'set\s+/a\s+"?\d{8}\s*-\s*1(?!\d)'
}

# Microsoft Defender detection names published for NemesIIS.
$DefenderThreatPattern = 'IISNemes|IISMemLeak|IISLeak'

# Task names published for NemesIIS attacks. Strong names fail; weak ones warn.
$StrongTaskPattern = '^(?:WinDefUpd|WinDefUpdBoot)$'
$WeakTaskPattern = '^(?:UpdateIntegrity|MicrosoftEdgeUpdateTask[0-9a-f]{4})$'
$KnownAccount = 'nmsadm'

$report = [System.Collections.Generic.List[string]]::new()
$actions = [System.Collections.Generic.List[string]]::new()
$failures = [System.Collections.Generic.List[string]]::new()
$warnings = [System.Collections.Generic.List[string]]::new()
$statusParts = [System.Collections.Generic.List[string]]::new()
$collected = [System.Collections.Generic.List[object]]::new()
$script:InvalidInputs = [System.Collections.Generic.List[string]]::new()
$invariant = [System.Globalization.CultureInfo]::InvariantCulture

# Helper: split text into lines of at most 80 characters without cutting any text.
# Breaks at a space when it can, then after a path or name separator, and only
# as a last resort inside a word. Lead indents the first line, Indent the rest.
function Get-WrappedLines {
    param([string]$Text, [int]$Indent = 0, [int]$Lead = 0, [int]$Limit = $MaxLineLength)

    $lines = [System.Collections.Generic.List[string]]::new()
    $prefix = ' ' * $Lead
    $continuation = ' ' * $Indent
    $remaining = $Text
    while (($prefix.Length + $remaining.Length) -gt $Limit) {
        $room = $Limit - $prefix.Length
        $window = $remaining.Substring(0, $room + 1)
        $cut = $window.LastIndexOf([char]' ')
        if ($cut -lt 1) {
            $head = $remaining.Substring(0, $room)
            $cut = $head.LastIndexOfAny($PathBreaks)
            if ($cut -lt 1) {
                $cut = $head.LastIndexOfAny($BreakCharacters)
            }
            if ($cut -ge 0) {
                $cut = $cut + 1
            }
        }
        if ($cut -lt 1) {
            $cut = $room
        }
        $lines.Add($prefix + $remaining.Substring(0, $cut).TrimEnd())
        $remaining = $remaining.Substring($cut).TrimStart()
        $prefix = $continuation
    }
    $lines.Add($prefix + $remaining)
    return $lines
}

# Helper: add wrapped text to the body of the report.
function Add-Text {
    param([string]$Text, [int]$Indent = 0, [int]$Lead = 0)

    foreach ($wrapped in (Get-WrappedLines -Text $Text -Indent $Indent -Lead $Lead)) {
        $report.Add($wrapped)
    }
}

# Helper: add a label and value row. The value wraps under itself.
function Add-Field {
    param([string]$Label, [string]$Value, [int]$Width = $FieldWidth)

    $valueLines = @(Get-WrappedLines -Text $Value -Limit ($MaxLineLength - $Width))
    $first = 0
    if ($Label.Length -ge $Width) {
        Add-Text -Text $Label
    }
    else {
        $report.Add(($Label.PadRight($Width) + $valueLines[0]).TrimEnd())
        $first = 1
    }
    for ($i = $first; $i -lt $valueLines.Count; $i++) {
        $report.Add((' ' * $Width) + $valueLines[$i])
    }
}

# Helper: add an explanation line indented under the finding it belongs to.
function Add-Detail {
    param([string]$Text)

    Add-Text -Text $Text -Indent 4 -Lead 2
}

# Helper: add an empty line to the body of the report.
function Add-Blank {
    $report.Add('')
}

# Helper: start a section with two blank lines, a divider title and its purpose.
function Add-Section {
    param([string]$Title, [string]$About)

    $report.Add('')
    $report.Add('')
    $report.Add("=== $Title ===")
    if (-not [string]::IsNullOrWhiteSpace($About)) {
        Add-Text -Text $About
        Add-Blank
    }
}

# Helper: count and noun, such as "1 file" or "3 files".
function Get-CountText {
    param([int]$Count, [string]$Singular, [string]$Plural)

    if ($Count -eq 1) {
        return "$Count $Singular"
    }
    return "$Count $Plural"
}

# Helper: device local time as yyyy-MM-dd HH:mm, with the UTC offset when asked.
function Format-DeviceTime {
    param([datetime]$Time, [switch]$WithZone)

    $converted = $Time
    if ($Time.Kind -eq [DateTimeKind]::Utc) {
        $converted = $Time.ToLocalTime()
    }
    $timeText = $converted.ToString('yyyy-MM-dd HH:mm', $invariant)
    if ($WithZone) {
        $offset = [TimeZoneInfo]::Local.GetUtcOffset($converted)
        $sign = '+'
        if ($offset -lt [TimeSpan]::Zero) {
            $sign = '-'
        }
        $offsetText = $offset.Duration().ToString('hh\:mm', $invariant)
        return "$timeText (UTC$sign$offsetText)"
    }
    return $timeText
}

# Helper: a file size in plain units.
function Format-Size {
    param([double]$Bytes)

    if ($Bytes -ge 1GB) {
        return ('{0:N1} GB' -f ($Bytes / 1GB))
    }
    if ($Bytes -ge 1MB) {
        return ('{0:N1} MB' -f ($Bytes / 1MB))
    }
    if ($Bytes -ge 1KB) {
        return ('{0:N0} KB' -f ($Bytes / 1KB))
    }
    return "$([int64]$Bytes) bytes"
}

# Helper: a progress line for interactive runs. RMM output keeps the verdict first.
function Write-Status {
    param([string]$Text)

    if (-not $script:IsRmm) {
        Write-Host $Text -ForegroundColor DarkGray
    }
}

# Helper: a whole-number setting from an environment variable, within limits.
function Get-IntegerSetting {
    param([string]$Name, [int]$Default, [int]$Minimum, [int]$Maximum)

    $rawValue = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($rawValue)) {
        return $Default
    }
    $candidate = 0
    if ([int]::TryParse($rawValue.Trim(), [ref]$candidate) -and
        $candidate -ge $Minimum -and $candidate -le $Maximum) {
        return $candidate
    }
    $script:InvalidInputs.Add("$Name='$rawValue' was ignored, using $Default")
    return $Default
}

# Helper: a true or false setting from an environment variable.
function Get-SwitchSetting {
    param([string]$Name)

    $rawValue = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($rawValue)) {
        return $false
    }
    if ($rawValue.Trim() -match '^(?i:true|1|yes)$') {
        return $true
    }
    if ($rawValue.Trim() -notmatch '^(?i:false|0|no)$') {
        $script:InvalidInputs.Add("$Name='$rawValue' was ignored, using false")
    }
    return $false
}

# Helper: read a value from the 64-bit registry view, or nothing when absent.
function Get-RegistryValue {
    param([string]$Path, [string]$Name)

    $baseKey = $null
    try {
        $hive = [Microsoft.Win32.RegistryHive]::LocalMachine
        $view = [Microsoft.Win32.RegistryView]::Registry64
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
        $subKey = $baseKey.OpenSubKey($Path)
        if ($null -eq $subKey) {
            return $null
        }
        $value = $subKey.GetValue($Name)
        $subKey.Close()
        return $value
    }
    catch {
        return $null
    }
    finally {
        if ($null -ne $baseKey) {
            $baseKey.Close()
        }
    }
}

# Helper: quote one command line argument the way Windows programs parse it.
function ConvertTo-ArgumentText {
    param([string]$Value)

    if ($Value -ne '' -and $Value -notmatch '[\s"]') {
        return $Value
    }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

# Helper: run a console tool hidden, wait up to a time limit, return its exit code.
# Output is read asynchronously so a full pipe cannot stall the tool.
function Invoke-Tool {
    param([string]$FilePath, [string[]]$ArgumentList, [int]$TimeoutSeconds)

    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = (@($ArgumentList | ForEach-Object {
                ConvertTo-ArgumentText -Value $_ }) -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        [void]$process.Start()
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try {
                $process.Kill()
            }
            catch {
                # The tool may have ended between the wait and the kill.
                $null = $_
            }
            return [pscustomobject]@{
                ExitCode = -1
                TimedOut = $true
                Output   = ''
                Error    = "did not finish within $TimeoutSeconds seconds"
            }
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            TimedOut = $false
            Output   = $outputTask.Result
            Error    = $errorTask.Result
        }
    }
    catch {
        return [pscustomobject]@{
            ExitCode = -1
            TimedOut = $false
            Output   = ''
            Error    = $_.Exception.Message
        }
    }
    finally {
        $process.Dispose()
    }
}

# Helper: a security descriptor that gives only Administrators and SYSTEM access.
function New-EvidenceSecurity {
    param([switch]$ForFile)

    if ($ForFile) {
        $security = [System.Security.AccessControl.FileSecurity]::new()
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    }
    else {
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $inheritText = 'ContainerInherit, ObjectInherit'
        $inherit = [System.Security.AccessControl.InheritanceFlags]$inheritText
    }
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sidText in @($AdministratorsSid, $SystemSid)) {
        $sid = [System.Security.Principal.SecurityIdentifier]::new($sidText)
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    return $security
}

# Helper: record one evidence item for the Evidence Collected section.
function Add-Collected {
    param([string]$Label, [string]$State, [int]$Files = 0, [double]$Bytes = 0,
        [string]$Detail = '')

    $collected.Add([pscustomobject]@{
            Label  = $Label
            State  = $State
            Files  = $Files
            Bytes  = $Bytes
            Detail = $Detail
        })
}

# Helper: number of files and bytes in a folder.
function Get-FolderSize {
    param([string]$Path)

    $listParams = @{
        LiteralPath = $Path
        Recurse     = $true
        File        = $true
        Force       = $true
        ErrorAction = 'SilentlyContinue'
    }
    $files = @(Get-ChildItem @listParams)
    $bytes = ($files | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $bytes) {
        $bytes = 0
    }
    return [pscustomobject]@{ Files = $files.Count; Bytes = [double]$bytes }
}

# Helper: copy a folder with robocopy, optionally only files changed in the period.
# Robocopy exit codes 0 to 7 mean success; 8 or more mean some files failed.
function Copy-EvidenceFolder {
    param([string]$Source, [string]$Destination, [string]$Label, [switch]$ChangedOnly,
        [string]$Filter = '')

    if (-not (Test-Path -LiteralPath $Source -PathType Container)) {
        Add-Collected -Label $Label -State 'Not present' -Detail $Source
        return
    }
    $robocopyArgs = [System.Collections.Generic.List[string]]::new()
    $robocopyArgs.Add($Source.TrimEnd('\'))
    $robocopyArgs.Add($Destination.TrimEnd('\'))
    if ($Filter -ne '') {
        $robocopyArgs.Add($Filter)
    }
    foreach ($option in @('/E', '/COPY:DAT', '/DCOPY:T', '/R:1', '/W:1', '/XJ', '/NP',
            '/NFL', '/NDL', '/NJH', '/NJS')) {
        $robocopyArgs.Add($option)
    }
    if ($ChangedOnly) {
        $robocopyArgs.Add('/MAXAGE:' + $script:StartTime.ToString('yyyyMMdd', $invariant))
    }
    $robocopyPath = Join-Path -Path $NativeSystem32 -ChildPath 'robocopy.exe'
    $toolParams = @{
        FilePath       = $robocopyPath
        ArgumentList   = $robocopyArgs
        TimeoutSeconds = $CopyTimeoutSeconds
    }
    $copyResult = Invoke-Tool @toolParams
    $size = [pscustomobject]@{ Files = 0; Bytes = 0 }
    if (Test-Path -LiteralPath $Destination) {
        $size = Get-FolderSize -Path $Destination
    }
    $itemParams = @{
        Label  = $Label
        State  = 'Collected'
        Files  = $size.Files
        Bytes  = $size.Bytes
        Detail = $Source
    }
    if ($copyResult.TimedOut) {
        $itemParams.State = 'Partly collected'
        $itemParams.Detail = "The copy of $Source $($copyResult.Error)."
    }
    elseif ($copyResult.ExitCode -ge 8 -or $copyResult.ExitCode -lt 0) {
        $toolText = $copyResult.Output + "`n" + $copyResult.Error
        $errorLines = @($toolText -split "`r?`n" | Where-Object { $_ -match '\S' } |
                ForEach-Object { ($_ -replace '\s+', ' ').Trim() })
        $itemParams.State = 'Partly collected'
        $itemParams.Detail = "Robocopy exit code $($copyResult.ExitCode) copying $Source."
        if ($errorLines.Count -gt 0) {
            $itemParams.Detail = ("$($itemParams.Detail) $($errorLines.Count) " +
                "messages, the first: $($errorLines[0])")
        }
    }
    elseif ($size.Files -eq 0) {
        $itemParams.State = 'Nothing in period'
    }
    Add-Collected @itemParams
}

# Helper: copy one file into the evidence folder, keeping a relative path.
function Copy-EvidenceFile {
    param([string]$Source, [string]$Destination)

    try {
        $parent = Split-Path -Path $Destination -Parent
        if (-not (Test-Path -LiteralPath $parent)) {
            $null = New-Item -ItemType Directory -Path $parent -Force
        }
        Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
        return $true
    }
    catch {
        return $false
    }
}

# Helper: the lower-case file name of a program path, such as cmd.exe.
function Get-ProgramName {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ''
    }
    return ($Path -split '\\')[-1].ToLowerInvariant()
}

# Helper: a name that is safe to use as one folder name.
function Get-SafeName {
    param([string]$Name)

    $safe = $Name -replace '[\\/:*?"<>|]', '_'
    if ([string]::IsNullOrWhiteSpace($safe)) {
        return '_'
    }
    return $safe.Trim()
}

# Helper: files under a folder, stopping at a count limit.
function Get-FolderFiles {
    param([string]$Path, [int]$Limit = $FolderScanLimit)

    $listParams = @{
        LiteralPath = $Path
        Recurse     = $true
        File        = $true
        Force       = $true
        ErrorAction = 'SilentlyContinue'
    }
    $files = @(Get-ChildItem @listParams | Select-Object -First ($Limit + 1))
    $stopped = $files.Count -gt $Limit
    if ($stopped) {
        $files = @($files | Select-Object -First $Limit)
    }
    return [pscustomobject]@{ Files = $files; StoppedEarly = $stopped }
}

# Helper: true when a path is inside one of the folders given.
function Test-UnderFolder {
    param([string]$Path, [string[]]$Folders)

    $comparison = [StringComparison]::OrdinalIgnoreCase
    foreach ($folder in $Folders) {
        if ($Path.StartsWith($folder.TrimEnd('\') + '\', $comparison)) {
            return $true
        }
    }
    return $false
}

# Helper: true when a program IIS started is a command tool or a known loader,
# or runs from a folder where attackers drop programs.
function Test-CommandTool {
    param([string]$ProcessPath, [string]$Leaf)

    if ($CommandTools -contains $Leaf -or $ProcessPath -match $DropFolderPattern) {
        return $true
    }
    return ($Leaf -eq 'dllhost.exe' -and
        $ProcessPath -notmatch '\\(?:System32|SysWOW64)\\dllhost\.exe$')
}

# Helper: Microsoft, Unsigned, Other or Unknown for a module file.
function Get-SignerKind {
    param([string]$Path)

    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        return 'Unknown'
    }
    if ([string]$signature.Status -eq 'NotSigned') {
        return 'Unsigned'
    }
    if ([string]$signature.Status -eq 'Valid' -and
        $signature.SignerCertificate.Subject -match 'O=Microsoft Corporation') {
        return 'Microsoft'
    }
    return 'Other'
}

# Helper: replace passwords and tokens in a command line before it is printed.
# Matching against attack markers happens earlier, on the unchanged text.
function Hide-SecretText {
    param([string]$Text)

    $value = '("[^"]*"|''[^'']*''|[^\s&|<>;"'']+)'
    $rules = @(
        ('(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]*"|[^\s/]+)\s+)(?![/&|>])' + $value),
        ('(\bnet1?(?:\.exe)?"?\s+use\b[^&|>]*?\\\\[^\s"]+"?\s+)(?![/&|>])' + $value),
        ('(\s/user:\S+\s+)(?![/&|>])' + $value),
        ('(\s/(?:password|pass|pwd|rp)(?::|\s+))(?!/)' + $value),
        ('(\s/p(?::|\s+))(?!/)(?![A-Za-z_]+=)' + $value),
        ('(\s--?(?:password|passwd|pwd|pass|token|secret|api-?key|client-?secret)' +
            '(?:\s+|[=:]))' + $value),
        ('(\b(?:password|passwd|pwd|secret|token|apikey|accountkey|sharedaccesskey)' +
            '\s*=\s*)' + $value),
        ('(ConvertTo-SecureString\s+(?:-String\s+)?)' + $value),
        ('(\b(?:sqlcmd|osql|bcp)(?:\.exe)?"?\s.*?\s(?-i:-P)\s*)' + $value),
        ('(\b(?:Bearer|Basic)\s+)' + '([A-Za-z0-9._~+/=-]{8,})'),
        '(://[^/\s:@"]+:)([^/\s@"]+)(?=@)')
    $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase'
    foreach ($rule in $rules) {
        $Text = [regex]::Replace($Text, $rule, '${1}<removed>', $options)
    }
    return $Text
}

# Helper: the one line Status value. Reasons that do not fit in 255 characters
# are left out from the end; the evidence folder is always kept.
function Get-StatusText {
    param([string]$Status, [string[]]$Parts, [string]$Folder, [string]$Date)

    $full = "${Status}: " + ((@($Parts) + $Folder + $Date) -join ' | ')
    if ($full.Length -le 255) {
        return $full
    }
    $tail = "more in script output | $Folder | $Date"
    $text = "${Status}: "
    foreach ($part in $Parts) {
        if (($text + "$part | " + $tail).Length -gt 255) {
            break
        }
        $text += "$part | "
    }
    return $text + $tail
}

# Helper: read events newest first with a time budget and a count limit.
# Returns the records kept, how many were read, and whether the read stopped early.
function Read-EventRecords {
    param([string]$LogName, [string]$XPath, [int]$Limit = $EventListLimit,
        [int]$BudgetSeconds = $EventBudgetSeconds)

    $result = [pscustomobject]@{
        Found        = $false
        Read         = 0
        Unreadable   = 0
        StoppedEarly = $false
        Reached      = $null
        Records      = [System.Collections.Generic.List[object]]::new()
    }
    $reader = $null
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $pathType = [System.Diagnostics.Eventing.Reader.PathType]::LogName
        $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($LogName,
            $pathType, $XPath)
        $query.ReverseDirection = $true
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        $result.Found = $true
        $failuresInRow = 0
        while ($true) {
            if ($clock.Elapsed.TotalSeconds -gt $BudgetSeconds -or
                $result.Records.Count -ge $Limit) {
                $result.StoppedEarly = $true
                break
            }
            $record = $null
            try {
                $record = $reader.ReadEvent()
            }
            catch {
                # One damaged event is skipped; many in a row end the read.
                $result.Unreadable++
                $failuresInRow++
                if ($failuresInRow -ge $MaxReadFailures) {
                    $result.StoppedEarly = $true
                    break
                }
                continue
            }
            if ($null -eq $record) {
                break
            }
            $failuresInRow = 0
            try {
                $result.Read++
                $result.Reached = $record.TimeCreated
                $fields = @{}
                $eventXml = [xml]$record.ToXml()
                foreach ($dataNode in @($eventXml.Event.EventData.Data)) {
                    if ($dataNode -is [System.Xml.XmlElement]) {
                        $fields[$dataNode.GetAttribute('Name')] = $dataNode.InnerText
                    }
                }
                $result.Records.Add([pscustomobject]@{
                        Time   = $record.TimeCreated
                        Id     = $record.Id
                        Fields = $fields
                    })
            }
            catch {
                # An event whose data cannot be parsed is counted and skipped.
                $result.Unreadable++
            }
            finally {
                $record.Dispose()
            }
        }
    }
    catch [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] {
        $result.Found = $false
    }
    catch {
        $result.Found = $true
        $result.StoppedEarly = $true
    }
    finally {
        if ($null -ne $reader) {
            $reader.Dispose()
        }
    }
    return $result
}

# Helper: a plain sentence about how far an event search got.
function Get-SearchNote {
    param([object]$Search, [string]$What)

    if (-not $Search.Found) {
        return "The log for $What is not present on this device."
    }
    $note = ''
    if ($Search.StoppedEarly) {
        $reachedText = 'the newest events only'
        if ($null -ne $Search.Reached) {
            $reachedText = 'back to ' + (Format-DeviceTime -Time $Search.Reached)
        }
        $note = ("The search for $What stopped at its limit and reached " +
            "$reachedText. The exported event log in the evidence folder has the rest.")
    }
    if ($Search.Unreadable -gt 0) {
        $note = ("$note $(Get-CountText $Search.Unreadable 'event' 'events') could not " +
            'be read and were skipped.').Trim()
    }
    return $note
}

# Helper: the SHA-256 hash of a file, or an empty string when it cannot be read.
function Get-Sha256 {
    param([string]$Path)

    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    catch {
        return ''
    }
}

# Helper: the owner of a file, or an empty string when it cannot be read.
function Get-FileOwner {
    param([string]$Path)

    try {
        return (Get-Acl -LiteralPath $Path -ErrorAction Stop).Owner
    }
    catch {
        return ''
    }
}

# Helper: save objects as a CSV file in the evidence folder.
function Save-Csv {
    param([object[]]$Rows, [string]$Name)

    $csvPath = Join-Path -Path $script:SnapshotFolder -ChildPath $Name
    try {
        if (@($Rows).Count -eq 0) {
            Set-Content -LiteralPath $csvPath -Value '' -Encoding UTF8
        }
        else {
            $Rows | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
        }
        return $true
    }
    catch {
        return $false
    }
}

# Helper: true when a config file keeps a fixed machine key instead of AutoGenerate.
function Test-HardCodedMachineKey {
    param([string]$Text)

    $keyPattern = ('(?i)<machineKey\b[^>]*\b(?:validationKey|decryptionKey)\s*=\s*' +
        '"(?!AutoGenerate)[^"]+')
    return [regex]::IsMatch($Text, $keyPattern)
}

# Read the settings: parameters first, then environment variables, then defaults.
$lookbackDays = $LookbackDays
if (-not $PSBoundParameters.ContainsKey('LookbackDays')) {
    $settingParams = @{ Name = 'LookbackDays'; Default = 14; Minimum = 1; Maximum = 90 }
    $lookbackDays = Get-IntegerSetting @settingParams
}
$sinceText = $Since
if (-not $PSBoundParameters.ContainsKey('Since')) {
    $sinceText = [string][Environment]::GetEnvironmentVariable('Since')
}
$outputText = $OutputPath
if (-not $PSBoundParameters.ContainsKey('OutputPath')) {
    $outputText = [string][Environment]::GetEnvironmentVariable('OutputPath')
}
$skipConfigs = $SkipConfigCopy.IsPresent
if (-not $PSBoundParameters.ContainsKey('SkipConfigCopy')) {
    $skipConfigs = Get-SwitchSetting -Name 'SkipConfigCopy'
}
$compressEvidence = $Compress.IsPresent
if (-not $PSBoundParameters.ContainsKey('Compress')) {
    $compressEvidence = Get-SwitchSetting -Name 'Compress'
}
$reportTime = Get-Date
$stamp = $reportTime.ToString('yyyy-MM-dd', $invariant)
$script:StartTime = $reportTime.AddDays(-$lookbackDays)
$sincePeriod = "the last $lookbackDays days"
if (-not [string]::IsNullOrWhiteSpace($sinceText)) {
    $parsedSince = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeLocal
    $parsedOk = [datetime]::TryParse($sinceText.Trim(), $invariant, $styles,
        [ref]$parsedSince)
    if (-not $parsedOk) {
        $parsedOk = [datetime]::TryParse($sinceText.Trim(), [ref]$parsedSince)
    }
    if ($parsedOk -and $parsedSince -lt $reportTime -and
        $parsedSince -gt $reportTime.AddDays(-366)) {
        $script:StartTime = $parsedSince
        $sincePeriod = 'the start time given'
    }
    else {
        $script:InvalidInputs.Add(("Since='$sinceText' was ignored, using the last " +
                "$lookbackDays days"))
    }
}
$startText = Format-DeviceTime -Time $script:StartTime -WithZone
$startUtcText = $script:StartTime.ToUniversalTime().ToString(
    'yyyy-MM-ddTHH:mm:ss.fffZ', $invariant)
$deviceName = $env:COMPUTERNAME

Write-Host "=== $ComponentTitle ==="

# Only one collection at a time: two runs would copy the same logs twice.
$mutex = [System.Threading.Mutex]::new($false, $MutexName)
$lockAcquired = $false
try {
    $lockAcquired = $mutex.WaitOne(0)
}
catch [System.Threading.AbandonedMutexException] {
    $lockAcquired = $true
}
if (-not $lockAcquired) {
    Write-Host 'Result: FAILED. Another evidence collection is already running on'
    Write-Host '        this device. Wait for it to finish, then run this again.'
    Write-Host ''
    Write-Host "Status: FAIL: collection already running | $stamp"
    $mutex.Dispose()
    exit 1
}

$exitCode = 1
$script:FolderCreated = $false
try {
    # Pre-check: the evidence needs administrator rights to read logs and folders.
    $principal = [Security.Principal.WindowsPrincipal]::new($currentIdentity)
    $adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
    if (-not $principal.IsInRole($adminRole)) {
        throw ('This needs administrator rights. Run PowerShell with Run as ' +
            'administrator, or run it as SYSTEM.')
    }

    # Pre-check: without IIS there is no NemesIIS evidence to collect.
    $configFolder = Join-Path -Path $NativeSystem32 -ChildPath 'inetsrv\config'
    $hostConfigPath = Join-Path -Path $configFolder -ChildPath 'applicationHost.config'
    $iisService = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    $iisInstalled = ($null -ne $iisService) -or (Test-Path -LiteralPath $hostConfigPath)
    if (-not $iisInstalled) {
        $noIisText = ('Result: OK. IIS is not installed, so there is no NemesIIS ' +
            "evidence to collect on $deviceName. Nothing was created.")
        foreach ($noIisLine in (Get-WrappedLines -Text $noIisText -Indent 8)) {
            Write-Host $noIisLine
        }
        Write-Host ''
        Write-Host "Status: OK: no IIS, nothing to collect | $stamp"
        exit 0
    }

    # Read IIS sites, applications, pools, modules and log folders from the config.
    Write-Status 'Reading the IIS configuration...'
    $sites = [System.Collections.Generic.List[object]]::new()
    $pools = [System.Collections.Generic.List[object]]::new()
    $modules = [System.Collections.Generic.List[object]]::new()
    $logRoots = [System.Collections.Generic.List[string]]::new()
    $configReadError = ''
    try {
        [xml]$hostConfig = [System.IO.File]::ReadAllText($hostConfigPath)
        $defaultLogDirectory = '%SystemDrive%\inetpub\logs\LogFiles'
        $siteLogNode = $hostConfig.SelectSingleNode('//sites/siteDefaults/logFile')
        if ($null -ne $siteLogNode -and $siteLogNode.HasAttribute('directory')) {
            $defaultLogDirectory = $siteLogNode.GetAttribute('directory')
        }
        $centralLogNode = $hostConfig.SelectSingleNode('//system.applicationHost/log')
        if ($null -ne $centralLogNode -and
            $centralLogNode.GetAttribute('centralLogFileMode') -eq 'CentralW3C') {
            $centralFile = $centralLogNode.SelectSingleNode('centralW3CLogFile')
            if ($null -ne $centralFile -and $centralFile.HasAttribute('directory')) {
                $logRoots.Add($centralFile.GetAttribute('directory'))
            }
        }
        $logRoots.Add($defaultLogDirectory)
        $defaultPool = 'DefaultAppPool'
        $appDefaultsNode = $hostConfig.SelectSingleNode('//sites/applicationDefaults')
        if ($null -ne $appDefaultsNode -and
            $appDefaultsNode.HasAttribute('applicationPool')) {
            $defaultPool = $appDefaultsNode.GetAttribute('applicationPool')
        }
        foreach ($siteNode in $hostConfig.SelectNodes('//sites/site')) {
            $siteLog = $siteNode.SelectSingleNode('logFile')
            if ($null -ne $siteLog -and $siteLog.HasAttribute('directory')) {
                $logRoots.Add($siteLog.GetAttribute('directory'))
            }
            $bindings = @($siteNode.SelectNodes('bindings/binding') | ForEach-Object {
                    $protocol = $_.GetAttribute('protocol')
                    "$protocol $($_.GetAttribute('bindingInformation'))"
                })
            $sitePool = $defaultPool
            $siteDefaults = $siteNode.SelectSingleNode('applicationDefaults')
            if ($null -ne $siteDefaults -and
                $siteDefaults.HasAttribute('applicationPool')) {
                $sitePool = $siteDefaults.GetAttribute('applicationPool')
            }
            $apps = [System.Collections.Generic.List[object]]::new()
            foreach ($appNode in $siteNode.SelectNodes('application')) {
                $appPool = $sitePool
                if ($appNode.HasAttribute('applicationPool')) {
                    $appPool = $appNode.GetAttribute('applicationPool')
                }
                foreach ($dirNode in $appNode.SelectNodes('virtualDirectory')) {
                    $physical = [Environment]::ExpandEnvironmentVariables(
                        $dirNode.GetAttribute('physicalPath'))
                    $apps.Add([pscustomobject]@{
                            Site         = $siteNode.GetAttribute('name')
                            Path         = $appNode.GetAttribute('path')
                            VirtualPath  = $dirNode.GetAttribute('path')
                            Pool         = $appPool
                            PhysicalPath = $physical
                        })
                }
            }
            $sites.Add([pscustomobject]@{
                    Name     = $siteNode.GetAttribute('name')
                    Id       = $siteNode.GetAttribute('id')
                    Bindings = $bindings
                    Apps     = $apps
                })
        }
        $poolDefaults = $hostConfig.SelectSingleNode(
            '//applicationPools/applicationPoolDefaults/processModel')
        $defaultIdentity = 'ApplicationPoolIdentity'
        if ($null -ne $poolDefaults -and $poolDefaults.HasAttribute('identityType')) {
            $defaultIdentity = $poolDefaults.GetAttribute('identityType')
        }
        foreach ($poolNode in $hostConfig.SelectNodes('//applicationPools/add')) {
            $identity = $defaultIdentity
            $poolUser = ''
            $model = $poolNode.SelectSingleNode('processModel')
            if ($null -ne $model) {
                if ($model.HasAttribute('identityType')) {
                    $identity = $model.GetAttribute('identityType')
                }
                $poolUser = $model.GetAttribute('userName')
            }
            $pools.Add([pscustomobject]@{
                    Name         = $poolNode.GetAttribute('name')
                    IdentityType = $identity
                    UserName     = $poolUser
                    Runtime      = $poolNode.GetAttribute('managedRuntimeVersion')
                    Enable32Bit  = $poolNode.GetAttribute('enable32BitAppOnWin64')
                })
        }
        $moduleNodes = $hostConfig.SelectNodes('//system.webServer/globalModules/add')
        foreach ($moduleNode in $moduleNodes) {
            $modules.Add([pscustomobject]@{
                    Name  = $moduleNode.GetAttribute('name')
                    Image = [Environment]::ExpandEnvironmentVariables(
                        $moduleNode.GetAttribute('image'))
                })
        }
    }
    catch {
        $configReadError = $_.Exception.Message
        $logRoots.Add('%SystemDrive%\inetpub\logs\LogFiles')
    }
    $logRoots = @($logRoots | ForEach-Object {
            ([Environment]::ExpandEnvironmentVariables($_)).TrimEnd('\') } |
            Sort-Object -Unique)
    $httpKey = 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $errorLogRoot = Get-RegistryValue -Path $httpKey -Name 'ErrorLoggingDir'
    if ([string]::IsNullOrWhiteSpace([string]$errorLogRoot)) {
        $errorLogRoot = Join-Path -Path $env:windir -ChildPath 'System32\LogFiles'
    }
    $errorLogFolder = Join-Path -Path ([Environment]::ExpandEnvironmentVariables(
            [string]$errorLogRoot)) -ChildPath 'HTTPERR'
    $system32Prefix = Join-Path -Path $env:windir -ChildPath 'System32'
    if (Test-UnderFolder -Path $errorLogFolder -Folders @($system32Prefix)) {
        $errorTail = $errorLogFolder.Substring($system32Prefix.Length)
        $errorLogFolder = $NativeSystem32 + $errorTail
    }

    # Choose and check the evidence folder before anything is copied.
    if ([string]::IsNullOrWhiteSpace($outputText)) {
        $folderName = 'NemesIIS-{0}-{1}' -f $deviceName,
        $reportTime.ToString('yyyyMMdd-HHmmss', $invariant)
        $outputText = Join-Path -Path ($env:SystemDrive + '\IR') -ChildPath $folderName
    }
    $script:EvidenceRoot = [System.IO.Path]::GetFullPath($outputText).TrimEnd('\')
    if (Test-Path -LiteralPath $script:EvidenceRoot -PathType Leaf) {
        throw "The evidence path $($script:EvidenceRoot) is a file, not a folder."
    }
    if (Test-Path -LiteralPath $script:EvidenceRoot) {
        $existing = @(Get-ChildItem -LiteralPath $script:EvidenceRoot -Force |
                Select-Object -First 1)
        if ($existing.Count -gt 0) {
            throw ("The evidence folder $($script:EvidenceRoot) already holds files. " +
                'Choose a new or empty folder so evidence from two runs is not mixed.')
        }
    }

    # Estimate the size of the logs, and stop when the drive cannot hold them.
    $estimateBytes = [double]0
    foreach ($logRoot in @($logRoots) + @($errorLogFolder)) {
        if (Test-Path -LiteralPath $logRoot) {
            $sizeParams = @{
                LiteralPath = $logRoot
                Recurse     = $true
                File        = $true
                Force       = $true
                ErrorAction = 'SilentlyContinue'
            }
            $logBytes = (Get-ChildItem @sizeParams |
                    Where-Object { $_.LastWriteTime -ge $script:StartTime } |
                    Measure-Object -Property Length -Sum).Sum
            if ($null -ne $logBytes) {
                $estimateBytes += $logBytes
            }
        }
    }
    foreach ($logName in $EventLogNames) {
        $logInfo = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if ($null -ne $logInfo -and $null -ne $logInfo.FileSize) {
            $estimateBytes += $logInfo.FileSize
        }
    }
    $freeBytes = $null
    if ($script:EvidenceRoot -match '^[A-Za-z]:') {
        try {
            $drive = [System.IO.DriveInfo]::new($script:EvidenceRoot.Substring(0, 2))
            $freeBytes = [double]$drive.AvailableFreeSpace
        }
        catch {
            $freeBytes = $null
        }
    }
    $neededBytes = $estimateBytes
    if ($compressEvidence) {
        $neededBytes = $estimateBytes * 2
    }
    if ($null -ne $freeBytes -and $freeBytes -lt ($neededBytes + $SpareBytes)) {
        $freeText = Format-Size $freeBytes
        $neededText = Format-Size $neededBytes
        throw ("The drive for $($script:EvidenceRoot) has $freeText free, but the " +
            "logs alone need about $neededText plus 1 GB to spare. Choose another " +
            'OutputPath.')
    }

    # Create the evidence folder readable only by Administrators and SYSTEM.
    if (Test-Path -LiteralPath $script:EvidenceRoot) {
        $folderInfo = [System.IO.DirectoryInfo]::new($script:EvidenceRoot)
        $folderInfo.SetAccessControl((New-EvidenceSecurity))
    }
    else {
        $evidenceParent = Split-Path -Path $script:EvidenceRoot -Parent
        if (-not [string]::IsNullOrWhiteSpace($evidenceParent) -and
            -not (Test-Path -LiteralPath $evidenceParent)) {
            $null = [System.IO.Directory]::CreateDirectory($evidenceParent)
        }
        $null = [System.IO.Directory]::CreateDirectory($script:EvidenceRoot,
            (New-EvidenceSecurity))
    }
    $script:FolderCreated = $true
    $script:SnapshotFolder = Join-Path -Path $script:EvidenceRoot -ChildPath 'Snapshots'
    $null = New-Item -ItemType Directory -Path $script:SnapshotFolder -Force

    # Volatile data first: processes, connections and the DNS cache change quickly.
    Write-Status 'Saving running processes, connections and the DNS cache...'
    $processes = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $processRows = @($processes | ForEach-Object {
            [pscustomobject]@{
                ProcessId       = $_.ProcessId
                ParentProcessId = $_.ParentProcessId
                Name            = $_.Name
                ExecutablePath  = $_.ExecutablePath
                CommandLine     = $_.CommandLine
                CreationDate    = $_.CreationDate
            }
        })
    $processSaved = Save-Csv -Rows $processRows -Name 'Processes.csv'
    $processById = @{}
    foreach ($processItem in $processes) {
        $processById[[int]$processItem.ProcessId] = $processItem
    }
    $workerIds = @($processes | Where-Object { $_.Name -eq 'w3wp.exe' } |
            ForEach-Object { [int]$_.ProcessId })
    $liveChildren = @($processes | Where-Object {
            $workerIds -contains [int]$_.ParentProcessId -and
            ($ExpectedChildren -notcontains $_.Name -or
                (Test-CommandTool $_.ExecutablePath $_.Name)) })
    $connections = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Where-Object { $_.State -eq 'Established' -or $_.State -eq 'Listen' })
    $connectionRows = @($connections | ForEach-Object {
            $owner = $processById[[int]$_.OwningProcess]
            [pscustomobject]@{
                State         = [string]$_.State
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort    = $_.RemotePort
                ProcessId     = $_.OwningProcess
                ProcessName   = $(if ($owner) { $owner.Name } else { '' })
                ProcessPath   = $(if ($owner) { $owner.ExecutablePath } else { '' })
            }
        })
    $connectionSaved = Save-Csv -Rows $connectionRows -Name 'Connections.csv'
    $dnsRows = @(Get-DnsClientCache -ErrorAction SilentlyContinue |
            Select-Object Entry, Name, Type, Status, Data, TimeToLive)
    $dnsSaved = Save-Csv -Rows $dnsRows -Name 'DnsCache.csv'
    $volatileParams = @{
        Label  = 'Processes and Connections'
        State  = 'Collected'
        Files  = 3
        Detail = ("$($processRows.Count) processes, $($connectionRows.Count) " +
            "connections, $($dnsRows.Count) DNS cache entries")
    }
    if (-not ($processSaved -and $connectionSaved -and $dnsSaved)) {
        $volatileParams.State = 'Partly collected'
        $volatileParams.Detail = 'One or more of the CSV files could not be written.'
    }
    Add-Collected @volatileParams

    # Export the event logs whole, with locale data so they open on another computer.
    Write-Status 'Exporting event logs...'
    $eventFolder = Join-Path -Path $script:EvidenceRoot -ChildPath 'EventLogs'
    $null = New-Item -ItemType Directory -Path $eventFolder -Force
    $wevtutilPath = Join-Path -Path $NativeSystem32 -ChildPath 'wevtutil.exe'
    $exportedLogs = 0
    $exportedBytes = [double]0
    $exportProblems = [System.Collections.Generic.List[string]]::new()
    foreach ($logName in $EventLogNames) {
        $logInfo = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if ($null -eq $logInfo) {
            continue
        }
        $exportPath = Join-Path -Path $eventFolder -ChildPath (
            ($logName -replace '[\\/ ]', '_') + '.evtx')
        $exportResult = Invoke-Tool -FilePath $wevtutilPath -ArgumentList @('epl',
            $logName, $exportPath, '/ow:true') -TimeoutSeconds $ExportTimeoutSeconds
        if ($exportResult.ExitCode -eq 0 -and (Test-Path -LiteralPath $exportPath)) {
            $exportedLogs++
            $exportedBytes += (Get-Item -LiteralPath $exportPath).Length
            $null = Invoke-Tool -FilePath $wevtutilPath -ArgumentList @('al', $exportPath,
                '/l:en-US') -TimeoutSeconds $LocaleTimeoutSeconds
        }
        else {
            $problem = (($exportResult.Error + ' ' + $exportResult.Output) -replace
                '\s+', ' ').Trim()
            $exportProblems.Add("$logName ($problem)")
        }
    }
    $eventParams = @{
        Label = 'Event Logs'
        State = 'Collected'
        Files = $exportedLogs
        Bytes = $exportedBytes
    }
    if ($exportProblems.Count -gt 0) {
        $eventParams.State = 'Partly collected'
        $eventParams.Detail = 'Could not export: ' + ($exportProblems -join '; ')
    }
    Add-Collected @eventParams

    # Copy the IIS logs and HTTP.sys error logs written in the period.
    Write-Status 'Copying IIS and HTTP.sys logs...'
    $logIndex = 0
    foreach ($logRoot in $logRoots) {
        $logIndex++
        $logTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
            "IISLogs\$logIndex-" + (Get-SafeName (Split-Path -Path $logRoot -Leaf)))
        $copyParams = @{
            Source      = $logRoot
            Destination = $logTarget
            Label       = 'IIS Logs'
            ChangedOnly = $true
        }
        Copy-EvidenceFolder @copyParams
    }
    $copyParams = @{
        Source      = $errorLogFolder
        Destination = (Join-Path -Path $script:EvidenceRoot -ChildPath 'HTTPERR')
        Label       = 'HTTP.sys Error Logs'
        ChangedOnly = $true
    }
    Copy-EvidenceFolder @copyParams

    # Copy compiled ASP.NET files: attack code compiles into Temporary ASP.NET Files.
    Write-Status 'Copying Temporary ASP.NET Files, Prefetch and PowerShell history...'
    foreach ($framework in @('Framework', 'Framework64')) {
        foreach ($version in @('v2.0.50727', 'v4.0.30319')) {
            $tempAspNet = Join-Path -Path $env:windir -ChildPath (
                "Microsoft.NET\$framework\$version\Temporary ASP.NET Files")
            if (Test-Path -LiteralPath $tempAspNet) {
                $tempTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                    "TempAspNet\$framework-$version")
                $bitText = '32-bit'
                if ($framework -eq 'Framework64') {
                    $bitText = '64-bit'
                }
                $versionText = $version.Substring(1, 3)
                $copyParams = @{
                    Source      = $tempAspNet
                    Destination = $tempTarget
                    Label       = "ASP.NET Temp Files $bitText $versionText"
                    ChangedOnly = $true
                }
                Copy-EvidenceFolder @copyParams
            }
        }
    }

    # Copy Prefetch files: they show which programs ran and when (often off on servers).
    $copyParams = @{
        Source      = (Join-Path -Path $env:windir -ChildPath 'Prefetch')
        Destination = (Join-Path -Path $script:EvidenceRoot -ChildPath 'Prefetch')
        Label       = 'Prefetch'
        Filter      = '*.pf'
        ChangedOnly = $true
    }
    Copy-EvidenceFolder @copyParams

    # Copy the PowerShell console history of every profile, service profiles included.
    $profileRoots = [System.Collections.Generic.List[string]]::new()
    $folderParams = @{
        LiteralPath = (Join-Path -Path $env:SystemDrive -ChildPath 'Users')
        Directory   = $true
        Force       = $true
        ErrorAction = 'SilentlyContinue'
    }
    foreach ($userFolder in @(Get-ChildItem @folderParams)) {
        $profileRoots.Add($userFolder.FullName)
    }
    $serviceProfiles = Join-Path -Path $env:windir -ChildPath 'ServiceProfiles'
    $profileRoots.Add((Join-Path -Path $NativeSystem32 -ChildPath 'config\systemprofile'))
    $profileRoots.Add((Join-Path -Path $serviceProfiles -ChildPath 'NetworkService'))
    $profileRoots.Add((Join-Path -Path $serviceProfiles -ChildPath 'LocalService'))
    $historyCount = 0
    $historyRelative = ('AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\' +
        'ConsoleHost_history.txt')
    foreach ($profileRoot in $profileRoots) {
        $historyPath = Join-Path -Path $profileRoot -ChildPath $historyRelative
        if (Test-Path -LiteralPath $historyPath -PathType Leaf) {
            $historyTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                'PowerShellHistory\' + (Get-SafeName (Split-Path $profileRoot -Leaf)) +
                '_ConsoleHost_history.txt')
            if (Copy-EvidenceFile $historyPath $historyTarget) {
                $historyCount++
            }
        }
    }
    $historyParams = @{
        Label = 'PowerShell History'
        State = 'Collected'
        Files = $historyCount
    }
    if ($historyCount -eq 0) {
        $historyParams.State = 'Not present'
        $historyParams.Detail = 'No profile has a PowerShell console history file.'
    }
    Add-Collected @historyParams

    # Copy the IIS configuration and the machine-wide .NET configuration.
    if ($skipConfigs) {
        Add-Collected -Label 'IIS and Site Configuration' -State 'Skipped' -Detail (
            'SkipConfigCopy is set.')
    }
    else {
        $copyParams = @{
            Source      = $configFolder
            Destination = (Join-Path -Path $script:EvidenceRoot -ChildPath 'Config\IIS')
            Label       = 'IIS Configuration'
        }
        Copy-EvidenceFolder @copyParams
        $netConfigCount = 0
        foreach ($framework in @('Framework', 'Framework64')) {
            foreach ($version in @('v2.0.50727', 'v4.0.30319')) {
                foreach ($configName in @('machine.config', 'web.config')) {
                    $netConfig = Join-Path -Path $env:windir -ChildPath (
                        "Microsoft.NET\$framework\$version\Config\$configName")
                    if (Test-Path -LiteralPath $netConfig -PathType Leaf) {
                        $netTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                            "Config\DotNet\$framework-$version-$configName")
                        if (Copy-EvidenceFile $netConfig $netTarget) {
                            $netConfigCount++
                        }
                    }
                }
            }
        }
        $netLabel = '.NET Machine Configuration'
        Add-Collected -Label $netLabel -State 'Collected' -Files $netConfigCount
    }

    # Search each site folder once for config files and web files changed in the period.
    Write-Status 'Searching the site folders...'
    $siteFolders = [System.Collections.Generic.List[object]]::new()
    foreach ($siteItem in $sites) {
        foreach ($appItem in $siteItem.Apps) {
            $siteFolders.Add([pscustomobject]@{
                    Site = $siteItem.Name
                    Path = $appItem.PhysicalPath.TrimEnd('\')
                })
        }
    }
    $scannedFolders = [System.Collections.Generic.List[string]]::new()
    $configFiles = [System.Collections.Generic.List[object]]::new()
    $webFiles = [System.Collections.Generic.List[object]]::new()
    $skippedFolders = [System.Collections.Generic.List[string]]::new()
    $stoppedFolders = [System.Collections.Generic.List[string]]::new()
    foreach ($siteFolder in @($siteFolders | Sort-Object -Property { $_.Path.Length })) {
        $folderPath = $siteFolder.Path
        if ([string]::IsNullOrWhiteSpace($folderPath)) {
            continue
        }
        if ($folderPath.StartsWith('\\')) {
            $skippedFolders.Add("$folderPath (network share)")
            continue
        }
        $covered = ($scannedFolders -contains $folderPath) -or
            (Test-UnderFolder -Path $folderPath -Folders $scannedFolders)
        if ($covered -or -not (Test-Path -LiteralPath $folderPath -PathType Container)) {
            continue
        }
        $scannedFolders.Add($folderPath)
        $folderScan = Get-FolderFiles -Path $folderPath
        if ($folderScan.StoppedEarly) {
            $stoppedFolders.Add($folderPath)
        }
        foreach ($file in $folderScan.Files) {
            if (Test-UnderFolder -Path $file.FullName -Folders @($script:EvidenceRoot)) {
                continue
            }
            $relative = $file.FullName.Substring($folderPath.Length).TrimStart('\')
            if ($file.Name -match $ConfigNamePattern) {
                $configFiles.Add([pscustomobject]@{
                        Site     = $siteFolder.Site
                        File     = $file
                        Relative = $relative
                    })
            }
            $isChanged = $file.CreationTime -ge $script:StartTime -or
                $file.LastWriteTime -ge $script:StartTime
            $extension = $file.Extension.ToLowerInvariant()
            if ($isChanged -and $WebFileExtensions -contains $extension) {
                $webFiles.Add([pscustomobject]@{
                        Site     = $siteFolder.Site
                        File     = $file
                        Relative = $relative
                    })
            }
        }
    }

    # Copy the site config files, and note which hold secrets (never their values).
    $secretFiles = [System.Collections.Generic.List[object]]::new()
    $copiedConfigs = 0
    foreach ($configItem in $configFiles) {
        $configText = ''
        if ($configItem.File.Length -le $ConfigFileSizeLimit) {
            try {
                $configText = [System.IO.File]::ReadAllText($configItem.File.FullName)
            }
            catch {
                $configText = ''
            }
        }
        $secretKinds = [System.Collections.Generic.List[string]]::new()
        if (Test-HardCodedMachineKey -Text $configText) {
            $secretKinds.Add('fixed machine key')
        }
        if ([regex]::IsMatch($configText, $PasswordPattern)) {
            $secretKinds.Add('password in plain text')
        }
        if ($secretKinds.Count -gt 0) {
            $secretFiles.Add([pscustomobject]@{
                    Site  = $configItem.Site
                    Path  = $configItem.File.FullName
                    Kinds = ($secretKinds -join ', ')
                })
        }
        if (-not $skipConfigs) {
            $siteFolderName = Get-SafeName $configItem.Site
            $configTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                "Config\Sites\$siteFolderName\$($configItem.Relative)")
            if (Copy-EvidenceFile $configItem.File.FullName $configTarget) {
                $copiedConfigs++
            }
        }
    }
    if (-not $skipConfigs) {
        $configState = 'Collected'
        $configDetail = ''
        if ($copiedConfigs -lt $configFiles.Count) {
            $configState = 'Partly collected'
            $configDetail = ("$($configFiles.Count - $copiedConfigs) of " +
                "$($configFiles.Count) config files could not be copied.")
        }
        elseif ($configFiles.Count -eq 0) {
            $configState = 'Not present'
            $configDetail = 'No web.config or appsettings file under the site folders.'
        }
        $configParams = @{
            Label  = 'Site Config Files'
            State  = $configState
            Files  = $copiedConfigs
            Detail = $configDetail
        }
        Add-Collected @configParams
    }

    # Copy web files created or changed in the period: web shells land here.
    $copiedWeb = 0
    $webRows = [System.Collections.Generic.List[object]]::new()
    foreach ($webItem in $webFiles) {
        $copiedText = 'No, over 50 MB'
        if ($webItem.File.Length -le $CopyFileSizeLimit) {
            $siteFolderName = Get-SafeName $webItem.Site
            $webTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                "NewWebFiles\$siteFolderName\$($webItem.Relative)")
            $copiedText = 'No, copy failed'
            if (Copy-EvidenceFile $webItem.File.FullName $webTarget) {
                $copiedWeb++
                $copiedText = 'Yes'
            }
        }
        $webRows.Add([pscustomobject]@{
                Site          = $webItem.Site
                Path          = $webItem.File.FullName
                Length        = $webItem.File.Length
                CreationTime  = $webItem.File.CreationTime
                LastWriteTime = $webItem.File.LastWriteTime
                Owner         = Get-FileOwner -Path $webItem.File.FullName
                Sha256        = Get-Sha256 -Path $webItem.File.FullName
                Copied        = $copiedText
            })
    }
    $null = Save-Csv -Rows $webRows -Name 'ChangedWebFiles.csv'
    $webParams = @{
        Label = 'Changed Web Files'
        State = 'Collected'
        Files = $copiedWeb
    }
    if ($webFiles.Count -eq 0) {
        $webParams.State = 'Nothing in period'
    }
    elseif ($copiedWeb -lt $webFiles.Count) {
        $webParams.State = 'Partly collected'
        $webParams.Detail = ("$copiedWeb of $($webFiles.Count) files copied. All are " +
            'listed in Snapshots\ChangedWebFiles.csv.')
    }
    Add-Collected @webParams

    # Search the Temp folders and other drop locations for files created in the period.
    Write-Status 'Searching Temp and drop folders for new files...'
    $tempRoots = [System.Collections.Generic.List[string]]::new()
    $tempRoots.Add((Join-Path -Path $env:windir -ChildPath 'Temp'))
    foreach ($profileRoot in $profileRoots) {
        $profileTemp = Join-Path -Path $profileRoot -ChildPath 'AppData\Local\Temp'
        if (Test-Path -LiteralPath $profileTemp) {
            $tempRoots.Add($profileTemp)
        }
    }
    $dropRoots = @((Join-Path $env:SystemDrive 'Users\Public'), $env:ProgramData,
        (Join-Path $env:SystemDrive 'inetpub'))
    $newFiles = [System.Collections.Generic.List[object]]::new()
    $newFileStops = [System.Collections.Generic.List[string]]::new()
    $skipFolders = @($script:EvidenceRoot) + @($scannedFolders)
    foreach ($searchRoot in @($tempRoots) + @($dropRoots)) {
        if (-not (Test-Path -LiteralPath $searchRoot -PathType Container)) {
            continue
        }
        $isTemp = $tempRoots -contains $searchRoot
        $searchScan = Get-FolderFiles -Path $searchRoot
        if ($searchScan.StoppedEarly) {
            $newFileStops.Add($searchRoot)
        }
        foreach ($file in $searchScan.Files) {
            if ($file.CreationTime -lt $script:StartTime -or
                (Test-UnderFolder -Path $file.FullName -Folders $skipFolders) -or
                $file.FullName -like '*\inetpub\logs\*') {
                continue
            }
            $newFiles.Add([pscustomobject]@{ File = $file; InTemp = $isTemp })
        }
    }

    # Copy attack output files and new programs from the Temp folders as samples.
    $notableFiles = [System.Collections.Generic.List[object]]::new()
    $attackOutputs = [System.Collections.Generic.List[object]]::new()
    $copiedSuspects = 0
    foreach ($newItem in $newFiles) {
        $file = $newItem.File
        $isAttackName = ($file.Name -match $OutputFileNamePattern -or
            $file.Name -match $DropperNamePattern)
        $isAttackOutput = $newItem.InTemp -and $isAttackName
        $isProgram = $ProgramExtensions -contains $file.Extension.ToLowerInvariant()
        if (-not ($isAttackOutput -or $isProgram)) {
            continue
        }
        $copiedText = 'No'
        $hasRoom = $copiedSuspects -lt $SuspectCopyLimit
        if ($newItem.InTemp -and $file.Length -le $CopyFileSizeLimit -and $hasRoom) {
            $sampleName = '{0:D3}_{1}' -f ($copiedSuspects + 1), $file.Name
            $sampleTarget = Join-Path -Path $script:EvidenceRoot -ChildPath (
                "SuspectFiles\$sampleName")
            if (Copy-EvidenceFile $file.FullName $sampleTarget) {
                $copiedSuspects++
                $copiedText = "Yes, as $sampleName"
            }
        }
        $row = [pscustomobject]@{
            Path          = $file.FullName
            Length        = $file.Length
            CreationTime  = $file.CreationTime
            LastWriteTime = $file.LastWriteTime
            Owner         = Get-FileOwner -Path $file.FullName
            Sha256        = Get-Sha256 -Path $file.FullName
            AttackOutput  = $isAttackOutput
            InTemp        = $newItem.InTemp
            Copied        = $copiedText
        }
        $notableFiles.Add($row)
        if ($isAttackOutput) {
            $attackOutputs.Add($row)
        }
    }
    $allNewRows = @($newFiles | ForEach-Object {
            [pscustomobject]@{
                Path          = $_.File.FullName
                Length        = $_.File.Length
                CreationTime  = $_.File.CreationTime
                LastWriteTime = $_.File.LastWriteTime
            }
        })
    $null = Save-Csv -Rows $allNewRows -Name 'NewFiles.csv'
    $null = Save-Csv -Rows $notableFiles -Name 'NewProgramsAndScripts.csv'
    $sampleParams = @{
        Label  = 'Samples From Temp Folders'
        State  = 'Collected'
        Files  = $copiedSuspects
        Detail = ("$($newFiles.Count) new files found, $($notableFiles.Count) of them " +
            'programs, scripts or attack output.')
    }
    if ($copiedSuspects -eq 0) {
        $sampleParams.State = 'Nothing in period'
    }
    Add-Collected @sampleParams

    # Save snapshots of persistence places, accounts and IIS settings.
    Write-Status 'Saving services, tasks, accounts and IIS settings...'
    $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    $serviceRows = @($services |
            Select-Object Name, DisplayName, State, StartMode, PathName, StartName)
    $null = Save-Csv -Rows $serviceRows -Name 'Services.csv'
    $taskRows = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
            $taskActions = @($_.Actions | ForEach-Object {
                    "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | '
            [pscustomobject]@{
                TaskPath   = $_.TaskPath
                TaskName   = $_.TaskName
                State      = [string]$_.State
                Author     = $_.Author
                Registered = $_.Date
                RunAs      = $_.Principal.UserId
                RunLevel   = [string]$_.Principal.RunLevel
                Actions    = $taskActions
            }
        })
    $null = Save-Csv -Rows $taskRows -Name 'ScheduledTasks.csv'
    $userRows = @(Get-LocalUser -ErrorAction SilentlyContinue |
            Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID, Description)
    $null = Save-Csv -Rows $userRows -Name 'LocalUsers.csv'
    $adminRows = @()
    try {
        $adminRows = @(Get-LocalGroupMember -SID $AdministratorsSid -ErrorAction Stop |
                Select-Object Name, ObjectClass, PrincipalSource, SID)
    }
    catch {
        # Get-LocalGroupMember fails on unresolvable members; ADSI still lists them.
        $sidType = [System.Security.Principal.SecurityIdentifier]
        $adminSid = $sidType::new($AdministratorsSid)
        $adminGroupName = $adminSid.Translate([System.Security.Principal.NTAccount]).Value
        $adminGroupName = $adminGroupName.Split('\')[-1]
        $adsiGroup = [ADSI]"WinNT://./$adminGroupName,group"
        $adminRows = @($adsiGroup.psbase.Invoke('Members') | ForEach-Object {
                [pscustomobject]@{
                    Name            = $_.GetType().InvokeMember('AdsPath', 'GetProperty',
                        $null, $_, $null)
                    ObjectClass     = $_.GetType().InvokeMember('Class', 'GetProperty',
                        $null, $_, $null)
                    PrincipalSource = ''
                    SID             = ''
                }
            })
    }
    $null = Save-Csv -Rows $adminRows -Name 'Administrators.csv'
    $updateRows = @(Get-HotFix -ErrorAction SilentlyContinue |
            Select-Object HotFixID, Description, InstalledOn, InstalledBy)
    $null = Save-Csv -Rows $updateRows -Name 'Updates.csv'
    $runRows = [System.Collections.Generic.List[object]]::new()
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    $userHives = Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue
    foreach ($userHive in @($userHives)) {
        if ($userHive.PSChildName -notmatch '_Classes$') {
            $hivePath = "Registry::HKEY_USERS\$($userHive.PSChildName)"
            $runKeys += "$hivePath\Software\Microsoft\Windows\CurrentVersion\Run"
            $runKeys += "$hivePath\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        }
    }
    foreach ($runKey in $runKeys) {
        $runItem = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue
        if ($null -eq $runItem) {
            continue
        }
        foreach ($property in $runItem.PSObject.Properties) {
            if ($property.Name -notlike 'PS*') {
                $runRows.Add([pscustomobject]@{
                        Key   = $runKey
                        Name  = $property.Name
                        Value = [string]$property.Value
                    })
            }
        }
    }
    $null = Save-Csv -Rows $runRows -Name 'RunKeys.csv'
    $siteRows = @($sites | ForEach-Object {
            $siteItem = $_
            $siteItem.Apps | ForEach-Object {
                [pscustomobject]@{
                    Site         = $siteItem.Name
                    SiteId       = $siteItem.Id
                    Bindings     = ($siteItem.Bindings -join '; ')
                    Application  = $_.Path
                    VirtualPath  = $_.VirtualPath
                    Pool         = $_.Pool
                    PhysicalPath = $_.PhysicalPath
                }
            }
        })
    $null = Save-Csv -Rows $siteRows -Name 'IisSites.csv'
    $null = Save-Csv -Rows $pools -Name 'IisAppPools.csv'
    $moduleRows = @($modules | ForEach-Object {
            $moduleFile = Get-Item -LiteralPath $_.Image -ErrorAction SilentlyContinue
            $moduleRow = [pscustomobject]@{
                Name          = $_.Name
                Image         = $_.Image
                CreationTime  = $null
                LastWriteTime = $null
                Sha256        = ''
                Signer        = 'Unknown'
            }
            if ($null -ne $moduleFile) {
                $moduleRow.Signer = Get-SignerKind -Path $_.Image
                $moduleRow.CreationTime = $moduleFile.CreationTime
                $moduleRow.LastWriteTime = $moduleFile.LastWriteTime
                $moduleRow.Sha256 = Get-Sha256 -Path $_.Image
            }
            $moduleRow
        })
    $null = Save-Csv -Rows $moduleRows -Name 'IisGlobalModules.csv'
    $defenderDetections = @()
    $defenderThreats = @{}
    $defenderRead = $true
    try {
        foreach ($threat in @(Get-MpThreat -ErrorAction Stop)) {
            $defenderThreats[[string]$threat.ThreatID] = $threat.ThreatName
        }
        $defenderDetections = @(Get-MpThreatDetection -ErrorAction Stop |
                Where-Object { $_.InitialDetectionTime -ge $script:StartTime } |
                ForEach-Object {
                    [pscustomobject]@{
                        Time      = $_.InitialDetectionTime
                        Threat    = $defenderThreats[[string]$_.ThreatID]
                        Resources = (@($_.Resources) -join '; ')
                        Process   = $_.ProcessName
                        Action    = $_.ActionSuccess
                    }
                })
    }
    catch {
        $defenderRead = $false
    }
    $null = Save-Csv -Rows $defenderDetections -Name 'DefenderDetections.csv'
    $exclusionRows = [System.Collections.Generic.List[object]]::new()
    try {
        $mpPreference = Get-MpPreference -ErrorAction Stop
        foreach ($kind in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension')) {
            foreach ($value in @($mpPreference.$kind)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$value)) {
                    $exclusionRows.Add([pscustomobject]@{ Kind = $kind; Value = $value })
                }
            }
        }
    }
    catch {
        # Defender is not installed or another antivirus replaced it.
        $null = $_
    }
    $null = Save-Csv -Rows $exclusionRows -Name 'DefenderExclusions.csv'

    # Find programs started by IIS in Security event 4688 and Sysmon event 1.
    Write-Status 'Searching for programs started by IIS...'
    $workerPaths = @("$env:windir\System32\inetsrv\w3wp.exe",
        "$env:windir\SysWOW64\inetsrv\w3wp.exe")
    $lowerPaths = @($workerPaths | ForEach-Object { $_.ToLowerInvariant() })
    $workerPaths = @($workerPaths) + $lowerPaths
    $parentTests = @($workerPaths | ForEach-Object {
            "Data[@Name='ParentProcessName']='$_'" })
    $timeTest = "TimeCreated[@SystemTime>='$startUtcText']"
    $securityXPath = ("*[System[(EventID=4688) and $timeTest] and EventData[" +
        "Data[@Name='SubjectDomainName']='IIS APPPOOL' or " +
        ($parentTests -join ' or ') + ']]')
    $processSearch = Read-EventRecords -LogName 'Security' -XPath $securityXPath
    $imageTests = @($workerPaths | ForEach-Object { "Data[@Name='ParentImage']='$_'" })
    $sysmonXPath = ("*[System[(EventID=1) and $timeTest] and EventData[" +
        ($imageTests -join ' or ') + ']]')
    $sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
    $sysmonSearch = Read-EventRecords -LogName $sysmonLog -XPath $sysmonXPath
    $childRows = [System.Collections.Generic.List[object]]::new()
    foreach ($record in $processSearch.Records) {
        $fields = $record.Fields
        $domain = $fields['SubjectDomainName']
        $childRows.Add([pscustomobject]@{
                Time        = $record.Time
                Source      = 'Security 4688'
                User        = "$domain\$($fields['SubjectUserName'])"
                Parent      = $fields['ParentProcessName']
                Process     = $fields['NewProcessName']
                Leaf        = Get-ProgramName $fields['NewProcessName']
                CommandLine = $fields['CommandLine']
            })
    }
    foreach ($record in $sysmonSearch.Records) {
        $fields = $record.Fields
        $childRows.Add([pscustomobject]@{
                Time        = $record.Time
                Source      = 'Sysmon 1'
                User        = $fields['User']
                Parent      = $fields['ParentImage']
                Process     = $fields['Image']
                Leaf        = Get-ProgramName $fields['Image']
                CommandLine = $fields['CommandLine']
            })
    }
    $null = Save-Csv -Rows @($childRows | Sort-Object Time) -Name 'IisChildProcesses.csv'
    $commandHits = @($childRows | Where-Object {
            Test-CommandTool $_.Process $_.Leaf })
    $otherChildren = @($childRows | Where-Object {
            -not (Test-CommandTool $_.Process $_.Leaf) -and
            $ExpectedChildren -notcontains $_.Leaf })
    $expectedCount = $childRows.Count - $commandHits.Count - $otherChildren.Count
    $markerHits = [System.Collections.Generic.List[string]]::new()
    foreach ($markerName in $CommandMarkers.Keys) {
        $markerPattern = $CommandMarkers[$markerName]
        $markerRows = @($childRows | Where-Object {
                [string]$_.CommandLine -match $markerPattern })
        if ($markerRows.Count -gt 0) {
            $markerHits.Add($markerName)
        }
    }
    $liveCommandChildren = @($liveChildren | Where-Object {
            Test-CommandTool $_.ExecutablePath $_.Name })

    # Read the process creation audit settings that decide what 4688 can show.
    $auditpolPath = Join-Path -Path $NativeSystem32 -ChildPath 'auditpol.exe'
    $auditParams = @{
        FilePath       = $auditpolPath
        ArgumentList   = @('/get', "/subcategory:$ProcessCreationGuid", '/r')
        TimeoutSeconds = $AuditPolicyTimeoutSeconds
    }
    $auditResult = Invoke-Tool @auditParams
    $auditSetting = 'could not be read'
    if ($auditResult.ExitCode -eq 0) {
        $auditLines = @($auditResult.Output -split "`r?`n" |
                Where-Object { $_ -match ',' })
        if ($auditLines.Count -ge 2) {
            $auditColumns = @($auditLines[1] -split ',')
            if ($auditColumns.Count -ge 5) {
                $auditSetting = $auditColumns[4].Trim()
            }
        }
    }
    $commandLineKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    $commandLineName = 'ProcessCreationIncludeCmdLine_Enabled'
    $commandLineValue = Get-RegistryValue -Path $commandLineKey -Name $commandLineName
    $commandLineOn = ([string]$commandLineValue -eq '1')
    $sysmonPresent = $sysmonSearch.Found

    # Search the IIS logs for the published attack requests.
    Write-Status 'Searching the IIS logs for attack requests...'
    $patternNames = @($AttackPatterns.Keys)
    $patternRegexes = @($patternNames | ForEach-Object {
            [regex]::new($AttackPatterns[$_], 'IgnoreCase, CultureInvariant') })
    $anyAttack = [regex]::new((@($patternNames | ForEach-Object {
                    '(?:' + $AttackPatterns[$_] + ')' }) -join '|'),
        'IgnoreCase, CultureInvariant')
    $siteById = @{}
    foreach ($siteItem in $sites) {
        $siteById["W3SVC$($siteItem.Id)"] = $siteItem.Name
    }
    $requests = [System.Collections.Generic.List[object]]::new()
    $rawLines = [System.Collections.Generic.List[string]]::new()
    $requestTotal = 0
    $logFilesRead = 0
    $logFailures = [System.Collections.Generic.List[string]]::new()
    $logStopped = $false
    $logClock = [System.Diagnostics.Stopwatch]::StartNew()
    $utcStyles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $w3cFormat = 'yyyy-MM-dd HH:mm:ss'
    $shareMode = [System.IO.FileShare]'ReadWrite, Delete'
    # Reads one W3C field of the current line by the name in the #Fields header.
    $getField = {
        param($fieldName)
        if ($fieldIndex.ContainsKey($fieldName) -and
            $fieldIndex[$fieldName] -lt $parts.Count) {
            return $parts[$fieldIndex[$fieldName]]
        }
        return ''
    }
    $logFiles = @(foreach ($logRoot in $logRoots) {
        if (-not (Test-Path -LiteralPath $logRoot)) {
            continue
        }
        $logParams = @{
            LiteralPath = $logRoot
            Recurse     = $true
            File        = $true
            Filter      = '*.log'
            Force       = $true
            ErrorAction = 'SilentlyContinue'
        }
        Get-ChildItem @logParams |
            Where-Object { $_.LastWriteTime -ge $script:StartTime }
    })
    # Newest first across all folders, so a time limit drops only the oldest logs.
    $firstAttackUtc = $null
    foreach ($logFile in @($logFiles | Sort-Object LastWriteTime -Descending)) {
        if ($logClock.Elapsed.TotalSeconds -gt $LogScanBudgetSeconds) {
            $logStopped = $true
            break
        }
        $logFilesRead++
        $siteName = $siteById[$logFile.Directory.Name]
        if ([string]::IsNullOrWhiteSpace($siteName)) {
            $siteName = $logFile.Directory.Name
        }
        $fieldIndex = @{}
        $stream = $null
        $reader = $null
        try {
            $stream = [System.IO.FileStream]::new($logFile.FullName,
                [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $shareMode)
            $reader = [System.IO.StreamReader]::new($stream)
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.StartsWith('#')) {
                    if ($line.StartsWith('#Fields:')) {
                        $fieldIndex = @{}
                        $names = $line.Substring(8).Trim() -split ' '
                        for ($i = 0; $i -lt $names.Count; $i++) {
                            $fieldIndex[$names[$i]] = $i
                        }
                    }
                    continue
                }
                if (-not $anyAttack.IsMatch($line)) {
                    continue
                }
                $requestTotal++
                $parts = $line -split ' '
                $timeUtc = $null
                $dateText = & $getField 'date'
                $clockText = & $getField 'time'
                if ($dateText -ne '' -and $clockText -ne '') {
                    $parsedTime = [datetime]::MinValue
                    $isParsed = [datetime]::TryParseExact("$dateText $clockText",
                        $w3cFormat, $invariant, $utcStyles, [ref]$parsedTime)
                    if ($isParsed) {
                        $timeUtc = [datetime]::SpecifyKind($parsedTime,
                            [DateTimeKind]::Utc)
                    }
                }
                if ($null -ne $timeUtc -and
                    ($null -eq $firstAttackUtc -or $timeUtc -lt $firstAttackUtc)) {
                    $firstAttackUtc = $timeUtc
                }
                if ($requests.Count -ge $RequestKeepLimit) {
                    continue
                }
                $rawLines.Add("$($logFile.FullName): $line")
                $matched = @()
                for ($i = 0; $i -lt $patternRegexes.Count; $i++) {
                    if ($patternRegexes[$i].IsMatch($line)) {
                        $matched += $patternNames[$i]
                    }
                }
                $clientIp = & $getField 'c-ip'
                if ($clientIp -eq '') {
                    $clientIp = 'unknown client'
                }
                $requests.Add([pscustomobject]@{
                        TimeUtc   = $timeUtc
                        Site      = $siteName
                        ClientIp  = $clientIp
                        Method    = & $getField 'cs-method'
                        UriStem   = & $getField 'cs-uri-stem'
                        UriQuery  = & $getField 'cs-uri-query'
                        Status    = & $getField 'sc-status'
                        UserAgent = & $getField 'cs(User-Agent)'
                        Patterns  = ($matched -join '; ')
                        LogFile   = $logFile.FullName
                    })
            }
        }
        catch {
            $logFailures.Add("$($logFile.FullName) ($($_.Exception.Message))")
        }
        finally {
            if ($null -ne $reader) {
                $reader.Dispose()
            }
            elseif ($null -ne $stream) {
                $stream.Dispose()
            }
        }
    }
    $timeColumn = @{
        Name       = 'TimeUtc'
        Expression = {
            if ($null -ne $_.TimeUtc) {
                $_.TimeUtc.ToString('yyyy-MM-dd HH:mm:ss', $invariant) + 'Z'
            }
        }
    }
    $requestRows = @($requests | Select-Object -Property $timeColumn, Site, ClientIp,
        Method, UriStem, UriQuery, Status, UserAgent, Patterns, LogFile)
    $null = Save-Csv -Rows $requestRows -Name 'AttackRequests.csv'
    try {
        $rawPath = Join-Path -Path $script:EvidenceRoot -ChildPath 'AttackRequests.txt'
        Set-Content -LiteralPath $rawPath -Value $rawLines -Encoding UTF8
    }
    catch {
        $writeError = $_.Exception.Message
        $logFailures.Add("AttackRequests.txt could not be written ($writeError)")
    }

    # Read account, service and task changes from the event logs.
    Write-Status 'Searching for account, service and task changes...'
    $accountXPath = ('*[System[(EventID=4720 or EventID=4722 or EventID=4724 or ' +
        'EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756) and ' +
        "$timeTest]]")
    $accountSearch = Read-EventRecords -LogName 'Security' -XPath $accountXPath
    $serviceXPath = "*[System[(EventID=7045) and $timeTest]]"
    $serviceSearch = Read-EventRecords -LogName 'System' -XPath $serviceXPath
    $taskXPath = "*[System[(EventID=4698) and $timeTest]]"
    $taskSearch = Read-EventRecords -LogName 'Security' -XPath $taskXPath
    $tasksFolder = Join-Path -Path $NativeSystem32 -ChildPath 'Tasks'
    $taskParams = @{
        LiteralPath = $tasksFolder
        Recurse     = $true
        File        = $true
        Force       = $true
        ErrorAction = 'SilentlyContinue'
    }
    $taskFiles = @(Get-ChildItem @taskParams | Where-Object {
            $_.CreationTime -ge $script:StartTime -or
            $_.LastWriteTime -ge $script:StartTime })
    $strongTasks = @($taskRows | Where-Object { $_.TaskName -match $StrongTaskPattern })
    $weakTasks = @($taskRows | Where-Object { $_.TaskName -match $WeakTaskPattern })
    $knownAccounts = @($userRows | Where-Object { $_.Name -eq $KnownAccount })
    $knownAccountFound = $knownAccounts.Count -gt 0
    $expectedModuleRoots = @(
        "$env:windir\System32\inetsrv",
        "$env:windir\SysWOW64\inetsrv",
        "$env:windir\Microsoft.NET",
        "${env:ProgramFiles}\IIS")
    if (${env:ProgramFiles(x86)}) {
        $expectedModuleRoots += "${env:ProgramFiles(x86)}\IIS"
    }
    # Exchange and SharePoint load Microsoft modules from their own folders.
    $unexpectedModules = @($moduleRows | Where-Object {
            $imagePath = [string]$_.Image
            $inside = Test-UnderFolder -Path $imagePath -Folders $expectedModuleRoots
            $_.Signer -eq 'Unsigned' -or
            (-not $inside -and $_.Signer -ne 'Microsoft') })
    $changedModules = @($unexpectedModules | Where-Object {
            ($null -ne $_.CreationTime -and $_.CreationTime -ge $script:StartTime) -or
            ($null -ne $_.LastWriteTime -and $_.LastWriteTime -ge $script:StartTime) })

    # Check for a stored automatic logon password (presence only, never the value).
    $winlogonKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $autoLogon = [string](Get-RegistryValue -Path $winlogonKey -Name 'AutoAdminLogon')
    $autoUser = [string](Get-RegistryValue -Path $winlogonKey -Name 'DefaultUserName')
    $storedPassword = Get-RegistryValue -Path $winlogonKey -Name 'DefaultPassword'
    $autoPasswordStored = -not [string]::IsNullOrEmpty([string]$storedPassword)
    $storedPassword = $null
    $customPools = @($pools | Where-Object { $_.IdentityType -eq 'SpecificUser' })

    # Decide which findings are signs of the attack.
    $attackClients = @($requests | Select-Object -ExpandProperty ClientIp -Unique)
    $defenderAttack = @($defenderDetections | Where-Object {
            [string]$_.Threat -match $DefenderThreatPattern })
    $defenderOther = @($defenderDetections | Where-Object {
            [string]$_.Threat -notmatch $DefenderThreatPattern })
    $attackSignal = ($commandHits.Count -gt 0 -or $liveCommandChildren.Count -gt 0 -or
        $requestTotal -gt 0 -or $defenderAttack.Count -gt 0 -or
        $attackOutputs.Count -gt 0 -or $strongTasks.Count -gt 0 -or
        $markerHits.Count -gt 0)
    if ($commandHits.Count -gt 0 -or $liveCommandChildren.Count -gt 0) {
        $failures.Add('IIS started command tools, which means attack code ran.')
        $statusParts.Add('IIS ran command tools')
    }
    if ($requestTotal -gt 0) {
        $requestText = Get-CountText $requestTotal 'attack request' 'attack requests'
        $clientText = Get-CountText $attackClients.Count 'client' 'clients'
        $failures.Add("The IIS logs hold $requestText from $clientText.")
        $statusParts.Add("$requestTotal attack requests")
    }
    if ($defenderAttack.Count -gt 0) {
        $failures.Add('Microsoft Defender detected the NemesIIS attack.')
        $statusParts.Add('Defender detected attack')
    }
    if ($attackOutputs.Count -gt 0) {
        $failures.Add('Attack output files were found in a Temp folder.')
        $statusParts.Add('attack output files')
    }
    if ($strongTasks.Count -gt 0) {
        $failures.Add('A scheduled task named like the published NemesIIS tasks exists.')
        $statusParts.Add('attack task found')
    }
    if ($markerHits.Count -gt 0 -and $commandHits.Count -eq 0) {
        $failures.Add('A command line matches the published exploit tooling.')
        $statusParts.Add('exploit command line')
    }
    if ($attackSignal -and ($accountSearch.Records.Count -gt 0 -or
            $serviceSearch.Records.Count -gt 0 -or $taskSearch.Records.Count -gt 0)) {
        $warnings.Add('Accounts, services or tasks changed in the period. Check them.')
        $statusParts.Add('persistence to review')
    }
    if ($changedModules.Count -gt 0) {
        $warnings.Add('An unexpected IIS module changed in the period.')
        $statusParts.Add('IIS module changed')
    }
    if ($weakTasks.Count -gt 0 -or $knownAccountFound) {
        $warnings.Add('A task or account matches a name reported in NemesIIS attacks.')
        $statusParts.Add('known names found')
    }
    if ($otherChildren.Count -gt 0 -and $commandHits.Count -eq 0) {
        $warnings.Add('IIS started programs that need review.')
        $statusParts.Add('IIS child programs')
    }
    if ($defenderOther.Count -gt 0) {
        $warnings.Add('Microsoft Defender made other detections in the period.')
        $statusParts.Add('Defender detections')
    }
    $partialItems = @($collected | Where-Object { $_.State -eq 'Partly collected' })
    if ($partialItems.Count -gt 0 -or $logFailures.Count -gt 0) {
        $warnings.Add('Some evidence could not be collected in full.')
        $statusParts.Add('evidence incomplete')
    }
    if ($logStopped -or $processSearch.StoppedEarly) {
        $warnings.Add('A search stopped at its limit; the copied logs hold the rest.')
        $statusParts.Add('search limit reached')
    }
    if (-not $sysmonPresent -and -not $commandLineOn) {
        $warnings.Add(('Process command lines are not recorded, so what IIS ran is ' +
                'hard to see.'))
        $statusParts.Add('command lines not recorded')
    }

    # Section: endpoint information.
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Ignore
    $versionKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = Get-RegistryValue -Path $versionKey -Name 'UBR'
    Add-Section 'Endpoint Information'
    Add-Field -Label 'Device Name:' -Value $deviceName
    if ($null -ne $osInfo) {
        $windowsText = "$($osInfo.Caption) build $($osInfo.BuildNumber).$ubr"
        $restartText = Format-DeviceTime -Time $osInfo.LastBootUpTime -WithZone
        Add-Field -Label 'Windows:' -Value $windowsText
        Add-Field -Label 'Last Restart:' -Value $restartText
    }
    Add-Field -Label 'Report Time:' -Value (Format-DeviceTime -Time $reportTime -WithZone)
    Add-Field -Label 'Period Collected:' -Value "$startText to now ($sincePeriod)"
    Add-Field -Label 'Evidence Folder:' -Value $script:EvidenceRoot
    Add-Field -Label 'Folder Access:' -Value 'Administrators and SYSTEM only'
    foreach ($invalidInput in $script:InvalidInputs) {
        Add-Field -Label 'Setting Ignored:' -Value $invalidInput
    }

    # Section: what was collected.
    $snapshotCount = @(Get-ChildItem -LiteralPath $script:SnapshotFolder -File).Count
    Add-Collected -Label 'System Snapshots (CSV)' -State 'Collected' -Files $snapshotCount
    Add-Section 'Evidence Collected' ('Everything below was copied into the evidence ' +
        'folder. Keep the folder unchanged and pass it to whoever investigates. ' +
        'Evidence-Hashes.csv records a SHA-256 hash of every other file so later ' +
        'changes can be detected.')
    foreach ($item in $collected) {
        $sizeText = ''
        if ($item.Files -gt 0) {
            $sizeText = ", $(Get-CountText $item.Files 'file' 'files')"
            if ($item.Bytes -gt 0) {
                $sizeText = "$sizeText, $(Format-Size $item.Bytes)"
            }
        }
        Add-Field -Label "$($item.Label):" -Value "$($item.State)$sizeText" -Width 31
        if (-not [string]::IsNullOrWhiteSpace($item.Detail)) {
            Add-Detail $item.Detail
        }
    }
    if ($configReadError -ne '') {
        Add-Blank
        Add-Text -Text ('applicationHost.config could not be read, so only the default ' +
            "IIS log folder was collected: $configReadError")
    }
    foreach ($skipped in $skippedFolders) {
        Add-Text -Text "Not searched: $skipped. Collect it from the file server."
    }
    $limitText = $FolderScanLimit.ToString('N0', $invariant)
    foreach ($stopped in @($stoppedFolders) + @($newFileStops)) {
        Add-Text -Text ("Search stopped at $limitText files in $stopped; files " +
            'beyond that were not checked.')
    }

    # Section: sites and application pools.
    $aboutText = ('The IIS sites on this server, where their files live and which ' +
        'application pool runs them. An attack runs as the application pool account, ' +
        'so that account and anything it can reach is at risk.')
    Add-Section 'Web Sites and Application Pools' $aboutText
    foreach ($siteItem in $sites) {
        Add-Text -Text "$($siteItem.Name) (ID $($siteItem.Id))"
        Add-Detail ('Bindings: ' + ($siteItem.Bindings -join ', '))
        foreach ($appItem in $siteItem.Apps) {
            if ($appItem.VirtualPath -eq '/') {
                $appText = "App $($appItem.Path): $($appItem.PhysicalPath)"
                Add-Detail "$appText (pool $($appItem.Pool))"
            }
        }
    }
    Add-Blank
    foreach ($poolItem in $pools) {
        $identityText = $poolItem.IdentityType
        if ($poolItem.IdentityType -eq 'SpecificUser') {
            $identityText = "account $($poolItem.UserName)"
        }
        Add-Field -Label "Pool $($poolItem.Name):" -Value $identityText -Width 34
    }

    # Section: programs started by IIS.
    Add-Section 'Programs Started by IIS' ('Programs that the IIS worker process ' +
        '(w3wp.exe) or an application pool account started. A command tool such as ' +
        'cmd.exe or whoami.exe started by IIS means attack code ran. Compilers such as ' +
        'csc.exe are normal when pages compile.')
    Add-Field -Label 'Process Auditing:' -Value $auditSetting
    $commandLineText = 'not recorded in event 4688'
    if ($commandLineOn) {
        $commandLineText = 'recorded in event 4688'
    }
    Add-Field -Label 'Command Lines:' -Value $commandLineText
    $sysmonText = 'not installed'
    if ($sysmonPresent) {
        $sysmonText = 'installed, event 1 searched'
    }
    Add-Field -Label 'Sysmon:' -Value $sysmonText
    Add-Blank
    if ($childRows.Count -eq 0 -and $liveChildren.Count -eq 0) {
        Add-Text -Text ("No program started by IIS was found in Security event 4688 or " +
            "Sysmon event 1 since $startText, and none is running now.")
    }
    else {
        $childGroups = @($childRows | Group-Object -Property Leaf |
                Sort-Object Count -Descending)
        foreach ($group in $childGroups) {
            $times = @($group.Group | Sort-Object Time)
            $kindText = 'review'
            if (@($group.Group | Where-Object {
                        Test-CommandTool $_.Process $_.Leaf }).Count -gt 0) {
                $kindText = 'COMMAND TOOL'
            }
            elseif ($ExpectedChildren -contains $group.Name) {
                $kindText = 'normal for IIS'
            }
            $startsText = Get-CountText $group.Count 'start' 'starts'
            Add-Text -Text "$($group.Name): $startsText ($kindText)"
            Add-Detail ("First: $(Format-DeviceTime $times[0].Time)   Last: " +
                "$(Format-DeviceTime $times[-1].Time)   Account: $($times[-1].User)")
            if ($kindText -ne 'normal for IIS') {
                $lines = @($group.Group | Where-Object { $_.CommandLine } |
                        Select-Object -ExpandProperty CommandLine -Unique)
                $shownLines = @($lines | Select-Object -First $CommandLinesShown)
                foreach ($commandLine in $shownLines) {
                    Add-Detail "Command: $(Hide-SecretText -Text $commandLine)"
                }
                $hiddenCount = $lines.Count - $shownLines.Count
                if ($hiddenCount -gt 0) {
                    Add-Detail ("$hiddenCount more distinct command lines are in " +
                        'Snapshots\IisChildProcesses.csv.')
                }
            }
        }
        foreach ($liveChild in $liveChildren) {
            $liveText = "$($liveChild.Name) (PID $($liveChild.ProcessId))"
            Add-Text -Text "Running now: $liveText, started by w3wp.exe"
            if ($liveChild.CommandLine) {
                Add-Detail "Command: $(Hide-SecretText -Text $liveChild.CommandLine)"
            }
        }
        if ($expectedCount -gt 0) {
            Add-Blank
            Add-Text -Text ("$expectedCount of these starts are compilers or crash " +
                'reporting that IIS uses normally. Compare their times with the attack ' +
                'requests below.')
        }
        foreach ($markerName in $markerHits) {
            Add-Text -Text "Exploit tooling sign in a command line: $markerName."
        }
    }
    foreach ($note in @((Get-SearchNote $processSearch 'Security event 4688'),
            (Get-SearchNote $sysmonSearch 'Sysmon event 1'))) {
        if ($note -ne '' -and $note -notlike '*Sysmon*not present*') {
            Add-Text -Text $note
        }
    }

    # Section: attack requests.
    $aboutText = ('Requests that match the published NemesIIS attack traffic, grouped ' +
        'by the address that sent them. A match means someone sent the attack; it does ' +
        'not prove it worked. Block these addresses and look for them in your firewall ' +
        'logs.')
    Add-Section 'Attack Requests in IIS Logs' $aboutText
    if ($requestTotal -eq 0) {
        $filesText = Get-CountText $logFilesRead 'log file' 'log files'
        Add-Text -Text ("No attack request found in $filesText written since " +
            "$startText under: " + ($logRoots -join ', ') + '.')
    }
    else {
        foreach ($group in @($requests | Group-Object ClientIp | Sort-Object {
                    ($_.Group | Sort-Object TimeUtc)[0].TimeUtc })) {
            $ordered = @($group.Group | Sort-Object TimeUtc)
            $firstText = 'unknown'
            $lastText = 'unknown'
            if ($null -ne $ordered[0].TimeUtc) {
                $firstText = Format-DeviceTime $ordered[0].TimeUtc
                $lastText = Format-DeviceTime $ordered[-1].TimeUtc
            }
            $countText = Get-CountText $group.Count 'request' 'requests'
            $siteNames = @($ordered | Select-Object -ExpandProperty Site -Unique)
            Add-Text -Text "$($group.Name): $countText"
            Add-Detail "First: $firstText   Last: $lastText"
            Add-Detail ('Sites: ' + ($siteNames -join ', '))
            $statusText = @($ordered | Group-Object Status | ForEach-Object {
                    "$($_.Name) x$($_.Count)" }) -join ', '
            Add-Detail "Replies: $statusText"
            $patternText = @($ordered | ForEach-Object { $_.Patterns -split '; ' } |
                    Where-Object { $_ } | Sort-Object -Unique) -join '; '
            Add-Detail "Matched: $patternText"
        }
        if ($requestTotal -gt $requests.Count) {
            Add-Blank
            $earliestText = 'unknown'
            if ($null -ne $firstAttackUtc) {
                $earliestText = Format-DeviceTime $firstAttackUtc
            }
            Add-Text -Text ("Only $RequestKeepLimit of $requestTotal matching " +
                'requests are listed, from the newest logs first. The earliest match ' +
                "was at $earliestText. The copied IIS logs hold all of them.")
        }
        Add-Blank
        Add-Text -Text ('Every listed log line is in AttackRequests.txt and ' +
            'Snapshots\AttackRequests.csv. Times are UTC in those files and local here.')
    }
    if ($logStopped) {
        $budgetMinutes = $LogScanBudgetSeconds / 60
        Add-Text -Text ("The log search stopped after $budgetMinutes minutes, so " +
            'the oldest logs were not searched. Search the copied logs for the rest.')
    }
    foreach ($logFailure in $logFailures) {
        Add-Text -Text "Could not read: $logFailure"
    }

    # Section: persistence.
    $aboutText = ('Changes an attacker makes to keep a way back in. Normal updates and ' +
        'admins make some of these too, so check each one against your own work. They ' +
        'are a concern when the server also shows signs of the attack.')
    Add-Section 'Accounts, Services, Tasks and IIS Modules' $aboutText
    $accountNames = @{
        4720 = 'Account created'; 4722 = 'Account enabled'; 4724 = 'Password reset'
        4726 = 'Account deleted'; 4728 = 'Added to global group'
        4732 = 'Added to local group'; 4756 = 'Added to universal group'
    }
    if ($accountSearch.Records.Count -eq 0) {
        Add-Text -Text ("No account created, enabled, reset or deleted, and no group " +
            "member added, in the Security log since $startText.")
    }
    foreach ($record in @($accountSearch.Records | Sort-Object Time)) {
        $target = $record.Fields['TargetUserName']
        $whatText = "$($accountNames[[int]$record.Id]): $target"
        if ($record.Id -in 4728, 4732, 4756) {
            $member = $record.Fields['MemberName']
            if ([string]::IsNullOrWhiteSpace($member) -or $member -eq '-') {
                $member = $record.Fields['MemberSid']
            }
            $whatText = "$($accountNames[[int]$record.Id]) ${target}: $member"
        }
        $byText = $record.Fields['SubjectUserName']
        $timeText = Format-DeviceTime $record.Time
        Add-Text -Text "$timeText $whatText, by $byText" -Indent 2
    }
    $accountNote = Get-SearchNote $accountSearch 'account changes'
    if ($accountNote -ne '') {
        Add-Text -Text $accountNote
    }
    Add-Blank
    if ($serviceSearch.Records.Count -eq 0) {
        Add-Text -Text "No service installed (System event 7045) since $startText."
    }
    foreach ($record in @($serviceSearch.Records | Sort-Object Time)) {
        Add-Text -Text ("$(Format-DeviceTime $record.Time) Service installed: " +
            "$($record.Fields['ServiceName'])") -Indent 2
        $imageText = Hide-SecretText -Text $record.Fields['ImagePath']
        Add-Detail "Program: $imageText"
        Add-Detail "Account: $($record.Fields['AccountName'])"
    }
    Add-Blank
    if ($taskSearch.Records.Count -eq 0 -and $taskFiles.Count -eq 0) {
        Add-Text -Text ('No scheduled task created (Security event 4698) and no task ' +
            "file changed since $startText.")
    }
    # A task registered again and again by an updater is one entry with a count.
    $taskGroups = @($taskSearch.Records | Group-Object { $_.Fields['TaskName'] } |
            Sort-Object Name)
    foreach ($taskGroup in $taskGroups) {
        $times = @($taskGroup.Group | Sort-Object Time)
        $creators = @($times | ForEach-Object { $_.Fields['SubjectUserName'] } |
                Sort-Object -Unique) -join ', '
        $countText = Get-CountText $times.Count 'time' 'times'
        $firstText = Format-DeviceTime $times[0].Time
        $lastText = Format-DeviceTime $times[-1].Time
        Add-Text -Text "Task created: $($taskGroup.Name)"
        if ($times.Count -eq 1) {
            Add-Detail "By $creators at $firstText"
        }
        else {
            Add-Detail "$countText by $creators, first $firstText, last $lastText"
        }
    }
    foreach ($taskFile in $taskFiles) {
        $taskTime = Format-DeviceTime $taskFile.LastWriteTime
        $taskName = $taskFile.FullName.Substring($tasksFolder.Length)
        Add-Text -Text "$taskTime Task file changed: $taskName" -Indent 2
    }
    foreach ($task in @($strongTasks) + @($weakTasks)) {
        $taskName = "$($task.TaskPath)$($task.TaskName)"
        Add-Text -Text "Task named like the NemesIIS attack: $taskName"
        Add-Detail "Runs: $(Hide-SecretText -Text $task.Actions)"
    }
    if ($knownAccountFound) {
        Add-Text -Text "Account named like the NemesIIS attack: $KnownAccount"
    }
    Add-Blank
    if ($unexpectedModules.Count -eq 0) {
        $moduleText = Get-CountText $moduleRows.Count 'module' 'modules'
        Add-Text -Text ("No unsigned or unexpected module among $moduleText in the " +
            'IIS global module list.')
    }
    foreach ($module in $unexpectedModules) {
        $changedText = 'not changed in the period'
        if ($changedModules -contains $module) {
            $changedText = 'CHANGED in the period'
        }
        Add-Text -Text "Unexpected IIS module: $($module.Name)"
        Add-Detail "File: $($module.Image) ($changedText, signer: $($module.Signer))"
    }

    # Section: new files.
    Add-Section 'New Files' ('Programs, scripts and web files created since the start ' +
        'of the period in the Temp folders, Users\Public, ProgramData and inetpub, and ' +
        'web files changed under the site folders. Attackers drop tools and web shells ' +
        'here. Copies are in SuspectFiles and NewWebFiles.')
    if ($notableFiles.Count -eq 0) {
        Add-Text -Text ("No new program, script or attack output file in the Temp " +
            "folders, Users\Public, ProgramData or inetpub since $startText. " +
            "$(Get-CountText $newFiles.Count 'other new file' 'other new files') are " +
            'listed in Snapshots\NewFiles.csv.')
    }
    else {
        # Group by folder so an update that drops many files reads as one entry.
        $folderGroups = @($notableFiles | Group-Object -Property {
                Split-Path -Path $_.Path -Parent } | Sort-Object Name)
        foreach ($folderGroup in $folderGroups) {
            $rows = @($folderGroup.Group | Sort-Object CreationTime)
            $tempRows = @($rows | Where-Object { $_.InTemp })
            $listEach = $rows.Count -le $FilesListedPerFolder -or $tempRows.Count -gt 0
            $countText = Get-CountText $rows.Count 'file' 'files'
            Add-Text -Text $folderGroup.Name
            Add-Detail "$countText created in the period"
            if (-not $listEach) {
                $firstTime = Format-DeviceTime $rows[0].CreationTime
                $lastTime = Format-DeviceTime $rows[-1].CreationTime
                Add-Detail ("Created from $firstTime to $lastTime. Each is listed with " +
                    'its owner and hash in Snapshots\NewProgramsAndScripts.csv.')
                continue
            }
            foreach ($row in $rows) {
                $prefix = ''
                if ($row.AttackOutput) {
                    $prefix = 'ATTACK OUTPUT '
                }
                $fileName = Split-Path -Path $row.Path -Leaf
                $createdText = Format-DeviceTime $row.CreationTime
                $sizeText = Format-Size $row.Length
                Add-Detail "$prefix$createdText $fileName"
                Add-Text -Text "Owner: $($row.Owner)   Size: $sizeText" -Indent 6 -Lead 6
                Add-Text -Text "SHA-256: $($row.Sha256)" -Indent 6 -Lead 6
            }
        }
        Add-Blank
        $allText = Get-CountText $newFiles.Count 'new file' 'new files'
        Add-Text -Text "$allText in all, listed in Snapshots\NewFiles.csv."
    }
    Add-Blank
    if ($webRows.Count -eq 0) {
        Add-Text -Text ("No web file created or changed under the site folders since " +
            "$startText.")
    }
    else {
        foreach ($webGroup in @($webRows | Group-Object Site)) {
            $webText = Get-CountText $webGroup.Count 'web file' 'web files'
            Add-Text -Text "$($webGroup.Name): $webText created or changed"
            if ($webGroup.Count -gt $WebFilesListed) {
                # A deployment changes many files at once; list them by folder.
                $webFolders = @($webGroup.Group | Group-Object -Property {
                        Split-Path -Path $_.Path -Parent } | Sort-Object Name)
                foreach ($webFolder in $webFolders) {
                    $lastChange = @($webFolder.Group | Sort-Object LastWriteTime)[-1]
                    $folderText = Get-CountText $webFolder.Count 'file' 'files'
                    Add-Detail ("$($webFolder.Name): $folderText, last changed " +
                        (Format-DeviceTime $lastChange.LastWriteTime))
                }
                continue
            }
            foreach ($row in @($webGroup.Group | Sort-Object LastWriteTime)) {
                Add-Detail "$(Format-DeviceTime $row.LastWriteTime) $($row.Path)"
            }
        }
    }

    # Section: Defender.
    Add-Section 'Microsoft Defender' ('Threats Microsoft Defender detected in the ' +
        'period, and its exclusions. IISNemes, IISMemLeak and IISLeak are the names ' +
        'Microsoft gives the NemesIIS attack.')
    if (-not $defenderRead) {
        Add-Text -Text ('Microsoft Defender could not be read. It may be off or ' +
            'replaced by another antivirus. Check that product for detections.')
    }
    elseif ($defenderDetections.Count -eq 0) {
        Add-Text -Text "Microsoft Defender detected nothing since $startText."
    }
    foreach ($detection in @($defenderDetections | Sort-Object Time)) {
        Add-Text -Text "$(Format-DeviceTime $detection.Time) $($detection.Threat)"
        Add-Detail "Found in: $($detection.Resources)"
    }
    if ($exclusionRows.Count -gt 0) {
        $exclusionText = Get-CountText $exclusionRows.Count 'exclusion' 'exclusions'
        Add-Text -Text ("$exclusionText set, listed in " +
            'Snapshots\DefenderExclusions.csv. Exclusions for IIS or ASP.NET folders ' +
            'hide this attack.')
    }

    # Section: connections.
    $privatePattern = ('^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|' +
        '169\.254\.|::1$|fe80:|f[cd][0-9a-f]{2}:|0\.0\.0\.0$|::$|::ffff:(?:10|127)\.)')
    $external = @($connectionRows | Where-Object {
            $_.State -eq 'Established' -and $_.RemoteAddress -notmatch $privatePattern })
    # Visitors reach IIS through HTTP.sys, so their connections belong to System.
    $sitePorts = @($sites | ForEach-Object { $_.Bindings } | ForEach-Object {
            if ($_ -match ':(\d+):[^:]*$') {
                [int]$Matches[1]
            }
        } | Sort-Object -Unique)
    $visitors = @($external | Where-Object { $sitePorts -contains [int]$_.LocalPort })
    $otherConnections = @($external | Where-Object {
            $sitePorts -notcontains [int]$_.LocalPort })
    $aboutText = ('Open TCP connections between this server and public addresses when ' +
        'the evidence was taken, with the program that owns each. Visitors to the ' +
        'sites are counted on one line. A web server rarely starts its own outside ' +
        'connections, so every other line deserves a look.')
    Add-Section 'Connections to Outside Addresses Right Now' $aboutText
    $portText = $sitePorts -join ', '
    $visitorText = Get-CountText $visitors.Count 'connection' 'connections'
    Add-Text -Text "Visitors to the site ports ($portText): $visitorText"
    if ($otherConnections.Count -eq 0) {
        Add-Text -Text 'No other established connection to a public address.'
    }
    # One entry per program, with each remote address and how many connections.
    $ownerGroups = @($otherConnections | Group-Object ProcessId | Sort-Object {
            $_.Group[0].ProcessName })
    foreach ($ownerGroup in $ownerGroups) {
        $owner = $ownerGroup.Group[0]
        $countText = Get-CountText $ownerGroup.Count 'connection' 'connections'
        Add-Text -Text "$($owner.ProcessName) (PID $($owner.ProcessId)): $countText"
        if ($owner.ProcessPath) {
            Add-Detail "Program: $($owner.ProcessPath)"
        }
        $remoteGroups = @($ownerGroup.Group | Group-Object {
                "$($_.RemoteAddress):$($_.RemotePort)" } | Sort-Object Name)
        foreach ($remoteGroup in $remoteGroups) {
            Add-Detail "To $($remoteGroup.Name) x$($remoteGroup.Count)"
        }
    }

    # Section: secrets to rotate.
    Add-Section 'Secrets To Rotate' ('An attacker who ran code or read files through ' +
        'IIS could read these secrets. The values are never shown here. If the server ' +
        'was attacked, change every one of them.')
    if ($secretFiles.Count -eq 0) {
        Add-Text -Text ('No site config file holds a fixed machine key or a password ' +
            'in plain text.')
    }
    foreach ($secretFile in $secretFiles) {
        Add-Text -Text "$($secretFile.Path)"
        Add-Detail "Holds: $($secretFile.Kinds)"
    }
    foreach ($poolItem in $customPools) {
        Add-Text -Text "Application pool $($poolItem.Name) runs as $($poolItem.UserName)."
    }
    if ($autoPasswordStored) {
        Add-Text -Text ("Windows stores the automatic logon password of $autoUser in " +
            "the registry in plain text (AutoAdminLogon $autoLogon). Local accounts, " +
            'including IIS application pools, can read it.')
    }

    # Build the steps to take.
    if ($attackSignal) {
        $actions.Add(('Treat this server as compromised. Isolate it from the network ' +
                'but keep it running so memory evidence survives, and do not change ' +
                'the evidence folder.'))
        $actions.Add(('Copy the evidence folder off the server to secure storage and ' +
                'check it against Evidence-Hashes.csv.'))
        $actions.Add(('Rotate the secrets listed under Secrets To Rotate, the machine ' +
                'key of every ASP.NET application, and the passwords of any account ' +
                'used on this server since the first attack request.'))
        $actions.Add(('Hunt in your EDR for w3wp.exe child processes and the addresses ' +
                'listed above across all servers, from the first attack time.'))
    }
    if ($requestTotal -gt 0) {
        $actions.Add('Block the addresses listed under Attack Requests at the firewall.')
    }
    if ($partialItems.Count -gt 0 -or $logFailures.Count -gt 0) {
        $actions.Add(('Collect the items marked Partly collected by hand before the ' +
                'logs roll over.'))
    }
    if (-not $sysmonPresent -and -not $commandLineOn) {
        $actions.Add(('Turn on process creation auditing with command lines, or ' +
                'install Sysmon, so programs started by IIS are recorded next time.'))
    }
    $actions.Add(('Run Audit-NemesIISExposure.ps1 on this server to check the December ' +
            '2026 fixes and search for iis2bleed probing in the HTTP.sys logs.'))
    if (-not $attackSignal) {
        $actions.Add(('Keep the evidence folder until the investigation is closed, ' +
                'then delete it: it holds copies of config files with secrets.'))
    }

    # Section: what to do.
    Add-Section 'What To Do' 'Steps to take based on what this collection found.'
    for ($i = 0; $i -lt $actions.Count; $i++) {
        $number = "$($i + 1). "
        Add-Text -Text ($number + $actions[$i]) -Indent $number.Length
    }

    # Build the verdict line and the status value.
    if ($failures.Count -gt 0) {
        $resultText = ('Result: FAILED. Signs of a NemesIIS attack were found. ' +
            ((@($failures) + @($warnings)) -join ' ') +
            " Evidence saved to $($script:EvidenceRoot).")
        $statusLevel = 'FAIL'
        $exitCode = 1
    }
    elseif ($warnings.Count -gt 0) {
        $resultText = ('Result: WARNING. ' + ($warnings -join ' ') +
            " Evidence saved to $($script:EvidenceRoot).")
        $statusLevel = 'WARN'
        $exitCode = 0
    }
    else {
        $resultText = ("Result: OK. Evidence saved to $($script:EvidenceRoot). No " +
            "signs of a NemesIIS attack were found in it since $startText.")
        $statusParts.Add('evidence saved, no attack signs')
        $statusLevel = 'OK'
        $exitCode = 0
    }
    $statusParams = @{ Status = $statusLevel; Parts = $statusParts.ToArray()
        Folder = $script:EvidenceRoot; Date = $stamp }
    $statusValue = Get-StatusText @statusParams
    if ($statusValue.Length -gt 255) {
        $statusValue = "${statusLevel}: see script output | $stamp"
    }

    # Record a SHA-256 hash of every file collected, then save the findings.
    Write-Status 'Hashing the evidence...'
    $hashRows = [System.Collections.Generic.List[object]]::new()
    $hashClock = [System.Diagnostics.Stopwatch]::StartNew()
    $unhashed = 0
    $evidenceParams = @{
        LiteralPath = $script:EvidenceRoot
        Recurse     = $true
        File        = $true
        Force       = $true
        ErrorAction = 'SilentlyContinue'
    }
    $rootLength = $script:EvidenceRoot.Length + 1
    foreach ($evidenceFile in @(Get-ChildItem @evidenceParams)) {
        $hashText = ''
        if ($hashClock.Elapsed.TotalSeconds -le $HashBudgetSeconds) {
            $hashText = Get-Sha256 -Path $evidenceFile.FullName
        }
        if ($hashText -eq '') {
            $unhashed++
        }
        $hashRows.Add([pscustomobject]@{
                Path   = $evidenceFile.FullName.Substring($rootLength)
                Length = $evidenceFile.Length
                Sha256 = $hashText
            })
    }
    $hashPath = Join-Path -Path $script:EvidenceRoot -ChildPath 'Evidence-Hashes.csv'
    $hashRows | Export-Csv -LiteralPath $hashPath -NoTypeInformation -Encoding UTF8
    if ($unhashed -gt 0) {
        Add-Blank
        Add-Text -Text ("$(Get-CountText $unhashed 'file was' 'files were') not hashed " +
            'because it could not be read or the hashing time limit was reached.')
    }
    $findingsLines = [System.Collections.Generic.List[string]]::new()
    $findingsLines.Add("=== $ComponentTitle ===")
    foreach ($verdictLine in (Get-WrappedLines -Text $resultText -Indent 8)) {
        $findingsLines.Add($verdictLine)
    }
    $findingsLines.AddRange($report)
    $findingsLines.Add('')
    $findingsLines.Add("Status: $statusValue")
    $findingsPath = Join-Path -Path $script:EvidenceRoot -ChildPath 'Findings.txt'
    Set-Content -LiteralPath $findingsPath -Value $findingsLines -Encoding UTF8

    # Zip the evidence into a file that gets locked permissions before any data.
    $zipPath = ''
    if ($compressEvidence) {
        Write-Status 'Compressing the evidence...'
        $zipPath = "$($script:EvidenceRoot).zip"
        $zipStream = $null
        $archive = $null
        try {
            Add-Type -AssemblyName System.IO.Compression
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            # The file is created with its locked permissions, so no copy is ever open.
            $zipRights = [System.Security.AccessControl.FileSystemRights]'Read, Write'
            $zipStream = [System.IO.FileStream]::new($zipPath,
                [System.IO.FileMode]::CreateNew, $zipRights, [System.IO.FileShare]::None,
                65536, [System.IO.FileOptions]::None, (New-EvidenceSecurity -ForFile))
            $zipMode = [System.IO.Compression.ZipArchiveMode]::Create
            $archive = [System.IO.Compression.ZipArchive]::new($zipStream, $zipMode)
            $level = [System.IO.Compression.CompressionLevel]::Optimal
            foreach ($evidenceFile in @(Get-ChildItem @evidenceParams)) {
                $entryName = $evidenceFile.FullName.Substring($rootLength)
                $entryPath = $entryName.Replace('\', '/')
                $null = [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $archive, $evidenceFile.FullName, $entryPath, $level)
            }
            $archive.Dispose()
            $archive = $null
            $zipSize = Format-Size (Get-Item -LiteralPath $zipPath).Length
            Add-Blank
            Add-Field -Label 'Zip File:' -Value "$zipPath ($zipSize)"
        }
        catch {
            Add-Blank
            $zipError = $_.Exception.Message
            Add-Text -Text ("The zip file could not be created: $zipError Delete any " +
                "partial file at $zipPath.")
            $zipPath = ''
        }
        finally {
            if ($null -ne $archive) {
                $archive.Dispose()
            }
            if ($null -ne $zipStream) {
                $zipStream.Dispose()
            }
        }
    }

    # Print the verdict, then the report. Color only helps at a console.
    $resultColor = @{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red' }[$statusLevel]
    foreach ($verdictLine in (Get-WrappedLines -Text $resultText -Indent 8)) {
        if ($script:IsRmm) {
            Write-Host $verdictLine
        }
        else {
            Write-Host $verdictLine -ForegroundColor $resultColor
        }
    }
    foreach ($reportLine in $report) {
        Write-Host $reportLine
    }

    # Structured results for -PassThru.
    if ($PassThru) {
        $resultName = @{ OK = 'OK'; WARN = 'WARNING'; FAIL = 'FAILED' }[$statusLevel]
        Write-Output ([pscustomobject]@{
                ComputerName         = $deviceName
                CollectedAt          = $reportTime.ToString('o')
                Since                = $script:StartTime.ToString('o')
                Cves                 = @($NemesCve, $BleedCve)
                Result               = $resultName
                EvidenceFolder       = $script:EvidenceRoot
                ZipFile              = $zipPath
                Failures             = @($failures)
                Warnings             = @($warnings)
                Actions              = @($actions)
                AttackSignal         = [bool]$attackSignal
                AttackRequests       = $requestTotal
                AttackClients        = $attackClients
                CommandToolStarts    = $commandHits.Count
                IisChildStarts       = $childRows.Count
                DefenderDetections   = @($defenderDetections.Threat)
                AttackOutputFiles    = @($attackOutputs | ForEach-Object { $_.Path })
                FilesWithSecrets     = @($secretFiles | ForEach-Object { $_.Path })
                IncompleteEvidence   = @($partialItems | ForEach-Object { $_.Label })
                Status               = $statusValue
            })
    }

    # One-line status an RMM can copy into a custom field, always the last line.
    Write-Host ''
    Write-Host "Status: $statusValue"
}
catch {
    $errorText = ('Result: FAILED. The evidence collection stopped with an error and ' +
        "did not finish: $($_.Exception.Message)")
    foreach ($errorLine in (Get-WrappedLines -Text $errorText -Indent 8)) {
        Write-Host $errorLine
    }
    if ($script:FolderCreated) {
        $partText = "Evidence collected so far is in $($script:EvidenceRoot)."
        foreach ($errorLine in (Get-WrappedLines -Text $partText -Indent 8 -Lead 8)) {
            Write-Host $errorLine
        }
    }
    Write-Host ''
    Write-Host "Status: FAIL: NemesIIS evidence error | see script output | $stamp"
    $exitCode = 1
}
finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}

# Exit 1 when signs of the attack are found or the collection could not run.
exit $exitCode
