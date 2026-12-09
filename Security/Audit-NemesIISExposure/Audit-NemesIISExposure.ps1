<#
.SYNOPSIS
    Audits a Windows device for NemesIIS (CVE-2026-142748) and iis2bleed
    (CVE-2026-145705) exposure on IIS.

.DESCRIPTION
    Finds IIS sites that run classic ASP.NET, checks the December 2026 .NET
    and Windows fixes and when they took effect, and looks for signs of
    exploitation and persistence in IIS logs, event logs and folders. Ends
    with what to do. Read-only: it changes nothing on the device.

    Runs two ways from the same file:
      Interactive  Run it yourself in an elevated PowerShell window. Shows
                   progress and a colored verdict.
      RMM          Run it from any RMM or deployment tool as SYSTEM. Plain
                   output, a one-line Status at the end for a custom field,
                   and exit code 1 when action is needed.

.PARAMETER Mode
    Auto (default) picks RMM mode when the script runs as SYSTEM or without
    an interactive console, otherwise Interactive. Rmm or Interactive forces
    a mode.

.PARAMETER LookbackDays
    Days of IIS logs, event logs and file changes to search, 1 to 90.
    Default 14. In RMM mode a LookbackDays environment variable also works.

.PARAMETER ReportPath
    Saves the results as JSON to this file.

.PARAMETER PassThru
    Also returns the results as an object, for use in a pipeline or with
    Invoke-Command across several servers.

.EXAMPLE
    .\Audit-NemesIISExposure.ps1

    Audits this server and prints the report.

.EXAMPLE
    .\Audit-NemesIISExposure.ps1 -LookbackDays 30 -ReportPath C:\Temp\nemesiis.json

    Checks 30 days of history and saves the results as JSON.

.EXAMPLE
    $servers = 'WEB01', 'WEB02'
    $audit = '.\Audit-NemesIISExposure.ps1'
    Invoke-Command -ComputerName $servers -FilePath $audit -ArgumentList 'Interactive', 30

    Audits two remote servers. -ArgumentList passes options by position:
    Mode, LookbackDays.

.NOTES
    Settings in RMM mode come from parameters first, then from an environment
    variable named LookbackDays, then the default.

    Fix data from the MSRC December 2026 security update data (CVRF 2026-Dec),
    retrieved 2026-12-09:
      NemesIIS .NET fixed builds: 3.5 2.0.50727.8990 (1607 and Server 2016),
      2.0.50727.9077 (1809 and Server 2019), 2.0.50727.9192 (all others);
      4.6.2 to 4.7.2 4.7.4152.0; 4.8 4.8.4813.0; 4.8.1 4.8.9366.0 and
      4.8.10011.0 on Windows 11 26H2. No fix for Windows Server 2012/2012 R2.
      iis2bleed fixed Windows builds: 17763.9623, 19044.7940, 19045.7940,
      20348.6016, 26100.10248 (client), 26100.34029 (Server 2025), 26200.10248,
      26300.10248, 28000.3779. Hotpatch KBs: KB5135659, KB5134633. Microsoft
      lists no iis2bleed fix for Server 2016, Server 2012 or Windows 11 23H2;
      the audit never reports those as patched.
    The MSRC data gives a fixed build per update but no file list. This audit
    compares it with the file version of System.Web.dll. When that file is
    older but the update is installed and the device restarted since, the
    result is "could not be confirmed by file version", not a failure.
    A .NET cumulative update titled "Cumulative Update for .NET Framework" and
    installed on or after 2026-12-08 counts as install evidence. Its KB numbers
    are not hard-coded because they could not be verified.
    The fix counts as active from the first restart after it was installed,
    or from the latest IIS worker start when every worker started after it.
    The install time comes from the update history time for the KB, then a .NET
    cumulative update in the history, then the creation time of System.Web.dll,
    then the hotfix list. The hotfix list has a date only: the install counts as
    the end of that day for the attack timing test, and a restart or worker
    start on that same day is reported as "restart could not be confirmed".
    Verified on Microsoft Learn (2026-12): AppContextSwitchOverrides in the
    web.config runtime element and the AppContext.SetSwitch appSettings key set
    Switch.System.IO.UseLegacyPathHandling. Apps that target .NET 4.6.1 or
    earlier use legacy path handling by default. HTTP.sys turns HTTP/2 off when
    EnableHttp2Tls is 0. Release key 533320 or higher is .NET 4.8.1. Event 4688
    has the creator process name only from version 2 (Windows 10 and Server
    2016). ViewState verification failure is ASP.NET event code 4009. HTTP.sys
    error logs go to the HTTPERR folder under ErrorLoggingDir, in UTC.
    The Application event ID for event code 4009 is not documented on Microsoft
    Learn, so ASP.NET events are matched on event code 4009 instead of an ID.
    Vendors believe the attack relies on legacy path handling; this is not
    confirmed, so turning it off is reported as a possible mitigation only.
    Attack patterns per Searchlight Cyber, Wiz and CERT-EU advisories (2026-12)
    and a field review. High confidence (can fail the audit): a curly or
    fullwidth quote followed by ,1), the ASP.NET admin page path, a WinSxS path
    to default.aspx, VB.NET code (Shared Sub New, Sub R(__ctrl)), a GET for
    /o_ and six letters or digits .txt, and a cookieless token with path
    traversal. Low confidence (warning only): a lone curly quote or line
    separator, a path of 250 to 298 characters where one character makes up 80
    percent or more of it, and a question mark in the path.
    iis2bleed: 206 replies within 10 minutes after the same client's 8.3 short
    name 404. Clients behind a shared proxy can match by coincidence.
    Process creation is read from Security event 4688 and Sysmon event 1. A
    parent that ends in \inetsrv\w3wp.exe, or the .NET vbc.exe or csc.exe
    compiler, is matched without regard to case. vbc.exe started by w3wp.exe is
    listed for review, because Visual Basic sites start it legitimately.
    Persistence: Security events 4720, 4732 (Administrators) and 4698, System
    event 7045, task files and IIS global modules outside the Windows inetsrv,
    .NET Framework and Program Files\IIS folders or changed in the period.
    IIS logs a request when it finishes, so a compiled App_Web file counts as
    attack code when created from 120 seconds before to 60 seconds after a high
    confidence request. Five or more App_Web versions of one page in one
    Temporary ASP.NET Files folder in the period are reported as a strong sign
    of the attack, with or without IIS logs (seen on a compromised server: 53
    versions of default.aspx in seven hours). The App_Web file name pattern
    (App_Web_page.aspx.hash.random.dll) is from field data, not documentation.
    Temp folders: Windows\Temp and the profile Temp folder of each application
    pool. Any new file owned by an IIS application pool identity (SIDs that
    start with S-1-5-82-) is listed with its owner.
    Persistence, Temp and changed web file findings warn only alongside an
    attack signal: a high confidence request, compiled attack code, IIS running
    command tools, exploit command lines, iis2bleed probing or repeated page
    compiles. Without one they are listed for information only. An IIS global
    module outside the usual folders, and Temp files named gp.exe or o_ and six
    letters or digits .txt, always warn.
    Time and count limits: Windows Update history 60 seconds, IIS and HTTP.sys
    log search 15 minutes, event log searches 5 minutes, web file search
    200,000 files, Temp folders and ASP.NET temporary files 100,000 files each,
    event lists 5,000 events, 100 distinct command lines per tool. Event logs
    are read newest first, so a search that stops early says how far back it
    got. Events that cannot be read are skipped and counted. Every search says
    in the output when it stops early.
    All times are device local time, formatted yyyy-MM-dd HH:mm.
    Exit 1 when the device is vulnerable, shows signs of compromise, or the
    audit cannot run. Exit 0 otherwise. Warnings print "Result: WARNING".
    The last line is "Status: OK:|WARN:|FAIL: ... | yyyy-MM-dd", at most 255
    characters, for an RMM custom field.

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

    [string]$ReportPath = '',

    [switch]$PassThru
)

$ProgressPreference = 'SilentlyContinue'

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
$ComponentTitle = 'NemesIIS and iis2bleed Exposure Audit'
$MutexName = 'Global\NemesIISExposureAudit'
$NemesCve = 'CVE-2026-142748'
$BleedCve = 'CVE-2026-145705'
$DefaultLookbackDays = 14
$MaxLookbackDays = 90
$MaxLineLength = 80
$FieldWidth = 21
$LogScanBudgetSeconds = 900
$EventScanBudgetSeconds = 300
$EventListLimit = 5000
$HistoryTimeoutSeconds = 60
$WebFileScanLimit = 200000
$FolderScanLimit = 100000
$CommandLineLimit = 100
$AttackTimeLimit = 10000
$CompileBeforeSeconds = 120
$CompileAfterSeconds = 60
$RepeatCompileLimit = 5
$PaddingShare = 0.8
$MaxReadFailures = 50
$BleedWindowMinutes = 10
$FixReleaseUtc = [datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)
$PendingNote = ('A restart is also pending. If this update was just installed, run ' +
    'this audit again after the restart.')
$PathBreaks = [char[]]@('\', '/')
$BreakCharacters = [char[]]@('_', '.', '-', ',', ':')
$WebFileExtensions = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.svc', '.config',
    '.dll', '.asp', '.cshtml', '.vbhtml', '.exe', '.bat', '.cmd', '.ps1')
$TempExtensions = @('.exe', '.dll', '.bat', '.cmd', '.ps1')
$CommandTools = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'net.exe',
    'net1.exe', 'nltest.exe', 'nslookup.exe', 'systeminfo.exe', 'ipconfig.exe',
    'tasklist.exe', 'quser.exe', 'query.exe', 'certutil.exe', 'bitsadmin.exe',
    'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'cscript.exe', 'wscript.exe',
    'wmic.exe', 'curl.exe', 'reg.exe', 'sc.exe', 'schtasks.exe', 'hostname.exe',
    'ping.exe', 'dsquery.exe', 'netstat.exe', 'route.exe', 'findstr.exe', 'arp.exe')
$WorkerPattern = '\\inetsrv\\w3wp\.exe$'
$CompilerPattern = '\\Microsoft\.NET\\Framework(?:64)?\\v[\d.]+\\(?:vbc|csc)\.exe$'

# Request patterns from the published NemesIIS attack traffic. High confidence
# patterns can fail the audit; low confidence ones only warn.
$QuoteText = '[\u201C\u201D\uFF02]|%E2%80%9[CD]|%EF%BC%82|(?<!%80)%9[34]'
$GapText = '(?:\+|%20|\s)*'
$HighPatterns = [ordered]@{
    'a quote followed by ,1)'                = ("(?:$QuoteText)$GapText(?:,|%2C)" +
        "${GapText}1$GapText(?:\)|%29)")
    'the ASP.NET admin page path'            = 'aspnet_webadmin'
    'a WinSxS path to default.aspx'          = ('WinSxS(?:/|\\|%2F|%5C)[^ ]*?' +
        'default\.aspx')
    'VB.NET code'                            = ('Shared(?:\+|%20| )Sub(?:\+|%20| )New|' +
        'Sub(?:\+|%20| )R(?:\(|%28)__ctrl(?:\)|%29)')
    'a cookieless token with path traversal' = ('\([A-Z]\([^)]*\)\).*' +
        '(?:\.\.[\\/]|/\.\.\./|%2E%2E)')
}
$LowPatterns = [ordered]@{
    'a curly or fullwidth quote' = $QuoteText
    'a Unicode line separator'   = '[\u2028\u2029]|%E2%80%A[89]'
}
$OutputFilePattern = '(?-i)/o_[a-z0-9]{6}\.txt$'
$OutputFileName = 'a request for an o_ output file'
$LongPathName = 'a padded path of 250 to 298 characters'
$QuestionName = 'a question mark inside the path'
$ShortNamePattern = '~\d'

# Command line text that only the published exploit tooling produces.
$CommandMarkers = [ordered]@{
    'output sent to C:\Windows\Temp\o_??????.txt' = '\\Windows\\Temp\\o_[a-z0-9]{6}\.txt'
    'the text NEMESIIS-RCE:'                      = 'NEMESIIS-RCE:'
    'set /a with an 8 digit number minus 1'       = 'set\s+/a\s+"?\d{8}\s*-\s*1(?!\d)'
}

# December 2026 .NET Framework update for NemesIIS, keyed by build and branch.
# Branch 3.5 shares the 4.x update except on the builds listed for it.
$NetUpdateKbs = @{
    '14393|3.5'   = 'KB5134786'
    '14393|4.7'   = 'KB5134786'
    '14393|4.8'   = 'KB5137295'
    '17763|4.7'   = 'KB5137290'
    '17763|4.8'   = 'KB5137289'
    '19044|4.8'   = 'KB5137288'
    '19044|4.8.1' = 'KB5137285'
    '19045|4.8'   = 'KB5137288'
    '19045|4.8.1' = 'KB5137285'
    '20348|4.8'   = 'KB5137287'
    '20348|4.8.1' = 'KB5137284'
    '22631|4.8.1' = 'KB5137286'
    '26100|4.8.1' = 'KB5137282'
    '26200|4.8.1' = 'KB5137282'
    '26300|4.8.1' = 'KB5137299'
    '28000|3.5'   = 'KB5138063'
    '28000|4.8.1' = 'KB5137297'
}

# December 2026 Windows cumulative update for iis2bleed, keyed by build.
$WindowsFixes = @{
    '17763'        = [pscustomobject]@{ Kb = 'KB5134640'; Ubr = 9623
        HotpatchKb = ''; HotpatchUbr = 0 }
    '19044'        = [pscustomobject]@{ Kb = 'KB5134642'; Ubr = 7940
        HotpatchKb = ''; HotpatchUbr = 0 }
    '19045'        = [pscustomobject]@{ Kb = 'KB5134642'; Ubr = 7940
        HotpatchKb = ''; HotpatchUbr = 0 }
    '20348'        = [pscustomobject]@{ Kb = 'KB5133464'; Ubr = 6016
        HotpatchKb = ''; HotpatchUbr = 0 }
    '26100-Client' = [pscustomobject]@{ Kb = 'KB5135566'; Ubr = 10248
        HotpatchKb = 'KB5135659'; HotpatchUbr = 10185 }
    '26100-Server' = [pscustomobject]@{ Kb = 'KB5134635'; Ubr = 34029
        HotpatchKb = 'KB5134633'; HotpatchUbr = 33917 }
    '26200'        = [pscustomobject]@{ Kb = 'KB5135566'; Ubr = 10248
        HotpatchKb = 'KB5135659'; HotpatchUbr = 10185 }
    '26300'        = [pscustomobject]@{ Kb = 'KB5135566'; Ubr = 10248
        HotpatchKb = 'KB5135659'; HotpatchUbr = 10185 }
    '28000'        = [pscustomobject]@{ Kb = 'KB5135564'; Ubr = 3779
        HotpatchKb = ''; HotpatchUbr = 0 }
}

$report = [System.Collections.Generic.List[string]]::new()
$actions = [System.Collections.Generic.List[string]]::new()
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
    $report.Add(($Label.PadRight($Width) + $valueLines[0]).TrimEnd())
    for ($i = 1; $i -lt $valueLines.Count; $i++) {
        $report.Add((' ' * $Width) + $valueLines[$i])
    }
}

# Helper: name an application as its site, plus its path when it is not the root.
function Get-AppName {
    param([object]$App)

    if ($App.Path -eq '/') {
        return $App.Site.Name
    }
    return "$($App.Site.Name)$($App.Path)"
}

# Helper: add an explanation line indented under the finding it belongs to.
function Add-Detail {
    param([string]$Text)

    Add-Text -Text $Text -Indent 2 -Lead 2
}

# Helper: add an empty line to the body of the report.
function Add-Blank {
    $report.Add('')
}

# Helper: start a section with two blank lines and a divider title.
function Add-Section {
    param([string]$Title)

    $report.Add('')
    $report.Add('')
    $report.Add("=== $Title ===")
}

# Helper: count and noun, such as "1 site" or "3 sites".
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

# Helper: read a value from the 64-bit registry view, or nothing when absent.
# A 32-bit PowerShell host would otherwise see the redirected SOFTWARE hive.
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

# Helper: true when a key exists in the 64-bit registry view.
function Test-RegistryKey {
    param([string]$Path)

    $baseKey = $null
    try {
        $hive = [Microsoft.Win32.RegistryHive]::LocalMachine
        $view = [Microsoft.Win32.RegistryView]::Registry64
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
        $subKey = $baseKey.OpenSubKey($Path)
        if ($null -eq $subKey) {
            return $false
        }
        $subKey.Close()
        return $true
    }
    catch {
        return $false
    }
    finally {
        if ($null -ne $baseKey) {
            $baseKey.Close()
        }
    }
}

# Helper: subkey names of a key in the 64-bit registry view.
function Get-RegistrySubKeyNames {
    param([string]$Path)

    $baseKey = $null
    try {
        $hive = [Microsoft.Win32.RegistryHive]::LocalMachine
        $view = [Microsoft.Win32.RegistryView]::Registry64
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
        $subKey = $baseKey.OpenSubKey($Path)
        if ($null -eq $subKey) {
            return @()
        }
        $names = $subKey.GetSubKeyNames()
        $subKey.Close()
        return $names
    }
    catch {
        return @()
    }
    finally {
        if ($null -ne $baseKey) {
            $baseKey.Close()
        }
    }
}

# Helper: version, write and creation time of a file, or nothing when it is missing.
function Get-FileFacts {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $info = $item.VersionInfo
        $versionText = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart,
            $info.FileBuildPart, $info.FilePrivatePart
        return [pscustomobject]@{
            Path         = $Path
            Version      = [version]$versionText
            WriteTime    = $item.LastWriteTime
            CreationTime = $item.CreationTime
        }
    }
    catch {
        return $null
    }
}

# Helper: read an XML file. Exists, Xml and Failed tell the caller what happened.
function Read-XmlFile {
    param([string]$Path)

    $result = [pscustomobject]@{ Exists = $false; Xml = $null; Failed = $false }
    if ([string]::IsNullOrWhiteSpace($Path) -or
        -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $result
    }
    $result.Exists = $true
    try {
        $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        $result.Xml = [xml]$text
    }
    catch {
        $result.Failed = $true
    }
    return $result
}

# Helper: value of the legacy path switch in a web.config, or nothing when unset.
function Get-PathSwitchValue {
    param([xml]$Config, [switch]$AppSettingsOnly)

    if ($null -eq $Config) {
        return $null
    }
    $switchPattern = 'Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*(true|false)'
    $overrideQuery = "//*[local-name()='AppContextSwitchOverrides']"
    if (-not $AppSettingsOnly) {
        foreach ($node in $Config.SelectNodes($overrideQuery)) {
            $overrideValue = $node.GetAttribute('value')
            $match = [regex]::Match($overrideValue, $switchPattern, 'IgnoreCase')
            if ($match.Success) {
                return $match.Groups[1].Value.ToLowerInvariant()
            }
        }
    }
    $settingKey = 'AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling'
    foreach ($node in $Config.SelectNodes("//*[local-name()='appSettings']/*")) {
        if ($node.GetAttribute('key') -eq $settingKey) {
            return $node.GetAttribute('value').Trim().ToLowerInvariant()
        }
    }
    return $null
}

# Helper: target framework declared on httpRuntime, or nothing when absent.
function Get-TargetFramework {
    param([xml]$Config)

    if ($null -eq $Config) {
        return $null
    }
    $runtimeNode = $Config.SelectSingleNode("//*[local-name()='httpRuntime']")
    if ($null -eq $runtimeNode) {
        return $null
    }
    $target = $runtimeNode.GetAttribute('targetFramework')
    if ([string]::IsNullOrWhiteSpace($target)) {
        return $null
    }
    return $target.Trim()
}

# Helper: whether one application uses legacy path handling, and why.
# Child applications inherit appSettings and httpRuntime from the site root, but
# the runtime element is read only from the application's own web.config.
function Get-LegacyPathState {
    param([string]$Runtime, [object]$AppConfig, [object]$RootConfig)

    if ($Runtime -eq 'v2.0') {
        return [pscustomobject]@{
            State  = 'On'
            Reason = '.NET 3.5 has no setting to turn it off'
        }
    }
    if ($AppConfig.Failed) {
        return [pscustomobject]@{
            State  = 'Unknown'
            Reason = 'web.config could not be read'
        }
    }
    $switchValue = Get-PathSwitchValue -Config $AppConfig.Xml
    if ($null -eq $switchValue) {
        $switchValue = Get-PathSwitchValue -Config $RootConfig.Xml -AppSettingsOnly
    }
    if ($switchValue -eq 'false') {
        return [pscustomobject]@{
            State  = 'Off'
            Reason = 'turned off in web.config'
        }
    }
    if ($switchValue -eq 'true') {
        return [pscustomobject]@{ State = 'On'; Reason = 'web.config forces it on' }
    }
    $target = Get-TargetFramework -Config $AppConfig.Xml
    if ($null -eq $target) {
        $target = Get-TargetFramework -Config $RootConfig.Xml
    }
    if ($null -eq $target) {
        return [pscustomobject]@{
            State  = 'On'
            Reason = 'no target framework is declared'
        }
    }
    $targetVersion = $null
    if ([version]::TryParse($target, [ref]$targetVersion) -and
        $targetVersion -ge [version]'4.6.2') {
        return [pscustomobject]@{ State = 'Off'; Reason = "the app targets .NET $target" }
    }
    return [pscustomobject]@{ State = 'On'; Reason = "the app targets .NET $target" }
}

# Helper: true when a config file holds a fixed machine key instead of AutoGenerate.
function Test-HardCodedMachineKey {
    param([xml]$Config)

    if ($null -eq $Config) {
        return $false
    }
    foreach ($node in $Config.SelectNodes("//*[local-name()='machineKey']")) {
        foreach ($attributeName in @('validationKey', 'decryptionKey')) {
            $keyValue = $node.GetAttribute($attributeName)
            if (-not [string]::IsNullOrWhiteSpace($keyValue) -and
                $keyValue -notlike 'AutoGenerate*') {
                return $true
            }
        }
    }
    return $false
}

# Helper: fixed System.Web.dll version for the installed file and Windows build.
function Get-NetFixedVersion {
    param([version]$FileVersion, [int]$Build)

    if ($FileVersion.Major -eq 2) {
        if ($Build -eq 14393) {
            return [version]'2.0.50727.8990'
        }
        if ($Build -eq 17763) {
            return [version]'2.0.50727.9077'
        }
        return [version]'2.0.50727.9192'
    }
    if ($FileVersion.Major -eq 4 -and $FileVersion.Minor -le 7) {
        return [version]'4.7.4152.0'
    }
    if ($FileVersion.Build -ge 10000) {
        return [version]'4.8.10011.0'
    }
    if ($FileVersion.Build -ge 9000) {
        return [version]'4.8.9366.0'
    }
    return [version]'4.8.4813.0'
}

# Helper: the Windows Update history, read by a child PowerShell with a time limit.
# The update agent can block for minutes when it is busy, so a slow read is killed.
# The history is supporting evidence only; file versions and the build decide.
function Get-UpdateHistory {
    $readerScript = @'
$session = New-Object -ComObject 'Microsoft.Update.Session'
$searcher = $session.CreateUpdateSearcher()
$historyCount = $searcher.GetTotalHistoryCount()
if ($historyCount -gt 0) {
    foreach ($entry in $searcher.QueryHistory(0, [Math]::Min($historyCount, 1000))) {
        $title = [string]$entry.Title
        $kb = ''
        if ($title -match 'KB\d{6,8}') {
            $kb = $Matches[0]
        }
        $rollup = [int]($title -match 'Cumulative Update for \.NET Framework')
        if ($kb -ne '' -or $rollup -eq 1) {
            $stamp = $entry.Date.ToString('yyyy-MM-ddTHH:mm:ss')
            '{0}|{1}|{2}|{3}|{4}' -f [int]$entry.ResultCode, $stamp, $kb, $rollup,
                [string]$entry.ClientApplicationID
        }
    }
}
'@
    $entries = [System.Collections.Generic.List[object]]::new()
    try {
        $scriptBytes = [Text.Encoding]::Unicode.GetBytes($readerScript)
        $encoded = [Convert]::ToBase64String($scriptBytes)
        $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = Join-Path -Path $PSHOME -ChildPath 'powershell.exe'
        $startInfo.Arguments = "-NoProfile -NonInteractive -EncodedCommand $encoded"
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.CreateNoWindow = $true
        $process = [System.Diagnostics.Process]::Start($startInfo)
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $null = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($HistoryTimeoutSeconds * 1000)) {
            $process.Kill()
            return $entries
        }
        $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal'
        foreach ($line in ($outputTask.Result -split '\r?\n')) {
            $fields = $line.Split([char]'|', 5)
            if ($fields.Count -lt 5) {
                continue
            }
            $stamp = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($fields[1], 'yyyy-MM-ddTHH:mm:ss',
                    $invariant, $styles, [ref]$stamp)) {
                continue
            }
            $entries.Add([pscustomobject]@{
                    ResultCode = [int]$fields[0]
                    TimeUtc    = $stamp
                    Kb         = $fields[2]
                    IsRollup   = ($fields[3] -eq '1')
                    Client     = $fields[4]
                })
        }
    }
    catch {
        # Without the history, the hotfix list, file versions and build still decide.
        $entries.Clear()
    }
    return $entries
}

# Helper: installed updates from the update history and the hotfix list.
# Returns KB number to an object with the install time.
# The key NetRollup holds the first .NET cumulative update installed on or after
# the December 2026 release, found by its title.
function Get-InstalledUpdates {
    $updates = @{}
    foreach ($entry in (Get-UpdateHistory)) {
        if ($entry.ResultCode -ne 2 -and $entry.ResultCode -ne 3) {
            continue
        }
        if ($entry.IsRollup -and $entry.TimeUtc -ge $FixReleaseUtc -and
            (-not $updates.ContainsKey('NetRollup') -or
                $entry.TimeUtc -lt $updates['NetRollup'].Time)) {
            $updates['NetRollup'] = [pscustomobject]@{
                Time     = $entry.TimeUtc
                DateOnly = $false
            }
        }
        if ($entry.Kb -eq '' -or $updates.ContainsKey($entry.Kb)) {
            continue
        }
        $updates[$entry.Kb] = [pscustomobject]@{
            Time     = $entry.TimeUtc
            DateOnly = $false
        }
    }
    try {
        foreach ($hotfix in @(Get-HotFix -ErrorAction Stop)) {
            $hotfixId = [string]$hotfix.HotFixID
            if ($hotfixId -match '^KB\d+$' -and -not $updates.ContainsKey($hotfixId)) {
                $updates[$hotfixId] = [pscustomobject]@{
                    Time     = $hotfix.InstalledOn
                    DateOnly = $true
                }
            }
        }
    }
    catch {
        # Without the hotfix list, file versions and the build still decide status.
    }
    return $updates
}

# Helper: "KB5133464 installed 2026-12-09 03:02" or the bare KB.
function Get-UpdateText {
    param([string]$Kb, [hashtable]$Installed)

    if (-not $Installed.ContainsKey($Kb)) {
        return $Kb
    }
    $entry = $Installed[$Kb]
    $text = "$Kb installed"
    if ($null -ne $entry.Time -and $entry.DateOnly) {
        $text = "$text $($entry.Time.ToString('yyyy-MM-dd', $invariant))"
    }
    elseif ($null -ne $entry.Time) {
        $text = "$text $(Format-DeviceTime -Time $entry.Time)"
    }
    return $text
}

# Helper: format an IIS binding as "https *:443 host".
function Format-Binding {
    param([string]$Protocol, [string]$Information)

    $match = [regex]::Match($Information, '^(.*):(\d+):(.*)$')
    if (-not $match.Success) {
        return "$Protocol $Information"
    }
    $address = $match.Groups[1].Value
    if ([string]::IsNullOrWhiteSpace($address)) {
        $address = '*'
    }
    $text = "$Protocol ${address}:$($match.Groups[2].Value)"
    if (-not [string]::IsNullOrWhiteSpace($match.Groups[3].Value)) {
        $text = "$text $($match.Groups[3].Value)"
    }
    return $text
}

# Helper: read records from an event log with limits. Newest reads from the
# newest event back, so a time limit skips only the oldest events. Names picks
# EventData fields by name; a missing field comes back empty. With MatchIndex,
# records whose field is empty are counted as Missing and records whose field
# does not match MatchRegex are skipped. Limit caps kept records and the
# stopwatch budget caps time; both set StoppedEarly. Reached is the time of the
# last event read. An event that cannot be read is counted in Unreadable and
# skipped; too many in a row end the read.
function Read-EventRecords {
    param([string]$LogName, [string]$XPath, [string[]]$Names = @(), [int]$Limit = 0,
        [int]$MatchIndex = -1, [regex]$MatchRegex = $null, [switch]$WithMessage,
        [regex]$MessageRegex = $null, [System.Diagnostics.Stopwatch]$Clock = $null,
        [int]$BudgetSeconds = 0, [switch]$Newest)

    $result = [pscustomobject]@{
        Found        = $false
        Read         = 0
        Missing      = 0
        Unreadable   = 0
        StoppedEarly = $false
        Reached      = $null
        Records      = [System.Collections.Generic.List[object]]::new()
    }
    $reader = $null
    try {
        $pathType = [System.Diagnostics.Eventing.Reader.PathType]::LogName
        $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($LogName,
            $pathType, $XPath)
        $query.ReverseDirection = [bool]$Newest
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        $result.Found = $true
        $selector = $null
        if ($Names.Count -gt 0) {
            $paths = [string[]]@($Names | ForEach-Object {
                    "Event/EventData/Data[@Name='$_']" })
            $selectorType = [System.Diagnostics.Eventing.Reader.EventLogPropertySelector]
            $selector = $selectorType::new($paths)
        }
        $failuresInRow = 0
        while ($true) {
            if ($null -ne $Clock -and $BudgetSeconds -gt 0 -and
                $Clock.Elapsed.TotalSeconds -gt $BudgetSeconds) {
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
            $kept = $null
            try {
                $result.Read++
                if ($null -ne $record.TimeCreated) {
                    $result.Reached = $record.TimeCreated
                }
                $values = [string[]]@()
                if ($null -ne $selector) {
                    $values = [string[]]@($record.GetPropertyValues($selector))
                }
                $isWanted = $true
                if ($MatchIndex -ge 0) {
                    if ([string]::IsNullOrEmpty($values[$MatchIndex])) {
                        $result.Missing++
                        $isWanted = $false
                    }
                    elseif (-not $MatchRegex.IsMatch($values[$MatchIndex])) {
                        $isWanted = $false
                    }
                }
                $message = ''
                if ($isWanted -and $WithMessage) {
                    try {
                        $message = [string]$record.FormatDescription()
                    }
                    catch {
                        $message = ''
                    }
                    if ([string]::IsNullOrWhiteSpace($message)) {
                        $message = @($record.Properties | ForEach-Object {
                                [string]$_.Value }) -join [char]10
                    }
                    $isWanted = ($null -eq $MessageRegex -or
                        $MessageRegex.IsMatch($message))
                }
                if ($isWanted) {
                    $kept = [pscustomobject]@{
                        Time    = $record.TimeCreated
                        Values  = $values
                        Message = $message
                    }
                }
            }
            catch {
                # An event whose fields cannot be read is counted and skipped.
                $result.Unreadable++
            }
            finally {
                $record.Dispose()
            }
            if ($null -ne $kept) {
                $result.Records.Add($kept)
                if ($Limit -gt 0 -and $result.Records.Count -ge $Limit) {
                    $result.StoppedEarly = $true
                    break
                }
            }
        }
        if ($result.Read -eq 0 -and $result.Unreadable -ge $MaxReadFailures) {
            $result.Found = $false
        }
    }
    catch {
        # A missing log, or one that cannot be read, leaves Found false.
        if ($result.Read -eq 0) {
            $result.Found = $false
        }
    }
    finally {
        if ($null -ne $reader) {
            $reader.Dispose()
        }
    }
    return $result
}

# Helper: time of the oldest event a log still holds, or nothing when empty.
function Get-OldestEventTime {
    param([string]$LogName)

    $oldest = Read-EventRecords -LogName $LogName -XPath '*' -Limit 1
    if ($oldest.Records.Count -eq 0) {
        return $null
    }
    return $oldest.Records[0].Time
}

# Helper: "internet" or "internal network" for a client IP address.
function Get-IpScope {
    param([string]$Address)

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$parsed)) {
        return 'unknown'
    }
    if ($parsed.IsIPv4MappedToIPv6) {
        $parsed = $parsed.MapToIPv4()
    }
    if ($parsed.AddressFamily -eq 'InterNetworkV6') {
        $bytes = $parsed.GetAddressBytes()
        $isLocal = ([System.Net.IPAddress]::IsLoopback($parsed) -or
            ($bytes[0] -band 0xFE) -eq 0xFC -or
            ($bytes[0] -eq 0xFE -and ($bytes[1] -band 0xC0) -eq 0x80))
    }
    else {
        $bytes = $parsed.GetAddressBytes()
        $isLocal = ($bytes[0] -eq 10 -or $bytes[0] -eq 127 -or
            ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or
            ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
            ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127))
    }
    if ($isLocal) {
        return 'internal network'
    }
    return 'internet'
}

# Helper: file size as bytes, KB or MB.
function Format-FileSize {
    param([long]$Bytes)

    if ($Bytes -lt 1024) {
        return "$Bytes bytes"
    }
    if ($Bytes -lt 1048576) {
        return ('{0:N1} KB' -f ($Bytes / 1KB))
    }
    return ('{0:N1} MB' -f ($Bytes / 1MB))
}

# Helper: the program path of a service command line, without its arguments.
function Get-ProgramPath {
    param([string]$CommandLine)

    $text = $CommandLine.Trim()
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"', 1)
        if ($end -gt 1) {
            return $text.Substring(1, $end - 1)
        }
    }
    $match = [regex]::Match($text, '^(.+?\.(?:exe|sys|dll|bat|cmd|ps1|com))(?:\s|$)',
        'IgnoreCase')
    if ($match.Success) {
        return $match.Groups[1].Value
    }
    return ($text -split '\s+')[0]
}

# Helper: true when a path of 250 to 298 characters is padding: one character
# makes up at least the padding share of it. Ordinary long addresses are not.
function Test-PaddedPath {
    param([string]$Path)

    if ($Path.Length -lt 250 -or $Path.Length -gt 298) {
        return $false
    }
    $counts = [System.Collections.Generic.Dictionary[char, int]]::new()
    $top = 0
    foreach ($character in $Path.ToCharArray()) {
        $count = 0
        $null = $counts.TryGetValue($character, [ref]$count)
        $count++
        $counts[$character] = $count
        if ($count -gt $top) {
            $top = $count
        }
    }
    return (($top / $Path.Length) -ge $PaddingShare)
}

# Helper: the IIS application pool identity that owns a file, or nothing when
# another account owns it. Pool identities have SIDs that start with S-1-5-82-,
# so other owners are never looked up by name.
function Get-PoolOwner {
    param([string]$Path)

    try {
        $sections = [System.Security.AccessControl.AccessControlSections]::Owner
        $security = [System.IO.File]::GetAccessControl($Path, $sections)
        $sidType = [System.Security.Principal.SecurityIdentifier]
        $ownerSid = $security.GetOwner($sidType)
        if ($null -eq $ownerSid -or -not $ownerSid.Value.StartsWith('S-1-5-82-')) {
            return ''
        }
        try {
            return $ownerSid.Translate([System.Security.Principal.NTAccount]).Value
        }
        catch {
            return "$($ownerSid.Value) (an IIS application pool)"
        }
    }
    catch {
        return ''
    }
}

# Helper: count one event in a group keyed by name, with first and last time.
function Add-TimedGroup {
    param([hashtable]$Table, [string]$Key, [hashtable]$Fields, [datetime]$Time)

    if (-not $Table.ContainsKey($Key)) {
        $Table[$Key] = [pscustomobject]@{
            Count  = 0
            First  = $Time
            Last   = $Time
            Fields = $Fields
        }
    }
    $group = $Table[$Key]
    $group.Count++
    if ($Time -lt $group.First) {
        $group.First = $Time
    }
    if ($Time -gt $group.Last) {
        $group.Last = $Time
    }
}

# Helper: scan IIS W3C logs and HTTP.sys error logs for NemesIIS attack requests
# and iis2bleed probing.
function Search-IisLogs {
    param([object[]]$Sites, [datetime]$StartUtc, [string]$ErrorLogFolder)

    $result = [pscustomobject]@{
        High           = @{}
        Low            = @{}
        Bleed          = @{}
        HighTimes      = [System.Collections.Generic.List[object]]::new()
        FilesRead      = 0
        ErrorFilesRead = 0
        NoLogSites     = [System.Collections.Generic.List[string]]::new()
        Unsupported    = [System.Collections.Generic.List[string]]::new()
        StoppedEarly   = $false
    }
    $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'
    $highRegexes = [ordered]@{}
    foreach ($patternName in $HighPatterns.Keys) {
        $highRegexes[$patternName] = [regex]::new($HighPatterns[$patternName], $options)
    }
    $lowRegexes = [ordered]@{}
    foreach ($patternName in $LowPatterns.Keys) {
        $lowRegexes[$patternName] = [regex]::new($LowPatterns[$patternName], $options)
    }
    $prefilterText = ((@($HighPatterns.Values) + @($LowPatterns.Values)) -join '|') +
        "|/o_|[^ ]{250}|\?|$ShortNamePattern| 206 "
    $siteNames = @{}
    foreach ($site in $Sites) {
        $siteNames[[string]$site.Id] = $site.Name
    }
    $scan = [pscustomobject]@{
        High       = $highRegexes
        Low        = $lowRegexes
        OutputFile = [regex]::new($OutputFilePattern)
        Prefilter  = [regex]::new($prefilterText, $options)
        ShortName  = [regex]::new($ShortNamePattern, $options)
        Clock      = [System.Diagnostics.Stopwatch]::StartNew()
        StartUtc   = $StartUtc
        Result     = $result
        SiteNames  = $siteNames
    }
    foreach ($site in $Sites) {
        if (-not $site.LogEnabled) {
            $result.NoLogSites.Add($site.Name)
            continue
        }
        if ($site.LogFormat -ne 'W3C') {
            $result.Unsupported.Add($site.Name)
            continue
        }
        $logFolder = Join-Path -Path $site.LogDirectory -ChildPath "W3SVC$($site.Id)"
        $listParams = @{ Folder = $logFolder; Filter = '*.log'; StartUtc = $StartUtc }
        $logFiles = @(Get-RecentLogFiles @listParams)
        if ($logFiles.Count -eq 0) {
            $result.NoLogSites.Add($site.Name)
            continue
        }
        foreach ($logFile in $logFiles) {
            $result.FilesRead++
            $readParams = @{ Scan = $scan; Path = $logFile.FullName; SiteName = $site.Name
                Kind = 'W3C' }
            if (-not (Read-RequestLog @readParams)) {
                $result.StoppedEarly = $true
                return $result
            }
        }
    }
    $listParams = @{ Folder = $ErrorLogFolder; Filter = 'httperr*.log'
        StartUtc = $StartUtc }
    $errorFiles = @(Get-RecentLogFiles @listParams)
    foreach ($logFile in $errorFiles) {
        $result.ErrorFilesRead++
        $readParams = @{ Scan = $scan; Path = $logFile.FullName; SiteName = ''
            Kind = 'HTTPERR' }
        if (-not (Read-RequestLog @readParams)) {
            $result.StoppedEarly = $true
            return $result
        }
    }
    return $result
}

# Helper: log files in a folder changed since the start, oldest first.
function Get-RecentLogFiles {
    param([string]$Folder, [string]$Filter, [datetime]$StartUtc)

    if ([string]::IsNullOrWhiteSpace($Folder)) {
        return @()
    }
    $listParams = @{
        LiteralPath = $Folder
        Filter      = $Filter
        File        = $true
        ErrorAction = 'SilentlyContinue'
    }
    $recentFiles = @(Get-ChildItem @listParams | Where-Object {
            $_.LastWriteTimeUtc -ge $StartUtc })
    return @($recentFiles | Sort-Object -Property LastWriteTimeUtc)
}

# Helper: read one request log. Returns false when the time budget ran out.
function Read-RequestLog {
    param([object]$Scan, [string]$Path, [string]$SiteName, [string]$Kind)

    $result = $Scan.Result
    $fieldIndex = @{}
    $lineCount = 0
    $stream = $null
    $reader = $null
    try {
        $stream = [System.IO.FileStream]::new($Path, 'Open', 'Read', 'ReadWrite')
        $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8)
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineCount++
            if (($lineCount % 5000) -eq 0 -and
                $Scan.Clock.Elapsed.TotalSeconds -gt $LogScanBudgetSeconds) {
                return $false
            }
            if ($line.StartsWith('#')) {
                if ($line.StartsWith('#Fields:')) {
                    $fieldIndex = @{}
                    $names = $line.Substring(8).Trim().Split(' ')
                    for ($i = 0; $i -lt $names.Count; $i++) {
                        $fieldIndex[$names[$i]] = $i
                    }
                }
                continue
            }
            if (-not $Scan.Prefilter.IsMatch($line)) {
                continue
            }
            $entry = Get-LogEntry -Values $line.Split(' ') -FieldIndex $fieldIndex
            if ($null -eq $entry -or $entry.TimeUtc -lt $Scan.StartUtc) {
                continue
            }
            $entrySite = $SiteName
            if ($Kind -eq 'HTTPERR') {
                $entrySite = 'No site'
                if ($Scan.SiteNames.ContainsKey($entry.SiteId)) {
                    $entrySite = $Scan.SiteNames[$entry.SiteId]
                }
            }
            $addressText = "$($entry.Stem) $($entry.Query)"
            $matched = [System.Collections.Generic.List[string]]::new()
            foreach ($patternName in $Scan.High.Keys) {
                if ($Scan.High[$patternName].IsMatch($addressText)) {
                    $matched.Add($patternName)
                }
            }
            if ($entry.Method -eq 'GET' -and $Scan.OutputFile.IsMatch($entry.Stem)) {
                $matched.Add($OutputFileName)
            }
            $table = $result.High
            if ($matched.Count -eq 0) {
                $table = $result.Low
                foreach ($patternName in $Scan.Low.Keys) {
                    if ($Scan.Low[$patternName].IsMatch($addressText)) {
                        $matched.Add($patternName)
                    }
                }
                if (Test-PaddedPath -Path $entry.Stem) {
                    $matched.Add($LongPathName)
                }
                if ($Kind -eq 'W3C' -and $entry.Stem.Contains('?')) {
                    $matched.Add($QuestionName)
                }
            }
            elseif ($Kind -eq 'W3C' -and $result.HighTimes.Count -lt $AttackTimeLimit) {
                $result.HighTimes.Add([pscustomobject]@{
                        Site    = $entrySite
                        TimeUtc = $entry.TimeUtc
                    })
            }
            $groupKey = "$Kind|$entrySite|$($entry.ClientIp)"
            if ($matched.Count -gt 0) {
                $hitParams = @{
                    Table    = $table
                    Key      = $groupKey
                    SiteName = $entrySite
                    Kind     = $Kind
                    Entry    = $entry
                    Patterns = $matched.ToArray()
                    LogPath  = $Path
                }
                Add-LogHit @hitParams
            }
            if ($Kind -ne 'W3C') {
                continue
            }
            $isShortName = ($entry.Status -eq '404' -and
                $Scan.ShortName.IsMatch($entry.Stem))
            if ($isShortName -or $entry.Status -eq '206') {
                $bleedParams = @{
                    Table       = $result.Bleed
                    Key         = $groupKey
                    SiteName    = $entrySite
                    Entry       = $entry
                    IsShortName = $isShortName
                    LogPath     = $Path
                }
                Add-BleedHit @bleedParams
            }
        }
    }
    catch {
        # A log that cannot be opened is skipped; the rest are still read.
    }
    finally {
        if ($null -ne $reader) {
            $reader.Dispose()
        }
        if ($null -ne $stream) {
            $stream.Dispose()
        }
    }
    return $true
}

# Helper: pull the fields this audit needs from one W3C or HTTP.sys log line.
# HTTP.sys error logs have one cs-uri field that holds the path and the query.
function Get-LogEntry {
    param([string[]]$Values, [hashtable]$FieldIndex)

    $hasStem = $FieldIndex.ContainsKey('cs-uri-stem')
    if (-not $FieldIndex.ContainsKey('date') -or -not $FieldIndex.ContainsKey('time') -or
        (-not $hasStem -and -not $FieldIndex.ContainsKey('cs-uri'))) {
        return $null
    }
    $stampText = "$($Values[$FieldIndex['date']]) $($Values[$FieldIndex['time']])"
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $stamp = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($stampText, 'yyyy-MM-dd HH:mm:ss', $invariant,
            $styles, [ref]$stamp)) {
        return $null
    }
    $fieldValue = {
        param($Name)
        if ($FieldIndex.ContainsKey($Name) -and $FieldIndex[$Name] -lt $Values.Count) {
            return $Values[$FieldIndex[$Name]]
        }
        return $null
    }
    $stem = [string](& $fieldValue 'cs-uri-stem')
    $query = [string](& $fieldValue 'cs-uri-query')
    if (-not $hasStem) {
        $uri = [string](& $fieldValue 'cs-uri')
        $queryStart = $uri.IndexOf([char]'?')
        $stem = $uri
        $query = '-'
        if ($queryStart -ge 0) {
            $stem = $uri.Substring(0, $queryStart)
            $query = $uri.Substring($queryStart + 1)
        }
    }
    return [pscustomobject]@{
        TimeUtc  = $stamp
        ClientIp = [string](& $fieldValue 'c-ip')
        Method   = [string](& $fieldValue 'cs-method')
        Stem     = $stem
        Query    = $query
        Status   = [string](& $fieldValue 'sc-status')
        Agent    = (& $fieldValue 'cs(User-Agent)')
        SiteId   = [string](& $fieldValue 's-siteid')
    }
}

# Helper: add one matching request to its site and client group.
function Add-LogHit {
    param([hashtable]$Table, [string]$Key, [string]$SiteName, [string]$Kind,
        [object]$Entry, [string[]]$Patterns, [string]$LogPath)

    if (-not $Table.ContainsKey($Key)) {
        $Table[$Key] = [pscustomobject]@{
            Site        = $SiteName
            Kind        = $Kind
            ClientIp    = $Entry.ClientIp
            Count       = 0
            Statuses    = @{}
            First       = $Entry.TimeUtc
            Last        = $Entry.TimeUtc
            AgentLogged = 0
            EmptyAgents = 0
            Patterns    = [System.Collections.Generic.List[string]]::new()
            Logs        = [System.Collections.Generic.List[string]]::new()
        }
    }
    $group = $Table[$Key]
    $group.Count++
    $group.Statuses[$Entry.Status] = 1 + [int]$group.Statuses[$Entry.Status]
    if ($null -ne $Entry.Agent) {
        $group.AgentLogged++
        if ($Entry.Agent -eq '-' -or $Entry.Agent -eq '') {
            $group.EmptyAgents++
        }
    }
    if ($Entry.TimeUtc -lt $group.First) {
        $group.First = $Entry.TimeUtc
    }
    if ($Entry.TimeUtc -gt $group.Last) {
        $group.Last = $Entry.TimeUtc
    }
    foreach ($pattern in $Patterns) {
        if (-not $group.Patterns.Contains($pattern)) {
            $group.Patterns.Add($pattern)
        }
    }
    if (-not $group.Logs.Contains($LogPath)) {
        $group.Logs.Add($LogPath)
    }
}

# Helper: track short-name 404s per client and count the 206 replies that come
# within the time window after one of them. Logs are read oldest first.
function Add-BleedHit {
    param([hashtable]$Table, [string]$Key, [string]$SiteName, [object]$Entry,
        [bool]$IsShortName, [string]$LogPath)

    if ($IsShortName) {
        if (-not $Table.ContainsKey($Key)) {
            $Table[$Key] = [pscustomobject]@{
                Site       = $SiteName
                ClientIp   = $Entry.ClientIp
                ShortNames = 0
                Partials   = 0
                LastShort  = $Entry.TimeUtc
                First      = $Entry.TimeUtc
                Last       = $Entry.TimeUtc
                Logs       = [System.Collections.Generic.List[string]]::new()
            }
        }
        $group = $Table[$Key]
        $group.ShortNames++
        if ($Entry.TimeUtc -gt $group.LastShort) {
            $group.LastShort = $Entry.TimeUtc
        }
    }
    else {
        if (-not $Table.ContainsKey($Key)) {
            return
        }
        $group = $Table[$Key]
        $gapMinutes = ($Entry.TimeUtc - $group.LastShort).TotalMinutes
        if ($gapMinutes -lt 0 -or $gapMinutes -gt $BleedWindowMinutes) {
            return
        }
        $group.Partials++
    }
    if ($Entry.TimeUtc -lt $group.First) {
        $group.First = $Entry.TimeUtc
    }
    if ($Entry.TimeUtc -gt $group.Last) {
        $group.Last = $Entry.TimeUtc
    }
    if (-not $group.Logs.Contains($LogPath)) {
        $group.Logs.Add($LogPath)
    }
}

# Helper: process creation events where IIS (w3wp.exe), or a .NET compiler,
# started a command tool. The parent is matched by a case-insensitive pattern.
function Search-IisChildProcesses {
    param([datetime]$StartTime)

    $result = [pscustomobject]@{
        Logs    = [System.Collections.Generic.List[object]]::new()
        Groups  = @{}
        Review  = @{}
        Markers = @{}
    }
    $startIso = $StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase'
    $parentRegex = [regex]::new("$WorkerPattern|$CompilerPattern", $options)
    $workerRegex = [regex]::new($WorkerPattern, $options)
    $markerRegexes = [ordered]@{}
    foreach ($markerName in $CommandMarkers.Keys) {
        $markerRegexes[$markerName] = [regex]::new($CommandMarkers[$markerName], $options)
    }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $sources = @(
        [pscustomobject]@{
            Label   = 'Security event 4688'
            LogName = 'Security'
            EventId = 4688
            Names   = @('NewProcessName', 'CommandLine', 'ParentProcessName')
        }
        [pscustomobject]@{
            Label   = 'Sysmon event 1'
            LogName = 'Microsoft-Windows-Sysmon/Operational'
            EventId = 1
            Names   = @('Image', 'CommandLine', 'ParentImage')
        }
    )
    foreach ($source in $sources) {
        $status = [pscustomobject]@{
            Label        = $source.Label
            LogName      = $source.LogName
            Found        = $false
            Oldest       = $null
            Read         = 0
            NoParent     = 0
            Unreadable   = 0
            StoppedEarly = $false
            Reached      = $null
        }
        $result.Logs.Add($status)
        $xpath = ("*[System[(EventID=$($source.EventId)) and " +
            "TimeCreated[@SystemTime>='$startIso']]]")
        $readParams = @{
            LogName       = $source.LogName
            XPath         = $xpath
            Names         = $source.Names
            MatchIndex    = 2
            MatchRegex    = $parentRegex
            Clock         = $clock
            BudgetSeconds = $EventScanBudgetSeconds
            Newest        = $true
        }
        $read = Read-EventRecords @readParams
        if (-not $read.Found) {
            continue
        }
        $status.Found = $true
        $status.Oldest = Get-OldestEventTime -LogName $source.LogName
        $status.Read = $read.Read
        $status.NoParent = $read.Missing
        $status.StoppedEarly = $read.StoppedEarly
        $status.Reached = $read.Reached
        $status.Unreadable = $read.Unreadable
        foreach ($record in $read.Records) {
            $imagePath = [string]$record.Values[0]
            $commandLine = [string]$record.Values[1]
            $parentPath = [string]$record.Values[2]
            if ([string]::IsNullOrWhiteSpace($imagePath) -or $null -eq $record.Time) {
                continue
            }
            $imageName = [System.IO.Path]::GetFileName($imagePath).ToLowerInvariant()
            $parentName = [System.IO.Path]::GetFileName($parentPath).ToLowerInvariant()
            foreach ($markerName in $markerRegexes.Keys) {
                if ($markerRegexes[$markerName].IsMatch($commandLine)) {
                    $markerParams = @{ Table = $result.Markers; Key = $markerName
                        Fields = @{ Name = $markerName }; Time = $record.Time }
                    Add-TimedGroup @markerParams
                }
            }
            $hitParams = @{
                Key         = "$imageName|$parentName"
                ImageName   = $imageName
                ParentName  = $parentName
                Time        = $record.Time
                CommandLine = $commandLine
                Source      = $source.Label
            }
            if ($imageName -eq 'vbc.exe' -and $workerRegex.IsMatch($parentPath)) {
                Add-ProcessHit -Table $result.Review @hitParams
            }
            elseif ($CommandTools -contains $imageName) {
                Add-ProcessHit -Table $result.Groups @hitParams
            }
        }
    }
    return $result
}

# Helper: group process starts by tool and parent. Every distinct command line
# is kept with its own count, up to the command line limit.
function Add-ProcessHit {
    param([hashtable]$Table, [string]$Key, [string]$ImageName, [string]$ParentName,
        [datetime]$Time, [string]$CommandLine, [string]$Source)

    if (-not $Table.ContainsKey($Key)) {
        $Table[$Key] = [pscustomobject]@{
            Name     = $ImageName
            Parent   = $ParentName
            Count    = 0
            First    = $Time
            Last     = $Time
            Commands = [ordered]@{}
            Dropped  = 0
            Sources  = [System.Collections.Generic.List[string]]::new()
        }
    }
    $group = $Table[$Key]
    $group.Count++
    if ($Time -lt $group.First) {
        $group.First = $Time
    }
    if ($Time -gt $group.Last) {
        $group.Last = $Time
    }
    $commandText = $CommandLine.Trim()
    if ($commandText -ne '') {
        if ($group.Commands.Contains($commandText)) {
            $group.Commands[$commandText]++
        }
        elseif ($group.Commands.Count -lt $CommandLineLimit) {
            $group.Commands[$commandText] = 1
        }
        else {
            $group.Dropped++
        }
    }
    if (-not $group.Sources.Contains($Source)) {
        $group.Sources.Add($Source)
    }
}

# Helper: files under some folders whose name matches and that were created or
# changed since the start. Walks folders by hand so a scan limit can stop it
# and junctions are skipped.
function Find-RecentFiles {
    param([string[]]$Roots, [datetime]$StartTime, [regex]$NameRegex, [int]$Limit,
        [switch]$CreatedOnly)

    $result = [pscustomobject]@{
        Files        = [System.Collections.Generic.List[object]]::new()
        Scanned      = 0
        StoppedEarly = $false
    }
    $reparseFlag = [System.IO.FileAttributes]::ReparsePoint
    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            continue
        }
        $pending = [System.Collections.Generic.Stack[string]]::new()
        $pending.Push($root)
        while ($pending.Count -gt 0) {
            if ($result.Scanned -ge $Limit) {
                $result.StoppedEarly = $true
                return $result
            }
            $folder = $pending.Pop()
            try {
                $subFolders = [System.IO.Directory]::EnumerateDirectories($folder)
                foreach ($subFolder in $subFolders) {
                    $attributes = [System.IO.File]::GetAttributes($subFolder)
                    if (($attributes -band $reparseFlag) -eq 0) {
                        $pending.Push($subFolder)
                    }
                }
                foreach ($filePath in [System.IO.Directory]::EnumerateFiles($folder)) {
                    $result.Scanned++
                    $fileName = [System.IO.Path]::GetFileName($filePath)
                    if (-not $NameRegex.IsMatch($fileName)) {
                        continue
                    }
                    $fileInfo = [System.IO.FileInfo]::new($filePath)
                    $changed = $fileInfo.CreationTime
                    if (-not $CreatedOnly -and $fileInfo.LastWriteTime -gt $changed) {
                        $changed = $fileInfo.LastWriteTime
                    }
                    if ($changed -ge $StartTime) {
                        $result.Files.Add([pscustomobject]@{
                                Info    = $fileInfo
                                Changed = $changed
                            })
                    }
                }
            }
            catch {
                # A folder that cannot be listed is skipped; the rest are still read.
            }
        }
    }
    return $result
}

# Helper: ASP.NET ViewState verification failures (event code 4009) in the
# Application log, grouped by application path.
function Search-ViewStateFailures {
    param([datetime]$StartTime)

    $result = [pscustomobject]@{
        Checked      = $false
        Groups       = @{}
        StoppedEarly = $false
        Reached      = $null
        Unreadable   = 0
    }
    $sourceKey = 'SYSTEM\CurrentControlSet\Services\EventLog\Application'
    $providers = @(Get-RegistrySubKeyNames -Path $sourceKey | Where-Object {
            $_ -like 'ASP.NET*' })
    if ($providers.Count -eq 0) {
        return $result
    }
    $startIso = $StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $providerTests = @($providers | ForEach-Object { "@Name='$_'" }) -join ' or '
    $xpath = ("*[System[Provider[$providerTests] and " +
        "TimeCreated[@SystemTime>='$startIso']]]")
    $readParams = @{
        LogName       = 'Application'
        XPath         = $xpath
        WithMessage   = $true
        MessageRegex  = [regex]::new('(?m)^\s*(?:Event code:\s*)?4009\s*$')
        Limit         = $EventListLimit
        Clock         = [System.Diagnostics.Stopwatch]::StartNew()
        BudgetSeconds = $EventScanBudgetSeconds
        Newest        = $true
    }
    $read = Read-EventRecords @readParams
    $result.Checked = $read.Found
    $result.StoppedEarly = $read.StoppedEarly
    $result.Reached = $read.Reached
    $result.Unreadable = $read.Unreadable
    foreach ($record in $read.Records) {
        $appPath = 'an unknown application'
        $pathMatch = [regex]::Match($record.Message, 'Application virtual path:\s*(\S+)')
        if ($pathMatch.Success) {
            $appPath = $pathMatch.Groups[1].Value
        }
        $groupParams = @{ Table = $result.Groups; Key = $appPath
            Fields = @{ Path = $appPath }; Time = $record.Time }
        Add-TimedGroup @groupParams
    }
    return $result
}

# Helper: new accounts, Administrators members, services, scheduled tasks and
# IIS global modules from the period. Each list is grouped with counts.
function Search-Persistence {
    param([datetime]$StartTime, [xml]$AppHostXml)

    $result = [pscustomobject]@{
        Accounts        = @{}
        Admins          = @{}
        Services        = @{}
        Tasks           = @{}
        Modules         = [System.Collections.Generic.List[object]]::new()
        ModuleCount     = 0
        SecurityFound   = $false
        SystemFound     = $false
        SecurityOldest  = $null
        SystemOldest    = $null
        StoppedEarly    = $false
        Stops           = [System.Collections.Generic.List[object]]::new()
        Unreadable      = 0
        TaskStopped     = $false
        TaskFilesTotal  = 0
    }
    $startIso = $StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $timeTest = "TimeCreated[@SystemTime>='$startIso']"
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $queries = @(
        [pscustomobject]@{ LogName = 'Security'; Table = $result.Accounts
            Label = 'Security event 4720'
            XPath = "*[System[(EventID=4720) and $timeTest]]"
            Names = @('TargetUserName', 'TargetDomainName', 'SubjectUserName') }
        [pscustomobject]@{ LogName = 'Security'; Table = $result.Admins
            Label = 'Security event 4732'
            XPath = ("*[System[(EventID=4732) and $timeTest]] and " +
                "*[EventData[Data[@Name='TargetSid']='S-1-5-32-544']]")
            Names = @('MemberName', 'MemberSid', 'SubjectUserName') }
        [pscustomobject]@{ LogName = 'System'; Table = $result.Services
            Label = 'System event 7045'
            XPath = "*[System[(EventID=7045) and $timeTest]]"
            Names = @('ServiceName', 'ImagePath', 'AccountName') }
        [pscustomobject]@{ LogName = 'Security'; Table = $result.Tasks
            Label = 'Security event 4698'
            XPath = "*[System[(EventID=4698) and $timeTest]]"
            Names = @('TaskName', 'SubjectUserName') }
    )
    foreach ($query in $queries) {
        $readParams = @{ LogName = $query.LogName; XPath = $query.XPath
            Names = $query.Names; Limit = $EventListLimit
            Clock = $clock; BudgetSeconds = $EventScanBudgetSeconds; Newest = $true }
        $read = Read-EventRecords @readParams
        if ($read.StoppedEarly) {
            $result.StoppedEarly = $true
            $result.Stops.Add([pscustomobject]@{
                    Label   = $query.Label
                    Reached = $read.Reached
                })
        }
        $result.Unreadable += $read.Unreadable
        if ($read.Found -and $query.LogName -eq 'Security') {
            $result.SecurityFound = $true
        }
        if ($read.Found -and $query.LogName -eq 'System') {
            $result.SystemFound = $true
        }
        foreach ($record in $read.Records) {
            if ($null -eq $record.Time) {
                continue
            }
            $first = [string]$record.Values[0]
            $second = [string]$record.Values[1]
            $third = ''
            if ($record.Values.Count -gt 2) {
                $third = [string]$record.Values[2]
            }
            if ($query.Table -eq $result.Accounts) {
                $accountName = $first
                if ($second -ne '' -and $second -ne '-') {
                    $accountName = "$second\$first"
                }
                $fields = @{ Name = $accountName; By = $third }
                $key = $accountName
            }
            elseif ($query.Table -eq $result.Admins) {
                $memberName = $first
                if ($memberName -eq '' -or $memberName -eq '-') {
                    $memberName = $second
                }
                $fields = @{ Name = $memberName; By = $third }
                $key = $memberName
            }
            elseif ($query.Table -eq $result.Services) {
                $program = Get-ProgramPath -CommandLine $second
                $fields = @{ Name = $first; Program = $program; Account = $third }
                $key = "$first|$program"
            }
            else {
                $fields = @{ Name = $first; By = $second }
                $key = $first
            }
            $groupParams = @{ Table = $query.Table; Key = $key; Fields = $fields
                Time = $record.Time }
            Add-TimedGroup @groupParams
        }
    }
    if ($result.SecurityFound) {
        $result.SecurityOldest = Get-OldestEventTime -LogName 'Security'
    }
    if ($result.SystemFound) {
        $result.SystemOldest = Get-OldestEventTime -LogName 'System'
    }

    # Task files cover task creation even when event 4698 is not audited.
    $tasksFolder = Join-Path -Path $env:windir -ChildPath 'System32\Tasks'
    $findParams = @{ Roots = @($tasksFolder); StartTime = $StartTime
        NameRegex = [regex]::new('.'); Limit = $FolderScanLimit; CreatedOnly = $true }
    $taskFiles = Find-RecentFiles @findParams
    $result.TaskFilesTotal = $taskFiles.Scanned
    if ($taskFiles.StoppedEarly) {
        $result.StoppedEarly = $true
        $result.TaskStopped = $true
    }
    foreach ($taskFile in $taskFiles.Files) {
        # Name the task the way event 4698 does: its path under the Tasks folder.
        $fullName = $taskFile.Info.FullName
        $marker = '\System32\Tasks\'
        $markerIndex = $fullName.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase)
        $taskName = $fullName
        if ($markerIndex -ge 0) {
            $taskName = $fullName.Substring($markerIndex + $marker.Length - 1)
        }
        if (-not $result.Tasks.ContainsKey($taskName)) {
            $groupParams = @{ Table = $result.Tasks; Key = $taskName
                Fields = @{ Name = $taskName; By = '' }; Time = $taskFile.Changed }
            Add-TimedGroup @groupParams
        }
    }

    # IIS global modules load into every worker process.
    if ($null -ne $AppHostXml) {
        $allowedFolders = @(
            (Join-Path -Path $env:windir -ChildPath 'System32\inetsrv'),
            (Join-Path -Path $env:windir -ChildPath 'SysWOW64\inetsrv'),
            (Join-Path -Path $env:windir -ChildPath 'Microsoft.NET\Framework'),
            (Join-Path -Path $env:windir -ChildPath 'Microsoft.NET\Framework64'),
            (Join-Path -Path $env:ProgramFiles -ChildPath 'IIS'))
        if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
            $allowedFolders += (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'IIS')
        }
        $moduleQuery = '//system.webServer/globalModules/add'
        foreach ($moduleNode in $AppHostXml.SelectNodes($moduleQuery)) {
            $result.ModuleCount++
            $imagePath = [Environment]::ExpandEnvironmentVariables(
                $moduleNode.GetAttribute('image'))
            $isAllowed = $false
            foreach ($allowedFolder in $allowedFolders) {
                if ($imagePath.StartsWith($allowedFolder.TrimEnd('\') + '\',
                        [StringComparison]::OrdinalIgnoreCase)) {
                    $isAllowed = $true
                }
            }
            $reasons = [System.Collections.Generic.List[string]]::new()
            $changed = $null
            if (Test-Path -LiteralPath $imagePath -PathType Leaf) {
                $moduleFile = Get-Item -LiteralPath $imagePath -Force
                $changed = $moduleFile.LastWriteTime
                if (-not $isAllowed -and $moduleFile.CreationTime -gt $changed) {
                    $changed = $moduleFile.CreationTime
                }
            }
            if (-not $isAllowed) {
                $reasons.Add('outside the Windows and IIS folders')
            }
            if ($null -ne $changed -and $changed -ge $StartTime) {
                $reasons.Add("changed $(Format-DeviceTime -Time $changed)")
            }
            if ($reasons.Count -gt 0) {
                $result.Modules.Add([pscustomobject]@{
                        Name   = $moduleNode.GetAttribute('name')
                        Path    = $imagePath
                        Reason  = $reasons -join ', '
                        Outside = (-not $isAllowed)
                    })
            }
        }
    }
    return $result
}

# Helper: the 8.3 short name of a file, or nothing when it has none.
function Get-ShortFileName {
    param([object]$FileSystem, [string]$Path)

    if ($null -eq $FileSystem -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    $shortName = [string]$FileSystem.GetFile($Path).ShortName
    if ($shortName -eq '' -or
        $shortName -eq [System.IO.Path]::GetFileName($Path)) {
        return ''
    }
    return $shortName
}

# Helper: whether runAllManagedModulesForAllRequests is true for a site. The
# site web.config wins, then a location for the site, then the server default.
function Test-AllModulesForAllRequests {
    param([object]$Site, [xml]$AppHostXml)

    $attributeName = 'runAllManagedModulesForAllRequests'
    $modulesQuery = "*[local-name()='system.webServer']/*[local-name()='modules']"
    $candidates = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Site.RootConfig -and $null -ne $Site.RootConfig.Xml) {
        $candidates.Add($Site.RootConfig.Xml.SelectSingleNode("//$modulesQuery"))
    }
    if ($null -ne $AppHostXml) {
        foreach ($location in $AppHostXml.SelectNodes('/configuration/location')) {
            if ($location.GetAttribute('path') -eq $Site.Name) {
                $candidates.Add($location.SelectSingleNode($modulesQuery))
            }
        }
        $candidates.Add($AppHostXml.SelectSingleNode("/configuration/$modulesQuery"))
    }
    foreach ($node in $candidates) {
        if ($null -ne $node -and $node.HasAttribute($attributeName)) {
            return ($node.GetAttribute($attributeName) -eq 'true')
        }
    }
    return $false
}

# Helper: whether a web.config keeps a password in its connection strings.
# Returns Plain, Encrypted, NoPassword or None. Values are never returned.
function Get-ConnectionStringState {
    param([object]$AppConfig, [string]$Folder)

    if ($null -eq $AppConfig -or $null -eq $AppConfig.Xml) {
        return 'None'
    }
    $section = $AppConfig.Xml.SelectSingleNode("//*[local-name()='connectionStrings']")
    if ($null -eq $section) {
        return 'None'
    }
    if ($section.HasAttribute('configProtectionProvider')) {
        return 'Encrypted'
    }
    if ($section.HasAttribute('configSource')) {
        $sourceName = $section.GetAttribute('configSource')
        $sourcePath = Join-Path -Path $Folder -ChildPath $sourceName
        $sourceFile = Read-XmlFile -Path $sourcePath
        if ($null -eq $sourceFile.Xml) {
            return 'None'
        }
        $section = $sourceFile.Xml.DocumentElement
        if ($section.HasAttribute('configProtectionProvider')) {
            return 'Encrypted'
        }
    }
    $state = 'None'
    foreach ($entry in $section.SelectNodes("*[local-name()='add']")) {
        $state = 'NoPassword'
        if ($entry.GetAttribute('connectionString') -match
            '(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*[^;\s]') {
            return 'Plain'
        }
    }
    return $state
}

# Helper: web files created or changed since the start time, grouped by folder.
function Search-WebFiles {
    param([string[]]$Roots, [datetime]$StartTime)

    $result = [pscustomobject]@{
        Folders      = [ordered]@{}
        FileCount    = 0
        StoppedEarly = $false
    }
    $extensionText = @($WebFileExtensions | ForEach-Object {
            [regex]::Escape($_) }) -join '|'
    $findParams = @{
        Roots     = $Roots
        StartTime = $StartTime
        NameRegex = [regex]::new("(?:$extensionText)$", 'IgnoreCase')
        Limit     = $WebFileScanLimit
    }
    $found = Find-RecentFiles @findParams
    $result.StoppedEarly = $found.StoppedEarly
    foreach ($file in $found.Files) {
        $folder = $file.Info.DirectoryName
        if (-not $result.Folders.Contains($folder)) {
            $result.Folders[$folder] = [pscustomobject]@{
                Names = [System.Collections.Generic.List[string]]::new()
                First = $file.Changed
                Last  = $file.Changed
            }
        }
        $entry = $result.Folders[$folder]
        $entry.Names.Add($file.Info.Name)
        if ($file.Changed -lt $entry.First) {
            $entry.First = $file.Changed
        }
        if ($file.Changed -gt $entry.Last) {
            $entry.Last = $file.Changed
        }
        $result.FileCount++
    }
    return $result
}

# Helper: when an update was installed, and how that is known. In order: the
# exact time in the update history, a .NET cumulative update in the history,
# the creation time of System.Web.dll, then the hotfix list, which has a date
# only. A date-only install counts as the end of that day.
function Get-InstallEvidence {
    param([string]$Kb, [hashtable]$Installed, [object]$FileFact = $null)

    $entry = $null
    if ($Kb -ne '' -and $Installed.ContainsKey($Kb)) {
        $entry = $Installed[$Kb]
    }
    if ($null -ne $entry -and -not $entry.DateOnly -and $null -ne $entry.Time) {
        return [pscustomobject]@{ Time = $entry.Time; Source = 'the update history'
            DateOnly = $false; Date = $null }
    }
    if ($Installed.ContainsKey('NetRollup')) {
        return [pscustomobject]@{ Time = $Installed['NetRollup'].Time
            Source = 'a .NET cumulative update in the update history'
            DateOnly = $false; Date = $null }
    }
    if ($null -ne $FileFact -and $null -ne $FileFact.CreationTime) {
        return [pscustomobject]@{ Time = $FileFact.CreationTime
            Source = 'the creation time of System.Web.dll'
            DateOnly = $false; Date = $null }
    }
    if ($null -ne $entry -and $null -ne $entry.Time) {
        $installDate = $entry.Time.Date
        return [pscustomobject]@{ Time = $installDate.AddDays(1)
            Source = 'the hotfix list, date only'; DateOnly = $true; Date = $installDate }
    }
    if ($null -ne $entry) {
        return [pscustomobject]@{ Time = $null; Source = 'the hotfix list, no date'
            DateOnly = $true; Date = $null }
    }
    return $null
}

# Helper: status of a fix whose file is at or above the fixed build. It is
# active, waiting for a restart, or, when the install is known by date only and
# the restart fell on that same date, not confirmed.
function Get-InstalledFixState {
    param([object]$Evidence, [datetime]$LastBoot, [datetime[]]$WorkerStarts)

    $state = [pscustomobject]@{ Status = 'Installed'; Rank = 1; Detail = ''
        ActiveTime = $null; ActiveText = ''; DateOnly = $false }
    if ($null -eq $Evidence -or $null -eq $Evidence.Time) {
        $state.ActiveText = 'Could not be determined: the install time is not recorded'
        return $state
    }
    $activationParams = @{ InstallTime = $Evidence.Time; LastBoot = $LastBoot
        WorkerStarts = $WorkerStarts }
    $activation = Get-FixActivation @activationParams
    if ($null -ne $activation.Time) {
        $state.ActiveTime = $activation.Time
        $state.ActiveText = $activation.Text
        return $state
    }
    $staleCount = $activation.StaleWorkers
    if ($Evidence.DateOnly) {
        # Only workers from before the install date surely run the old code.
        $staleCount = @($WorkerStarts | Where-Object { $_.Date -lt $Evidence.Date }).Count
        $sameDay = ($LastBoot.Date -eq $Evidence.Date -or
            @($WorkerStarts | Where-Object { $_.Date -eq $Evidence.Date }).Count -gt 0)
        if ($staleCount -eq 0 -and $sameDay) {
            $dateText = $Evidence.Date.ToString('yyyy-MM-dd', $invariant)
            $state.Status = ('Installed, restart could not be confirmed (install ' +
                'time known by date only)')
            $state.Rank = 2
            $state.DateOnly = $true
            $state.Detail = ("Windows records only the install date ($dateText) for " +
                'this update. The last restart or IIS worker start was on that same ' +
                'day, so it may have come before the install.')
            $state.ActiveTime = $Evidence.Time.ToUniversalTime()
            $state.ActiveText = ('Not confirmed. Attack requests are compared with ' +
                "the end of $dateText.")
            return $state
        }
    }
    if ($staleCount -gt 0) {
        $singular = 'IIS worker process'
        $staleText = Get-CountText $staleCount $singular "${singular}es"
        $state.Status = 'Installed, restart needed'
        $state.Rank = 2
        $state.Detail = ("$staleText started before the update was installed and " +
            'still run the old code.')
        return $state
    }
    $state.ActiveText = $activation.Text
    return $state
}

# Helper: when an installed fix took effect. That is the first restart after the
# install, or the latest IIS worker start when every running worker started
# after it. StaleWorkers counts workers that still run the old code.
function Get-FixActivation {
    param([datetime]$InstallTime, [datetime]$LastBoot, [datetime[]]$WorkerStarts)

    $result = [pscustomobject]@{ Time = $null; Text = ''; StaleWorkers = 0 }
    $installUtc = $InstallTime.ToUniversalTime()
    $bootUtc = $LastBoot.ToUniversalTime()
    if ($bootUtc -gt $installUtc) {
        $installIso = $installUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $bootQuery = ("*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] " +
            "and (EventID=12) and TimeCreated[@SystemTime>='$installIso']]]")
        $bootRead = Read-EventRecords -LogName 'System' -XPath $bootQuery -Limit 1
        if ($bootRead.Records.Count -gt 0 -and $null -ne $bootRead.Records[0].Time) {
            $firstBoot = $bootRead.Records[0].Time.ToUniversalTime()
            if ($firstBoot -lt $bootUtc) {
                $bootUtc = $firstBoot
            }
        }
        $result.Time = $bootUtc
        $result.Text = "Since the restart at $(Format-DeviceTime -Time $bootUtc)"
        return $result
    }
    $workerUtc = @($WorkerStarts | ForEach-Object { $_.ToUniversalTime() } |
            Sort-Object)
    $result.StaleWorkers = @($workerUtc | Where-Object { $_ -lt $installUtc }).Count
    if ($result.StaleWorkers -gt 0) {
        return $result
    }
    if ($workerUtc.Count -gt 0) {
        $result.Time = $workerUtc[-1]
        $result.Text = ('Since the IIS worker processes restarted, the last at ' +
            (Format-DeviceTime -Time $result.Time))
        return $result
    }
    $result.Text = ('Could not be determined: no restart since the install and no IIS ' +
        'worker process is running')
    return $result
}

# Helper: show one group of matching requests.
function Add-HitGroup {
    param([object]$Group)

    $requestText = Get-CountText $Group.Count 'request' 'requests'
    $statusParts = @($Group.Statuses.Keys | Sort-Object | ForEach-Object {
            "$_ ($(Get-CountText $Group.Statuses[$_] 'time' 'times'))" })
    Add-Field -Label '  Site:' -Value $Group.Site
    $scope = Get-IpScope -Address $Group.ClientIp
    Add-Field -Label '  Source IP:' -Value "$($Group.ClientIp) ($scope, $requestText)"
    Add-Field -Label '  Responses:' -Value ($statusParts -join ', ')
    $firstText = Format-DeviceTime -Time $Group.First
    $lastText = Format-DeviceTime -Time $Group.Last
    Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
    $patternText = ($Group.Patterns -join ', ') + ' in the address'
    Add-Field -Label '  Pattern:' -Value $patternText
    $agentText = 'Not logged'
    if ($Group.AgentLogged -gt 0 -and $Group.EmptyAgents -eq 0) {
        $agentText = 'Present on every request'
    }
    elseif ($Group.AgentLogged -gt 0 -and $Group.EmptyAgents -eq $Group.AgentLogged) {
        $agentText = 'Empty on every request'
    }
    elseif ($Group.AgentLogged -gt 0) {
        $agentText = "Empty on $($Group.EmptyAgents) of $($Group.AgentLogged) requests"
    }
    Add-Field -Label '  User-Agent:' -Value $agentText
    if ($null -ne $Group.PSObject.Properties['Timing'] -and $Group.Timing -ne '') {
        Add-Field -Label '  Fix Active Then:' -Value $Group.Timing
    }
    foreach ($logPath in $Group.Logs) {
        Add-Field -Label '  Log File:' -Value $logPath
    }
}

# Helper: show process groups with every distinct command line and its count.
function Add-ProcessGroups {
    param([object[]]$Groups)

    foreach ($group in $Groups) {
        $timesText = Get-CountText $group.Count 'time' 'times'
        $parentText = $group.Parent
        if ($parentText -eq '') {
            $parentText = 'an unknown parent'
        }
        $toolText = "$($group.Name) started by $parentText ($timesText)"
        Add-Field -Label '  Tool:' -Value $toolText
        $firstText = Format-DeviceTime -Time $group.First
        $lastText = Format-DeviceTime -Time $group.Last
        Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
        $label = '  Commands:'
        foreach ($commandText in $group.Commands.Keys) {
            $runText = Get-CountText $group.Commands[$commandText] 'time' 'times'
            Add-Field -Label $label -Value "$commandText ($runText)"
            $label = ''
        }
        if ($group.Commands.Count -eq 0) {
            Add-Field -Label $label -Value 'Not logged (command line auditing is off)'
        }
        if ($group.Dropped -gt 0) {
            $droppedText = ("$($group.Dropped) more runs with other command lines " +
                "were not listed (limit $CommandLineLimit)")
            Add-Field -Label '' -Value $droppedText
        }
        Add-Field -Label '  Logged In:' -Value ($group.Sources -join ', ')
        if ($group -ne $Groups[-1]) {
            Add-Blank
        }
    }
}

# Helper: show one persistence list, or what was searched when it is empty.
function Add-PersistenceList {
    param([string]$Title, [hashtable]$Table, [string]$Label, [string]$SearchedText,
        [string]$Suffix = 'to review')

    $groups = @($Table.Values | Sort-Object -Property First)
    if ($groups.Count -eq 0) {
        Add-Text -Text "${Title}: none found"
        Add-Detail -Text "Searched $SearchedText."
        return
    }
    Add-Text -Text "${Title}: $($groups.Count) $Suffix"
    foreach ($group in $groups) {
        $timesText = Get-CountText $group.Count 'time' 'times'
        Add-Field -Label "  ${Label}:" -Value "$($group.Fields.Name) ($timesText)"
        if ($group.Fields.ContainsKey('Program')) {
            Add-Field -Label '  Program:' -Value $group.Fields.Program
        }
        if ($group.Fields.ContainsKey('Account') -and $group.Fields.Account -ne '') {
            Add-Field -Label '  Runs As:' -Value $group.Fields.Account
        }
        if ($group.Fields.ContainsKey('By') -and $group.Fields.By -ne '' -and
            $group.Fields.By -ne '-') {
            Add-Field -Label '  By:' -Value $group.Fields.By
        }
        $firstText = Format-DeviceTime -Time $group.First
        $lastText = Format-DeviceTime -Time $group.Last
        Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
        if ($group -ne $groups[-1]) {
            Add-Blank
        }
    }
}

# Helper: what to say when an event log search stops at its limit. Events are
# read newest first, so it says how far back the search got.
function Get-StopText {
    param([string]$Label, [object]$Reached)

    $text = "The $Label search stopped at its limit"
    if ($null -eq $Reached) {
        return "$text before it read any event."
    }
    return ("$text after reading back to $(Format-DeviceTime -Time $Reached), " +
        'newest first, so older events were not checked.')
}

# Helper: warn under a search when its event log does not reach back to the start.
function Add-LogReachNote {
    param([string]$LogName, [object]$Oldest, [datetime]$StartTime)

    if ($null -eq $Oldest) {
        return
    }
    if ($Oldest -gt $StartTime) {
        Add-Detail -Text ("Warning: the $LogName log only goes back to " +
            "$(Format-DeviceTime -Time $Oldest), after the start of the period, so " +
            'earlier events could not be checked.')
    }
    else {
        Add-Detail -Text ("The $LogName log holds events from " +
            "$(Format-DeviceTime -Time $Oldest), so it covers the whole period.")
    }
}

# Read settings: parameters first, then RMM environment variables, then defaults.
$script:InvalidInputs = [System.Collections.Generic.List[string]]::new()
$lookbackDays = $LookbackDays
if ($script:IsRmm -and -not $PSBoundParameters.ContainsKey('LookbackDays')) {
    $lookbackParams = @{
        Name    = 'LookbackDays'
        Default = $LookbackDays
        Minimum = 1
        Maximum = $MaxLookbackDays
    }
    $lookbackDays = Get-IntegerSetting @lookbackParams
}
$stamp = Get-Date -Format 'yyyy-MM-dd'

Write-Host "=== $ComponentTitle ==="

# Interactive runs need elevation to read IIS settings and the Security log.
if (-not $script:IsRmm) {
    $principal = [Security.Principal.WindowsPrincipal]::new($currentIdentity)
    $adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
    if (-not $principal.IsInRole($adminRole)) {
        $elevationText = 'Result: FAILED. Run this from an elevated ' +
            '(Run as administrator)'
        Write-Host $elevationText -ForegroundColor Red
        Write-Host 'PowerShell window so it can read IIS settings and the Security log.'
        exit 1
    }
    Write-Status -Text "Mode: interactive. Looking back $lookbackDays days."
}
if ($ReportPath -ne '') {
    $reportFolder = Split-Path -Path $ReportPath -Parent
    if ($reportFolder -ne '' -and -not (Test-Path -LiteralPath $reportFolder)) {
        Write-Host "Result: FAILED. Report folder not found: $reportFolder"
        exit 1
    }
}

# Prevent overlapping runs from reading the same logs twice.
$mutex = [System.Threading.Mutex]::new($false, $MutexName)
$lockAcquired = $false
try {
    $lockAcquired = $mutex.WaitOne(0)
}
catch [System.Threading.AbandonedMutexException] {
    $lockAcquired = $true
}
if (-not $lockAcquired) {
    Write-Host 'Result: FAILED. Another run of this audit is already in progress.'
    $mutex.Dispose()
    exit 1
}

$exitCode = 0
try {
    $reportTime = Get-Date
    $startTime = $reportTime.AddDays(-$lookbackDays)
    $startText = Format-DeviceTime -Time $startTime
    $endText = Format-DeviceTime -Time $reportTime -WithZone

    # Collect the endpoint facts.
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $deviceName = $env:COMPUTERNAME
    $build = [int]$os.BuildNumber
    $isServer = ([int]$os.ProductType -ne 1)
    $deviceType = 'Workstation'
    if ([int]$os.ProductType -eq 2) {
        $deviceType = 'Server (domain controller)'
    }
    elseif ([int]$os.ProductType -eq 3) {
        $deviceType = 'Server'
    }
    $currentVersionKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubrValue = Get-RegistryValue -Path $currentVersionKey -Name 'UBR'
    $ubr = 0
    if ($null -ne $ubrValue) {
        $ubr = [int]$ubrValue
    }
    $lastBoot = [datetime]$os.LastBootUpTime

    # Section: endpoint information.
    Add-Section 'Endpoint Information'
    Add-Field -Label 'Device Name:' -Value $deviceName -Width 16
    Add-Field -Label 'Device Type:' -Value $deviceType -Width 16
    Add-Field -Label 'Windows:' -Value "$($os.Caption) (build $build.$ubr)" -Width 16
    $restartText = Format-DeviceTime -Time $lastBoot -WithZone
    Add-Field -Label 'Last Restart:' -Value $restartText -Width 16
    Add-Field -Label 'Report Time:' -Value $endText -Width 16
    foreach ($invalidInput in $script:InvalidInputs) {
        Add-Field -Label 'Setting:' -Value $invalidInput -Width 16
    }

    Write-Status -Text '[1/6] Reading the IIS configuration'
    # Find IIS and read its configuration. A 32-bit host must use Sysnative.
    $iisInstalled = ($null -ne (Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue))
    $inetsrvPath = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $inetsrvPath = Join-Path -Path $env:windir -ChildPath 'Sysnative\inetsrv'
    }
    $appHostPath = Join-Path -Path $inetsrvPath -ChildPath 'config\applicationHost.config'
    $appHost = Read-XmlFile -Path $appHostPath
    $aspNet4Enabled = $false
    $aspNet2Enabled = $false
    $sites = [System.Collections.Generic.List[object]]::new()
    $applications = [System.Collections.Generic.List[object]]::new()
    $poolRuntimes = @{}
    if ($iisInstalled -and $null -ne $appHost.Xml) {
        $config = $appHost.Xml
        foreach ($handler in $config.SelectNodes('//system.webServer/handlers/add')) {
            $isPageHandler = ($handler.GetAttribute('type') -like
                'System.Web.UI.PageHandlerFactory*' -or
                $handler.GetAttribute('path') -eq '*.aspx')
            if (-not $isPageHandler) {
                continue
            }
            # The 3.5 integrated handler names no runtime version, only 4.0 does.
            if ($handler.GetAttribute('preCondition') -match 'runtimeVersionv4\.0') {
                $aspNet4Enabled = $true
            }
            else {
                $aspNet2Enabled = $true
            }
        }
        foreach ($filter in $config.SelectNodes('//isapiFilters/filter')) {
            if ($filter.GetAttribute('path') -match 'v4\.0\.30319\\aspnet_filter\.dll') {
                $aspNet4Enabled = $true
            }
        }
        $poolDefaultsQuery = '//applicationPools/applicationPoolDefaults'
        $poolDefaults = $config.SelectSingleNode($poolDefaultsQuery)
        $defaultRuntime = 'v4.0'
        if ($null -ne $poolDefaults -and
            $poolDefaults.HasAttribute('managedRuntimeVersion')) {
            $defaultRuntime = $poolDefaults.GetAttribute('managedRuntimeVersion')
        }
        $poolRuntimes = @{}
        foreach ($pool in $config.SelectNodes('//applicationPools/add')) {
            $runtime = $defaultRuntime
            if ($pool.HasAttribute('managedRuntimeVersion')) {
                $runtime = $pool.GetAttribute('managedRuntimeVersion')
            }
            $poolRuntimes[$pool.GetAttribute('name')] = $runtime
        }
        $siteLogNode = $config.SelectSingleNode('//sites/siteDefaults/logFile')
        $defaultLogDirectory = '%SystemDrive%\inetpub\logs\LogFiles'
        $defaultLogFormat = 'W3C'
        if ($null -ne $siteLogNode) {
            if ($siteLogNode.HasAttribute('directory')) {
                $defaultLogDirectory = $siteLogNode.GetAttribute('directory')
            }
            if ($siteLogNode.HasAttribute('logFormat')) {
                $defaultLogFormat = $siteLogNode.GetAttribute('logFormat')
            }
        }
        $centralLogNode = $config.SelectSingleNode('//system.applicationHost/log')
        $centralW3C = ($null -ne $centralLogNode -and
            $centralLogNode.GetAttribute('centralLogFileMode') -eq 'CentralW3C')
        $appDefaultsNode = $config.SelectSingleNode('//sites/applicationDefaults')
        $defaultPool = 'DefaultAppPool'
        if ($null -ne $appDefaultsNode -and
            $appDefaultsNode.HasAttribute('applicationPool')) {
            $defaultPool = $appDefaultsNode.GetAttribute('applicationPool')
        }
        foreach ($siteNode in $config.SelectNodes('//sites/site')) {
            $siteLog = $siteNode.SelectSingleNode('logFile')
            $logDirectory = $defaultLogDirectory
            $logFormat = $defaultLogFormat
            $logEnabled = $true
            if ($null -ne $siteLog) {
                if ($siteLog.HasAttribute('directory')) {
                    $logDirectory = $siteLog.GetAttribute('directory')
                }
                if ($siteLog.HasAttribute('logFormat')) {
                    $logFormat = $siteLog.GetAttribute('logFormat')
                }
                if ($siteLog.GetAttribute('enabled') -eq 'false') {
                    $logEnabled = $false
                }
            }
            if ($centralW3C) {
                $centralFile = $centralLogNode.SelectSingleNode('centralW3CLogFile')
                $logDirectory = '%SystemDrive%\inetpub\logs\LogFiles'
                if ($null -ne $centralFile -and $centralFile.HasAttribute('directory')) {
                    $logDirectory = $centralFile.GetAttribute('directory')
                }
                $logFormat = 'Central'
            }
            $bindingTexts = [System.Collections.Generic.List[string]]::new()
            foreach ($binding in $siteNode.SelectNodes('bindings/binding')) {
                $protocol = $binding.GetAttribute('protocol')
                if ($protocol -eq 'http' -or $protocol -eq 'https') {
                    $bindingInformation = $binding.GetAttribute('bindingInformation')
                    $bindingTexts.Add((Format-Binding $protocol $bindingInformation))
                }
            }
            $sitePool = $defaultPool
            $siteAppDefaults = $siteNode.SelectSingleNode('applicationDefaults')
            if ($null -ne $siteAppDefaults -and
                $siteAppDefaults.HasAttribute('applicationPool')) {
                $sitePool = $siteAppDefaults.GetAttribute('applicationPool')
            }
            $site = [pscustomobject]@{
                Name         = $siteNode.GetAttribute('name')
                Id           = $siteNode.GetAttribute('id')
                Bindings     = $bindingTexts.ToArray()
                LogDirectory = [Environment]::ExpandEnvironmentVariables($logDirectory)
                LogFormat    = $logFormat
                LogEnabled   = $logEnabled
                RootFolder   = ''
                RootConfig   = $null
                Apps         = [System.Collections.Generic.List[object]]::new()
            }
            foreach ($appNode in $siteNode.SelectNodes('application')) {
                # Every virtual directory is scanned for web files, not only the root.
                $physicalPath = ''
                $appFolders = [System.Collections.Generic.List[string]]::new()
                foreach ($directory in $appNode.SelectNodes('virtualDirectory')) {
                    $folderPath = [Environment]::ExpandEnvironmentVariables(
                        $directory.GetAttribute('physicalPath'))
                    if ($folderPath -ne '') {
                        $appFolders.Add($folderPath)
                    }
                    if ($directory.GetAttribute('path') -eq '/') {
                        $physicalPath = $folderPath
                    }
                }
                $poolName = $sitePool
                if ($appNode.HasAttribute('applicationPool')) {
                    $poolName = $appNode.GetAttribute('applicationPool')
                }
                $runtime = $defaultRuntime
                if ($poolRuntimes.ContainsKey($poolName)) {
                    $runtime = $poolRuntimes[$poolName]
                }
                $appPath = $appNode.GetAttribute('path')
                $appConfigPath = Join-Path -Path $physicalPath -ChildPath 'web.config'
                $appConfig = Read-XmlFile -Path $appConfigPath
                if ($appPath -eq '/') {
                    $site.RootFolder = $physicalPath
                    $site.RootConfig = $appConfig
                }
                $isClassic = (($runtime -eq 'v4.0' -and $aspNet4Enabled) -or
                    ($runtime -eq 'v2.0' -and $aspNet2Enabled))
                $secretsParams = @{ AppConfig = $appConfig; Folder = $physicalPath }
                $app = [pscustomobject]@{
                    Site         = $site
                    Path         = $appPath
                    Runtime      = $runtime
                    PhysicalPath = $physicalPath
                    Folders      = $appFolders.ToArray()
                    Config       = $appConfig
                    IsClassic    = $isClassic
                    Legacy       = $null
                    HardKey      = (Test-HardCodedMachineKey -Config $appConfig.Xml)
                    Secrets      = (Get-ConnectionStringState @secretsParams)
                }
                $site.Apps.Add($app)
                $applications.Add($app)
            }
            $sites.Add($site)
        }
        $emptyConfig = [pscustomobject]@{ Exists = $false; Xml = $null; Failed = $false }
        foreach ($app in $applications) {
            $rootConfig = $app.Site.RootConfig
            if ($null -eq $rootConfig -or $app.Path -eq '/') {
                $rootConfig = $emptyConfig
            }
            $legacyParams = @{
                Runtime    = $app.Runtime
                AppConfig  = $app.Config
                RootConfig = $rootConfig
            }
            $app.Legacy = Get-LegacyPathState @legacyParams
        }
    }
    $classicApps = @($applications | Where-Object { $_.IsClassic })
    $classicSites = @($sites | Where-Object { @($_.Apps | Where-Object {
                    $_.IsClassic }).Count -gt 0 })
    $classicSiteNames = @($classicSites | ForEach-Object { $_.Name })
    $otherSites = @($sites | Where-Object { $classicSites -notcontains $_ })
    $isExposed = ($classicApps.Count -gt 0)

    # Server-wide config files that can hold a machine key for every site.
    $serverKeyFiles = [System.Collections.Generic.List[string]]::new()
    foreach ($frameworkFolder in @('Framework64', 'Framework')) {
        foreach ($configName in @('web.config', 'machine.config')) {
            $configChild = "Microsoft.NET\$frameworkFolder\v4.0.30319\Config\$configName"
            $configPath = Join-Path -Path $env:windir -ChildPath $configChild
            $serverConfig = Read-XmlFile -Path $configPath
            if (Test-HardCodedMachineKey -Config $serverConfig.Xml) {
                $serverKeyFiles.Add($configPath)
            }
        }
    }
    $hasHardKey = (@($applications | Where-Object { $_.HardKey }).Count -gt 0 -or
        $serverKeyFiles.Count -gt 0)

    # Find Exchange and SharePoint from the uninstall list.
    $productNames = @{ Exchange = ''; SharePoint = '' }
    $uninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($subKeyName in (Get-RegistrySubKeyNames -Path $uninstallKey)) {
        $productKey = "$uninstallKey\$subKeyName"
        $displayName = [string](Get-RegistryValue -Path $productKey -Name 'DisplayName')
        $versionValue = Get-RegistryValue -Path $productKey -Name 'DisplayVersion'
        $displayVersion = [string]$versionValue
        if ($productNames.Exchange -eq '' -and
            $displayName -match '^Microsoft Exchange Server') {
            $productNames.Exchange = "$displayName $displayVersion".Trim()
        }
        if ($productNames.SharePoint -eq '' -and
            $displayName -match '^Microsoft SharePoint (Server|Foundation)') {
            $productNames.SharePoint = "$displayName $displayVersion".Trim()
        }
    }

    # Read the installed .NET Framework versions.
    $ndpKey = 'SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $releaseValue = Get-RegistryValue -Path "$ndpKey\v4\Full" -Name 'Release'
    $net4Label = ''
    $net4Branch = ''
    if ($null -ne $releaseValue) {
        $release = [int]$releaseValue
        $releaseTable = @(
            @(533320, '4.8.1', '4.8.1'), @(528040, '4.8', '4.8'),
            @(461808, '4.7.2', '4.7'), @(461308, '4.7.1', '4.7'),
            @(460798, '4.7', '4.7'), @(394802, '4.6.2', '4.7'),
            @(394254, '4.6.1', ''), @(393295, '4.6', ''), @(379893, '4.5.2', ''),
            @(378389, '4.5', '')
        )
        foreach ($row in $releaseTable) {
            if ($release -ge $row[0]) {
                $net4Label = $row[1]
                $net4Branch = $row[2]
                break
            }
        }
    }
    $net35Value = Get-RegistryValue -Path "$ndpKey\v3.5" -Name 'Install'
    $net35Installed = ([int]$net35Value -eq 1)
    $netLabels = @(@($net4Label, '') | Where-Object { $_ -ne '' })
    if ($net35Installed) {
        $netLabels = @($netLabels) + '3.5'
    }

    # Check the NemesIIS .NET fix, when it took effect, and the iis2bleed fix.
    $netStatus = 'NotChecked'
    $netBlocks = [System.Collections.Generic.List[object]]::new()
    $bleedStatus = 'NotChecked'
    $bleedFix = $null
    $installed = @{}
    $rebootPending = $false
    $fixActiveUtc = $null
    $http2Enabled = $false
    $http3Enabled = $false
    if ($iisInstalled) {
        Write-Status -Text '[2/6] Checking the .NET and Windows updates'
        $installed = Get-InstalledUpdates
        $cbsKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
        $wuKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
        $rebootPending = ((Test-RegistryKey -Path "$cbsKey\RebootPending") -or
            (Test-RegistryKey -Path "$wuKey\RebootRequired"))
        $workers = @(Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue)
        $workerStarts = [datetime[]]@($workers | ForEach-Object { $_.StartTime } |
                Where-Object { $null -ne $_ })
        $gacRoot = Join-Path -Path $env:windir -ChildPath 'Microsoft.NET\assembly'
        $gac2Root = Join-Path -Path $env:windir -ChildPath 'assembly'
        $branches = [System.Collections.Generic.List[object]]::new()
        $web4Folder = 'System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll'
        $web2Folder = 'System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll'
        $v4Apps = @($classicApps | Where-Object { $_.Runtime -eq 'v4.0' })
        $v2Apps = @($classicApps | Where-Object { $_.Runtime -eq 'v2.0' })
        if ($net4Label -ne '') {
            $branches.Add([pscustomobject]@{
                    Label  = $net4Label
                    Branch = $net4Branch
                    InUse  = $v4Apps.Count
                    Files  = @("$gacRoot\GAC_64\$web4Folder",
                        "$gacRoot\GAC_32\$web4Folder")
                })
        }
        if ($net35Installed) {
            $branches.Add([pscustomobject]@{
                    Label  = '3.5'
                    Branch = '3.5'
                    InUse  = $v2Apps.Count
                    Files  = @("$gac2Root\GAC_64\$web2Folder",
                        "$gac2Root\GAC_32\$web2Folder")
                })
        }
        $worstRank = 0
        $rankNames = @{ 0 = 'NotChecked'; 1 = 'Patched'; 2 = 'RestartNeeded'
            3 = 'Unknown'; 4 = 'Missing'; 5 = 'NoFix' }
        foreach ($branch in $branches) {
            $fileFacts = @($branch.Files | ForEach-Object { Get-FileFacts -Path $_ } |
                    Where-Object { $null -ne $_ } | Sort-Object -Property Version)
            $kb = ''
            if ($branch.Branch -ne '') {
                $kb = $NetUpdateKbs["$build|$($branch.Branch)"]
                if ($null -eq $kb -and $branch.Branch -eq '3.5') {
                    $kb = $NetUpdateKbs["$build|$net4Branch"]
                }
                if ($null -eq $kb) {
                    $kb = ''
                }
            }
            $block = [pscustomobject]@{
                Label         = $branch.Label
                Kb            = $kb
                InUse         = $branch.InUse
                File          = $null
                Fixed         = $null
                Status        = ''
                Rank          = 0
                Detail        = ''
                InstallTime   = $null
                InstallSource = ''
                ActiveTime    = $null
                ActiveText    = ''
                DateOnly      = $false
            }
            if ($fileFacts.Count -eq 0) {
                $block.Status = 'Could not be checked (System.Web.dll not found)'
                $block.Rank = 3
            }
            elseif ($branch.Branch -eq '' -or $kb -eq '') {
                $block.File = $fileFacts[0]
                $block.Status = 'No fix available for this Windows or .NET version'
                $block.Rank = 5
            }
            else {
                $block.File = $fileFacts[0]
                $fixedParams = @{ FileVersion = $block.File.Version; Build = $build }
                $block.Fixed = Get-NetFixedVersion @fixedParams
                $evidence = Get-InstallEvidence -Kb $kb -Installed $installed
                if ($block.File.Version -ge $block.Fixed) {
                    $newestFile = $fileFacts | Sort-Object -Property CreationTime |
                        Select-Object -Last 1
                    $evidenceParams = @{ Kb = $kb; Installed = $installed
                        FileFact = $newestFile }
                    $evidence = Get-InstallEvidence @evidenceParams
                    if ($null -ne $evidence) {
                        $block.InstallTime = $evidence.Time
                        $block.InstallSource = $evidence.Source
                    }
                    $stateParams = @{ Evidence = $evidence; LastBoot = $lastBoot
                        WorkerStarts = $workerStarts }
                    $fixState = Get-InstalledFixState @stateParams
                    foreach ($stateName in @('Status', 'Rank', 'Detail', 'ActiveTime',
                            'ActiveText', 'DateOnly')) {
                        $block.$stateName = $fixState.$stateName
                    }
                }
                elseif ($null -ne $evidence) {
                    $block.InstallTime = $evidence.Time
                    $block.InstallSource = $evidence.Source
                    $restartedSince = ($null -ne $evidence.Time -and
                        $lastBoot.ToUniversalTime() -gt $evidence.Time.ToUniversalTime())
                    if ($restartedSince -or $null -eq $evidence.Time) {
                        $block.Status = 'Could not be confirmed by file version'
                        $block.Detail = ('The update is installed and the device ' +
                            'restarted after it, but System.Web.dll is older than the ' +
                            'fixed build. Microsoft does not list which file carries ' +
                            'the fixed build.')
                        $block.Rank = 3
                    }
                    else {
                        $block.Status = 'Installed, restart pending'
                        $block.Detail = ('The new files are not in place until the ' +
                            'device restarts.')
                        $block.Rank = 2
                    }
                }
                else {
                    $block.Status = 'Missing'
                    $block.Rank = 4
                    if ($rebootPending) {
                        $block.Detail = $PendingNote
                    }
                }
            }
            if ($block.InUse -gt 0 -and $block.Rank -gt $worstRank) {
                $worstRank = $block.Rank
            }
            $netBlocks.Add($block)
        }
        if ($build -lt 14393) {
            $worstRank = 5
            foreach ($block in $netBlocks) {
                $block.Status = 'No fix available for this Windows version'
                $block.Rank = 5
                $block.Kb = ''
            }
        }
        $netStatus = $rankNames[$worstRank]
        if ($isExposed -and $worstRank -eq 0) {
            $netStatus = 'Unknown'
        }
        $usedBlocks = @($netBlocks | Where-Object { $_.InUse -gt 0 })
        $plainRestarts = @($usedBlocks | Where-Object { $_.Rank -eq 2 -and
                -not $_.DateOnly })
        if ($netStatus -eq 'RestartNeeded' -and $plainRestarts.Count -eq 0) {
            $netStatus = 'RestartUnconfirmed'
        }
        $fixKnown = ($netStatus -eq 'Patched' -or $netStatus -eq 'RestartUnconfirmed')
        if ($fixKnown -and
            @($usedBlocks | Where-Object { $null -eq $_.ActiveTime }).Count -eq 0) {
            $fixActiveUtc = @($usedBlocks | ForEach-Object { $_.ActiveTime } |
                    Sort-Object)[-1]
        }

        $fixKey = [string]$build
        if ($build -eq 26100) {
            $fixKey = '26100-Client'
            if ($isServer) {
                $fixKey = '26100-Server'
            }
        }
        if ($WindowsFixes.ContainsKey($fixKey)) {
            $bleedFix = $WindowsFixes[$fixKey]
            $hotpatchActive = ($bleedFix.HotpatchKb -ne '' -and
                $installed.ContainsKey($bleedFix.HotpatchKb) -and
                $ubr -ge $bleedFix.HotpatchUbr)
            if ($ubr -ge $bleedFix.Ubr -or $hotpatchActive) {
                $bleedStatus = 'Patched'
            }
            elseif ($installed.ContainsKey($bleedFix.Kb)) {
                $bleedStatus = 'RestartPending'
            }
            else {
                $bleedStatus = 'Missing'
            }
        }
        else {
            $bleedStatus = 'NotListed'
        }
        $httpKey = 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        $http2Value = Get-RegistryValue -Path $httpKey -Name 'EnableHttp2Tls'
        $http3Value = Get-RegistryValue -Path $httpKey -Name 'EnableHttp3'
        $http2Enabled = ($null -eq $http2Value -or [int]$http2Value -ne 0)
        $http3Enabled = ($null -ne $http3Value -and [int]$http3Value -eq 1)
    }

    # Section: web server and ASP.NET.
    Add-Section 'Web Server and ASP.NET'
    Add-Text -Text ('NemesIIS is attacked through IIS when classic ASP.NET is turned ' +
        'on. The default website alone is enough, no custom app is needed. ' +
        'ASP.NET Core and .NET 5 or later are not affected. Vendors believe the ' +
        'attack relies on legacy path handling, but this is not confirmed, so each ' +
        'site shows whether it is on.')
    Add-Blank
    if (-not $iisInstalled) {
        Add-Field -Label 'IIS:' -Value 'Not installed'
        Add-Blank
        Add-Text -Text ('Without IIS this device cannot be reached by NemesIIS or ' +
            'iis2bleed, so no further checks were needed.')
    }
    else {
        $inetStpKey = 'SOFTWARE\Microsoft\InetStp'
        $iisMajor = Get-RegistryValue -Path $inetStpKey -Name 'MajorVersion'
        $iisMinor = Get-RegistryValue -Path $inetStpKey -Name 'MinorVersion'
        $iisState = [string](Get-Service -Name 'W3SVC').Status
        $iisText = 'Installed and running'
        if ($iisState -ne 'Running') {
            $iisText = "Installed, service is $($iisState.ToLowerInvariant())"
        }
        if ($null -ne $iisMajor) {
            $iisText = "$iisText (version $iisMajor.$iisMinor)"
        }
        Add-Field -Label 'IIS:' -Value $iisText
        $aspNet4Text = 'Not enabled'
        if ($aspNet4Enabled) {
            $aspNet4Text = 'Enabled'
        }
        $aspNet2Text = 'Not enabled'
        if ($aspNet2Enabled) {
            $aspNet2Text = 'Enabled'
        }
        Add-Field -Label 'ASP.NET 4.x:' -Value $aspNet4Text
        Add-Field -Label 'ASP.NET 3.5:' -Value $aspNet2Text
        $netText = 'Not found'
        if ($netLabels.Count -gt 0) {
            $netText = $netLabels -join ' and '
        }
        Add-Field -Label '.NET Framework:' -Value $netText
        # Exchange and SharePoint run on .NET 4.x, so they share its fix status.
        $productFixText = 'NemesIIS fix could not be checked'
        $v4Block = @($netBlocks | Where-Object { $_.Label -ne '3.5' })
        if ($v4Block.Count -gt 0) {
            $productFixText = @{
                0 = 'NemesIIS fix could not be checked'
                1 = 'NemesIIS fix installed'
                2 = 'NemesIIS fix installed, restart needed'
                3 = 'NemesIIS fix could not be confirmed'
                4 = 'NemesIIS fix missing'
                5 = 'no NemesIIS fix for this version'
            }[$v4Block[0].Rank]
            if ($v4Block[0].DateOnly) {
                $productFixText = 'NemesIIS fix installed, restart not confirmed'
            }
        }
        $exchangeText = 'Not installed'
        if ($productNames.Exchange -ne '') {
            $exchangeText = "$($productNames.Exchange) ($productFixText)"
        }
        $sharePointText = 'Not installed'
        if ($productNames.SharePoint -ne '') {
            $sharePointText = "$($productNames.SharePoint) ($productFixText)"
        }
        Add-Field -Label 'Exchange Server:' -Value $exchangeText
        Add-Field -Label 'SharePoint Server:' -Value $sharePointText
        foreach ($keyFile in $serverKeyFiles) {
            Add-Field -Label 'Machine Key:' -Value "Hard-coded server-wide in $keyFile"
        }
        if ($null -eq $appHost.Xml) {
            Add-Blank
            Add-Text -Text ('The IIS configuration (applicationHost.config) could not ' +
                'be read, so the sites could not be checked.')
        }
        $fileSystem = $null
        try {
            $fileSystem = New-Object -ComObject 'Scripting.FileSystemObject'
        }
        catch {
            # Without the file system object the 8.3 name shows as not checked.
            $fileSystem = $null
        }
        foreach ($site in $classicSites) {
            $siteApps = @($site.Apps | Where-Object { $_.IsClassic })
            Add-Blank
            Add-Text -Text $site.Name
            $folderText = $site.RootFolder
            if ([string]::IsNullOrWhiteSpace($folderText)) {
                $folderText = 'Not set'
            }
            Add-Field -Label '  Folder:' -Value $folderText
            $bindingText = 'None for http or https'
            if ($site.Bindings.Count -gt 0) {
                $bindingText = $site.Bindings -join ', '
            }
            Add-Field -Label '  Bindings:' -Value $bindingText
            if ($siteApps.Count -gt 1) {
                Add-Field -Label '  Applications:' -Value ("$($siteApps.Count) use " +
                    'classic ASP.NET')
            }
            $stateGroups = $siteApps | Group-Object -Property {
                "$($_.Legacy.State) ($($_.Legacy.Reason))" }
            $label = '  Legacy Paths:'
            foreach ($stateGroup in $stateGroups) {
                if ($siteApps.Count -eq 1) {
                    $legacyText = $stateGroup.Name
                }
                else {
                    $pathList = @($stateGroup.Group |
                            ForEach-Object { $_.Path }) -join ', '
                    $legacyText = "$($stateGroup.Name) for $pathList"
                }
                Add-Field -Label $label -Value $legacyText
                $label = ''
            }
            $keyApps = @($siteApps | Where-Object { $_.HardKey })
            if ($keyApps.Count -gt 0) {
                $keyText = 'Hard-coded in web.config (attackers target these)'
                if ($siteApps.Count -gt 1) {
                    $keyPaths = @($keyApps | ForEach-Object { $_.Path }) -join ', '
                    $keyText = "Hard-coded in web.config of $keyPaths"
                }
                Add-Field -Label '  Machine Key:' -Value $keyText
            }
            $plainApps = @($siteApps | Where-Object { $_.Secrets -eq 'Plain' })
            $sealedApps = @($siteApps | Where-Object { $_.Secrets -eq 'Encrypted' })
            $secretText = 'No connection string password in web.config'
            if ($plainApps.Count -gt 0) {
                $secretText = 'Connection string password in plain text in web.config'
                if ($siteApps.Count -gt 1) {
                    $plainPaths = @($plainApps | ForEach-Object { $_.Path }) -join ', '
                    $secretText = "$secretText of $plainPaths"
                }
            }
            elseif ($sealedApps.Count -gt 0) {
                $secretText = 'Connection strings encrypted in web.config'
            }
            Add-Field -Label '  Saved Passwords:' -Value $secretText
            $rootConfigPath = ''
            if (-not [string]::IsNullOrWhiteSpace($site.RootFolder)) {
                $rootConfigPath = Join-Path -Path $site.RootFolder -ChildPath 'web.config'
            }
            $shortText = 'Could not be checked'
            if ($rootConfigPath -ne '' -and
                -not (Test-Path -LiteralPath $rootConfigPath -PathType Leaf)) {
                $shortText = 'No web.config in the site folder'
            }
            elseif ($rootConfigPath -ne '') {
                try {
                    $shortParams = @{ FileSystem = $fileSystem; Path = $rootConfigPath }
                    $shortName = Get-ShortFileName @shortParams
                    if ($shortName -eq '') {
                        $shortText = 'None for web.config'
                    }
                    elseif ($null -ne $shortName) {
                        $shortText = "web.config also answers to $shortName"
                    }
                }
                catch {
                    $shortText = 'Could not be checked'
                }
            }
            Add-Field -Label '  8.3 Short Name:' -Value $shortText
            $modulesText = 'runAllManagedModulesForAllRequests is false'
            if (Test-AllModulesForAllRequests -Site $site -AppHostXml $appHost.Xml) {
                $modulesText = 'runAllManagedModulesForAllRequests is true'
            }
            Add-Field -Label '  Managed Modules:' -Value $modulesText
        }
        if ($otherSites.Count -gt 0) {
            Add-Blank
            $otherNames = @($otherSites | ForEach-Object { $_.Name }) -join ', '
            Add-Text -Text ((Get-CountText $otherSites.Count 'site runs' 'sites run') +
                " no classic ASP.NET and cannot be reached by NemesIIS: $otherNames.")
        }
        Add-Blank
        if ($classicSites.Count -eq 0) {
            Add-Text -Text ('No site uses classic ASP.NET, so NemesIIS cannot reach ' +
                'this device through IIS.')
        }
        else {
            $offApps = @($classicApps | Where-Object { $_.Legacy.State -eq 'Off' })
            Add-Text -Text ((Get-CountText $classicSites.Count 'site uses' 'sites use') +
                " classic ASP.NET. $($offApps.Count) of " +
                (Get-CountText $classicApps.Count 'application' 'applications') +
                ' have legacy path handling turned off. The 8.3 short name and ' +
                'managed module settings are what iis2bleed probing relies on.')
        }
    }

    # Section: security updates.
    if ($iisInstalled) {
        Add-Section 'Security Updates'
        Add-Text -Text ('Microsoft fixed both flaws on 2026-12-08. The .NET Framework ' +
            'update fixes NemesIIS and the Windows cumulative update fixes iis2bleed ' +
            'in HTTP.sys. Each is checked by the file version or Windows build on ' +
            'disk, not only the update history. A fix only takes effect after a ' +
            'restart, so the audit also works out when it took effect.')
        $kbGroups = $netBlocks | Group-Object -Property {
            if ($_.Kb -ne '') {
                $_.Kb
            }
            else {
                $_.Label
            } }
        foreach ($kbGroup in $kbGroups) {
            $groupBlocks = @($kbGroup.Group)
            $labels = @($groupBlocks | Sort-Object -Property Label -Descending |
                    ForEach-Object { $_.Label }) -join ' and '
            $statusBlock = $groupBlocks | Sort-Object -Property Rank -Descending |
                Select-Object -First 1
            Add-Blank
            Add-Text -Text ".NET Framework $labels update (NemesIIS)"
            Add-Field -Label '  Status:' -Value $statusBlock.Status
            if ($statusBlock.Kb -ne '') {
                $updateText = Get-UpdateText -Kb $statusBlock.Kb -Installed $installed
                if (-not $installed.ContainsKey($statusBlock.Kb) -and
                    $statusBlock.InstallSource -like 'a .NET cumulative*') {
                    $updateText = "$($statusBlock.Kb) (not in the update history)"
                }
                Add-Field -Label '  Update:' -Value $updateText
            }
            if ($null -ne $statusBlock.InstallTime -and
                $statusBlock.InstallSource -ne 'the update history') {
                $installText = (Format-DeviceTime -Time $statusBlock.InstallTime) +
                    " (from $($statusBlock.InstallSource))"
                if ($statusBlock.InstallSource -like '*date only*') {
                    $dayText = $statusBlock.InstallTime.AddDays(-1).ToString(
                        'yyyy-MM-dd', $invariant)
                    $installText = "$dayText (from $($statusBlock.InstallSource))"
                }
                Add-Field -Label '  Installed:' -Value $installText
            }
            foreach ($block in $groupBlocks) {
                if ($null -eq $block.File) {
                    continue
                }
                $fileText = "$($block.File.Version)"
                if ($null -ne $block.Fixed) {
                    $fileText = "$fileText (fixed in $($block.Fixed) or later)"
                }
                if ($groupBlocks.Count -gt 1) {
                    $fileText = "$fileText for .NET $($block.Label)"
                }
                Add-Field -Label '  System.Web.dll:' -Value $fileText
            }
            foreach ($block in $groupBlocks) {
                $useText = 'No'
                if ($block.InUse -gt 0) {
                    $appCount = Get-CountText $block.InUse 'application' 'applications'
                    $useText = "Yes ($appCount)"
                }
                if ($groupBlocks.Count -gt 1) {
                    $useText = "$useText for .NET $($block.Label)"
                }
                Add-Field -Label '  Used by IIS:' -Value $useText
            }
            if ($statusBlock.Rank -eq 1 -or $statusBlock.DateOnly) {
                Add-Field -Label '  Fix Active:' -Value $statusBlock.ActiveText
            }
            if ($statusBlock.Detail -ne '') {
                Add-Field -Label '  Note:' -Value $statusBlock.Detail
            }
        }
        if ($netBlocks.Count -eq 0) {
            Add-Blank
            Add-Text -Text ('No .NET Framework 3.5 or 4.x was found, so there is no ' +
                '.NET update to check.')
        }
        Add-Blank
        Add-Text -Text 'Windows cumulative update (iis2bleed)'
        $bleedStatusText = @{
            Patched        = 'Installed'
            RestartPending = 'Installed, restart pending'
            Missing        = 'Missing'
            NotListed      = 'Microsoft lists no fix for this Windows version'
        }
        Add-Field -Label '  Status:' -Value $bleedStatusText[$bleedStatus]
        if ($null -ne $bleedFix) {
            $updateText = Get-UpdateText -Kb $bleedFix.Kb -Installed $installed
            Add-Field -Label '  Update:' -Value $updateText
            Add-Field -Label '  Windows Build:' -Value ("$build.$ubr (fixed in " +
                "$build.$($bleedFix.Ubr) or later)")
        }
        $http2Text = 'Turned off in HTTP.sys'
        if ($http2Enabled) {
            $http2Text = 'Enabled (the attack needs HTTP/2 or HTTP/3)'
        }
        Add-Field -Label '  HTTP/2:' -Value $http2Text
        if ($http3Enabled) {
            Add-Field -Label '  HTTP/3:' -Value 'Enabled'
        }
        if ($bleedStatus -eq 'NotListed') {
            Add-Field -Label '  Note:' -Value ("Microsoft lists no iis2bleed fix for " +
                "$($os.Caption), so this device cannot be shown to be protected.")
        }
        if ($bleedStatus -eq 'Missing' -and $rebootPending) {
            Add-Field -Label '  Note:' -Value $PendingNote
        }
    }

    # Look for signs of exploitation and persistence.
    $logResult = $null
    $processResult = $null
    $fileResult = $null
    $tempResult = $null
    $compiledResult = $null
    $viewStateResult = $null
    $persistence = $null
    $webRoots = [System.Collections.Generic.List[string]]::new()
    $highW3c = @()
    $highOther = @()
    $lowW3c = @()
    $errorGroups = @()
    $bleedGroups = @()
    $processGroups = @()
    $reviewGroups = @()
    $markerGroups = @()
    $compiledHits = [System.Collections.Generic.List[object]]::new()
    $viewStateGroups = @()
    $tempFiles = @()
    $tempAlways = @()
    $tempRoots = [System.Collections.Generic.List[string]]::new()
    $repeatGroups = @()
    $outsideModules = @()
    $fixKnown = $false
    $persistCount = 0
    $processHits = 0
    $tempFolder = Join-Path -Path $env:windir -ChildPath 'Temp'
    $httpKey = 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $errorLogRoot = Get-RegistryValue -Path $httpKey -Name 'ErrorLoggingDir'
    if ([string]::IsNullOrWhiteSpace([string]$errorLogRoot)) {
        $errorLogRoot = Join-Path -Path $env:windir -ChildPath 'System32\LogFiles'
    }
    $errorLogFolder = Join-Path -Path ([Environment]::ExpandEnvironmentVariables(
            [string]$errorLogRoot)) -ChildPath 'HTTPERR'
    if ($iisInstalled) {
        $logParams = @{ Sites = $sites.ToArray(); StartUtc = $startTime.ToUniversalTime()
            ErrorLogFolder = $errorLogFolder }
        Write-Status -Text '[3/6] Searching the IIS and HTTP.sys logs'
        $logResult = Search-IisLogs @logParams
        foreach ($group in @($logResult.High.Values)) {
            $timing = ''
            $fails = $false
            if ($group.Kind -eq 'W3C' -and $classicSiteNames -contains $group.Site) {
                if (-not $fixKnown) {
                    $timing = 'No, the NemesIIS fix is not active on this device'
                    $fails = $true
                }
                elseif ($null -eq $fixActiveUtc) {
                    $timing = 'Could not be determined'
                    $fails = $true
                }
                elseif ($group.First -lt $fixActiveUtc) {
                    $timing = ('No, requests came before the fix took effect at ' +
                        (Format-DeviceTime -Time $fixActiveUtc))
                    $fails = $true
                }
                else {
                    $timing = ('Yes, every request came after the fix took effect at ' +
                        (Format-DeviceTime -Time $fixActiveUtc))
                }
            }
            elseif ($group.Kind -eq 'W3C') {
                $timing = 'Not needed, this site runs no classic ASP.NET'
            }
            $group | Add-Member -NotePropertyName Timing -NotePropertyValue $timing
            $group | Add-Member -NotePropertyName Fails -NotePropertyValue $fails
        }
        $highW3c = @($logResult.High.Values | Where-Object { $_.Kind -eq 'W3C' } |
                Sort-Object -Property First)
        $lowW3c = @($logResult.Low.Values | Where-Object { $_.Kind -eq 'W3C' } |
                Sort-Object -Property First)
        $errorGroups = @(@($logResult.High.Values) + @($logResult.Low.Values) |
                Where-Object { $_.Kind -eq 'HTTPERR' } | Sort-Object -Property First)
        $bleedGroups = @($logResult.Bleed.Values | Where-Object { $_.Partials -gt 0 } |
                Sort-Object -Property First)

        Write-Status -Text '[4/6] Searching process and ASP.NET events'
        $processResult = Search-IisChildProcesses -StartTime $startTime
        $processGroups = @($processResult.Groups.Values | Sort-Object -Property First)
        $reviewGroups = @($processResult.Review.Values | Sort-Object -Property First)
        $markerGroups = @($processResult.Markers.Values | Sort-Object -Property First)
        $processHits = ($processGroups | Measure-Object -Property Count -Sum).Sum
        if ($null -eq $processHits) {
            $processHits = 0
        }

        Write-Status -Text '[5/6] Checking compiled pages, Temp and web folders'
        # ASP.NET compiles each page it serves into Temporary ASP.NET Files. A
        # page compiled right after an attack request means the attack code ran.
        $compiledRoots = [System.Collections.Generic.List[string]]::new()
        foreach ($frameworkFolder in @('Framework64', 'Framework')) {
            foreach ($runtimeFolder in @('v4.0.30319', 'v2.0.50727')) {
                $compiledRoots.Add((Join-Path -Path $env:windir -ChildPath (
                            "Microsoft.NET\$frameworkFolder\$runtimeFolder\" +
                            'Temporary ASP.NET Files')))
            }
        }
        $compiledParams = @{
            Roots       = $compiledRoots.ToArray()
            StartTime   = $startTime
            NameRegex   = [regex]::new('^App_Web_.+\.dll$', 'IgnoreCase')
            Limit       = $FolderScanLimit
            CreatedOnly = $true
        }
        $compiledResult = Find-RecentFiles @compiledParams
        if ($logResult.HighTimes.Count -gt 0) {
            # IIS logs a request when it finishes, so the page is often compiled
            # before the log time. A file matches a request logged from
            # CompileAfterSeconds before it to CompileBeforeSeconds after it.
            $hitTicks = [long[]]@($logResult.HighTimes | ForEach-Object {
                    $_.TimeUtc.Ticks } | Sort-Object)
            $beforeTicks = [TimeSpan]::FromSeconds($CompileBeforeSeconds).Ticks
            $afterTicks = [TimeSpan]::FromSeconds($CompileAfterSeconds).Ticks
            foreach ($compiledFile in $compiledResult.Files) {
                $createdTicks = $compiledFile.Info.CreationTimeUtc.Ticks
                $index = [Array]::BinarySearch($hitTicks, $createdTicks - $afterTicks)
                if ($index -lt 0) {
                    $index = -bnot $index
                }
                $isNearHit = ($index -lt $hitTicks.Count -and
                    ($hitTicks[$index] - $createdTicks) -le $beforeTicks)
                if ($isNearHit) {
                    $compiledHits.Add($compiledFile)
                }
            }
        }

        # One page compiled again and again is a sign of the attack even when
        # the IIS logs are missing.
        $pageRegex = [regex]::new(('^App_Web_(.+?\.(?:aspx|ascx|asmx|ashx|asax|' +
                'master|svc|cshtml|vbhtml))\.'), 'IgnoreCase')
        $pageGroups = @{}
        foreach ($compiledFile in $compiledResult.Files) {
            $pageMatch = $pageRegex.Match($compiledFile.Info.Name)
            if (-not $pageMatch.Success) {
                continue
            }
            $pageName = $pageMatch.Groups[1].Value.ToLowerInvariant()
            $pageFolder = $compiledFile.Info.DirectoryName
            $groupParams = @{ Table = $pageGroups; Key = "$pageFolder|$pageName"
                Fields = @{ Page = $pageName; Folder = $pageFolder }
                Time = $compiledFile.Changed }
            Add-TimedGroup @groupParams
        }
        $repeatGroups = @($pageGroups.Values | Where-Object {
                $_.Count -ge $RepeatCompileLimit } | Sort-Object -Property First)

        $viewStateResult = Search-ViewStateFailures -StartTime $startTime
        $viewStateGroups = @($viewStateResult.Groups.Values | Sort-Object -Property First)

        # Application pool identities keep their own Temp folder in their profile.
        $tempRoots.Add($tempFolder)
        $profileKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $profileValue = Get-RegistryValue -Path $profileKey -Name 'ProfilesDirectory'
        $profileRoot = [string]$profileValue
        if ([string]::IsNullOrWhiteSpace($profileRoot)) {
            $profileRoot = Join-Path -Path $env:SystemDrive -ChildPath 'Users'
        }
        $profileRoot = [Environment]::ExpandEnvironmentVariables($profileRoot)
        foreach ($poolName in @($poolRuntimes.Keys | Sort-Object)) {
            $poolChild = "$poolName\AppData\Local\Temp"
            $poolTemp = Join-Path -Path $profileRoot -ChildPath $poolChild
            if (Test-Path -LiteralPath $poolTemp -PathType Container) {
                $tempRoots.Add($poolTemp)
            }
        }
        $tempParams = @{
            Roots     = $tempRoots.ToArray()
            StartTime = $startTime
            NameRegex = [regex]::new('.')
            Limit     = $FolderScanLimit
        }
        $tempResult = Find-RecentFiles @tempParams
        $namedRegex = [regex]::new(
            '^(?:o_[a-z0-9]{6}\.txt|.+\.(?i:exe|dll|bat|cmd|ps1))$')
        $attackNameRegex = [regex]::new('^(?:o_[a-z0-9]{6}\.txt|(?i:gp\.exe))$')
        $tempList = [System.Collections.Generic.List[object]]::new()
        foreach ($tempFile in $tempResult.Files) {
            $owner = ''
            if ($tempFile.Info.CreationTime -ge $startTime) {
                $owner = Get-PoolOwner -Path $tempFile.Info.FullName
            }
            if ($namedRegex.IsMatch($tempFile.Info.Name) -or $owner -ne '') {
                $tempList.Add([pscustomobject]@{
                        Info         = $tempFile.Info
                        Changed      = $tempFile.Changed
                        Owner        = $owner
                        IsAttackName = $attackNameRegex.IsMatch($tempFile.Info.Name)
                    })
            }
        }
        $tempFiles = @($tempList | Sort-Object -Property Changed)
        $tempAlways = @($tempFiles | Where-Object { $_.IsAttackName })

        foreach ($app in $classicApps) {
            foreach ($folder in $app.Folders) {
                if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
                    continue
                }
                $isNested = $false
                foreach ($kept in $webRoots) {
                    if ($folder.StartsWith($kept.TrimEnd('\') + '\',
                            [StringComparison]::OrdinalIgnoreCase) -or
                        $folder.TrimEnd('\') -eq $kept.TrimEnd('\')) {
                        $isNested = $true
                    }
                }
                if (-not $isNested) {
                    $webRoots.Add($folder)
                }
            }
        }
        if ($webRoots.Count -gt 0) {
            $fileResult = Search-WebFiles -Roots $webRoots.ToArray() -StartTime $startTime
        }

        Write-Status -Text '[6/6] Checking for persistence'
        $persistence = Search-Persistence -StartTime $startTime -AppHostXml $appHost.Xml
        foreach ($table in @($persistence.Accounts, $persistence.Admins,
                $persistence.Services, $persistence.Tasks)) {
            $persistCount += $table.Count
        }
        $persistCount += $persistence.Modules.Count
        $outsideModules = @($persistence.Modules | Where-Object { $_.Outside })
    }

    # An attack signal decides whether persistence, Temp and web file findings
    # warn. Without one they are listed for information only.
    $attackSignal = ($highW3c.Count -gt 0 -or $compiledHits.Count -gt 0 -or
        $processHits -gt 0 -or $markerGroups.Count -gt 0 -or $bleedGroups.Count -gt 0 -or
        $repeatGroups.Count -gt 0)
    $infoText = 'for information'
    if ($attackSignal) {
        $infoText = 'to review'
    }

    # Section: signs of exploitation.
    if ($iisInstalled) {
        Add-Section 'Signs of Exploitation'
        Add-Text -Text ("Checked from $startText to $endText. A high confidence " +
            'match means someone sent the published attack. It does not prove it ' +
            'worked, because many sites answer 200 to any address. Low confidence ' +
            'matches are often normal traffic.')
        Add-Blank
        $fileCountText = Get-CountText $logResult.FilesRead 'log file' 'log files'
        $siteCountText = Get-CountText $sites.Count 'site' 'sites'
        $highCount = ($highW3c | Measure-Object -Property Count -Sum).Sum
        if ($highW3c.Count -eq 0) {
            Add-Text -Text 'IIS logs, high confidence: no requests match'
            Add-Detail -Text ("Searched $fileCountText of $siteCountText for a quote " +
                'followed by ,1), the ASP.NET admin page path, a WinSxS path to ' +
                'default.aspx, VB.NET code, requests for o_ output files and ' +
                'cookieless path tricks in the requested address.')
        }
        else {
            $hitText = Get-CountText $highCount 'request matches' 'requests match'
            Add-Text -Text "IIS logs, high confidence: $hitText the NemesIIS attack"
            foreach ($group in $highW3c) {
                Add-HitGroup -Group $group
                if ($group -ne $highW3c[-1]) {
                    Add-Blank
                }
            }
        }
        Add-Blank
        $lowCount = ($lowW3c | Measure-Object -Property Count -Sum).Sum
        if ($lowW3c.Count -eq 0) {
            Add-Text -Text 'IIS logs, low confidence: no requests match'
            Add-Detail -Text ('Searched for a lone curly or fullwidth quote, a Unicode ' +
                'line separator, a path of 250 to 298 characters and a question mark ' +
                'inside the path.')
        }
        else {
            $hitText = Get-CountText $lowCount 'request matches' 'requests match'
            Add-Text -Text ("IIS logs, low confidence: $hitText (often normal " +
                'traffic, review only)')
            foreach ($group in $lowW3c) {
                Add-HitGroup -Group $group
                if ($group -ne $lowW3c[-1]) {
                    Add-Blank
                }
            }
        }
        $hasCoverageNote = ($logResult.StoppedEarly -or
            $logResult.NoLogSites.Count -gt 0 -or $logResult.Unsupported.Count -gt 0)
        if ($hasCoverageNote) {
            Add-Blank
        }
        if ($logResult.StoppedEarly) {
            Add-Detail -Text ("The log search stopped after $LogScanBudgetSeconds " +
                'seconds, so older or larger logs were not fully read.')
        }
        if ($logResult.NoLogSites.Count -gt 0) {
            Add-Detail -Text ('No logs in the period (or logging off) for: ' +
                ($logResult.NoLogSites -join ', ') + '.')
        }
        if ($logResult.Unsupported.Count -gt 0) {
            Add-Detail -Text ('Not searched because the log format is not per-site ' +
                'W3C: ' + ($logResult.Unsupported -join ', ') + '.')
        }
        Add-Blank
        $errorCount = ($errorGroups | Measure-Object -Property Count -Sum).Sum
        if ($logResult.ErrorFilesRead -eq 0) {
            Add-Text -Text 'HTTP.sys error logs: none in the period'
            Add-Detail -Text "Looked in $errorLogFolder."
        }
        elseif ($errorGroups.Count -eq 0) {
            Add-Text -Text 'HTTP.sys error logs: no requests match'
            $errorFileCount = $logResult.ErrorFilesRead
            $errorFileText = Get-CountText $errorFileCount 'error log' 'error logs'
            Add-Detail -Text ("Searched $errorFileText in $errorLogFolder for the " +
                'same high and low confidence patterns.')
        }
        else {
            $hitText = Get-CountText $errorCount 'request matches' 'requests match'
            Add-Text -Text "HTTP.sys error logs: $hitText the attack patterns"
            foreach ($group in $errorGroups) {
                Add-HitGroup -Group $group
                if ($group -ne $errorGroups[-1]) {
                    Add-Blank
                }
            }
            Add-Detail -Text ('HTTP.sys logs requests here when it refuses them, so ' +
                'these usually did not reach ASP.NET.')
        }
        Add-Blank
        if ($bleedGroups.Count -eq 0) {
            Add-Text -Text 'IIS logs: no clients match the iis2bleed pattern'
            Add-Detail -Text ('Looked for one client asking for 8.3 short names (404) ' +
                "and getting partial replies (206) within $BleedWindowMinutes minutes " +
                'after.')
        }
        else {
            $clientCount = $bleedGroups.Count
            $clientText = Get-CountText $clientCount 'client matches' 'clients match'
            Add-Text -Text "IIS logs: $clientText the iis2bleed pattern"
            foreach ($group in $bleedGroups) {
                Add-Field -Label '  Site:' -Value $group.Site
                $noun = 'short-name 404'
                $shortText = Get-CountText $group.ShortNames $noun "${noun}s"
                $noun = 'partial 206 repl'
                $partialText = Get-CountText $group.Partials "${noun}y" "${noun}ies"
                $scope = Get-IpScope -Address $group.ClientIp
                Add-Field -Label '  Source IP:' -Value ("$($group.ClientIp) ($scope, " +
                    "$shortText, $partialText)")
                $firstText = Format-DeviceTime -Time $group.First
                $lastText = Format-DeviceTime -Time $group.Last
                Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
                foreach ($logPath in $group.Logs) {
                    Add-Field -Label '  Log File:' -Value $logPath
                }
                if ($group -ne $bleedGroups[-1]) {
                    Add-Blank
                }
            }
            Add-Detail -Text ("Counted only 206 replies within $BleedWindowMinutes " +
                'minutes after the same client asked for a short name. Clients behind ' +
                'a shared proxy or NAT address can match by coincidence.')
        }
        Add-Blank
        if ($logResult.HighTimes.Count -eq 0) {
            Add-Text -Text ('ASP.NET code compiled around an attack request: not ' +
                'checked (no high confidence attack requests in the IIS logs)')
        }
        elseif ($compiledHits.Count -eq 0) {
            Add-Text -Text 'ASP.NET code compiled around an attack request: none found'
            Add-Detail -Text ('Compared the creation times of App_Web files in the ' +
                'Temporary ASP.NET Files folders with the attack requests, from ' +
                "$CompileBeforeSeconds seconds before to $CompileAfterSeconds seconds " +
                'after each logged request. IIS logs a request when it finishes, so ' +
                'its page is often compiled before the log time.')
        }
        else {
            $compiledText = Get-CountText $compiledHits.Count 'file' 'files'
            Add-Text -Text ('ASP.NET code compiled around an attack request: ' +
                "$compiledText, a strong sign the attack worked")
            foreach ($folderGroup in @($compiledHits | Group-Object -Property {
                        $_.Info.DirectoryName })) {
                Add-Field -Label '  Folder:' -Value $folderGroup.Name
                $label = '  Files:'
                foreach ($compiledFile in @($folderGroup.Group | Sort-Object Changed)) {
                    $createdText = Format-DeviceTime -Time $compiledFile.Changed
                    $compiledText = "$($compiledFile.Info.Name) ($createdText)"
                    Add-Field -Label $label -Value $compiledText
                    $label = ''
                }
            }
            Add-Detail -Text ("Each file was created from $CompileBeforeSeconds " +
                "seconds before to $CompileAfterSeconds seconds after a logged high " +
                'confidence attack request. IIS logs a request when it finishes.')
        }
        Add-Blank
        $compiledFolderCount = @($compiledResult.Files | ForEach-Object {
                $_.Info.DirectoryName } | Sort-Object -Unique).Count
        if ($repeatGroups.Count -eq 0) {
            Add-Text -Text 'Pages compiled again and again: none found'
            Add-Detail -Text ('Counted the App_Web files created in the period for ' +
                'each page in the Temporary ASP.NET Files folders. ' +
                "$RepeatCompileLimit or more versions of one page would be listed.")
        }
        else {
            $pageText = Get-CountText $repeatGroups.Count 'page' 'pages'
            Add-Text -Text ("Pages compiled again and again: $pageText, a strong " +
                'sign of the attack')
            foreach ($group in $repeatGroups) {
                $versionText = Get-CountText $group.Count 'version' 'versions'
                Add-Field -Label '  Page:' -Value "$($group.Fields.Page) ($versionText)"
                Add-Field -Label '  Folder:' -Value $group.Fields.Folder
                $firstText = Format-DeviceTime -Time $group.First
                $lastText = Format-DeviceTime -Time $group.Last
                Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
                if ($group -ne $repeatGroups[-1]) {
                    Add-Blank
                }
            }
            Add-Detail -Text ('Each attack request can compile a new version of the ' +
                'page. A page normally compiles again only after its files or ' +
                'settings change.')
        }
        if ($compiledResult.StoppedEarly) {
            Add-Detail -Text ("The compiled file search stopped after $FolderScanLimit " +
                'files, so some folders were not checked.')
        }
        Add-Blank
        $securityLog = $processResult.Logs[0]
        $sysmonLog = $processResult.Logs[1]
        $auditOn = ($securityLog.Found -and $securityLog.Read -gt 0)
        $noParentField = ($auditOn -and $securityLog.NoParent -ge $securityLog.Read)
        $usableSources = [System.Collections.Generic.List[string]]::new()
        if ($auditOn -and -not $noParentField) {
            $usableSources.Add('Security event 4688')
        }
        if ($sysmonLog.Found) {
            $usableSources.Add('Sysmon event 1')
        }
        if ($processHits -gt 0) {
            $timesText = Get-CountText $processHits 'time' 'times'
            Add-Text -Text ("IIS starting command tools: $timesText, a strong sign of " +
                'compromise')
            Add-ProcessGroups -Groups $processGroups
        }
        elseif ($usableSources.Count -eq 0) {
            Add-Text -Text 'IIS starting command tools: could not be checked'
            if ($noParentField) {
                Add-Detail -Text ('Event 4688 on this Windows version does not record ' +
                    'the parent process (added in Windows 10 and Server 2016) and ' +
                    'Sysmon is not installed. Use your EDR to review w3wp.exe ' +
                    'child processes.')
            }
            else {
                Add-Detail -Text ('Process creation auditing (event 4688) is off and ' +
                    'Sysmon is not installed, so Windows kept no record. Use ' +
                    'your EDR to review w3wp.exe child processes.')
            }
        }
        else {
            Add-Text -Text 'IIS starting command tools: none found'
            Add-Detail -Text ("Searched $($usableSources -join ' and ') for w3wp.exe, " +
                'or a .NET compiler, starting cmd, PowerShell, whoami, net, netstat, ' +
                'findstr or other command tools. Parent paths are matched without ' +
                'regard to case.')
        }
        foreach ($eventLog in $processResult.Logs) {
            if (-not $eventLog.Found -or ($eventLog.LogName -eq 'Security' -and
                    -not $auditOn)) {
                continue
            }
            $reachParams = @{ LogName = $eventLog.LogName; Oldest = $eventLog.Oldest
                StartTime = $startTime }
            Add-LogReachNote @reachParams
            if ($eventLog.StoppedEarly) {
                $stopParams = @{ Label = $eventLog.Label; Reached = $eventLog.Reached }
                Add-Detail -Text (Get-StopText @stopParams)
            }
            if ($eventLog.Unreadable -gt 0) {
                Add-Detail -Text ((Get-CountText $eventLog.Unreadable 'event' 'events') +
                    " in the $($eventLog.LogName) log could not be read and were " +
                    'skipped.')
            }
            if ($eventLog.NoParent -gt 0 -and -not $noParentField) {
                Add-Detail -Text ((Get-CountText $eventLog.NoParent 'event' 'events') +
                    " in the $($eventLog.LogName) log had no parent process and " +
                    'could not be checked.')
            }
        }
        if ($markerGroups.Count -gt 0) {
            Add-Blank
            Add-Text -Text 'Exploit command lines: found, a strong sign of compromise'
            foreach ($group in $markerGroups) {
                $timesText = Get-CountText $group.Count 'time' 'times'
                Add-Field -Label '  Marker:' -Value "$($group.Fields.Name) ($timesText)"
                $firstText = Format-DeviceTime -Time $group.First
                $lastText = Format-DeviceTime -Time $group.Last
                Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
            }
        }
        if ($reviewGroups.Count -gt 0) {
            Add-Blank
            $reviewCount = ($reviewGroups | Measure-Object -Property Count -Sum).Sum
            Add-Text -Text ('IIS starting the VB.NET compiler: ' +
                (Get-CountText $reviewCount 'time' 'times') + ' (review)')
            Add-ProcessGroups -Groups $reviewGroups
            Add-Detail -Text ('Sites built with Visual Basic pages start vbc.exe on ' +
                'their own. If no site uses Visual Basic, treat this as a sign of the ' +
                'attack.')
        }
        Add-Blank
        if (-not $viewStateResult.Checked) {
            Add-Text -Text ('ViewState verification failures: not checked (no ASP.NET ' +
                'event source in the Application log)')
        }
        elseif ($viewStateGroups.Count -eq 0) {
            Add-Text -Text 'ViewState verification failures: none found'
            Add-Detail -Text 'Searched the Application log for ASP.NET event code 4009.'
        }
        else {
            $failureCount = ($viewStateGroups | Measure-Object -Property Count -Sum).Sum
            Add-Text -Text ('ViewState verification failures: ' +
                (Get-CountText $failureCount 'event' 'events') + ' (event code 4009)')
            foreach ($group in $viewStateGroups) {
                $timesText = Get-CountText $group.Count 'time' 'times'
                $pathText = "$($group.Fields.Path) ($timesText)"
                Add-Field -Label '  Application:' -Value $pathText
                $firstText = Format-DeviceTime -Time $group.First
                $lastText = Format-DeviceTime -Time $group.Last
                Add-Field -Label '  First:' -Value "$firstText    Last: $lastText"
            }
            Add-Detail -Text ('Repeated failures can mean someone is trying a stolen ' +
                'or leaked machine key.')
        }
        if ($viewStateResult.StoppedEarly) {
            $stopParams = @{ Label = 'ViewState'; Reached = $viewStateResult.Reached }
            Add-Detail -Text (Get-StopText @stopParams)
        }
        if ($viewStateResult.Unreadable -gt 0) {
            $unreadableCount = $viewStateResult.Unreadable
            Add-Detail -Text ((Get-CountText $unreadableCount 'event' 'events') +
                ' in the Application log could not be read and were skipped.')
        }
        Add-Blank
        $tempFolderText = $tempRoots -join ', '
        if ($tempFiles.Count -eq 0) {
            Add-Text -Text 'Temp folders: no new program, script or pool-owned files'
            Add-Detail -Text ("Searched $tempFolderText for o_ output files, gp.exe, " +
                'new .exe, .dll, .bat, .cmd and .ps1 files, and any new file owned by ' +
                'an IIS application pool.')
        }
        else {
            $tempLabel = $infoText
            if ($tempAlways.Count -gt 0) {
                $tempLabel = 'to review'
            }
            $tempText = Get-CountText $tempFiles.Count 'new file' 'new files'
            Add-Text -Text "Temp folders: $tempText $tempLabel"
            foreach ($folderGroup in @($tempFiles | Group-Object -Property {
                        $_.Info.DirectoryName })) {
                Add-Field -Label '  Folder:' -Value $folderGroup.Name
                $label = '  Files:'
                foreach ($tempFile in $folderGroup.Group) {
                    $fileText = ("$($tempFile.Info.Name) (" +
                        (Format-FileSize -Bytes $tempFile.Info.Length) + ', ' +
                        (Format-DeviceTime -Time $tempFile.Changed) + ')')
                    if ($tempFile.Owner -ne '') {
                        $fileText = "$fileText, owner $($tempFile.Owner)"
                    }
                    if ($tempFile.IsAttackName) {
                        $fileText = "$fileText, a file name seen in the attack"
                    }
                    Add-Field -Label $label -Value $fileText
                    $label = ''
                }
            }
            if (-not $attackSignal) {
                Add-Detail -Text ('No attack signal was found, so only files named ' +
                    'like the attack output count as a warning.')
            }
        }
        if ($tempResult.StoppedEarly) {
            Add-Detail -Text ("The Temp folder search stopped after $FolderScanLimit " +
                'files, so some folders were not checked.')
        }
        Add-Blank
        if ($null -eq $fileResult) {
            Add-Text -Text ('New or changed web files: not checked (no classic ASP.NET ' +
                'site folders).')
        }
        elseif ($fileResult.FileCount -eq 0) {
            Add-Text -Text 'New or changed web files: none found'
            $folderCountText = Get-CountText $webRoots.Count 'folder' 'folders'
            Add-Detail -Text ('Searched .aspx, .ashx, .asmx, .asax, .ascx, .svc, ' +
                '.config, .dll, .asp, .cshtml, .vbhtml, .exe, .bat, .cmd and .ps1 ' +
                "files in $folderCountText of every virtual directory.")
        }
        else {
            $changedText = Get-CountText $fileResult.FileCount 'file' 'files'
            Add-Text -Text ("New or changed web files: $changedText $infoText " +
                '(compare with your own changes and updates)')
            foreach ($folderPath in $fileResult.Folders.Keys) {
                $entry = $fileResult.Folders[$folderPath]
                Add-Field -Label '  Folder:' -Value $folderPath
                Add-Field -Label '  Files:' -Value ($entry.Names -join ', ')
                $firstText = Format-DeviceTime -Time $entry.First
                $lastText = Format-DeviceTime -Time $entry.Last
                Add-Field -Label '  Changed:' -Value "$firstText to $lastText"
            }
        }
        if ($null -ne $fileResult -and $fileResult.StoppedEarly) {
            Add-Detail -Text ("The file search stopped after $WebFileScanLimit files, " +
                'so some folders were not checked.')
        }

        # Section: persistence.
        Add-Section 'Persistence'
        Add-Text -Text ("Changes attackers make to keep access, from $startText to " +
            "$endText. Updates and your own admins make these changes too, so " +
            'compare them with your own work before acting.')
        if (-not $attackSignal) {
            Add-Text -Text ('No attack signal was found, so these are listed for ' +
                'information only. Only an IIS module outside the usual folders ' +
                'counts as a warning.')
        }
        Add-Blank
        $listParams = @{ Title = 'Local accounts created'; Table = $persistence.Accounts
            Label = 'Account'; SearchedText = 'Security event 4720' }
        Add-PersistenceList @listParams -Suffix $infoText
        Add-Blank
        $listParams = @{ Title = 'Added to Administrators'; Table = $persistence.Admins
            Label = 'Member'
            SearchedText = 'Security event 4732 for the Administrators group' }
        Add-PersistenceList @listParams -Suffix $infoText
        Add-Blank
        $listParams = @{ Title = 'Services installed'; Table = $persistence.Services
            Label = 'Service'; SearchedText = 'System event 7045' }
        Add-PersistenceList @listParams -Suffix $infoText
        Add-Blank
        $taskSearch = ('Security event 4698 and the task files in ' +
            (Join-Path -Path $env:windir -ChildPath 'System32\Tasks'))
        $listParams = @{ Title = 'Scheduled tasks created'; Table = $persistence.Tasks
            Label = 'Task'; SearchedText = $taskSearch }
        Add-PersistenceList @listParams -Suffix $infoText
        Add-Blank
        if ($persistence.Modules.Count -eq 0) {
            Add-Text -Text 'IIS global modules: none outside the usual folders or changed'
            $moduleCount = $persistence.ModuleCount
            $moduleText = Get-CountText $moduleCount 'global module' 'global modules'
            Add-Detail -Text ("Checked $moduleText in applicationHost.config against " +
                'the Windows inetsrv, .NET Framework and Program Files\IIS folders.')
        }
        else {
            $moduleText = Get-CountText $persistence.Modules.Count 'module' 'modules'
            $moduleLabel = $infoText
            if ($outsideModules.Count -gt 0) {
                $moduleLabel = 'to review'
            }
            Add-Text -Text "IIS global modules: $moduleText $moduleLabel"
            foreach ($module in $persistence.Modules) {
                Add-Field -Label '  Module:' -Value $module.Name
                Add-Field -Label '  File:' -Value $module.Path
                Add-Field -Label '  Reason:' -Value $module.Reason
                if ($module -ne $persistence.Modules[-1]) {
                    Add-Blank
                }
            }
        }
        $hasReachNote = ($persistence.StoppedEarly -or $persistence.Unreadable -gt 0 -or
            ($null -ne $persistence.SecurityOldest -and
                $persistence.SecurityOldest -gt $startTime) -or
            ($null -ne $persistence.SystemOldest -and
                $persistence.SystemOldest -gt $startTime))
        if ($hasReachNote) {
            Add-Blank
        }
        if ($null -ne $persistence.SecurityOldest -and
            $persistence.SecurityOldest -gt $startTime) {
            $reachParams = @{ LogName = 'Security'; Oldest = $persistence.SecurityOldest
                StartTime = $startTime }
            Add-LogReachNote @reachParams
        }
        if ($null -ne $persistence.SystemOldest -and
            $persistence.SystemOldest -gt $startTime) {
            $reachParams = @{ LogName = 'System'; Oldest = $persistence.SystemOldest
                StartTime = $startTime }
            Add-LogReachNote @reachParams
        }
        foreach ($stop in $persistence.Stops) {
            $stopParams = @{ Label = $stop.Label; Reached = $stop.Reached }
            Add-Detail -Text (Get-StopText @stopParams)
        }
        if ($persistence.TaskStopped) {
            Add-Detail -Text ("The task file search stopped after $FolderScanLimit " +
                'files, so some tasks may not be listed.')
        }
        if ($persistence.Unreadable -gt 0) {
            Add-Detail -Text ((Get-CountText $persistence.Unreadable 'event' 'events') +
                ' in the Security and System logs could not be read and were skipped.')
        }
    }

    # Decide the verdict.
    $failures = [System.Collections.Generic.List[string]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $statusParts = [System.Collections.Generic.List[string]]::new()
    $netPatched = ($netStatus -eq 'Patched')
    $missingNetKbs = @($netBlocks | Where-Object { $_.InUse -gt 0 -and $_.Rank -ge 4 -and
            $_.Kb -ne '' } | ForEach-Object { $_.Kb } | Sort-Object -Unique)
    if ($isExposed) {
        switch ($netStatus) {
            'NoFix' {
                $failures.Add(("$deviceName is vulnerable to NemesIIS ($NemesCve) and " +
                        'Microsoft has no fix for this Windows or .NET version.'))
                $statusParts.Add('NemesIIS vulnerable, no fix for this OS')
            }
            'Missing' {
                $failures.Add("$deviceName is vulnerable to NemesIIS ($NemesCve).")
                $statusParts.Add('NemesIIS vulnerable')
                foreach ($kb in $missingNetKbs) {
                    $statusParts.Add("$kb missing")
                }
            }
            'Unknown' {
                $warnings.Add("The NemesIIS fix ($NemesCve) could not be confirmed.")
                $statusParts.Add('NemesIIS fix not confirmed')
            }
            'RestartNeeded' {
                $warnings.Add('The NemesIIS fix is installed but needs a restart.')
                $statusParts.Add('NemesIIS fix needs restart')
            }
            'RestartUnconfirmed' {
                $warnings.Add(('The NemesIIS fix is installed, but a restart after it ' +
                        'could not be confirmed because Windows records only its date.'))
                $statusParts.Add('NemesIIS restart not confirmed')
            }
        }
    }
    if ($processHits -gt 0) {
        $timesText = Get-CountText $processHits 'time' 'times'
        $failures.Add(("IIS started command tools $timesText, a strong sign of " +
                'compromise.'))
        $statusParts.Add('IIS ran command tools')
    }
    if ($compiledHits.Count -gt 0) {
        $failures.Add(('ASP.NET compiled code around the time of attack requests ' +
                "($(Get-CountText $compiledHits.Count 'file' 'files')), so the attack " +
                'likely worked.'))
        $statusParts.Add('attack code compiled')
    }
    if ($markerGroups.Count -gt 0 -and $processHits -eq 0) {
        $failures.Add('Process logs show command lines that only the exploit uses.')
        $statusParts.Add('exploit command lines')
    }
    if ($repeatGroups.Count -gt 0) {
        $topGroup = @($repeatGroups | Sort-Object -Property Count -Descending)[0]
        $warnings.Add(("ASP.NET compiled $($topGroup.Fields.Page) " +
                (Get-CountText $topGroup.Count 'time' 'times') + ' in the period, a ' +
                'strong sign of the attack.'))
        $statusParts.Add('repeated page compiles')
    }
    $failGroups = @($highW3c | Where-Object { $_.Fails })
    $passGroups = @($highW3c | Where-Object { -not $_.Fails })
    if ($failGroups.Count -gt 0) {
        $failCount = ($failGroups | Measure-Object -Property Count -Sum).Sum
        $noun = 'high confidence attack request'
        $requestText = Get-CountText $failCount $noun "${noun}s"
        if (-not $fixKnown) {
            $reasonText = 'while the NemesIIS fix was not active'
        }
        elseif ($null -eq $fixActiveUtc) {
            $reasonText = ('and the time the NemesIIS fix took effect could not be ' +
                'determined')
        }
        else {
            $reasonText = ('that arrived before the NemesIIS fix took effect at ' +
                (Format-DeviceTime -Time $fixActiveUtc))
        }
        $failures.Add("The IIS logs show $requestText $reasonText.")
        $statusParts.Add("$failCount attack hits before fix")
    }
    if ($passGroups.Count -gt 0) {
        $passCount = ($passGroups | Measure-Object -Property Count -Sum).Sum
        $noun = 'high confidence attack request'
        $requestText = Get-CountText $passCount $noun "${noun}s"
        $warnings.Add(("The IIS logs show $requestText after the fix took effect or " +
                'on sites without classic ASP.NET.'))
        $statusParts.Add("$passCount attack hits")
    }
    if ($lowW3c.Count -gt 0) {
        $lowCount = ($lowW3c | Measure-Object -Property Count -Sum).Sum
        $noun = 'low confidence request'
        $lowText = Get-CountText $lowCount $noun "${noun}s"
        $warnings.Add("The IIS logs show $lowText to review.")
        $statusParts.Add("$lowCount low confidence hits")
    }
    if ($errorGroups.Count -gt 0) {
        $errorCount = ($errorGroups | Measure-Object -Property Count -Sum).Sum
        $warnings.Add(('The HTTP.sys error logs show ' +
                (Get-CountText $errorCount 'request' 'requests') +
                ' matching the attack patterns.'))
        $statusParts.Add('HTTPERR hits')
    }
    if ($bleedGroups.Count -gt 0) {
        $clientText = Get-CountText $bleedGroups.Count 'client' 'clients'
        $warnings.Add("The IIS logs show $clientText probing for iis2bleed.")
        $statusParts.Add('iis2bleed probing')
    }
    switch ($bleedStatus) {
        'Missing' {
            $warnings.Add("The iis2bleed fix ($BleedCve) is missing.")
            $statusParts.Add("iis2bleed $($bleedFix.Kb) missing")
        }
        'RestartPending' {
            $warnings.Add(("The iis2bleed fix ($BleedCve) is installed but needs a " +
                    'restart.'))
            $statusParts.Add('iis2bleed fix needs restart')
        }
        'NotListed' {
            $warnings.Add(("Microsoft lists no iis2bleed fix ($BleedCve) for " +
                    "$($os.Caption)."))
            $statusParts.Add('iis2bleed no fix listed')
            if (($http2Enabled -or $http3Enabled) -and $hasHardKey) {
                $warnings.Add(('HTTP/2 or HTTP/3 is on and a hard-coded machine key ' +
                        'exists, which iis2bleed can expose.'))
                $statusParts.Add('HTTP/2 on with hard-coded key')
            }
        }
    }
    if ($iisInstalled -and $null -eq $appHost.Xml) {
        $warnings.Add(('The IIS configuration could not be read, so sites were not ' +
                'checked.'))
        $statusParts.Add('IIS config unreadable')
    }
    if ($reviewGroups.Count -gt 0) {
        $warnings.Add('IIS started the VB.NET compiler, which needs a review.')
        $statusParts.Add('vbc.exe review')
    }
    if ($viewStateGroups.Count -gt 0) {
        $warnings.Add('ASP.NET logged ViewState verification failures.')
        $statusParts.Add('ViewState failures')
    }
    if ($attackSignal -and $tempFiles.Count -gt 0) {
        $warnings.Add(((Get-CountText $tempFiles.Count 'new file' 'new files') +
                ' in the Temp folders should be reviewed.'))
        $statusParts.Add('Temp files')
    }
    elseif ($tempAlways.Count -gt 0) {
        $warnings.Add(((Get-CountText $tempAlways.Count 'file' 'files') +
                ' in the Temp folders are named like the attack output.'))
        $statusParts.Add('attack file names in Temp')
    }
    if ($attackSignal -and $null -ne $fileResult -and $fileResult.FileCount -gt 0) {
        $warnings.Add(((Get-CountText $fileResult.FileCount 'web file' 'web files') +
                ' changed in the last ' + (Get-CountText $lookbackDays 'day' 'days') +
                ' and should be reviewed.'))
        $statusParts.Add('web files changed')
    }
    if ($attackSignal -and $persistCount -gt 0) {
        $noun = 'persistence change'
        $persistText = Get-CountText $persistCount $noun "${noun}s"
        $warnings.Add("$persistText should be reviewed.")
        $statusParts.Add('persistence changes')
    }
    elseif ($outsideModules.Count -gt 0) {
        $noun = 'IIS global module'
        $moduleText = Get-CountText $outsideModules.Count $noun "${noun}s"
        $warnings.Add("IIS loads $moduleText from outside the Windows and IIS folders.")
        $statusParts.Add('IIS module outside inetsrv')
    }

    # Build the guidance for the What To Do section.
    $unpatchedAt = ($isExposed -and -not $netPatched)
    $compromised = ($processHits -gt 0 -or $compiledHits.Count -gt 0 -or
        $markerGroups.Count -gt 0)
    $osHasFix = ($build -ge 14393 -and
        @($NetUpdateKbs.Keys | Where-Object { $_ -like "$build|*" }).Count -gt 0)
    if ($isExposed -and $netStatus -eq 'NoFix' -and $osHasFix) {
        $actions.Add((".NET Framework $net4Label has no NemesIIS fix. Upgrade to .NET " +
                'Framework 4.8 or later, install the December 2026 .NET update and ' +
                "restart $deviceName. Until then, keep it off the internet."))
    }
    elseif ($isExposed -and $netStatus -eq 'NoFix') {
        $actions.Add(("Microsoft has no NemesIIS fix for $($os.Caption). Remove " +
                "$deviceName from internet exposure now and move its ASP.NET sites to " +
                'a supported Windows version.'))
    }
    if ($isExposed -and $netStatus -eq 'Missing') {
        $kbList = $missingNetKbs -join ' and '
        $actionText = "Install $kbList and restart $deviceName."
        if ($bleedStatus -eq 'Missing') {
            $actionText = ("Install $kbList (.NET) and $($bleedFix.Kb) (Windows), then " +
                "restart $deviceName.")
        }
        elseif ($bleedStatus -eq 'RestartPending') {
            $actionText = "$actionText That restart also activates $($bleedFix.Kb)."
        }
        $actions.Add("$actionText Patching is the only full fix for NemesIIS.")
    }
    elseif ($bleedStatus -eq 'Missing') {
        $actions.Add(("Install $($bleedFix.Kb) (Windows cumulative update) and restart " +
                "$deviceName to fix iis2bleed."))
    }
    elseif ($netStatus -eq 'RestartNeeded' -or $bleedStatus -eq 'RestartPending') {
        $actions.Add(("Restart $deviceName to finish the installed updates, then run " +
                'this audit again.'))
    }
    elseif (-not $isExposed -and $netBlocks.Count -gt 0 -and
        @($netBlocks | Where-Object { $_.Rank -ge 4 }).Count -gt 0) {
        $idleKbs = @($netBlocks | Where-Object { $_.Kb -ne '' } |
                ForEach-Object { $_.Kb } | Sort-Object -Unique) -join ' and '
        if ($idleKbs -ne '') {
            $actions.Add(("No site uses classic ASP.NET today, but install $idleKbs " +
                    'anyway so turning it on later does not expose this device.'))
        }
    }
    if ($isExposed -and $netStatus -eq 'RestartUnconfirmed') {
        $actions.Add(("Check that $deviceName restarted after the .NET update was " +
                'installed. Windows records only the install date, and the last ' +
                'restart was on that same day. If unsure, restart it and run this ' +
                'audit again.'))
    }
    if ($repeatGroups.Count -gt 0) {
        $firstCompile = @($repeatGroups | Sort-Object -Property First)[0].First
        $actions.Add(('ASP.NET compiled the same page again and again, a strong ' +
                'sign of the attack. Hunt w3wp.exe child processes and new files in ' +
                "your EDR from $(Format-DeviceTime -Time $firstCompile), and " +
                'check the IIS logs for that time.'))
    }
    $unconfirmed = @($netBlocks | Where-Object { $_.InUse -gt 0 -and $_.Rank -eq 3 -and
            $null -ne $_.File })
    foreach ($block in $unconfirmed) {
        $actions.Add(("Check that $($block.Kb) installed fully: it is recorded as " +
                "installed, but System.Web.dll is still $($block.File.Version). Repair " +
                'or reinstall the update if the file does not change.'))
    }
    if ($unpatchedAt) {
        $legacyApps = @($classicApps | Where-Object {
                $_.Runtime -eq 'v4.0' -and $_.Legacy.State -ne 'Off' })
        if ($legacyApps.Count -gt 0) {
            $appNames = @($legacyApps | ForEach-Object { Get-AppName $_ }) -join ', '
            $actions.Add(('Until patched, turning off legacy path handling in the ' +
                    "web.config of $appNames may reduce the risk. Vendors believe the " +
                    'attack depends on it, but this is not confirmed, so also block ' +
                    'internet access to the sites. Test first, as it changes how file ' +
                    'paths are read.'))
        }
        $oldApps = @($classicApps | Where-Object { $_.Runtime -eq 'v2.0' })
        if ($oldApps.Count -gt 0) {
            $appNames = @($oldApps | ForEach-Object { Get-AppName $_ }) -join ', '
            $actions.Add(('Legacy path handling cannot be turned off for the .NET 3.5 ' +
                    "applications $appNames. Patch them or take them offline."))
        }
    }
    $bleedOpen = ($bleedStatus -eq 'Missing' -or $bleedStatus -eq 'RestartPending')
    if ($bleedOpen -and $http2Enabled) {
        $actions.Add(('Until the Windows update is active, iis2bleed can be blocked by ' +
                'turning off HTTP/2 and HTTP/3 in HTTP.sys. That needs a restart and ' +
                'breaks gRPC.'))
    }
    if ($bleedStatus -eq 'NotListed') {
        $notListedText = ("Microsoft lists no iis2bleed fix for $($os.Caption). Plan a " +
            'move to a Windows version with a fix.')
        if ($http2Enabled -or $http3Enabled) {
            $notListedText = ("$notListedText Until then, consider turning off HTTP/2 " +
                'and HTTP/3 in HTTP.sys, which needs a restart and breaks gRPC.')
        }
        $actions.Add($notListedText)
    }
    if ($compromised) {
        $startCandidates = [System.Collections.Generic.List[datetime]]::new()
        foreach ($group in @($processGroups) + @($markerGroups)) {
            $startCandidates.Add($group.First.ToUniversalTime())
        }
        foreach ($group in $failGroups) {
            $startCandidates.Add($group.First)
        }
        foreach ($compiledFile in $compiledHits) {
            $startCandidates.Add($compiledFile.Info.CreationTimeUtc)
        }
        $huntStart = @($startCandidates | Sort-Object)[0]
        $actions.Add(("Treat $deviceName as compromised. Isolate it and hunt w3wp.exe " +
                'child processes and new files in your EDR from ' +
                "$(Format-DeviceTime -Time $huntStart)."))
        $plainNames = @($applications | Where-Object { $_.Secrets -eq 'Plain' } |
                ForEach-Object { Get-AppName $_ })
        $rotateText = ('Rotate the machine keys of every ASP.NET application, ' +
            'hard-coded or auto-generated, the passwords of the application pool and ' +
            'service accounts')
        if ($plainNames.Count -gt 0) {
            $rotateText = ("$rotateText, and the connection string passwords in the " +
                "web.config of $($plainNames -join ', ')")
        }
        $actions.Add("$rotateText. Attackers read these once they run code.")
    }
    $allHighGroups = @($highW3c) + @($errorGroups | Where-Object {
            $_.Patterns | Where-Object { $HighPatterns.Contains($_) -or
                    $_ -eq $OutputFileName } })
    if (-not $compromised -and $allHighGroups.Count -gt 0) {
        $firstHit = @($allHighGroups | Sort-Object -Property First)[0].First
        $sourceIps = @($allHighGroups | ForEach-Object { $_.ClientIp } |
                Sort-Object -Unique) -join ', '
        $actions.Add(("Review the attack requests from $sourceIps and block them at " +
                'the firewall. Hunt w3wp.exe child processes in your EDR from ' +
                "$(Format-DeviceTime -Time $firstHit), because a 200 reply alone does " +
                'not show whether it worked.'))
    }
    if ($lowW3c.Count -gt 0) {
        $sourceIps = @($lowW3c | ForEach-Object { $_.ClientIp } |
                Sort-Object -Unique) -join ', '
        $actions.Add(("Look over the low confidence requests from $sourceIps. They are " +
                'often normal traffic and need action only alongside other signs.'))
    }
    if ($bleedGroups.Count -gt 0) {
        $actions.Add(('A client probed for iis2bleed. Treat any machine key or ' +
                'password in web.config as possibly exposed.'))
    }
    if ($viewStateGroups.Count -gt 0) {
        $actions.Add(('Check the ViewState failures listed above. Repeated failures ' +
                'from outside can mean someone is trying a stolen machine key.'))
    }
    $keyApps = @($classicApps | Where-Object { $_.HardKey })
    $keyRisk = ($unpatchedAt -or $highW3c.Count -gt 0 -or $bleedGroups.Count -gt 0 -or
        $bleedStatus -eq 'Missing' -or $viewStateGroups.Count -gt 0 -or
        ($bleedStatus -eq 'NotListed' -and ($http2Enabled -or $http3Enabled)))
    if (-not $compromised -and $keyRisk -and
        ($keyApps.Count -gt 0 -or $serverKeyFiles.Count -gt 0)) {
        $keyNames = [System.Collections.Generic.List[string]]::new()
        foreach ($keyApp in $keyApps) {
            $keyNames.Add((Get-AppName $keyApp))
        }
        if ($serverKeyFiles.Count -gt 0) {
            $keyNames.Add('the server-wide config')
        }
        $actions.Add(('After patching, replace the hard-coded machine key in ' +
                ($keyNames -join ', ') + ', because attackers steal these. Sign-ins ' +
                'reset, and web farms need the same new key on every node.'))
    }
    if ($reviewGroups.Count -gt 0) {
        $actions.Add(('Check whether the sites use Visual Basic pages. If none do, ' +
                'treat the vbc.exe starts by IIS as a sign of the attack.'))
    }
    if ($attackSignal -and $tempFiles.Count -gt 0) {
        $actions.Add(('Check the new files in the Temp folders listed above against ' +
                'your own installs and updates. Files owned by an application pool or ' +
                'named like the attack output need a closer look.'))
    }
    elseif ($tempAlways.Count -gt 0) {
        $attackNames = @($tempAlways | ForEach-Object { $_.Info.Name } |
                Sort-Object -Unique) -join ', '
        $actions.Add(("Check $attackNames in the Temp folders. These names match the " +
                'files the attack leaves behind.'))
    }
    if ($attackSignal -and $null -ne $fileResult -and $fileResult.FileCount -gt 0) {
        $actions.Add(('Check the changed web files listed above against your own ' +
                'deployments and updates. Unknown .aspx, .ashx or .asp files can be ' +
                'web shells.'))
    }
    if ($attackSignal -and $persistCount -gt 0) {
        $actions.Add(('Check the accounts, services, tasks and modules listed under ' +
                'Persistence against your own changes. Anything unknown can be an ' +
                "attacker's way back in."))
    }
    elseif ($outsideModules.Count -gt 0) {
        $actions.Add(('Check the IIS global modules listed under Persistence that load ' +
                'from outside the Windows and IIS folders. An unknown module runs ' +
                'inside every IIS worker process.'))
    }
    if ($actions.Count -eq 0) {
        if ($iisInstalled) {
            $actions.Add(('No action needed. Keep the December 2026 .NET Framework and ' +
                    'Windows updates installed.'))
        }
        else {
            $actions.Add('No action needed. IIS is not installed on this device.')
        }
    }

    # Section: what to do.
    Add-Section 'What To Do'
    for ($i = 0; $i -lt $actions.Count; $i++) {
        $number = "$($i + 1). "
        Add-Text -Text ($number + $actions[$i]) -Indent $number.Length
    }

    # Build the verdict line and the status value.
    if ($failures.Count -gt 0) {
        $resultText = 'Result: FAILED. ' + ((@($failures) + @($warnings)) -join ' ')
        $statusLevel = 'FAIL'
        $exitCode = 1
    }
    elseif ($warnings.Count -gt 0) {
        $resultText = 'Result: WARNING. ' + ($warnings -join ' ')
        $statusLevel = 'WARN'
        $exitCode = 0
    }
    else {
        if (-not $iisInstalled) {
            $okText = ("Not affected. IIS is not installed, so NemesIIS and iis2bleed " +
                "cannot reach $deviceName.")
            $statusParts.Add('not affected, no IIS')
        }
        elseif (-not $isExposed) {
            $okText = ('Not exposed to NemesIIS. No IIS site uses classic ASP.NET, the ' +
                'iis2bleed fix is installed, and no signs of exploitation were found ' +
                "since $startText.")
            $statusParts.Add('no classic ASP.NET, no attack signs')
        }
        else {
            $okText = ("$deviceName is patched for NemesIIS and iis2bleed, and no " +
                "signs of exploitation were found since $startText.")
            $statusParts.Add('patched, no attack signs')
        }
        $resultText = "Result: OK. $okText"
        $statusLevel = 'OK'
        $exitCode = 0
    }
    $statusParts.Add($stamp)
    $statusValue = "${statusLevel}: " + ($statusParts -join ' | ')
    if ($statusValue.Length -gt 255) {
        $statusValue = "${statusLevel}: see script output | $stamp"
    }

    # Print the verdict, then the report. Color only helps at a console.
    $resultColor = @{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red' }[$statusLevel]
    if (-not $script:IsRmm) {
        Write-Host ''
    }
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

    # Structured results for -ReportPath and -PassThru.
    if ($ReportPath -ne '' -or $PassThru) {
        $fixActiveText = ''
        if ($null -ne $fixActiveUtc) {
            $fixActiveText = $fixActiveUtc.ToString('o')
        }
        $resultName = @{ OK = 'OK'; WARN = 'WARNING'; FAIL = 'FAILED' }[$statusLevel]
        $reportData = [pscustomobject]@{
            ComputerName       = $deviceName
            CheckedAt          = $reportTime.ToString('o')
            Cves               = @($NemesCve, $BleedCve)
            Result             = $resultName
            Failures           = @($failures)
            Warnings           = @($warnings)
            Actions            = @($actions)
            IisInstalled       = $iisInstalled
            ClassicAspNetSites = @($classicSiteNames | Where-Object { $_ })
            NemesIISFix        = $netStatus
            NemesIISFixActive  = $fixActiveText
            Iis2bleedFix       = $bleedStatus
            AttackSignal       = [bool]$attackSignal
            HighConfidenceClients = @($highW3c | Where-Object { $_ }).Count
            LowConfidenceClients  = @($lowW3c | Where-Object { $_ }).Count
            HttpErrorClients      = @($errorGroups | Where-Object { $_ }).Count
            CompiledAttackCode = @($compiledHits | Where-Object { $_ }).Count
            RepeatedCompiles   = @($repeatGroups | Where-Object { $_ }).Count
            CommandToolStarts  = [int]$processHits
            LookbackDays       = $lookbackDays
            Status             = $statusValue
        }
        if ($ReportPath -ne '') {
            try {
                $reportJson = $reportData | ConvertTo-Json -Depth 6
                Set-Content -LiteralPath $ReportPath -Value $reportJson -Encoding UTF8
                Write-Host ''
                $saveText = "Report saved: $ReportPath"
                foreach ($savedLine in (Get-WrappedLines -Text $saveText -Indent 2)) {
                    Write-Host $savedLine
                }
            }
            catch {
                Write-Host ''
                $saveText = "Report save failed: $($_.Exception.Message)"
                foreach ($savedLine in (Get-WrappedLines -Text $saveText -Indent 2)) {
                    Write-Host $savedLine
                }
            }
        }
        if ($PassThru) {
            Write-Output $reportData
        }
    }

    # One-line status an RMM can copy into a custom field, always the last line.
    Write-Host ''
    Write-Host "Status: $statusValue"
}
catch {
    $errorText = ('Result: FAILED. The audit stopped with an error and did not ' +
        "finish: $($_.Exception.Message)")
    foreach ($errorLine in (Get-WrappedLines -Text $errorText -Indent 8)) {
        Write-Host $errorLine
    }
    Write-Host ''
    Write-Host "Status: FAIL: NemesIIS audit error | see script output | $stamp"
    $exitCode = 1
}
finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}

# Exit 1 when vulnerable, compromised, or the audit failed.
exit $exitCode
