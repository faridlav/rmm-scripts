# Check-NemesIISPatches.ps1
# Checks Windows Update for the December 2026 updates that fix NemesIIS
# (CVE-2026-142748) and the related IIS flaws (CVE-2026-105519 and iis2bleed).
# Read-only. Works on Windows servers and workstations. Run as administrator
# or SYSTEM. Exit code 0 means both updates are in place, 1 means they are not
# or could not be checked. An uninstalled update does not count.

# .NET Framework update for NemesIIS, by Windows build and .NET version.
$netKbs = @{
    '14393|3.5' = 'KB5134786'; '14393|4.7'   = 'KB5134786'; '14393|4.8'   = 'KB5137295'
    '17763|4.7' = 'KB5137290'; '17763|4.8'   = 'KB5137289'
    '19044|4.8' = 'KB5137288'; '19044|4.8.1' = 'KB5137285'
    '19045|4.8' = 'KB5137288'; '19045|4.8.1' = 'KB5137285'
    '20348|4.8' = 'KB5137287'; '20348|4.8.1' = 'KB5137284'
    '26100|4.8.1' = 'KB5137282'; '26200|4.8.1' = 'KB5137282'; '26300|4.8.1' = 'KB5137299'
    '28000|3.5' = 'KB5138063'; '28000|4.8.1' = 'KB5137297'
}

# Windows update of 12-10-2026 for the IIS flaws. First the build revision that
# includes it, then the KBs that carry it (the update itself, then hotpatches).
$winKbs = @{
    '14393'        = 9784,  'KB5143581'
    '17763'        = 9625,  'KB5143582'
    '19044'        = 7943,  'KB5143583'
    '19045'        = 7943,  'KB5143583'
    '20348'        = 6019,  'KB5143584'
    '26100'        = 10251, 'KB5143579', 'KB5143587', 'KB5143900', 'KB5144098'
    '26200'        = 10251, 'KB5143579', 'KB5143587', 'KB5143900', 'KB5144098'
    '26300'        = 10251, 'KB5143579', 'KB5143587', 'KB5143900', 'KB5144098'
    '26100-Server' = 34034, 'KB5143580', 'KB5143588'
    '28000'        = 3782,  'KB5143578'
}

# What this computer is running.
$cv       = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build    = [int]$cv.CurrentBuild
$revision = [int]$cv.UBR
$os       = Get-CimInstance Win32_OperatingSystem
$isServer = $os.ProductType -ne 1
$ndp      = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$release  = (Get-ItemProperty "$ndp\v4\Full" -ErrorAction SilentlyContinue).Release
$net      = if ($release -ge 533320) { '4.8.1' } elseif ($release -ge 528040) { '4.8' } else { '4.7' }
$hasNet35 = (Get-ItemProperty "$ndp\v3.5" -ErrorAction SilentlyContinue).Install -eq 1

'=== Endpoint Information ==='
"Computer:       $env:COMPUTERNAME"
"Windows:        $($os.Caption), build $build.$revision"
"Type:           $(if ($isServer) { 'Server' } else { 'Workstation' })"
".NET Framework: $net$(if ($hasNet35) { ' and 3.5' })"
"Checked:        $(Get-Date -Format 'MM-dd-yyyy hh:mm tt')"
''

$newestKnownBuild = 28000
if ($build -gt $newestKnownBuild) {
    '=== Result ==='
    "Could not be checked. Windows build $build is newer than this script's update"
    'list. Get the latest version of the script.'
    exit 1
}

$winKey = if ($build -eq 26100 -and $isServer) { '26100-Server' } else { "$build" }
if (-not $winKbs.ContainsKey($winKey)) {
    '=== Result ==='
    "Microsoft lists no fix for Windows build $build. This computer cannot be patched"
    'for these flaws. Upgrade Windows, or keep IIS off the internet.'
    exit 1
}

# Ask Windows Update what is installed and what is still waiting.
$installed    = @(Get-HotFix | ForEach-Object { $_.HotFixID })
$waiting      = @()
$searchWorked = $true
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $total    = $searcher.GetTotalHistoryCount()
    if ($total -gt 0) {
        # History is newest first, so an uninstall is met before the install it
        # undid. Operation 2 is an uninstall.
        $removed = @{}
        foreach ($entry in $searcher.QueryHistory(0, $total)) {
            if ($entry.ResultCode -notin 2, 3) { continue }
            $key = [string]$entry.Title
            if ($key -match 'KB\d{6,8}') { $key = $Matches[0] }
            if ($entry.Operation -eq 2) {
                $removed[$key] = $true
            } elseif (-not $removed.ContainsKey($key)) {
                $installed += $entry.Title
            }
        }
    }
    $waiting = @($searcher.Search('IsInstalled=0').Updates | ForEach-Object { $_.Title })
} catch {
    $searchWorked = $false
}

# Work out the status of one fix from the list of KBs that carry it.
function Get-FixStatus([string[]]$Kbs, [bool]$InBuild) {
    if ($InBuild) { return "Installed. Windows build $build.$revision already includes it." }
    foreach ($kb in $Kbs) {
        if ($installed -match $kb) { return "Installed ($kb)." }
    }
    foreach ($kb in $Kbs) {
        if ($waiting -match $kb) { return "MISSING. Windows Update is offering $kb." }
    }
    return "NOT FOUND. $($Kbs[0]) is not in the update history and is not being offered."
}

$netNeeded = @($netKbs["$build|$net"])
if ($hasNet35 -and $netKbs.ContainsKey("$build|3.5")) { $netNeeded += $netKbs["$build|3.5"] }
$netNeeded = @($netNeeded | Where-Object { $_ } | Select-Object -Unique)

$results = @()
foreach ($kb in $netNeeded) {
    $results += [pscustomobject]@{
        Fix    = 'NemesIIS .NET Framework update'
        Status = Get-FixStatus @($kb) $false
    }
}
if (-not $netNeeded) {
    $results += [pscustomobject]@{
        Fix    = 'NemesIIS .NET Framework update'
        Status = "NOT FOUND. No update is listed for .NET $net on build $build."
    }
}
$fixRevision, $fixKbs = $winKbs[$winKey]
$results += [pscustomobject]@{
    Fix    = 'IIS update of 12-10-2026'
    Status = Get-FixStatus $fixKbs ($revision -ge $fixRevision)
}

'=== Required Updates ==='
foreach ($r in $results) { "$($r.Fix): $($r.Status)" }
''

'=== Result ==='
$notPatched = @($results | Where-Object { $_.Status -notmatch '^Installed' })
if (-not $searchWorked) {
    'Windows Update could not be reached, so only installed hotfixes were checked.'
}
$wu = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
if (Test-Path $wu) {
    'A restart is pending. The fixes are not active until this computer restarts.'
}
if ($notPatched) {
    "Not patched. $($notPatched.Count) of $($results.Count) required updates are missing or not found."
    'A NOT FOUND update may have been replaced by a newer one. Check the update history.'
    exit 1
}
'Patched. Both required updates are installed. They need one full restart to take effect.'
exit 0
