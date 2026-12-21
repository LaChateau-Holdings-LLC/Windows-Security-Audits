# Version: 1.1.0 (provisional thresholds; verify vendor applicability)
# Windows PowerShell 5.1; run as SYSTEM, native architecture.
# Read-only local patch exposure audit; not a compromise detector.
# Ninja condition: result != 0; error notification = 2.
# Exit 0: pass/not applicable; 1: patch/reboot review; 2: incomplete.
# Patch floors retained from original audit; verify against MSRC before production use.
$ErrorActionPreference = 'Stop'
$Name = 'IIS2Bleed'
$CVE = 'CVE-2026-145705'
function Finish($Code, $Status, $Detail) {
    $Detail = ([string]$Detail -replace '[\r\n]+', ' ').Trim()
    Write-Output "$Name $Status host=$env:COMPUTERNAME cve=$CVE exitCode=$Code version=1.1.0 $Detail"
    exit $Code
}
try {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Finish 2 'INCOMPLETE' 'Run using native 64-bit PowerShell'
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if (-not $os -or -not $cv.CurrentBuildNumber) { Finish 2 'INCOMPLETE' 'Missing OS inventory' }
    $build = [int]$cv.CurrentBuildNumber
    if ($null -eq $cv.UBR) { Finish 2 'INCOMPLETE' 'Missing UBR' }
    $ubr = [int]$cv.UBR
    $iis = Get-CimInstance Win32_Service -Filter "Name='W3SVC'"
    $http = Get-CimInstance Win32_SystemDriver -Filter "Name='HTTP'"
    $detail = "os=$($os.Caption) build=$build.$ubr boot=$($os.LastBootUpTime)"
    if (-not $http) { Finish 0 'NO_HTTP_DRIVER' $detail }
    $detail += " http=$($http.State) iisPresent=$([bool]$iis)"
    $server = $os.ProductType -ne 1
    $floor = $null
    switch ($build) {
        14393 { Finish 2 'UNSUPPORTED_OS' "$detail Verify MSRC applicability" }
        17763 { $floor = 9623 }
        19044 { $floor = 7940 }
        19045 { $floor = 7940 }
        20348 { $floor = 6016 }
        26100 { if ($server) { $floor = 34029 } else { $floor = 10248 } }
        26200 { if (-not $server) { $floor = 10248 } }
        26300 { if (-not $server) { $floor = 10248 } }
        28000 { if (-not $server) { $floor = 3779 } }
    }
    if ($null -eq $floor) { Finish 2 'INCOMPLETE' "$detail Unmapped OS; verify MSRC applicability and servicing channel" }
    # A build between the known Hotpatch and standard floors is ambiguous without verified servicing evidence.
    $hotpatchFloor = $null
    if ($build -eq 26100 -and $server) { $hotpatchFloor = 33917 }
    elseif (-not $server -and $build -in 26100,26200,26300) { $hotpatchFloor = 10185 }
    if ($null -ne $hotpatchFloor -and $ubr -ge $hotpatchFloor -and $ubr -lt $floor) {
        Finish 2 'UNKNOWN_SERVICING_CHANNEL' "$detail standardMinimum=$floor hotpatchMinimum=$hotpatchFloor Verify installed Hotpatch or standard update"
    }
    $detail += " minimum=$build.$floor"
    if ($ubr -lt $floor) { Finish 1 'PRIORITY_PATCH_REVIEW' "$detail Below configured patch floor" }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pending) { Finish 1 'CHECK_RESTART' "$detail Pending reboot indicator" }
    Finish 0 'BUILD_CURRENT' "$detail OS build meets floor; no servicing reboot flag observed"
} catch {
    Finish 2 'INCOMPLETE' $_.Exception.Message
}
