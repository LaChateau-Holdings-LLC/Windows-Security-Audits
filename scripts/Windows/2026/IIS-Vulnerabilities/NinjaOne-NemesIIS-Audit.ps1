<#
.SYNOPSIS
    Audits Windows IIS/ASP.NET for NemesIIS (CVE-2026-142748).

.DESCRIPTION
    A remote code execution vulnerability affects ASP.NET on .NET Framework.
    This audit inventories IIS/ASP.NET features and native and 32-bit
    System.Web.dll versions, compares them with configured runtime/OS floors,
    and flags ambiguous versions or servicing reboot indicators for review.

    Read-only; no updates, exploit probes or compromise detection.

.NOTES
    Author: LaChateau Holdings LLC
    Version: 1.1.0 (provisional thresholds; verify vendor applicability)
    Compatibility: Windows PowerShell 5.1, native architecture, SYSTEM.
    Exit 0: checks pass or component not applicable.
    Exit 1: patch or reboot review required.
    Exit 2: incomplete or unsupported assessment.
    These exit codes differ from the Lenovo and Linux audit convention.

.LINK
    https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748

.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-142748

.LINK
    https://cert.europa.eu/publications/security-advisories/2026-024

.LINK
    https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis/cve_2026_142748_nemesiis_vulnerable_iis_servers.sql

.LINK
    https://github.com/LaChateau-Holdings-LLC/Security-Audits
#>

# Version: 1.1.0 (provisional thresholds; verify vendor applicability)
# Windows PowerShell 5.1, run as SYSTEM, native architecture.
# Read-only local IIS exposure triage. No network probes or remediation.
# Version thresholds from Bitdefender's CVE-2026-142748 Live Search query:
# https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis/cve_2026_142748_nemesiis_vulnerable_iis_servers.sql
# 0 = no IIS service or current files with no restart flag observed
# 1 = old files or restart review; 2 = incomplete or unsupported check
$ErrorActionPreference = 'Stop'
function Get-FixFloor([version]$Version, [int]$OsBuild) {
    if ($Version.Major -eq 2 -and $Version.Minor -eq 0) {
        switch ($OsBuild) {
            14393 { return 8990 }
            17763 { return 9077 }
            default { return 9192 }
        }
    }
    if ($Version.Major -ne 4 -or $Version.Minor -gt 8) {
        throw "Unrecognized System.Web version $Version"
    }
    if ($Version.Minor -lt 8) { return 4152 }
    if ($Version.Build -ge 10000) { return 10011 }
    if ($Version.Build -ge 9000) { return 9366 }
    return 4813
}
try {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run using native 64-bit PowerShell' }
    $service = Get-CimInstance Win32_Service -Filter "Name='W3SVC'"
    if (-not $service) {
        Write-Output "NemesIIS NO_IIS_SERVICE host=$env:COMPUTERNAME cve=CVE-2026-142748 exitCode=0 version=1.1.0"
        exit 0
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $state = $service.State
    $features = @(Get-CimInstance Win32_OptionalFeature -Filter "Name='IIS-ASPNET' OR Name='IIS-ASPNET45'")
    $enabled = @($features | Where-Object { $_.InstallState -eq 1 } | Select-Object -ExpandProperty Name)
    $details = @()
    $old = @()
    $issues = @()
    if ($build -lt 14393) { $issues += 'legacy OS: verify servicing manually' }
    if (!$features.Count -or ($features | Where-Object { $_.InstallState -eq 4 })) {
        $issues += 'incomplete IIS feature inventory'
    }
    $roots = @('Framework')
    if ([Environment]::Is64BitOperatingSystem) { $roots += 'Framework64' }
    foreach ($root in $roots) {
        foreach ($runtime in 'v4.0.30319','v2.0.50727') {
            $path = Join-Path $env:windir "Microsoft.NET\$root\$runtime\System.Web.dll"
            $label = "$root/$runtime"
            $feature = if ($runtime -like 'v4*') { 'IIS-ASPNET45' } else { 'IIS-ASPNET' }
            if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
                if ($enabled -contains $feature) { $issues += "missing $label" }
                continue
            }
            $info = (Get-Item -LiteralPath $path).VersionInfo
            $version = [version]::new($info.FileMajorPart,$info.FileMinorPart,$info.FileBuildPart,$info.FilePrivatePart)
            # Conflicting legacy runtime thresholds require manual review.
            if ($version.Major -eq 2 -and $build -in 17763,20348) {
                $issues += "ambiguous .NET 3.5 threshold for $label ($version)"
                continue
            }
            $floor = Get-FixFloor $version $build
            if ($version.Major -eq 4 -and $build -eq 26300) { $floor = 10011 }
            elseif ($version.Major -eq 4 -and $build -in 22631,26100,26200,28000 -and $version.Minor -eq 8) { $floor = 9366 }
            $part = if ($version.Major -eq 2) { $version.Revision } else { $version.Build }
            $details += "$label=$version (minimum component $floor)"
            if ($part -lt $floor) { $old += $label }
        }
    }
    if (!$details.Count) { $issues += 'no System.Web versions available' }
    $restart = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $result = 'FILES_CURRENT'
    $code = 0
    if ($restart) { $result = 'CHECK_RESTART'; $code = 1 }
    if ($issues.Count) { $result = 'INCOMPLETE'; $code = 2 }
    if ($old.Count -and !$issues.Count) {
        $result = 'OLD_FILES_REVIEW'
        if ($state -eq 'Running' -and $enabled.Count) { $result = 'PRIORITY_PATCH_REVIEW' }
        $code = 1
    }
    Write-Output "NemesIIS $result host=$env:COMPUTERNAME cve=CVE-2026-142748 exitCode=$code version=1.1.0 IIS=$state ASPNET=[$($enabled -join ',')] restartFlag=$restart OS=$build"
    Write-Output "Last boot: $($os.LastBootUpTime) | Old files: $($old -join ', ')"
    Write-Output ($details -join ' | ')
    if ($issues.Count) { Write-Output "INCOMPLETE: $($issues -join ', ')" }
    exit $code
} catch {
    Write-Output "NemesIIS INCOMPLETE host=$env:COMPUTERNAME cve=CVE-2026-142748 exitCode=2 version=1.1.0 error=$($_.Exception.Message)"
    exit 2
}
