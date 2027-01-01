#Requires -Version 5.1

<#
.SYNOPSIS
    Detects Lenovo System Update installations and residual components.

.DESCRIPTION
    Audits Windows endpoints for Lenovo System Update in response to
    Lenovo Security Advisory LEN-232748.

    CVE-2026-77882 and CVE-2026-77873 are local privilege-escalation
    vulnerabilities in Lenovo System Update.

    Lenovo System Update reached end of support on October 31, 2026.
    Lenovo recommends uninstalling the application and migrating to
    Lenovo Commercial Vantage.

    This script is read-only and does not modify the system.
    Detection is a removal-based compliance check, not proof of
    exploitability. Commercial Vantage is not required for compliance.

.NOTES
    Author: LaChateau Holdings LLC
    Version: 1.0.0
    Compatibility: Windows PowerShell 5.1+
    Execution Context: Administrator or SYSTEM
    Testing: Initial detection and post-removal verification passed on one
    Lenovo endpoint; broader endpoint validation pending.

    Exit Codes (specific to this audit):
        0 = Compliant - No evidence detected
        1 = Needs Attention - Residual components or incomplete audit
        2 = Noncompliant - System Update installed or executable detected

.LINK
    https://support.lenovo.com/us/en/product_security/ps500891

.LINK
    https://github.com/LaChateau-Holdings-LLC/Security-Audits
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77882
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77873
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.0.0'
$ComputerName = $env:COMPUTERNAME
$CVEs = 'CVE-2026-77882,CVE-2026-77873'
$Advisory = 'LEN-232748'

$Installations = @()
$DetectedFiles = @()
$DetectedDirectories = @()
$DetectedServices = @()
$AuditErrors = @()

$Manufacturer = 'Unknown'
$Model = 'Unknown'

# ------------------------------------------------------------
# Collect system information
# ------------------------------------------------------------

try {
    $ComputerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
    $Manufacturer = $ComputerSystem.Manufacturer
    $Model = $ComputerSystem.Model
}
catch {
    Write-Verbose "Unable to retrieve hardware information: $_"
}

# ------------------------------------------------------------
# Detect installed applications using both registry views
# ------------------------------------------------------------

$RegistryViews = @(
    [Microsoft.Win32.RegistryView]::Registry32
)

if ([Environment]::Is64BitOperatingSystem) {
    $RegistryViews += [Microsoft.Win32.RegistryView]::Registry64
}

foreach ($View in $RegistryViews) {

    $BaseKey = $null
    $UninstallKey = $null

    try {
        $BaseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            $View
        )

        $UninstallKey = $BaseKey.OpenSubKey(
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        )

        if ($null -eq $UninstallKey) {
            $AuditErrors += "Uninstall registry key missing in $View"
            continue
        }

        foreach ($SubKeyName in $UninstallKey.GetSubKeyNames()) {

            $ApplicationKey = $null

            try {
                $ApplicationKey = $UninstallKey.OpenSubKey(
                    $SubKeyName
                )

                if ($null -eq $ApplicationKey) {
                    continue
                }

                $DisplayName = [string]$ApplicationKey.GetValue(
                    'DisplayName'
                )

                $Publisher = [string]$ApplicationKey.GetValue(
                    'Publisher'
                )

                $IsSystemUpdate = (
                    $DisplayName -match '^Lenovo\s+System\s+Update\b' -or
                    $DisplayName -match '^ThinkVantage\s+System\s+Update\b' -or
                    (
                        $DisplayName -eq 'System Update' -and
                        $Publisher -match 'Lenovo'
                    )
                )

                if ($IsSystemUpdate) {

                    $Installations += [PSCustomObject]@{
                        DisplayName = $DisplayName
                        DisplayVersion = [string]$ApplicationKey.GetValue(
                            'DisplayVersion'
                        )
                        Publisher = $Publisher
                        InstallLocation = [string]$ApplicationKey.GetValue(
                            'InstallLocation'
                        )
                        UninstallString = [string]$ApplicationKey.GetValue(
                            'UninstallString'
                        )
                        QuietUninstallString = [string]$ApplicationKey.GetValue(
                            'QuietUninstallString'
                        )
                        RegistryView = $View.ToString()
                        RegistryKey = $SubKeyName
                    }
                }
            }
            catch {
                $AuditErrors += "Registry entry ${SubKeyName}: $_"
            }
            finally {
                if ($null -ne $ApplicationKey) {
                    $ApplicationKey.Dispose()
                }
            }
        }
    }
    catch {
        $AuditErrors += "Registry view ${View}: $_"
    }
    finally {
        if ($null -ne $UninstallKey) {
            $UninstallKey.Dispose()
        }

        if ($null -ne $BaseKey) {
            $BaseKey.Dispose()
        }
    }
}

# ------------------------------------------------------------
# Identify known installation directories
# ------------------------------------------------------------

$ProgramRoots = @(
    $env:ProgramFiles
    ${env:ProgramFiles(x86)}
    $env:ProgramW6432
) | Where-Object {
    -not [string]::IsNullOrWhiteSpace($_)
} | Sort-Object -Unique

$CandidateDirectories = @()

foreach ($Root in $ProgramRoots) {
    $CandidateDirectories += Join-Path $Root 'Lenovo\System Update'
    $CandidateDirectories += Join-Path $Root 'Lenovo\SystemUpdate'
    $CandidateDirectories += Join-Path $Root 'ThinkVantage\System Update'
}

foreach ($Installation in $Installations) {

    if (-not [string]::IsNullOrWhiteSpace(
        $Installation.InstallLocation
    )) {

        $CandidateDirectories += (
            [Environment]::ExpandEnvironmentVariables(
                $Installation.InstallLocation.Trim('"')
            )
        )
    }
}

$CandidateDirectories = @(
    $CandidateDirectories | Sort-Object -Unique
)

# ------------------------------------------------------------
# Detect executable files
# ------------------------------------------------------------

$ExecutableNames = @(
    'tvsu.exe'
    'SUService.exe'
    'TvsuKernel.exe'
)

foreach ($Directory in $CandidateDirectories) {

    try {
        if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
            continue
        }

        $DetectedDirectories += $Directory

        foreach ($Executable in $ExecutableNames) {

            $FilePath = Join-Path $Directory $Executable

            if (Test-Path -LiteralPath $FilePath -PathType Leaf) {

                $File = Get-Item -LiteralPath $FilePath

                $DetectedFiles += [PSCustomObject]@{
                    Name = $File.Name
                    Path = $File.FullName
                    FileVersion = $File.VersionInfo.FileVersion
                    ProductVersion = $File.VersionInfo.ProductVersion
                }
            }
        }
    }
    catch {
        $AuditErrors += "Directory ${Directory}: $_"
    }
}

# ------------------------------------------------------------
# Detect System Update services
# ------------------------------------------------------------

try {
    $Services = Get-CimInstance -ClassName Win32_Service

    foreach ($Service in $Services) {

        if (
            $Service.Name -eq 'SUService' -or
            $Service.DisplayName -eq 'Lenovo System Update Service' -or
            $Service.PathName -match '(?i)\\(?:Lenovo|ThinkVantage)\\System\s?Update\\'
        ) {

            $DetectedServices += [PSCustomObject]@{
                Name = $Service.Name
                DisplayName = $Service.DisplayName
                State = $Service.State
                StartMode = $Service.StartMode
                StartName = $Service.StartName
                PathName = $Service.PathName
            }
        }
    }
}
catch {
    $AuditErrors += "Service detection: $_"
}

# ------------------------------------------------------------
# Determine compliance status
# ------------------------------------------------------------

$Versions = @(
    $Installations | ForEach-Object {
        $_.DisplayVersion
    }

    $DetectedFiles | ForEach-Object {
        $_.ProductVersion
    }
) | Where-Object {
    -not [string]::IsNullOrWhiteSpace($_)
} | Sort-Object -Unique

$VersionText = 'Unknown'

if (@($Versions).Count -gt 0) {
    $VersionText = $Versions -join ','
}

if (
    $Installations.Count -gt 0 -or
    $DetectedFiles.Count -gt 0
) {
    $Status = 'REMOVAL_REQUIRED'
    $ExitCode = 2
    $Message = 'Unsupported Lenovo System Update detected; uninstall required.'
}
elseif (
    $DetectedServices.Count -gt 0 -or
    $DetectedDirectories.Count -gt 0 -or
    $AuditErrors.Count -gt 0
) {
    $Status = 'REVIEW_REQUIRED'
    $ExitCode = 1
    $Message = 'Residual components or incomplete audit detected.'
}
else {
    $Status = 'NOT_INSTALLED'
    $ExitCode = 0
    $Message = 'No Lenovo System Update evidence detected.'
}

# ------------------------------------------------------------
# NinjaOne summary output
# ------------------------------------------------------------

Write-Output (
    "LENOVO_SU $Status " +
    "host=$ComputerName " +
    "cve=$CVEs " +
    "exitCode=$ExitCode " +
    "version=$VersionText " +
    "installations=$($Installations.Count) " +
    "files=$($DetectedFiles.Count) " +
    "services=$($DetectedServices.Count) " +
    "directories=$($DetectedDirectories.Count) " +
    "errors=$($AuditErrors.Count) " +
    "$Message"
)

# ------------------------------------------------------------
# Detailed audit output
# ------------------------------------------------------------

Write-Output ''
Write-Output '===== Lenovo System Update Security Audit ====='
Write-Output "Script Version : $ScriptVersion"
Write-Output "Computer       : $ComputerName"
Write-Output "Manufacturer   : $Manufacturer"
Write-Output "Model          : $Model"
Write-Output "Advisory       : $Advisory"
Write-Output "CVEs           : $CVEs"
Write-Output "Status         : $Status"
Write-Output "Exit Code      : $ExitCode"

if ($Installations.Count -gt 0) {

    Write-Output ''
    Write-Output '--- Registered Installations ---'

    foreach ($Installation in $Installations) {

        Write-Output "Name            : $($Installation.DisplayName)"
        Write-Output "Version         : $($Installation.DisplayVersion)"
        Write-Output "Publisher       : $($Installation.Publisher)"
        Write-Output "Location        : $($Installation.InstallLocation)"
        Write-Output "Registry View   : $($Installation.RegistryView)"
        Write-Output "Registry Key    : $($Installation.RegistryKey)"
        Write-Output "Uninstall       : $($Installation.UninstallString)"
        Write-Output "Quiet Uninstall : $($Installation.QuietUninstallString)"
        Write-Output ''
    }
}

if ($DetectedFiles.Count -gt 0) {

    Write-Output '--- Detected Executables ---'

    foreach ($File in $DetectedFiles) {

        Write-Output "Name            : $($File.Name)"
        Write-Output "Path            : $($File.Path)"
        Write-Output "File Version    : $($File.FileVersion)"
        Write-Output "Product Version : $($File.ProductVersion)"
        Write-Output ''
    }
}

if ($DetectedServices.Count -gt 0) {

    Write-Output '--- Detected Services ---'

    foreach ($Service in $DetectedServices) {

        Write-Output "Name         : $($Service.Name)"
        Write-Output "Display Name : $($Service.DisplayName)"
        Write-Output "State        : $($Service.State)"
        Write-Output "Start Mode   : $($Service.StartMode)"
        Write-Output "Account      : $($Service.StartName)"
        Write-Output "Path         : $($Service.PathName)"
        Write-Output ''
    }
}

if ($DetectedDirectories.Count -gt 0) {

    Write-Output '--- Detected Directories ---'

    foreach ($Directory in $DetectedDirectories) {
        Write-Output $Directory
    }

    Write-Output ''
}

if ($AuditErrors.Count -gt 0) {

    Write-Output '--- Audit Errors ---'

    foreach ($AuditError in $AuditErrors) {
        Write-Output $AuditError
    }

    Write-Output ''
}

Write-Output '===== End of Security Audit ====='

exit $ExitCode
