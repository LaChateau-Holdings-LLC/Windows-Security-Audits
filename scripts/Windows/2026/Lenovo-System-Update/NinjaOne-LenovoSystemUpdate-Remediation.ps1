#Requires -Version 5.1
<#
.SYNOPSIS
    Previews or removes unsupported Lenovo System Update.

.DESCRIPTION
    Lenovo advisory LEN-232748 covers privilege-escalation vulnerabilities
    CVE-2026-77882 and CVE-2026-77873 in Lenovo System Update. Lenovo
    recommends removing the unsupported software and migrating to Commercial
    Vantage. This script implements a conservative removal baseline.

    Uses the vendor-documented Inno Setup uninstall command with fixed
    /VERYSILENT /NORESTART arguments. Only a registered Lenovo System
    Update installation in a recognized Program Files directory is eligible.
    Checks the uninstaller's signature or an explicitly approved SHA-256.
    Does not execute registry command strings, force reboot, delete nonempty
    folders, remove shared Lenovo assets, or install Commercial Vantage.

.PARAMETER Remove
    Authorizes removal and conservative empty-folder cleanup. Without
    this switch the script only reports the current state.

.PARAMETER ApprovedUninstallerSha256
    Optional independently verified SHA-256 of the uninstaller. If supplied,
    the hash must match; it may be used for a known-good unsigned uninstaller.
    Do not approve a hash solely because it appears in this script's output.

.NOTES
    Author: LaChateau Holdings LLC
    Version: 1.0.0
    Run as Administrator or SYSTEM in native Windows PowerShell 5.1.
    Initial preview and authorized removal passed on one Lenovo endpoint;
    broader endpoint validation pending.
    Exit 0: no evidence remains within the configured checks.
    Exit 1: review required, residual components, pending reboot or
            incomplete assessment.
    Exit 2: installed application/executables remain, or removal failed.

.LINK
    https://support.lenovo.com/us/en/product_security/ps500891
.LINK
    https://docs.lenovocdrt.com/guides/sus/su_dg/su_dg_ch2/
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77882
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77873
.LINK
    https://github.com/LaChateau-Holdings-LLC/Security-Audits
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$Remove,

    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$ApprovedUninstallerSha256
)

$ErrorActionPreference = 'Stop'
$Version = '1.0.0'
$CVEs = 'CVE-2026-77882,CVE-2026-77873'
$Mode = if ($Remove -and -not $WhatIfPreference) { 'Remove' } else { 'Preview' }
$Failure = $false
$RebootRequired = $false
$UninstallRan = $false
$Issues = New-Object 'System.Collections.Generic.List[string]'

function Write-Result {
    param([string]$Status, [int]$Code, [string]$Detail)
    Write-Output "LENOVO_SU_REMEDIATION $Status host=$env:COMPUTERNAME cve=$CVEs exitCode=$Code mode=$Mode rebootRequired=$RebootRequired $Detail"
    Write-Output "Script Version : $Version"
}

function Get-NormalPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    if ($expanded -notmatch '^[A-Za-z]:\\') { throw "Path is not a local absolute drive path: $expanded" }
    return [IO.Path]::GetFullPath($expanded).TrimEnd('\')
}

function Assert-NoReparsePoint {
    param([string]$Path)
    $current = $Path
    while ($current) {
        $info = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point is not eligible for automatic remediation: $current"
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Get-SystemUpdateState {
    $apps = @()
    $directories = @()
    $files = @()
    $services = @()
    $errors = @()

    $views = @([Microsoft.Win32.RegistryView]::Registry32)
    if ([Environment]::Is64BitOperatingSystem) {
        $views += [Microsoft.Win32.RegistryView]::Registry64
    }
    foreach ($view in $views) {
        $base = $null
        $uninstall = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                [Microsoft.Win32.RegistryHive]::LocalMachine, $view
            )
            $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            if ($null -eq $uninstall) { throw 'Uninstall registry key missing.' }
            foreach ($name in $uninstall.GetSubKeyNames()) {
                $key = $null
                try {
                    $key = $uninstall.OpenSubKey($name)
                    if ($null -eq $key) { continue }
                    $display = [string]$key.GetValue('DisplayName')
                    $publisher = [string]$key.GetValue('Publisher')
                    if ($display -match '^(Lenovo|ThinkVantage)\s+System\s+Update\b' -or
                        ($display -eq 'System Update' -and $publisher -match '\bLenovo\b')) {
                        $apps += [pscustomobject]@{
                            Name = $display
                            Publisher = $publisher
                            Version = [string]$key.GetValue('DisplayVersion')
                            InstallLocation = [string]$key.GetValue('InstallLocation')
                            UninstallString = [string]$key.GetValue('UninstallString')
                            QuietUninstallString = [string]$key.GetValue('QuietUninstallString')
                            Key = $name
                            View = $view.ToString()
                        }
                    }
                }
                catch { $errors += "Registry entry $name - $_" }
                finally { if ($key) { $key.Dispose() } }
            }
        }
        catch { $errors += "Registry view $view - $_" }
        finally {
            if ($uninstall) { $uninstall.Dispose() }
            if ($base) { $base.Dispose() }
        }
    }

    foreach ($dir in $KnownDirectories) {
        try {
            if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
                if (Test-Path -LiteralPath $dir) {
                    $errors += "Expected directory is not a directory: $dir"
                }
                continue
            }
            $directories += $dir
            Assert-NoReparsePoint -Path $dir
            foreach ($name in @('tvsu.exe', 'SUService.exe', 'TvsuKernel.exe', 'unins000.exe')) {
                $file = Join-Path $dir $name
                if (Test-Path -LiteralPath $file -PathType Leaf) { $files += $file }
            }
        }
        catch { $errors += "Directory $dir - $_" }
    }

    try {
        $services = @(Get-CimInstance -ClassName Win32_Service | Where-Object {
            $_.Name -eq 'SUService' -or
            $_.DisplayName -eq 'Lenovo System Update Service' -or
            $_.PathName -match '(?i)\\(?:Lenovo|ThinkVantage)\\System\s?Update\\'
        })
    }
    catch { $errors += "Service detection - $_" }

    return [pscustomobject]@{
        Apps = @($apps)
        Directories = @($directories)
        Files = @($files)
        Services = @($services)
        Errors = @($errors)
    }
}

function Show-State {
    param($State, [string]$Label)
    Write-Output "=== $Label ==="
    foreach ($app in $State.Apps) {
        Write-Output "Application : $($app.Name); version=$($app.Version); publisher=$($app.Publisher); key=$($app.Key); view=$($app.View)"
        Write-Output "Install path: $($app.InstallLocation)"
        Write-Output "Uninstall   : $($app.UninstallString)"
        Write-Output "Quiet       : $($app.QuietUninstallString)"
    }
    foreach ($item in $State.Directories) { Write-Output "Directory   : $item" }
    foreach ($item in $State.Files) { Write-Output "Executable  : $item" }
    foreach ($item in $State.Services) { Write-Output "Service     : $($item.Name); state=$($item.State); path=$($item.PathName)" }
    foreach ($item in $State.Errors) { Write-Output "Audit error : $item" }
}

function Get-UninstallerCandidate {
    param($App)

    # A broad detection match alone is not enough to authorize execution.
    if ($App.Name -notmatch '^(Lenovo System Update|ThinkVantage System Update|System Update)$' -or
        $App.Publisher -notmatch '\bLenovo\b' -or $App.Key -ne 'TVSU_is1') {
        throw 'Unrecognized registration; review manually.'
    }

    # Use a quoted or unquoted executable path from the registration only for
    # identity checking. Never pass registry-provided arguments to a process.
    $registered = $App.QuietUninstallString
    if (-not $registered) { $registered = $App.UninstallString }
    if ($registered -match '^\s*"([^"]+)"(?:\s|$)') {
        $candidate = Get-NormalPath $Matches[1]
    }
    elseif ($registered -match '^\s*(.+?\\unins000\.exe)(?:\s|$)') {
        $candidate = Get-NormalPath $Matches[1]
    }
    else { throw 'Unable to identify the registered uninstaller.' }

    if ([IO.Path]::GetFileName($candidate) -ine 'unins000.exe') {
        throw "Unexpected uninstaller name: $candidate"
    }
    $folder = Get-NormalPath ([IO.Path]::GetDirectoryName($candidate))
    if ($KnownDirectories -notcontains $folder) {
        throw "Uninstaller outside the recognized legacy installation folders: $candidate"
    }
    if ($App.InstallLocation -and (Get-NormalPath $App.InstallLocation) -ine $folder) {
        throw 'Registered install location does not match the uninstaller directory.'
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Registered uninstaller is missing: $candidate"
    }
    Assert-NoReparsePoint -Path $candidate
    return $candidate
}

try {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Use native 64-bit Windows PowerShell on this operating system.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run in an elevated Administrator or SYSTEM context.'
    }

    $roots = @(
        [Environment]::GetEnvironmentVariable('ProgramFiles')
        [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
        [Environment]::GetEnvironmentVariable('ProgramW6432')
    ) | Where-Object { $_ } | Sort-Object -Unique

    $KnownDirectories = @(foreach ($root in $roots) {
        foreach ($sub in @('Lenovo\System Update', 'Lenovo\SystemUpdate', 'ThinkVantage\System Update')) {
            Get-NormalPath (Join-Path $root $sub)
        }
    })
    $KnownDirectories = @($KnownDirectories | Sort-Object -Unique)
    if ($KnownDirectories.Count -eq 0) { throw 'No recognized Program Files roots.' }

    $before = Get-SystemUpdateState
    Show-State -State $before -Label 'Before remediation'

    if ($before.Errors.Count -gt 0) {
        Write-Result 'REVIEW_REQUIRED' 1 'Assessment incomplete; no changes made.'
        exit 1
    }

    if ($Mode -eq 'Preview') {
        foreach ($app in $before.Apps) {
            try {
                $candidate = Get-UninstallerCandidate $app
                $hash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
                $signature = Get-AuthenticodeSignature -LiteralPath $candidate
                Write-Output "Candidate: $candidate; SHA256=$hash; signature=$($signature.Status); signer=$($signature.SignerCertificate.Subject)"
                Write-Output 'Proposed command: unins000.exe /VERYSILENT /NORESTART /SUPPRESSMSGBOXES'
            }
            catch { Write-Output "Candidate requires manual review: $_" }
        }
        if ($before.Apps.Count -gt 0 -or $before.Files.Count -gt 0) {
            Write-Result 'REMOVAL_REQUIRED' 2 'Preview only; no changes made. Use -Remove to authorize.'
            exit 2
        }
        if ($before.Directories.Count -gt 0 -or $before.Services.Count -gt 0) {
            Write-Result 'REVIEW_REQUIRED' 1 'Preview only; residual components detected.'
            exit 1
        }
        Write-Result 'NOT_INSTALLED' 0 'No System Update evidence detected; no changes needed.'
        exit 0
    }

    $candidates = @()
    foreach ($app in $before.Apps) {
        try {
            $candidates += Get-UninstallerCandidate $app
        }
        catch {
            $Failure = $true
            $Issues.Add("Uninstall review: $_")
        }
    }
    $candidates = @($candidates | Sort-Object -Unique)
    if ($Failure) {
        foreach ($issue in $Issues) { Write-Output "Review: $issue" }
        Write-Result 'REMOVAL_FAILED' 2 'Unrecognized or missing registered uninstaller; no changes made.'
        exit 2
    }

    if ($ApprovedUninstallerSha256 -and $candidates.Count -gt 1) {
        Write-Result 'REMOVAL_FAILED' 2 'A single approved hash cannot authorize multiple distinct uninstallers; review manually.'
        exit 2
    }

    foreach ($candidate in $candidates) {
        try {
            $hash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
            $signature = Get-AuthenticodeSignature -LiteralPath $candidate
            $subject = $signature.SignerCertificate.Subject
            Write-Output "Uninstaller: $candidate"
            Write-Output "SHA256     : $hash"
            Write-Output "Signature  : $($signature.Status); signer=$subject"

            if ($ApprovedUninstallerSha256) {
                if ($hash -ine $ApprovedUninstallerSha256) {
                    throw 'Uninstaller SHA-256 does not match the explicitly approved hash.'
                }
            }
            elseif ($signature.Status -ne 'Valid' -or $subject -notmatch '\bLenovo\b') {
                throw 'Uninstaller does not have a valid Lenovo signature. Obtain an independently verified SHA-256 before approving this file.'
            }

            if ($PSCmdlet.ShouldProcess($candidate, 'Silently uninstall Lenovo System Update without restarting')) {
                # Recheck immediately before launch; never use Invoke-Expression.
                Assert-NoReparsePoint -Path $candidate
                if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ine $hash) {
                    throw 'Uninstaller changed during validation.'
                }
                $UninstallRan = $true
                $process = Start-Process -FilePath $candidate -ArgumentList @(
                    '/VERYSILENT', '/NORESTART', '/SUPPRESSMSGBOXES'
                ) -WorkingDirectory (Split-Path -Parent $candidate) -PassThru -Wait
                Write-Output "Uninstaller exit code: $($process.ExitCode)"
                if ($process.ExitCode -in @(1641, 3010)) {
                    $RebootRequired = $true
                    if ($process.ExitCode -eq 1641) {
                        $Issues.Add('Uninstaller reported a restart initiated despite /NORESTART.')
                    }
                }
                elseif ($process.ExitCode -ne 0) {
                    throw "Uninstaller returned nonzero exit code $($process.ExitCode)."
                }
            }
        }
        catch {
            $Failure = $true
            $Issues.Add("Uninstall review: $_")
        }
    }

    $after = Get-SystemUpdateState

    # Only clean empty recognized folders, and only after registration and
    # executables have disappeared. Leave all nonempty folders and services for
    # administrator review. Directory.Delete(false) cannot recursively delete.
    if (-not $Failure -and -not $RebootRequired -and $after.Errors.Count -eq 0 -and
        $after.Apps.Count -eq 0 -and $after.Files.Count -eq 0 -and $after.Services.Count -eq 0) {
        foreach ($dir in $after.Directories) {
            try {
                Assert-NoReparsePoint -Path $dir
                $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
                if ($items.Count -eq 0) {
                    if ($PSCmdlet.ShouldProcess($dir, 'Remove empty legacy System Update directory')) {
                        [IO.Directory]::Delete($dir, $false)
                        Write-Output "Removed empty directory: $dir"
                    }
                }
                else { $Issues.Add("Nonempty residual directory retained: $dir") }
            }
            catch { $Issues.Add("Directory cleanup review: $dir - $_") }
        }
    }

    $final = Get-SystemUpdateState
    Show-State -State $final -Label 'After remediation'
    foreach ($issue in $Issues) { Write-Output "Review: $issue" }

    if ($Failure) {
        Write-Result 'REMOVAL_FAILED' 2 'Uninstallation was blocked or failed; review output.'
        exit 2
    }
    if ($RebootRequired) {
        Write-Result 'REBOOT_REQUIRED' 1 'Uninstaller reported a restart requirement; rerun audits after approved reboot.'
        exit 1
    }
    if ($final.Apps.Count -gt 0 -or $final.Files.Count -gt 0) {
        Write-Result 'REMOVAL_REQUIRED' 2 'Registered installation or legacy executable remains; manual review required.'
        exit 2
    }
    if ($final.Errors.Count -gt 0 -or $final.Services.Count -gt 0 -or
        $final.Directories.Count -gt 0 -or $Issues.Count -gt 0) {
        Write-Result 'REVIEW_REQUIRED' 1 'Residual components or incomplete assessment; review output.'
        exit 1
    }
    if ($UninstallRan) {
        Write-Result 'REMOVED' 0 'Uninstallation completed; no legacy System Update evidence detected.'
    }
    else {
        Write-Result 'NOT_INSTALLED' 0 'No legacy System Update evidence remains.'
    }
    exit 0
}
catch {
    Write-Output "Remediation error: $_"
    Write-Result 'REVIEW_REQUIRED' 1 'Unable to complete the assessment or remediation safely.'
    exit 1
}
