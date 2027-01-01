#Requires -Version 5.1
<#
.SYNOPSIS
    Return a Commercial Vantage temporary local lab deployment to its clean
    pre-test state before applying the real domain GPO.
.DESCRIPTION
    Lenovo advisory LEN-232748 covers privilege-escalation vulnerabilities
    CVE-2026-77882 and CVE-2026-77873 in Lenovo System Update. Lenovo
    recommends removing the unsupported software and migrating to Commercial
    Vantage. This helper only cleans up temporary Vantage lab tests;
    it does not assess or remove vulnerable System Update installations.

    Requires the marker created by deployment v1.0.2's
    -AllowLocalOnDomainTest switch. Does not remove arbitrary installations,
    restore unknown previous settings, or delete shared Lenovo folders.
    Preview by default. Explicitly confirm no Commercial Vantage GPO has
    been linked or applied before cleanup. Run as SYSTEM or administrator
    in native 64-bit Windows PowerShell.
.NOTES
    Author: LaChateau Holdings LLC
    Version: Initial release (no runtime version field).
    Initial cleanup passed on one lab endpoint; broader testing pending.
    Exit 0 = clean; 1 = review required / preview / reboot; 2 = failure.
.LINK
    https://support.lenovo.com/us/en/product_security/ps500891
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77882
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77873
.LINK
    https://docs.lenovocdrt.com/guides/lcv/deployment/
.LINK
    https://docs.lenovocdrt.com/guides/lcv/configuration/
.LINK
    https://github.com/LaChateau-Holdings-LLC/Security-Audits
#>
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='Medium')]
param(
    [switch]$Cleanup,
    [switch]$ConfirmGpoNotApplied,
    [string]$PackagePath
)

$ErrorActionPreference = 'Stop'
$Stage = $null
$InstallerStarted = $false
$Marker = 'HKLM:\SOFTWARE\LaChateau Holdings LLC\CommercialVantageLocalTest'
$Policy = 'HKLM:\SOFTWARE\Policies\Lenovo\Commercial Vantage'
$Baseline = [ordered]@{AcceptEULAAutomatically=1;AutoUpdateEnabled=0;RunOnce=1;AutoUpdateDock=1}
$Url = 'https://download.lenovo.com/pccbbs/thinkvantage_en/metroapps/Vantage/LenovoCommercialVantage_20.2608.19.0.20261111092115.zip'
$Hash = '35071E987A95D4CE5E188AB5E841F7414CA745C8707A3A64FA4E02CECA7F63D5'
$App = 'E046963F.LenovoSettingsforEnterprise'

function Result {
    param([string]$Status,[int]$Code,[string]$Message)
    Write-Output "LENOVO_CV_TEST_CLEANUP $Status host=$env:COMPUTERNAME exitCode=$Code $Message"
}

function Get-LabState {
    $apps = @(Get-AppxPackage -AllUsers -Name $App -ErrorAction Stop | Where-Object {$_.Name -eq $App})
    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    $cv = @($provisioned | Where-Object {$_.DisplayName -eq $App})
    $consumer = @(Get-AppxPackage -AllUsers -Name 'E046963F.LenovoCompanion' -ErrorAction Stop)
    $consumerProvisioned = @($provisioned | Where-Object {$_.DisplayName -eq 'E046963F.LenovoCompanion'})
    $service = Get-CimInstance Win32_Service -Filter "Name='LenovoVantageService'"
    $addins = Test-Path -LiteralPath (Join-Path $env:ProgramData 'Lenovo\Vantage\Addins') -PathType Container
    $lite = Test-Path -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Lenovo\VantageService\DeviceTags\System.Profile.CommercialLite'
    $helper = Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Lenovo\SUHelper\SUHelper.exe') -PathType Leaf
    [pscustomobject]@{
        Apps=$apps
        Provisioned=$cv
        Service=$service
        Addins=$addins
        OtherVantage=($consumer.Count + $consumerProvisioned.Count -gt 0 -or $lite -or $helper)
        Present=($apps.Count + $cv.Count -gt 0 -or $null -ne $service -or $addins)
    }
}
function Show-LabState {
    param($State)
    Write-Output "Commercial Vantage registered=$($State.Apps.Count) provisioned=$($State.Provisioned.Count) service=$($null -ne $State.Service) addins=$($State.Addins) otherVantage=$($State.OtherVantage)"
}
function Get-TestPolicies {
    if (-not (Test-Path -LiteralPath $Policy)) { return }
    $key = Get-Item -LiteralPath $Policy
    try {
        foreach ($name in $Baseline.Keys) {
            if ($key.GetValueNames() -contains $name) {
                [pscustomobject]@{Name=$name;Value=$key.GetValue($name);Kind=$key.GetValueKind($name).ToString();Expected=$Baseline[$name]}
            }
        }
    }
    finally { $key.Dispose() }
}
function Assert-TestPolicies {
    $values = @(Get-TestPolicies)
    foreach ($v in $values) {
        Write-Output "Policy: $($v.Name) actual=$($v.Value) expected=$($v.Expected) type=$($v.Kind)"
        if ($v.Kind -ne 'DWord' -or $v.Value -ne $v.Expected) {
            throw "Policy $($v.Name) no longer matches the test value. Do not remove domain-managed policy settings."
        }
    }
}
function Expand-VerifiedZip {
    param([string]$Zip,[string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $root = [IO.Path]::GetFullPath($Destination).TrimEnd('\') + '\'
        $seen = @{}
        [long]$expanded = 0
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName
            if ([string]::IsNullOrWhiteSpace($name) -or $name -match '[:\\]' -or $name.StartsWith('/')) { throw "Unsafe ZIP path: $name" }
            if (@($name.Split('/') | Where-Object {$_ -eq '..' -or $_ -eq '.'}).Count -gt 0) { throw "Unsafe ZIP path: $name" }
            if (($entry.ExternalAttributes -shr 16 -band 0xF000) -eq 0xA000) { throw "ZIP symlink rejected: $name" }
            $path = [IO.Path]::GetFullPath((Join-Path $root $name)).TrimEnd('\')
            if (-not $path.StartsWith($root,[StringComparison]::OrdinalIgnoreCase) -or $seen.ContainsKey($path)) { throw "Unsafe or duplicate ZIP path: $name" }
            $seen[$path] = $true
            $expanded += $entry.Length
            if ($expanded -gt 5GB) { throw 'ZIP exceeds safety limit.' }
        }
    }
    finally { $archive.Dispose() }
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip,$Destination)
}

try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not [Environment]::Is64BitProcess -or -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run elevated in native 64-bit Windows PowerShell.'
    }
    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.Manufacturer -notmatch '^\s*LENOVO\s*$' -or -not $cs.PartOfDomain) {
        throw 'This test cleanup is limited to a domain-joined Lenovo lab endpoint.'
    }
    if (-not (Test-Path -LiteralPath $Marker)) {
        Result 'NOT_AUTHORIZED' 1 'No temporary test marker. No changes made.'
        exit 1
    }
    $metadata = Get-ItemProperty -LiteralPath $Marker
    if ($metadata.Active -ne 1 -or $metadata.TargetVersion -ne '20.2608.19.0') {
        throw 'Unexpected local test marker or version.'
    }
    $before = Get-LabState
    Show-LabState $before
    Assert-TestPolicies
    if ($before.OtherVantage) { throw 'Unexpected consumer Vantage, Lite or SU Helper detected; manual review required.' }
    if (@($before.Apps + $before.Provisioned | Where-Object {[version]$_.Version -gt [version]'20.2608.19.0'}).Count -gt 0) {
        throw 'A newer Commercial Vantage version is present; review before uninstalling.'
    }
    if (-not $Cleanup -or $WhatIfPreference) {
        Result 'PREVIEW' 1 'No changes made. Use -Cleanup -ConfirmGpoNotApplied after validating the test host.'
        exit 1
    }
    if (-not $ConfirmGpoNotApplied) {
        Result 'NOT_AUTHORIZED' 1 'Explicitly confirm the real Commercial Vantage GPO has not been applied.'
        exit 1
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME,'Uninstall marked Commercial Vantage lab deployment and clear its four test DWORDs')) {
        Result 'PREVIEW' 1 'No changes made.'
        exit 1
    }
    if ($before.Present) {
        if (Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue) { throw 'Another Vantage installer helper is active.' }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:ProgramFiles))
        if ($drive.AvailableFreeSpace -lt 4GB) { throw 'At least 4 GiB free space is required for staging.' }
        $Stage = Join-Path $env:ProgramFiles ('LCV-TestCleanup-' + [guid]::NewGuid().ToString('N'))
        New-Item -Path $Stage -ItemType Directory | Out-Null
        $zip = Join-Path $Stage 'enterprise.zip'
        if ($PackagePath) { Copy-Item -LiteralPath $PackagePath -Destination $zip }
        else {
            $ProgressPreference = 'SilentlyContinue'
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $Url -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 900 -OutFile $zip
        }
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        Write-Output "ZIP SHA256: $actual"
        if ($actual -ine $Hash) { throw 'Lenovo enterprise ZIP checksum mismatch.' }
        $expanded = Join-Path $Stage 'package'
        Expand-VerifiedZip -Zip $zip -Destination $expanded
        $installer = Join-Path $expanded 'VantageInstaller.exe'
        $signature = Get-AuthenticodeSignature -LiteralPath $installer
        Write-Output "Installer signature: $($signature.Status); signer=$($signature.SignerCertificate.Subject)"
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '\bLenovo\b') { throw 'Installer signature validation failed.' }
        Assert-TestPolicies
        $InstallerStarted = $true
        $p = Start-Process -FilePath $installer -ArgumentList @('Uninstall','-Vantage') -WorkingDirectory $expanded -PassThru -Wait
        Write-Output "Uninstaller exit code: $($p.ExitCode)"
        $helper = @(Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue)
        if ($helper.Count -gt 0) { $helper | Wait-Process -Timeout 900 -ErrorAction Stop }
        if ($p.ExitCode -in @(1641,3010)) {
            Result 'REBOOT_REQUIRED' 1 'Retained test policy values and marker; rerun after approved reboot.'
            exit 1
        }
        if ($p.ExitCode -ne 0) { throw "Uninstall failed: $($p.ExitCode)" }
    }
    $after = Get-LabState
    Show-LabState $after
    if ($after.Present -or $after.OtherVantage) {
        Result 'REVIEW_REQUIRED' 1 'Vantage evidence remains. Test policies and marker retained; no forced removal performed.'
        exit 1
    }
    # The deployment marker proves these specific values were absent before
    # the temporary test. It cannot prove that a GPO has not since set them.
    Assert-TestPolicies
    if (Test-Path -LiteralPath $Policy) {
        $key = Get-Item -LiteralPath $Policy
        $names = @($key.GetValueNames())
        $key.Dispose()
        foreach ($name in $Baseline.Keys) {
            if ($names -contains $name) {
                Remove-ItemProperty -LiteralPath $Policy -Name $name -ErrorAction Stop
                Write-Output "Removed temporary test DWORD: $name"
            }
        }
    }
    if (@(Get-TestPolicies).Count -gt 0) { throw 'One or more test DWORDs remain.' }
    # Remove the dedicated marker only if no unexpected values or subkeys exist.
    $key = Get-Item -LiteralPath $Marker
    $unexpected = @($key.GetValueNames() | Where-Object { $_ -notin @('Active','TargetVersion','CreatedUtc') })
    $children = @($key.GetSubKeyNames())
    $key.Dispose()
    if ($unexpected.Count -gt 0 -or $children.Count -gt 0) {
        Result 'REVIEW_REQUIRED' 1 'Test values cleared, but unexpected marker contents retained for review.'
        exit 1
    }
    Remove-Item -LiteralPath $Marker -ErrorAction Stop
    Result 'CLEAN' 0 'Commercial Vantage suite checks and four temporary policy values are clear. Ready for GPO test.'
    exit 0
}
catch {
    Write-Output "Cleanup error: $_"
    Result 'FAILED' 2 'Review output before proceeding with GPO deployment.'
    exit 2
}
finally {
    if ($Stage -and (Test-Path -LiteralPath $Stage -PathType Container)) {
        if ($InstallerStarted -and (Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue)) {
            Write-Output "Retained staging while helper remains active: $Stage"
        }
        else {
            try { Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction Stop }
            catch { Write-Output "Staging cleanup requires review: $Stage - $_" }
        }
    }
}
