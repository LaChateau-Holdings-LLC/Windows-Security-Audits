#Requires -Version 5.1
<#
.SYNOPSIS
    Previews or deploys Lenovo Commercial Vantage using the enterprise package.
.DESCRIPTION
    Lenovo advisory LEN-232748 covers privilege-escalation vulnerabilities
    CVE-2026-77882 and CVE-2026-77873 in Lenovo System Update. Lenovo
    recommends removing the unsupported software and migrating to Commercial
    Vantage. This deployment helper supports that migration; it does
    not assess or remove the vulnerable System Update application.

    Domain: verifies effective machine policies; does not write them.
    Local: configures the four verified ADMX DWORDs before installation.
    InstallOnly: does not modify or require Commercial Vantage policies.
    Preview by default. Use -Deploy to authorize changes, and -AcceptEula
    in Local mode to authorize automatic acceptance of the vendor EULA.
    Windows 11 x64 Lenovo endpoints only in this initial release.
    AllowLocalOnDomainTest permits a temporary clean lab deployment on an
    AD-joined endpoint; do not apply the Vantage GPO until test cleanup.

    Exit 0: already installed / deployed and configured / non-Lenovo skipped.
    Exit 1: not ready, policy mismatch, reboot or verification review required.
    Exit 2: deployment failed or package validation rejected.

.NOTES
    Author: LaChateau Holdings LLC
    Version: 1.0.2
    Initial lab Local, Domain, repeat Domain and InstallOnly repair tests
    passed on one Lenovo endpoint; broader mode/endpoint coverage pending.
    The pinned ZIP was downloaded from
    Lenovo and its SHA-256, manifest, archive layout and policy templates
    were inspected. Authenticode validation is performed on the endpoint.
.LINK
    https://docs.lenovocdrt.com/guides/lcv/deployment/
.LINK
    https://docs.lenovocdrt.com/guides/lcv/configuration/
.LINK
    https://support.lenovo.com/us/en/product_security/ps500891
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77882
.LINK
    https://www.cve.org/CVERecord?id=CVE-2026-77873
.LINK
    https://github.com/LaChateau-Holdings-LLC/Security-Audits
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Domain','Local','InstallOnly')]
    [string]$PolicyMode = 'Domain',
    [switch]$Deploy,
    [switch]$AcceptEula,
    [switch]$AllowLocalOnDomainTest,
    [switch]$IncludeSUHelper,
    [switch]$RefreshGroupPolicy,
    [string]$PackagePath,
    [uri]$PackageUrl = 'https://download.lenovo.com/pccbbs/thinkvantage_en/metroapps/Vantage/LenovoCommercialVantage_20.2608.19.0.20261111092115.zip',
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$ExpectedSha256,
    [version]$TargetVersion = '20.2608.19.0'
)
$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.0.2'
$DefaultUrl = 'https://download.lenovo.com/pccbbs/thinkvantage_en/metroapps/Vantage/LenovoCommercialVantage_20.2608.19.0.20261111092115.zip'
$PinnedHash = '35071E987A95D4CE5E188AB5E841F7414CA745C8707A3A64FA4E02CECA7F63D5'
$PolicyKey = 'HKLM:\SOFTWARE\Policies\Lenovo\Commercial Vantage'
$TestMarkerKey = 'HKLM:\SOFTWARE\LaChateau Holdings LLC\CommercialVantageLocalTest'
$Baseline = [ordered]@{ AcceptEULAAutomatically = 1; AutoUpdateEnabled = 0; RunOnce = 1; AutoUpdateDock = 1 }
$AppName = 'E046963F.LenovoSettingsforEnterprise'
$ConsumerApp = 'E046963F.LenovoCompanion'
$Mode = if ($Deploy -and -not $WhatIfPreference) { 'Deploy' } else { 'Preview' }
$Stage = $null
$PolicyWritten = $false
$InstallationStarted = $false
$RebootRequired = $false

function Write-Result {
    param([string]$Status,[int]$Code,[string]$Message)
    Write-Output "LENOVO_CV $Status host=$env:COMPUTERNAME exitCode=$Code mode=$Mode policyMode=$PolicyMode targetVersion=$TargetVersion rebootRequired=$RebootRequired $Message"
    Write-Output "Script Version: $ScriptVersion"
}
function Get-PolicyState {
    foreach ($name in $Baseline.Keys) {
        $value = $null
        $kind = 'Missing'
        if (Test-Path -LiteralPath $PolicyKey) {
            $key = Get-Item -LiteralPath $PolicyKey
            try {
                if ($key.GetValueNames() -contains $name) {
                    $value = $key.GetValue($name)
                    $kind = $key.GetValueKind($name).ToString()
                }
            }
            finally { $key.Close() }
        }
        [pscustomobject]@{
            Name = $name; Expected = $Baseline[$name]; Actual = $value; Type = $kind
            Compliant = ($kind -eq 'DWord' -and $value -eq $Baseline[$name])
        }
    }
}
function Show-Policies {
    param($State)
    foreach ($p in $State) {
        Write-Output "Policy: $($p.Name) expected=$($p.Expected) actual=$($p.Actual) type=$($p.Type) compliant=$($p.Compliant)"
    }
}
function Get-VantageState {
    $installed = @(Get-AppxPackage -AllUsers -Name $AppName -ErrorAction Stop | Where-Object { $_.Name -eq $AppName })
    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    $cvProv = @($provisioned | Where-Object { $_.DisplayName -eq $AppName })
    $consumer = @(Get-AppxPackage -AllUsers -Name $ConsumerApp -ErrorAction Stop | Where-Object { $_.Name -eq $ConsumerApp })
    $consumerProv = @($provisioned | Where-Object { $_.DisplayName -eq $ConsumerApp })
    $appVersions = @($installed | ForEach-Object { [version]$_.Version })
    $provVersions = @($cvProv | ForEach-Object { [version]$_.Version })
    $allVersions = @($appVersions + $provVersions | Sort-Object -Descending)
    $vs = Get-CimInstance -ClassName Win32_Service -Filter "Name='LenovoVantageService'"
    $serviceBinaryPresent = $false
    if ($vs -and $vs.PathName) {
        $servicePath = $vs.PathName
        if ($servicePath -match '^\s*"([^"]+)"') { $servicePath = $Matches[1] }
        elseif ($servicePath -match '^\s*(.+?\.exe)(?:\s|$)') { $servicePath = $Matches[1] }
        else { $servicePath = '' }
        if ($servicePath) { $serviceBinaryPresent = Test-Path -LiteralPath $servicePath -PathType Leaf }
    }
    $addins = Test-Path -LiteralPath (Join-Path $env:ProgramData 'Lenovo\Vantage\Addins') -PathType Container
    $su = Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Lenovo\SUHelper\SUHelper.exe') -PathType Leaf
    $lite = Test-Path -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Lenovo\VantageService\DeviceTags\System.Profile.CommercialLite'
    $provisionedReady = @($provVersions | Where-Object { $_ -ge $TargetVersion }).Count -gt 0
    $appOlder = @($appVersions | Where-Object { $_ -lt $TargetVersion }).Count -gt 0
    [pscustomobject]@{
        Registered = $appVersions
        Provisioned = $provVersions
        Newest = ($allVersions | Select-Object -First 1)
        ServicePresent = ($null -ne $vs)
        ServiceState = if ($vs) { $vs.State } else { 'Missing' }
        ServiceBinary = $serviceBinaryPresent
        AddinsPresent = $addins
        SUHelperPresent = $su
        ConsumerPresent = ($consumer.Count + $consumerProv.Count -gt 0)
        LiteFlag = $lite
        Ready = ($provisionedReady -and -not $appOlder -and $null -ne $vs -and $serviceBinaryPresent -and $addins -and (-not $IncludeSUHelper -or $su))
    }
}
function Show-Vantage {
    param($State)
    Write-Output "Registered versions: $($State.Registered -join ',')"
    Write-Output "Provisioned versions: $($State.Provisioned -join ',')"
    Write-Output "Vantage service: present=$($State.ServicePresent) state=$($State.ServiceState) binary=$($State.ServiceBinary)"
    Write-Output "Add-ins: $($State.AddinsPresent); SUHelper: $($State.SUHelperPresent); consumer app: $($State.ConsumerPresent); Lite flag: $($State.LiteFlag)"
}
function Test-LegacySystemUpdate {
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        if (Test-Path -LiteralPath $root) {
            foreach ($app in (Get-ItemProperty -Path (Join-Path $root '*'))) {
                if ($app.DisplayName -match '^(Lenovo|ThinkVantage)\s+System\s+Update\b' -or
                    ($app.DisplayName -eq 'System Update' -and $app.Publisher -match 'Lenovo')) {
                    return $true
                }
            }
        }
    }
    if (Get-CimInstance -ClassName Win32_Service -Filter "Name='SUService'") { return $true }
    foreach ($root in (@($env:ProgramFiles,[Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) | Where-Object { $_ })) {
        foreach ($sub in @('Lenovo\System Update','Lenovo\SystemUpdate','ThinkVantage\System Update')) {
            foreach ($exe in @('tvsu.exe','SUService.exe','TvsuKernel.exe','unins000.exe')) {
                if (Test-Path -LiteralPath (Join-Path (Join-Path $root $sub) $exe) -PathType Leaf) { return $true }
            }
        }
    }
    return $false
}
function Set-LocalBaseline {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    $key = $null
    try {
        $key = $base.CreateSubKey('SOFTWARE\Policies\Lenovo\Commercial Vantage')
        foreach ($name in $Baseline.Keys) {
            $key.SetValue($name,[int]$Baseline[$name],[Microsoft.Win32.RegistryValueKind]::DWord)
        }
    }
    finally {
        if ($key) { $key.Dispose() }
        $base.Dispose()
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
            if (@($name.Split('/') | Where-Object { $_ -eq '..' -or $_ -eq '.' }).Count -gt 0) { throw "Unsafe ZIP path: $name" }
            if (($entry.ExternalAttributes -shr 16 -band 0xF000) -eq 0xA000) { throw "ZIP symlink rejected: $name" }
            $path = [IO.Path]::GetFullPath((Join-Path $root $name)).TrimEnd('\')
            if (-not $path.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) { throw "Unsafe ZIP path: $name" }
            if ($seen.ContainsKey($path)) { throw "Duplicate ZIP path: $name" }
            $seen[$path] = $true
            $expanded += $entry.Length
            if ($expanded -gt 5GB) { throw 'Expanded ZIP exceeds safety limit of 5 GiB.' }
        }
    }
    finally { $archive.Dispose() }
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip,$Destination)
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator or SYSTEM.' }
    if (-not [Environment]::Is64BitProcess) { throw 'Native 64-bit Windows PowerShell is required.' }
    $cs = Get-CimInstance Win32_ComputerSystem
    Write-Output "Hardware: $($cs.Manufacturer) $($cs.Model); domainJoined=$($cs.PartOfDomain)"
    if ($cs.Manufacturer -notmatch '^\s*LENOVO\s*$') {
        Write-Result 'NOT_APPLICABLE' 0 'Non-Lenovo hardware; no changes made.'
        exit 0
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = @(Get-CimInstance Win32_Processor)
    if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or -not $cpu.Count -or @($cpu | Where-Object { $_.Architecture -ne 9 }).Count -gt 0) {
        Write-Result 'REVIEW_REQUIRED' 1 'This release is limited to Windows 11 x64 Lenovo PCs.'
        exit 1
    }
    if ($PolicyMode -eq 'Domain' -and -not $cs.PartOfDomain) {
        Write-Result 'POLICY_BLOCKED' 1 'Domain mode requires an Active Directory domain-joined endpoint.'
        exit 1
    }
    if ($AllowLocalOnDomainTest -and ($PolicyMode -ne 'Local' -or -not $cs.PartOfDomain -or $IncludeSUHelper)) {
        throw 'AllowLocalOnDomainTest is only for a domain-joined Local-mode test without optional SUHelper installation.'
    }
    if ($PolicyMode -eq 'Local' -and $cs.PartOfDomain -and -not $AllowLocalOnDomainTest) {
        Write-Result 'POLICY_BLOCKED' 1 'Local mode does not overwrite policy on domain-joined endpoints. A clean lab endpoint may use -AllowLocalOnDomainTest.'
        exit 1
    }
    if ($AllowLocalOnDomainTest) {
        Write-Warning 'Temporary lab mode: do not apply a Commercial Vantage GPO until test cleanup is complete.'
    }
    if ($RefreshGroupPolicy -and $PolicyMode -ne 'Domain') { throw 'RefreshGroupPolicy is only supported in Domain mode.' }
    if (Test-LegacySystemUpdate) {
        Write-Result 'LEGACY_PRESENT' 1 'Remove legacy Lenovo System Update with the separate remediation script first.'
        exit 1
    }
    $before = Get-VantageState
    Show-Vantage $before
    if ($before.ConsumerPresent -or $before.LiteFlag) {
        Write-Result 'REVIEW_REQUIRED' 1 'Consumer Vantage or Commercial Lite detected; use a separately approved migration.'
        exit 1
    }
    $policies = @()
    if ($PolicyMode -ne 'InstallOnly') {
        $policies = @(Get-PolicyState)
        Show-Policies $policies
    }
    if ($AllowLocalOnDomainTest) {
        if ((Test-Path -LiteralPath $TestMarkerKey) -or @($policies | Where-Object { $_.Type -ne 'Missing' }).Count -gt 0 -or
            $before.Newest -or $before.ServicePresent -or $before.AddinsPresent -or $before.SUHelperPresent) {
            Write-Result 'POLICY_BLOCKED' 1 'Lab mode requires a clean endpoint with all four policy values absent and no existing Vantage components or test marker.'
            exit 1
        }
    }
    if ($Mode -eq 'Preview') {
        if ($before.Ready -and @($policies | Where-Object { -not $_.Compliant }).Count -eq 0) {
            Write-Result 'ALREADY_READY' 0 'Full-suite indicators and selected policy checks passed.'
            exit 0
        }
        Write-Result 'PREVIEW' 1 'No changes made. Use -Deploy with the selected policy mode to proceed.'
        exit 1
    }
    if ($PolicyMode -eq 'Local' -and -not $AcceptEula) {
        Write-Result 'POLICY_BLOCKED' 1 'Local mode requires -AcceptEula to authorize EULA suppression.'
        exit 1
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Deploy Commercial Vantage in $PolicyMode mode")) {
        Write-Result 'PREVIEW' 1 'Deployment not authorized; no changes made.'
        exit 1
    }
    if ($RefreshGroupPolicy) {
        $gp = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\gpupdate.exe') -ArgumentList '/target:computer','/force','/wait:120' -Wait -PassThru
        if ($gp.ExitCode -ne 0) { throw "Computer policy refresh failed: $($gp.ExitCode)" }
        $policies = @(Get-PolicyState)
        Show-Policies $policies
    }
    if ($PolicyMode -eq 'Domain' -and @($policies | Where-Object { -not $_.Compliant }).Count -gt 0) {
        Write-Result 'POLICY_BLOCKED' 1 'Required effective DWORD policies are not present. Configure GPO before installation.'
        exit 1
    }
    if ($before.Newest -and $before.Newest -gt $TargetVersion -and -not $before.Ready) {
        Write-Result 'REVIEW_REQUIRED' 1 'Newer Commercial Vantage version detected but full-suite verification is incomplete; will not downgrade.'
        exit 1
    }
    if (-not $before.Ready) {
        if ($PackagePath -and $PSBoundParameters.ContainsKey('PackageUrl')) { throw 'Specify PackagePath or PackageUrl, not both.' }
        if (-not $ExpectedSha256) {
            if ($PackageUrl.AbsoluteUri -ne $DefaultUrl -or $TargetVersion -ne [version]'20.2608.19.0') {
                throw 'An independently verified ExpectedSha256 is required for a different package URL or target version.'
            }
            $ExpectedSha256 = $PinnedHash
        }
        if (-not $PackagePath -and ($PackageUrl.Scheme -ne 'https' -or $PackageUrl.Host -ine 'download.lenovo.com' -or $PackageUrl.UserInfo)) {
            throw 'Remote ZIP must be an HTTPS URL hosted on download.lenovo.com.'
        }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:ProgramFiles))
        if ($drive.AvailableFreeSpace -lt 4GB) { throw 'At least 4 GiB free disk space is required for staging and installation.' }
        $Stage = Join-Path $env:ProgramFiles ('LCV-Deploy-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $Stage -ErrorAction Stop | Out-Null
        $zip = Join-Path $Stage 'enterprise.zip'
        if ($PackagePath) {
            if (-not (Test-Path -LiteralPath $PackagePath -PathType Leaf)) { throw 'Local ZIP was not found.' }
            Copy-Item -LiteralPath $PackagePath -Destination $zip
        }
        else {
            Write-Output "Downloading Lenovo enterprise ZIP: $PackageUrl"
            $ProgressPreference = 'SilentlyContinue'
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $PackageUrl -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 900 -OutFile $zip
        }
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        Write-Output "ZIP SHA256: $hash"
        if ($hash -ine $ExpectedSha256) { throw 'Enterprise archive SHA-256 mismatch; deployment blocked.' }
        $expanded = Join-Path $Stage 'package'
        Expand-VerifiedZip -Zip $zip -Destination $expanded
        $bundles = @(Get-ChildItem -LiteralPath (Join-Path $expanded 'AppPackage') -Filter '*.msixbundle' -File)
        if ($bundles.Count -ne 1) { throw 'Expected one Commercial Vantage MSIX bundle.' }
        $bundle = [IO.Compression.ZipFile]::OpenRead($bundles[0].FullName)
        try {
            $entry = $bundle.GetEntry('AppxMetadata/AppxBundleManifest.xml')
            if (-not $entry -or $entry.Length -gt 1MB) { throw 'Bundle manifest missing or invalid.' }
            $reader = New-Object IO.StreamReader($entry.Open())
            try {
                $settings = New-Object System.Xml.XmlReaderSettings
                $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
                $xmlReader = [System.Xml.XmlReader]::Create($reader, $settings)
                try {
                    $manifest = New-Object System.Xml.XmlDocument
                    $manifest.XmlResolver = $null
                    $manifest.Load($xmlReader)
                }
                finally { $xmlReader.Dispose() }
            }
            finally { $reader.Dispose() }
            $bundleIdentity = $manifest.DocumentElement.SelectSingleNode("*[local-name()='Identity']")
            if (-not $bundleIdentity -or $bundleIdentity.GetAttribute('Name') -ne $AppName -or [version]($bundleIdentity.GetAttribute('Version')) -ne $TargetVersion) {
                throw 'Bundle identity or version does not match the requested Commercial Vantage release.'
            }
            Write-Output "Bundle identity: $($bundleIdentity.GetAttribute('Name')); version=$($bundleIdentity.GetAttribute('Version'))"
        }
        finally { $bundle.Dispose() }
        $installer = Join-Path $expanded 'VantageInstaller.exe'
        if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Expected root VantageInstaller.exe was not found.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $installer
        Write-Output "Installer signature: $($signature.Status); signer=$($signature.SignerCertificate.Subject)"
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '\bLenovo\b') {
            throw 'Installer does not have a valid Lenovo Authenticode signature.'
        }
    }
    if ($PolicyMode -eq 'Local') {
        if ($AllowLocalOnDomainTest) {
            if ((Test-Path -LiteralPath $TestMarkerKey) -or @(Get-PolicyState | Where-Object { $_.Type -ne 'Missing' }).Count -gt 0) {
                throw 'Lab policy state changed before writes; no test policies were applied.'
            }
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
            $marker = $null
            try {
                $marker = $base.CreateSubKey('SOFTWARE\LaChateau Holdings LLC\CommercialVantageLocalTest')
                $marker.SetValue('Active',1,[Microsoft.Win32.RegistryValueKind]::DWord)
                $marker.SetValue('TargetVersion',$TargetVersion.ToString(),[Microsoft.Win32.RegistryValueKind]::String)
                $marker.SetValue('CreatedUtc',[DateTime]::UtcNow.ToString('o'),[Microsoft.Win32.RegistryValueKind]::String)
            }
            finally {
                if ($marker) { $marker.Dispose() }
                $base.Dispose()
            }
            Write-Output 'Created local test cleanup marker; all four policy values were absent before the test.'
        }
        $PolicyWritten = $true
        Set-LocalBaseline
        $policies = @(Get-PolicyState)
        Show-Policies $policies
        if (@($policies | Where-Object { -not $_.Compliant }).Count -gt 0) { throw 'Local policy verification failed.' }
    }
    if ($before.Ready) {
        Write-Result 'ALREADY_READY' 0 'Existing full-suite indicators passed; no package installation needed.'
        exit 0
    }
    # Check policy again immediately before launching the signed installer.
    if ($PolicyMode -ne 'InstallOnly' -and @(Get-PolicyState | Where-Object { -not $_.Compliant }).Count -gt 0) {
        throw 'Policy baseline changed before installation.'
    }
    if (Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue) { throw 'Another Vantage installer helper is already running.' }
    $argsList = @('Install','-Vantage')
    if ($IncludeSUHelper) { $argsList += '-SuHelper' }
    Write-Output "Installer command: VantageInstaller.exe $($argsList -join ' ')"
    $InstallationStarted = $true
    $p = Start-Process -FilePath $installer -ArgumentList $argsList -WorkingDirectory $expanded -PassThru -Wait
    Write-Output "Installer exit code: $($p.ExitCode)"
    # Lenovo documents waiting for the separate installer helper to complete.
    $helper = @(Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue)
    if ($helper.Count -gt 0) { $helper | Wait-Process -Timeout 900 -ErrorAction Stop }
    if ($p.ExitCode -in @(1641,3010)) { $RebootRequired = $true }
    elseif ($p.ExitCode -ne 0) { throw "Installer returned nonzero exit code $($p.ExitCode)." }
    $after = Get-VantageState
    Show-Vantage $after
    $missingPolicies = @()
    if ($PolicyMode -ne 'InstallOnly') {
        $policies = @(Get-PolicyState)
        Show-Policies $policies
        $missingPolicies = @($policies | Where-Object { -not $_.Compliant })
    }
    if ($RebootRequired) {
        Write-Result 'REBOOT_REQUIRED' 1 'Installer reported reboot; rerun verification after an approved restart.'
        exit 1
    }
    if (-not $after.Ready -or $missingPolicies.Count -gt 0) {
        Write-Result 'REVIEW_REQUIRED' 1 'Installer completed but full-suite or selected policy verification is incomplete.'
        exit 1
    }
    Write-Result 'DEPLOYED' 0 'Full-suite indicators and selected policy verification passed.'
    exit 0
}
catch {
    Write-Output "Deployment error: $_"
    if ($PolicyWritten) { Write-Output 'Local policy writes were attempted and any changes are retained; review as needed.' }
    Write-Result 'DEPLOYMENT_FAILED' 2 'Review output; no automatic rollback or reboot was attempted.'
    exit 2
}
finally {
    if ($Stage -and (Test-Path -LiteralPath $Stage -PathType Container)) {
        # Preserve package after a launch attempt when a helper may still be
        # running; delete only the unique staging path created by this run.
        if ($InstallationStarted -and (Get-Process -Name 'Lenovo.Vantage.InstallerHelper' -ErrorAction SilentlyContinue)) {
            Write-Output "Installer helper still active; retained staging: $Stage"
        }
        else {
            try { Remove-Item -LiteralPath $Stage -Recurse -Force -ErrorAction Stop }
            catch { Write-Output "Staging cleanup requires review: $Stage - $_" }
        }
    }
}
