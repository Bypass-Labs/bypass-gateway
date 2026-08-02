[CmdletBinding()]
param(
    [ValidateSet('build', 'all')]
    [string] $Mode = 'all'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition {
    param(
        [Parameter(Mandatory)]
        [bool] $Condition,
        [Parameter(Mandatory)]
        [string] $Message
    )
    if (-not $Condition) {
        throw $Message
    }
}

Assert-Condition ($env:RUNNER_OS -eq 'Windows') `
    'RUNNER_OS does not identify a GitHub Windows runner.'
Assert-Condition ($env:RUNNER_ARCH -eq 'X64') `
    'The Windows release runner must execute natively on x64.'
Assert-Condition ($env:RUNNER_NAME -match '^webcook-windows-release-[0-9]{2}$') `
    'The job is not running on an isolated WebCook Windows release runner.'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$administrator = [Security.Principal.WindowsBuiltInRole]::Administrator
Assert-Condition ($identity.User.Value -eq 'S-1-5-18') `
    'The Windows release runner service must run as LocalSystem.'
Assert-Condition ($principal.IsInRole($administrator)) `
    'The Windows release runner must be elevated for native MSI and trust checks.'

$runnerRoot = 'C:\actions-runner\webcook-release'
$workRoot = Join-Path $runnerRoot '_work'
foreach ($requiredPath in @($runnerRoot, $workRoot, $env:RUNNER_TEMP, $env:RUNNER_WORKSPACE)) {
    Assert-Condition (-not [string]::IsNullOrWhiteSpace($requiredPath)) `
        'A required runner path is empty.'
    Assert-Condition (Test-Path -LiteralPath $requiredPath -PathType Container) `
        "Required runner directory is missing: $requiredPath"
}

$normalizedWorkRoot = [IO.Path]::GetFullPath($workRoot).TrimEnd('\') + '\'
foreach ($jobPath in @($env:RUNNER_TEMP, $env:RUNNER_WORKSPACE)) {
    $normalizedJobPath = [IO.Path]::GetFullPath($jobPath)
    Assert-Condition (
        $normalizedJobPath.StartsWith(
            $normalizedWorkRoot,
            [StringComparison]::OrdinalIgnoreCase
        )
    ) "Runner job path is outside the isolated work root: $normalizedJobPath"
}

foreach ($protectedPath in @($runnerRoot, $workRoot, $env:RUNNER_TEMP)) {
    $item = Get-Item -LiteralPath $protectedPath -Force
    Assert-Condition (
        -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
    ) "Runner path must not be a reparse point: $protectedPath"
}

$unsafeSIDs = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')
$mutationRights = [Security.AccessControl.FileSystemRights]::Write -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
foreach ($rule in (Get-Acl -LiteralPath $runnerRoot).Access) {
    $sid = try {
        $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        $null
    }
    if ($sid -in $unsafeSIDs -and
        $rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        ($rule.FileSystemRights -band $mutationRights)) {
        throw "An untrusted principal can modify the runner root: $sid"
    }
}

$requiredCommands = @(
    'bash',
    'candle.exe',
    'choco.exe',
    'dotnet.exe',
    'git.exe',
    'go.exe',
    'light.exe',
    'pwsh.exe'
)
foreach ($command in $requiredCommands) {
    Assert-Condition ($null -ne (Get-Command $command -ErrorAction SilentlyContinue)) `
        "The Windows release runner is missing required command: $command"
}

$powerShellVersion = [version] (
    & pwsh.exe -NoLogo -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'
)
Assert-Condition ($powerShellVersion -ge [version] '7.4.0') `
    "PowerShell 7.4 or newer is required; found $powerShellVersion."

$dotnetVersion = (& dotnet.exe --version).Trim()
Assert-Condition ($LASTEXITCODE -eq 0) `
    'The .NET SDK did not report its version.'
Assert-Condition ($dotnetVersion -eq '8.0.423') `
    "The pinned .NET 8 SDK is required for Artifact Signing; found $dotnetVersion."

$wixPackage = (& choco.exe list --local-only --exact wixtoolset --limit-output |
    Select-Object -First 1).Trim()
Assert-Condition ($LASTEXITCODE -eq 0) `
    'Chocolatey could not inspect the installed WiX package.'
Assert-Condition ($wixPackage -eq 'wixtoolset|3.14.1.20250415') `
    "The pinned WiX Toolset 3.14 package is required; found '$wixPackage'."

$timeService = Get-Service W32Time -ErrorAction Stop
if ($timeService.Status -ne [ServiceProcess.ServiceControllerStatus]::Running) {
    # The isolated runner can be idle long enough for Windows to stop this
    # trigger-start service. Repair only that trusted host prerequisite, then
    # retain the source and skew checks below as the release authority gate.
    Set-Service -Name W32Time -StartupType Automatic -ErrorAction Stop
    Start-Service -Name W32Time -ErrorAction Stop
    $timeService.WaitForStatus(
        [ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(15)
    )
    $timeService.Refresh()
}
Assert-Condition ($timeService.Status -eq [ServiceProcess.ServiceControllerStatus]::Running) `
    'Windows Time must be running.'
$timeSource = ((& w32tm.exe /query /source) -join '').Trim()
Assert-Condition ($LASTEXITCODE -eq 0) 'Windows Time did not report a source.'
if ($timeSource -notmatch '^(time\.cloudflare\.com|time\.windows\.com)') {
    # A standalone runner can fall back to its hardware clock after Windows
    # maintenance. Configure the approved Cloudflare peer explicitly in NTP
    # client mode, restart W32Time so the update is active, and force source
    # rediscovery before accepting this host for release work.
    & w32tm.exe /config /manualpeerlist:time.cloudflare.com,0x8 `
        /syncfromflags:manual /update
    Assert-Condition ($LASTEXITCODE -eq 0) `
        'Windows Time could not configure the approved network source.'
    Restart-Service -Name W32Time -Force -ErrorAction Stop
    $timeService.WaitForStatus(
        [ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(15)
    )
    & w32tm.exe /resync /rediscover
    Assert-Condition ($LASTEXITCODE -eq 0) `
        'Windows Time could not synchronize with the approved network source.'
    $timeSource = ((& w32tm.exe /query /source) -join '').Trim()
    Assert-Condition ($LASTEXITCODE -eq 0) `
        'Windows Time did not report a source after synchronization.'
}
Assert-Condition (
    $timeSource -match '^(time\.cloudflare\.com|time\.windows\.com)'
) "Windows Time is not using an approved network source: $timeSource"

$githubResponse = Invoke-WebRequest -Uri 'https://api.github.com/meta' `
    -Method Head -Headers @{
        Accept = 'application/vnd.github+json'
        'User-Agent' = 'webcook-windows-runner-preflight'
    } -TimeoutSec 20
$githubDate = [DateTimeOffset]::Parse([string] $githubResponse.Headers.Date)
$clockSkewSeconds = [Math]::Abs(
    ([DateTimeOffset]::UtcNow - $githubDate).TotalSeconds
)
Assert-Condition ($clockSkewSeconds -le 120) `
    "Runner clock differs from GitHub by $([Math]::Round($clockSkewSeconds)) seconds."

$systemDrive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$minimumFreeBytes = 50GB
Assert-Condition ($systemDrive.FreeSpace -ge $minimumFreeBytes) `
    'The Windows release runner requires at least 50 GiB free on C:.'

Assert-Condition (
    -not (Get-Process -Name 'wcf-client' -ErrorAction SilentlyContinue)
) 'A wcf-client process is already running on the isolated release host.'
Assert-Condition (
    -not (Test-Path -LiteralPath "$env:ProgramFiles\WCF\wcf-client.exe")
) 'A WCF client installation remains on the isolated release host.'
foreach ($machineRoot in @(
    'HKLM:\Software\WCF',
    'HKLM:\Software\WOW6432Node\WCF'
)) {
    Assert-Condition (-not (Test-Path $machineRoot)) `
        "Residual WCF machine state remains on the isolated release host: $machineRoot"
}

$profileAppData = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ApplicationData
)
Assert-Condition (-not [string]::IsNullOrWhiteSpace($profileAppData)) `
    'Windows did not resolve the runner service profile.'
Assert-Condition (-not (Test-Path -LiteralPath (Join-Path $profileAppData 'WCF'))) `
    'Residual WCF profile state remains on the isolated release host.'

$internetSettingsPath =
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if (Test-Path $internetSettingsPath) {
    $internetSettings = Get-ItemProperty $internetSettingsPath
    $autoConfigProperty = $internetSettings.PSObject.Properties['AutoConfigURL']
    $proxyServerProperty = $internetSettings.PSObject.Properties['ProxyServer']
    $autoConfigURL = if ($null -ne $autoConfigProperty) {
        $autoConfigProperty.Value
    } else {
        $null
    }
    $proxyServer = if ($null -ne $proxyServerProperty) {
        $proxyServerProperty.Value
    } else {
        $null
    }
    Assert-Condition (
        [string] $autoConfigURL -notmatch
            '^http://127\.0\.0\.1:[0-9]+/proxy\.pac$'
    ) 'A WCF loopback PAC configuration remains on the release host.'
    Assert-Condition (
        [string] $proxyServer -notmatch '127\.0\.0\.1:[0-9]+'
    ) 'A WCF loopback proxy configuration remains on the release host.'
}

$webCookRootCertificates = @(
    Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop |
        Where-Object {
            $_.Subject -match '(^|, )CN=WebCook Firewall CA(,|$)' -and
            $_.Subject -match '(^|, )O=WebCook Technologies(,|$)'
        }
)
Assert-Condition ($webCookRootCertificates.Count -eq 0) `
    'A WebCook root certificate remains trusted on the isolated release host.'

Write-Host (
    'runner={0} os={1} arch={2} identity={3}' -f
    $env:RUNNER_NAME, $env:RUNNER_OS, $env:RUNNER_ARCH, $identity.Name
)
Write-Host (
    'powershell={0} dotnet={1} wix={2} time_source={3} free_gib={4:N1}' -f
    $powerShellVersion,
    $dotnetVersion,
    $wixPackage,
    $timeSource,
    ($systemDrive.FreeSpace / 1GB)
)
Write-Host "Windows runner preflight passed for mode=$Mode."
