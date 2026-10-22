[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$failures = [Collections.Generic.List[string]]::new()

function Add-CleanupFailure {
    param([Parameter(Mandatory)][string] $Message)
    $failures.Add($Message)
    Write-Error $Message -ErrorAction Continue
}

function Remove-CleanupPath {
    param([Parameter(Mandatory)][string] $Path)
    try {
        if (Test-Path -LiteralPath $Path) {
            Remove-Item -LiteralPath $Path -Recurse -Force
        }
    } catch {
        Add-CleanupFailure "Could not remove runner path '$Path': $($_.Exception.Message)"
    }
}

foreach ($processName in @('wcf-client', 'enrollment-smoke-gateway')) {
    $processes = @(Get-Process -Name $processName -ErrorAction SilentlyContinue)
    if ($processes.Count -gt 0) {
        Add-CleanupFailure "Runner cleanup found a live $processName process."
        $processes | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

$installRoot = Join-Path $env:ProgramFiles 'WCF'
$installedExe = Join-Path $installRoot 'wcf-client.exe'
$currentMSI = Join-Path $env:GITHUB_WORKSPACE 'bin\wcf-client.msi'
if (Test-Path -LiteralPath $installedExe) {
    Add-CleanupFailure 'Runner cleanup found an installed WCF client.'
    if (Test-Path -LiteralPath $currentMSI) {
        $cleanupLog = Join-Path $env:RUNNER_TEMP 'wcf-runner-forced-uninstall.log'
        try {
            $process = Start-Process msiexec.exe -ArgumentList @(
                '/x',
                "`"$currentMSI`"",
                '/qn',
                'WCF_SKIP_LAUNCH=1',
                '/norestart',
                '/l*v',
                "`"$cleanupLog`""
            ) -PassThru
            if (-not $process.WaitForExit(120000)) {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
                Add-CleanupFailure 'Forced WCF MSI cleanup exceeded 120 seconds.'
            } elseif ($process.ExitCode -notin @(0, 1605, 1614)) {
                Add-CleanupFailure "Forced WCF MSI cleanup exited $($process.ExitCode)."
            }
        } catch {
            Add-CleanupFailure "Forced WCF MSI cleanup failed: $($_.Exception.Message)"
        }
    } else {
        Add-CleanupFailure 'The installed WCF client cannot be removed because its exact MSI is unavailable.'
    }
}

$certificateStores = @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')
foreach ($store in $certificateStores) {
    $certificates = @(
        Get-ChildItem $store -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Subject -match '(^|, )CN=WebCook Firewall CA(,|$)' -and
                $_.Subject -match '(^|, )O=WebCook Technologies(,|$)'
            }
    )
    foreach ($certificate in $certificates) {
        Add-CleanupFailure (
            "Runner cleanup found WebCook CA trust in $store with thumbprint " +
            "$($certificate.Thumbprint)."
        )
        try {
            Remove-Item -LiteralPath $certificate.PSPath -Force
        } catch {
            Add-CleanupFailure (
                "Could not remove WebCook CA $($certificate.Thumbprint): " +
                $_.Exception.Message
            )
        }
    }
}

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
    if ([string] $autoConfigURL -match
        '^http://127\.0\.0\.1:[0-9]+/proxy\.pac$') {
        Add-CleanupFailure 'Runner cleanup found a WCF loopback PAC configuration.'
        Remove-ItemProperty $internetSettingsPath -Name AutoConfigURL -ErrorAction SilentlyContinue
    }
    if ([string] $proxyServer -match '127\.0\.0\.1:[0-9]+') {
        Add-CleanupFailure 'Runner cleanup found a WCF loopback proxy configuration.'
        New-ItemProperty $internetSettingsPath -Name ProxyEnable `
            -PropertyType DWord -Value 0 -Force | Out-Null
        Remove-ItemProperty $internetSettingsPath -Name ProxyServer -ErrorAction SilentlyContinue
    }
}

$userEnvironmentPath = 'HKCU:\Environment'
if (Test-Path $userEnvironmentPath) {
    $userEnvironment = Get-ItemProperty $userEnvironmentPath
    foreach ($name in @(
        'HTTP_PROXY',
        'HTTPS_PROXY',
        'NODE_EXTRA_CA_CERTS',
        'REQUESTS_CA_BUNDLE',
        'SSL_CERT_FILE'
    )) {
        $property = $userEnvironment.PSObject.Properties[$name]
        $value = if ($null -ne $property) {
            [string] $property.Value
        } else {
            ''
        }
        if ($value -match '(^http://127\.0\.0\.1:[0-9]+$|\\WCF\\ca\\wfca\.crt$)') {
            Add-CleanupFailure "Runner cleanup found WCF-owned environment value $name."
            Remove-ItemProperty $userEnvironmentPath -Name $name `
                -ErrorAction SilentlyContinue
        }
    }
}

foreach ($machineStatePath in @(
    'HKLM:\Software\WCF',
    'HKLM:\Software\WOW6432Node\WCF'
)) {
    if (Test-Path $machineStatePath) {
        Add-CleanupFailure "Runner cleanup found residual $machineStatePath state."
        Remove-Item $machineStatePath -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$profileAppData = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ApplicationData
)
if ([string]::IsNullOrWhiteSpace($profileAppData)) {
    Add-CleanupFailure 'Windows did not resolve the runner service profile.'
} else {
    $profileState = Join-Path $profileAppData 'WCF'
    if (Test-Path -LiteralPath $profileState) {
        Add-CleanupFailure "Runner cleanup found residual profile state: $profileState"
        Remove-CleanupPath $profileState
    }
}

if (Test-Path -LiteralPath $installRoot) {
    Add-CleanupFailure "Runner cleanup found residual install state: $installRoot"
    Remove-CleanupPath $installRoot
}

$commonPrograms = [Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonPrograms
)
if (-not [string]::IsNullOrWhiteSpace($commonPrograms)) {
    foreach ($productFolder in @('WebCook Client', 'Bypass Gateway Client')) {
        $startMenuState = Join-Path $commonPrograms $productFolder
        if (Test-Path -LiteralPath $startMenuState) {
            Add-CleanupFailure "Runner cleanup found residual Start Menu state: $startMenuState"
            Remove-CleanupPath $startMenuState
        }
    }
}

foreach ($path in @(
    (Join-Path $env:RUNNER_TEMP 'webcook-windows-runner-smoke'),
    (Join-Path $env:RUNNER_TEMP 'wcf-native-enrollment'),
    (Join-Path $env:RUNNER_TEMP 'wcf-windows-smoke-failure'),
    (Join-Path $env:RUNNER_TEMP 'wcf-extension-candidate')
)) {
    Remove-CleanupPath $path
}

try {
    & git.exe clean -ffdx
    if ($LASTEXITCODE -ne 0) {
        Add-CleanupFailure "git clean exited $LASTEXITCODE."
    }
} catch {
    Add-CleanupFailure "git clean failed: $($_.Exception.Message)"
}

foreach ($processName in @('wcf-client', 'enrollment-smoke-gateway')) {
    if (Get-Process -Name $processName -ErrorAction SilentlyContinue) {
        Add-CleanupFailure "A $processName process remains after runner cleanup."
    }
}
if (Test-Path -LiteralPath $installedExe) {
    Add-CleanupFailure 'The WCF client remains installed after runner cleanup.'
}

if ($failures.Count -gt 0) {
    throw "Persistent Windows runner cleanup failed ($($failures.Count) failure(s))."
}

Write-Host 'Persistent Windows runner cleanup passed.'
