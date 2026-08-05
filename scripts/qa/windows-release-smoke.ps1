[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ArtifactDirectory
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$artifactRoot = (Resolve-Path $ArtifactDirectory).Path
$msi = Get-ChildItem -Path $artifactRoot -Filter '*.msi' -File | Select-Object -First 1
if (-not $msi) {
    throw "No MSI artifact found in $artifactRoot"
}

$evidence = Join-Path $PWD 'artifacts/qa/windows-client'
New-Item -ItemType Directory -Force $evidence | Out-Null
$installLog = Join-Path $evidence 'msi-install.log'
$uninstallLog = Join-Path $evidence 'msi-uninstall.log'
$healthFile = Join-Path $evidence 'local-health.json'
$setupFile = Join-Path $evidence 'setup.html'
$pacFile = Join-Path $evidence 'proxy.pac'
$installed = $false

Write-Host "Testing release artifact: $($msi.FullName)"
Get-FileHash -Algorithm SHA256 $msi.FullName | Format-List | Out-File (Join-Path $evidence 'sha256.txt')

$signature = Get-AuthenticodeSignature $msi.FullName
$signature | Format-List * | Out-File (Join-Path $evidence 'authenticode.txt')
if ($env:REQUIRE_SIGNED_WINDOWS_BUILD -eq 'true' -and $signature.Status -ne 'Valid') {
    throw "The release requires signing, but the MSI signature is $($signature.Status)"
}

function Invoke-MsiExec {
    param(
        [string[]]$Arguments,
        [string]$LogPath
    )
    $process = Start-Process msiexec.exe -ArgumentList $Arguments -PassThru
    if (-not $process.WaitForExit(120000)) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        throw "msiexec exceeded the 120 second Windows QA limit; log: $LogPath"
    }
    if ($process.ExitCode -notin @(0, 1641, 3010)) {
        if (Test-Path $LogPath) {
            Get-Content $LogPath -Tail 200
        }
        throw "msiexec failed with exit code $($process.ExitCode); log: $LogPath"
    }
}

function Wait-ForHttp {
    param(
        [string]$Uri,
        [int]$Attempts = 30
    )
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            return Invoke-WebRequest -UseBasicParsing -Uri $Uri -TimeoutSec 3
        } catch {
            if ($attempt -eq $Attempts) { throw }
            Start-Sleep -Seconds 1
        }
    }
}

function Convert-HttpContentToText {
    param([AllowNull()][object]$Content)

    # PowerShell 7 returns byte[] for application/x-ns-proxy-autoconfig.
    # Comparing that array with -match tests each numeric byte instead of the
    # PAC source, which made a valid shipped client fail this smoke test.
    if ($Content -is [byte[]]) {
        return [System.Text.Encoding]::UTF8.GetString($Content)
    }
    return [string]$Content
}

$client = $null
try {
    Invoke-MsiExec `
        @('/i', $msi.FullName, '/qn', '/norestart', '/l*v', $installLog) `
        $installLog
    $installed = $true

    $exe = Join-Path $env:ProgramFiles 'WCF/wcf-client.exe'
    if (-not (Test-Path $exe)) {
        throw "The MSI completed but $exe was not installed"
    }

    # The MSI launches the normal client. Stop it and use isolated ports and
    # APPDATA so the smoke test cannot consume or overwrite runner state.
    Get-Process -Name 'wcf-client' -ErrorAction SilentlyContinue | Stop-Process -Force
    $isolatedAppData = Join-Path $evidence 'appdata'
    New-Item -ItemType Directory -Force $isolatedAppData | Out-Null
    $env:APPDATA = $isolatedAppData

    $client = Start-Process $exe -ArgumentList @(
        '--mode', 'guest',
        '--listen', '127.0.0.1:18400',
        '--dashboard', '127.0.0.1:18401'
    ) -PassThru

    $health = Wait-ForHttp 'http://127.0.0.1:18401/api/health'
    $health.Content | Out-File -Encoding utf8 $healthFile
    $healthJson = $health.Content | ConvertFrom-Json
    if ($healthJson.status -ne 'ok') {
        throw "Local client health did not report status=ok: $($health.Content)"
    }

    $setup = Wait-ForHttp 'http://127.0.0.1:18401/setup'
    if ($setup.Content -notmatch 'Choose setup mode') {
        throw 'The first-run setup page did not contain the expected setup-mode UI'
    }
    $setup.Content | Out-File -Encoding utf8 $setupFile

    $pac = Wait-ForHttp 'http://127.0.0.1:18401/proxy.pac'
    $pacText = Convert-HttpContentToText $pac.Content
    $pacText | Out-File -Encoding utf8 $pacFile
    if ($pacText -notmatch 'FindProxyForURL') {
        throw 'The local PAC endpoint did not return a valid proxy script'
    }

    if ($client.HasExited) {
        throw "The client exited unexpectedly with code $($client.ExitCode)"
    }

    Write-Host 'Windows client smoke test passed.'
} finally {
    if ($client -and -not $client.HasExited) {
        Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue
        $client.WaitForExit()
    }
    Get-Process -Name 'wcf-client' -ErrorAction SilentlyContinue | Stop-Process -Force
    if ($installed) {
        Invoke-MsiExec `
            @('/x', $msi.FullName, '/qn', '/norestart', '/l*v', $uninstallLog) `
            $uninstallLog
        if (Test-Path (Join-Path $env:ProgramFiles 'WCF/wcf-client.exe')) {
            throw 'The client executable remained after uninstall'
        }
    }
}
