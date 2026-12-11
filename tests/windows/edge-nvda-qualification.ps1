param(
    [Parameter(Mandatory)]
    [ValidateSet('autofill', 'capture', 'permissions')]
    [string]$Scenario
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or !$env:RUNNER_TEMP) {
    throw 'Use a disposable Windows GitHub Actions desktop for this qualification.'
}

$installer = Join-Path $env:RUNNER_TEMP 'nvda_2026.3.2.exe'
$portable = Join-Path $env:RUNNER_TEMP 'openpass-edge-nvda-portable'
$exe = Join-Path $portable 'nvda.exe'
$sha256 = 'DAF2ABFE6F94BA4CB842D39F1A65224A6C6954AD1CB965332D554B70169BD13E'
Invoke-WebRequest -Uri 'https://download.nvaccess.org/releases/2026.3.2/nvda_2026.3.2.exe' -OutFile $installer -TimeoutSec 75
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $sha256) {
    throw 'Unexpected NVDA installer digest.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'NV Access Limited') {
    throw 'Unexpected NVDA publisher.'
}
$setup = Start-Process -FilePath $installer -ArgumentList '--create-portable-silent', ('--portable-path="' + $portable + '"') -WindowStyle Hidden -PassThru
if (!$setup.WaitForExit(90000) -or $setup.ExitCode -ne 0 -or !(Test-Path -LiteralPath $exe)) {
    throw 'Portable NVDA was not created.'
}

$config = Join-Path $env:RUNNER_TEMP 'openpass-edge-nvda-config'
$pluginDir = Join-Path $config 'scratchpad/globalPlugins'
$env:OPENPASS_EDGE_NVDA_RECEIPT = Join-Path $env:RUNNER_TEMP 'openpass-edge-nvda-markers.txt'
New-Item -ItemType Directory -Path $pluginDir -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'edge-nvda-probe.py') -Destination (Join-Path $pluginDir 'openpass_fixture.py')
@'
[development]
enableScratchpadDir = True
[update]
autoCheck = False
startupNotification = False
'@ | Set-Content -LiteralPath (Join-Path $config 'nvda.ini') -Encoding utf8

$nvda = Start-Process -FilePath $exe -ArgumentList '--minimal', '--no-logging', '--no-sr-flag', '--lang=en', ('--config-path="' + $config + '"') -WindowStyle Hidden -PassThru
try {
    for ($i = 0; $i -lt 40 -and !(Test-Path -LiteralPath $env:OPENPASS_EDGE_NVDA_RECEIPT); $i++) {
        Start-Sleep -Milliseconds 500
    }
    if (!(Test-Path -LiteralPath $env:OPENPASS_EDGE_NVDA_RECEIPT)) {
        throw 'The NVDA marker probe failed to initialize.'
    }
    Write-Output 'Signed portable NVDA 2026.3.2 is running with the marker probe.'
    $testName = switch ($Scenario) {
        'autofill' { 'Edge NVDA announces keyboard approval and autofill' }
        'capture' { 'Edge NVDA announces save and update confirmation and results' }
        'permissions' { 'Edge NVDA announces the browser-owned permission choices' }
    }
    # A name filter matching zero tests can still return success from Node.
    $pattern = '^' + [regex]::Escape($testName) + '$'
    $report = @(node --test --test-reporter=tap --test-name-pattern $pattern tests/browser/standalone-native-autofill.mjs)
    $result = $LASTEXITCODE
    $report
    if ($result) { exit $result }
    if ($report -cnotcontains "ok 1 - $testName" -or $report -cnotcontains '# tests 1' -or
        $report -cnotcontains '# pass 1') {
        throw "The selected NVDA scenario did not run and pass exactly once: $Scenario"
    }
} finally {
    $process = Get-Process -Id $nvda.Id -ErrorAction SilentlyContinue
    if ($process.Path -eq $exe) { Stop-Process -Id $process.Id }
}
