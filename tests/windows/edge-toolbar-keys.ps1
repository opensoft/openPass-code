param(
    [Parameter(Mandatory)]
    [ValidateRange(1, 2147483647)]
    [int]$BrowserProcessId,

    [Parameter(Mandatory)]
    [ValidateSet('OpenToolbar', 'Tab', 'Enter')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
$target = Get-Process -Id $BrowserProcessId
if ($target.Path -ne $edge -or $target.MainWindowHandle -eq 0 -or
    $target.MainWindowTitle -notmatch '^Autofill fixture\b') {
    throw 'The desktop keys must target the disposable Microsoft Edge autofill fixture.'
}

Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class EdgeToolbarWindow {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
}
'@

function Get-ForegroundProcessId {
    [uint32]$foreground = 0
    [void][EdgeToolbarWindow]::GetWindowThreadProcessId([EdgeToolbarWindow]::GetForegroundWindow(), [ref]$foreground)
    return $foreground
}

$shell = New-Object -ComObject WScript.Shell
if ($Action -eq 'OpenToolbar' -and (Get-ForegroundProcessId) -ne $BrowserProcessId) {
    [void]$shell.AppActivate($BrowserProcessId)
    for ($attempt = 0; $attempt -lt 24 -and (Get-ForegroundProcessId) -ne $BrowserProcessId; $attempt++) {
        Start-Sleep -Milliseconds 75
    }
}
if ((Get-ForegroundProcessId) -ne $BrowserProcessId) {
    throw 'The Edge autofill fixture is outside the foreground.'
}

$keys = @{ OpenToolbar = '%+y'; Tab = '{TAB}'; Enter = '{ENTER}' }
$shell.SendKeys($keys[$Action])
