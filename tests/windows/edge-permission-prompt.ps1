param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 2147483647)]
    [int]$BrowserProcessId,

    [Parameter(Mandatory = $true)]
    [ValidateSet('Allow', 'Deny')]
    [string]$Decision,

    [ValidateSet('edge-permission-allow', 'edge-permission-deny')]
    [string]$SpeechMarker,

    [ValidateRange(0, 2147483647)]
    [int]$PreviousMarkerCount
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
if ((Get-Process -Id $BrowserProcessId).ProcessName -ne 'msedge') {
    throw 'The permission prompt must belong to the disposable Microsoft Edge process.'
}

$element = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$all = [System.Windows.Automation.Condition]::TrueCondition
$browserWindows = [System.Windows.Automation.PropertyCondition]::new(
    $element::ProcessIdProperty, $BrowserProcessId)
$buttons = [System.Windows.Automation.PropertyCondition]::new(
    $element::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
$walker = [System.Windows.Automation.TreeWalker]::RawViewWalker
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class EdgePermissionWindow {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
}
"@

function Get-PermissionWindows {
    $main = (Get-Process -Id $BrowserProcessId).MainWindowHandle
    $foreground = [EdgePermissionWindow]::GetForegroundWindow()
    [uint32]$owner = 0
    [void][EdgePermissionWindow]::GetWindowThreadProcessId($foreground, [ref]$owner)
    $handles = @($main)
    if ($owner -eq $BrowserProcessId -and $foreground -ne $main) { $handles += $foreground }
    foreach ($handle in $handles) {
        if ($handle -eq [IntPtr]::Zero) { continue }
        [uint32]$windowProcess = 0
        [void][EdgePermissionWindow]::GetWindowThreadProcessId($handle, [ref]$windowProcess)
        if ($windowProcess -eq $BrowserProcessId) { $element::FromHandle($handle) }
    }
    # Edge can expose the permission bubble as a separate top-level UIA window
    # while the toolbar or the browser still owns foreground focus.
    foreach ($window in $element::RootElement.FindAll($scope::Children, $browserWindows)) {
        if ($window.Current.ProcessId -ne $BrowserProcessId) { continue }
        if ([IntPtr]$window.Current.NativeWindowHandle -in $handles) { continue }
        $window
    }
}

$allowed = @('Allow', 'Allow access', 'Allow extension')
$denied = @('Cancel', "Don't allow", ('Don' + [char]0x2019 + 't allow'), 'Deny', 'Block')
$seen = @{ Windows = 0; Buttons = 0; Allow = 0; Deny = 0; Extension = 0; Host = 0 }

function Find-PermissionButton {
    $candidates = @()
    $windows = @(Get-PermissionWindows)
    $seen.Windows = [Math]::Max($seen.Windows, $windows.Count)
    $main = (Get-Process -Id $BrowserProcessId).MainWindowHandle
    foreach ($window in $windows) {
        $controls = $window.FindAll($scope::Descendants, $buttons)
        $seen.Buttons = [Math]::Max($seen.Buttons, $controls.Count)
        foreach ($button in $controls) {
            $buttonInfo = $button.Current
            if ($buttonInfo.IsOffscreen -or !$buttonInfo.IsEnabled) { continue }
            if ($buttonInfo.Name -in $allowed) { $seen.Allow++ }
            if ($buttonInfo.Name -in $denied) { $seen.Deny++ }
            if ($Decision -eq 'Allow' -and $buttonInfo.Name -notin $allowed) { continue }
            if ($Decision -eq 'Deny' -and $buttonInfo.Name -notin $denied) { continue }

            $parent = $walker.GetParent($button)
            while ($null -ne $parent) {
                $root = [System.Windows.Automation.Automation]::Compare($parent, $window)
                # A detached dialog may own the prompt text and buttons directly.
                # Never treat the whole browser frame or desktop as the prompt.
                if ($parent.Current.ProcessId -ne $BrowserProcessId) { break }
                if ($root -and ([IntPtr]$window.Current.NativeWindowHandle -eq $main -or
                    $window.Current.NativeWindowHandle -eq 0)) { break }
                $names = @($parent.Current.Name)
                foreach ($child in $parent.FindAll($scope::Descendants, $all)) {
                    $names += $child.Current.Name
                }
                $description = $names -join ' '
                $extension = $description -match '\bopenPass vault fill\b'
                $hostMatch = $description -match '(?<!\d)127\.0\.0\.2(?!\d)'
                if ($extension) { $seen.Extension++ }
                if ($hostMatch) { $seen.Host++ }
                if ($extension -and $hostMatch -and
                    (@($names | Where-Object { $_ -in $allowed }).Count -gt 0) -and
                    (@($names | Where-Object { $_ -in $denied }).Count -gt 0)) {
                    $duplicate = @($candidates | Where-Object {
                        [System.Windows.Automation.Automation]::Compare($_, $button)
                    })
                    if (!$duplicate.Count) { $candidates += $button }
                    break
                }
                if ($root) { break }
                $parent = $walker.GetParent($parent)
            }
        }
    }
    if ($candidates.Count -gt 1) { throw 'More than one matching Edge permission prompt was visible.' }
    if ($candidates.Count -eq 1) { return $candidates[0] }
}

$deadline = [DateTime]::UtcNow.AddSeconds(12)
do {
    try {
        $choice = Find-PermissionButton
        if ($null -ne $choice) {
            if ($SpeechMarker) {
                $choice.SetFocus()
                $speechDeadline = [DateTime]::UtcNow.AddSeconds(8)
                do {
                    $markers = Get-Content -LiteralPath $env:OPENPASS_EDGE_NVDA_RECEIPT
                    if (@($markers | Where-Object { $_ -ceq $SpeechMarker }).Count -gt $PreviousMarkerCount) { break }
                    Start-Sleep -Milliseconds 100
                } while ([DateTime]::UtcNow -lt $speechDeadline)
                if (@($markers | Where-Object { $_ -ceq $SpeechMarker }).Count -le $PreviousMarkerCount) {
                    throw ('NVDA did not announce ' + $SpeechMarker + '.')
                }
                Write-Output ('NVDA announced ' + $SpeechMarker + '.')
            }
            $pattern = $choice.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $pattern.Invoke()
            Write-Output ("Verified native Edge permission dialog for openPass vault fill and 127.0.0.2: " + $Decision)
            exit 0
        }
    } catch [System.Windows.Automation.ElementNotAvailableException] {
        # The window may be redrawn before its permission buttons are ready.
    }
    Start-Sleep -Milliseconds 150
} while ([DateTime]::UtcNow -lt $deadline)

Write-Output ('Edge prompt observations ' + ($seen | ConvertTo-Json -Compress))
throw 'The expected browser-level permission prompt for openPass vault fill and 127.0.0.2 was not found.'
