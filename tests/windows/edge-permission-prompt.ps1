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
$process = [System.Windows.Automation.PropertyCondition]::new($element::ProcessIdProperty, $BrowserProcessId)
$buttons = [System.Windows.Automation.PropertyCondition]::new(
    $element::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$allowed = @('Allow', 'Allow access', 'Allow extension')
$denied = @('Cancel', "Don't allow", ('Don' + [char]0x2019 + 't allow'), 'Deny', 'Block')

function Find-PermissionButton {
    $candidates = @()
    foreach ($window in $element::RootElement.FindAll($scope::Children, $process)) {
        foreach ($button in $window.FindAll($scope::Descendants, $buttons)) {
            $buttonInfo = $button.Current
            if ($buttonInfo.IsOffscreen -or !$buttonInfo.IsEnabled) { continue }
            if ($Decision -eq 'Allow' -and $buttonInfo.Name -notin $allowed) { continue }
            if ($Decision -eq 'Deny' -and $buttonInfo.Name -notin $denied) { continue }

            $parent = $walker.GetParent($button)
            while ($null -ne $parent -and ![System.Windows.Automation.Automation]::Compare($parent, $window)) {
                $names = @($parent.Current.Name)
                foreach ($child in $parent.FindAll($scope::Descendants, $all)) {
                    $names += $child.Current.Name
                }
                $description = $names -join ' '
                if (($description -match '\bopenPass vault fill\b') -and
                    ($description -match '(?<!\d)127\.0\.0\.2(?!\d)') -and
                    (@($names | Where-Object { $_ -in $allowed }).Count -gt 0) -and
                    (@($names | Where-Object { $_ -in $denied }).Count -gt 0)) {
                    $candidates += $button
                    break
                }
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

throw 'The expected browser-level permission prompt for openPass vault fill and 127.0.0.2 was not found.'
