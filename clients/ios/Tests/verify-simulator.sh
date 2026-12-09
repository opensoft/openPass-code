#!/usr/bin/env bash
set -euo pipefail

app=$1
entitlements=$2
screenshot=$3
bundle=one.opensoft.openpass.autofill
group=group.one.opensoft.openpass.autofill

provider="$app/PlugIns/PasswordProvider.appex"
test -d "$provider"
# Sign only the disposable simulator copy. No distribution identity or profile is used.
codesign --force --sign - --entitlements "$entitlements" "$provider"
codesign --force --sign - --entitlements "$entitlements" "$app"
codesign --verify --deep --strict "$app"

selection=$(xcrun simctl list --json devices available | node -e '
  const { devices } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
  for (const [runtime, choices] of Object.entries(devices)) {
    if (!runtime.startsWith("com.apple.CoreSimulator.SimRuntime.iOS-")) continue;
    const phone = choices.find(device => device.isAvailable &&
      device.deviceTypeIdentifier?.startsWith("com.apple.CoreSimulator.SimDeviceType.iPhone-"));
    if (phone) {
      console.log(runtime + " " + phone.deviceTypeIdentifier);
      process.exit(0);
    }
  }
  console.error("No installed iPhone simulator runtime was found");
  process.exit(1);
')
read -r runtime phone <<< "$selection"
simulator=$(xcrun simctl create "openPass AutoFill QA" "$phone" "$runtime")
cleanup() {
  xcrun simctl shutdown "$simulator" >/dev/null 2>&1 || true
  xcrun simctl delete "$simulator"
}
trap cleanup EXIT

xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b
xcrun simctl install "$simulator" "$app"
started=$(xcrun simctl launch "$simulator" "$bundle")
group_path=$(xcrun simctl get_app_container "$simulator" "$bundle" "$group")
test -d "$group_path"
# The second launch must return the same live process rather than replacing an early crash.
sleep 3
test "$started" = "$(xcrun simctl launch "$simulator" "$bundle")"
xcrun simctl io "$simulator" screenshot "$screenshot"
echo "The iPhone simulator launched openPass AutoFill and resolved its shared app group on $runtime."
