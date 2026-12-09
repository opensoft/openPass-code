#!/usr/bin/env bash
set -euo pipefail

app=$1
screenshot=$2
bundle=one.opensoft.openpass.autofill
group=group.one.opensoft.openpass.autofill

provider="$app/PlugIns/PasswordProvider.appex"
test -d "$provider"
codesign --verify --deep --strict "$app"

sdk=$(xcrun --sdk iphonesimulator --show-sdk-version)
runtime="com.apple.CoreSimulator.SimRuntime.iOS-${sdk//./-}"
phone=$(xcrun simctl list --json devices available | node -e '
  const { devices } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
  const phone = devices[process.argv[1]]?.find(device => device.isAvailable &&
    device.deviceTypeIdentifier?.startsWith("com.apple.CoreSimulator.SimDeviceType.iPhone-"));
  if (!phone) throw new Error("No iPhone simulator available for " + process.argv[1]);
  console.log(phone.deviceTypeIdentifier);
' "$runtime")
echo "Creating $phone for $runtime"
simulator=$(xcrun simctl create "openPass AutoFill QA" "$phone" "$runtime")
cleanup() {
  xcrun simctl shutdown "$simulator" >/dev/null 2>&1 || true
  xcrun simctl delete "$simulator"
}
trap cleanup EXIT

xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b
xcrun simctl install "$simulator" "$app"
echo "Installed the app and its embedded provider."
launch() {
  if xcrun simctl launch "$simulator" "$bundle"; then
    return
  fi
  xcrun simctl spawn "$simulator" log show --last 3m --style compact \
    --predicate 'eventMessage CONTAINS[c] "one.opensoft.openpass.autofill"' | tail -n 100 >&2 || true
  return 1
}
started=$(launch)
echo "Launched $started"
group_path=$(xcrun simctl get_app_container "$simulator" "$bundle" "$group")
test -d "$group_path"
# The second launch must return the same live process rather than replacing an early crash.
sleep 3
test "$started" = "$(launch)"
xcrun simctl io "$simulator" screenshot "$screenshot"
echo "The iPhone simulator launched openPass AutoFill and resolved its shared app group on $runtime."
