#!/usr/bin/env bash
set -euo pipefail

derived_data=$1
fixture=$2
screenshot=$3
scenario=${4:-import}
if [[ $scenario != import && $scenario != safari && $scenario != expiry ]]; then
  echo "Expected import, safari, or expiry simulator scenario" >&2
  exit 2
fi
app="$derived_data/Build/Products/Debug-iphonesimulator/openPassAutoFill.app"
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
  if [[ -n ${safari_server:-} ]]; then kill "$safari_server" 2>/dev/null || true; fi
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

# Expose only this simulator app's Documents folder to the system file chooser.
# The separately built device application never receives these test settings.
xcrun simctl terminate "$simulator" "$bundle"
plutil -insert UIFileSharingEnabled -bool YES "$app/Info.plist"
plutil -insert LSSupportsOpeningDocumentsInPlace -bool YES "$app/Info.plist"
codesign --force --sign - --preserve-metadata=identifier,entitlements,flags "$app"
codesign --verify --deep --strict "$app"
xcrun simctl install "$simulator" "$app"

stored="$(xcrun simctl get_app_container "$simulator" "$bundle" "$group")/PasswordAutoFill/login.json"
test ! -e "$stored"
run_ui_test() {
  xcodebuild -project clients/ios/openPassAutoFill.xcodeproj -scheme openPassAutoFill \
    -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$derived_data" \
    -parallel-testing-enabled NO "-only-testing:openPassAutoFillUITests/ImportUITests/$1" \
    test-without-building
}

if [[ $scenario == import ]]; then
  # Xcode can reinstall the app between test sessions and replace its data container.
  documents="$(xcrun simctl get_app_container "$simulator" "$bundle" data)/Documents"
  mkdir -p "$documents"
  cp "$fixture" "$documents/openpass-qa-login.json"
  run_ui_test testImportAnEncryptedLogin
  stored="$(xcrun simctl get_app_container "$simulator" "$bundle" "$group")/PasswordAutoFill/login.json"
  cmp "$fixture" "$stored"
  echo "The native importer stored the original encrypted envelope in the shared app group."
  run_ui_test testRemoveAnImportedLogin
  stored="$(xcrun simctl get_app_container "$simulator" "$bundle" "$group")/PasswordAutoFill/login.json"
  test ! -e "$stored"
  echo "The native remove action removed the encrypted envelope from the shared app group."
  exit 0
fi

safari_files="$derived_data/safari-fixture"
bash clients/ios/Tests/safari-fixture-tls.sh "$simulator" "$safari_files"
fixture_expiry=""
safari_test=testSafariSystemAutofill
if [[ $scenario == expiry ]]; then
  fixture_expiry=$(( ($(date +%s) + 210) * 1000 ))
  safari_test=testExpiredSafariCopyCannotFill
fi
node clients/ios/Tests/safari-fixture.mjs "$safari_files/server.key" "$safari_files/server.pem" "$fixture_expiry" \
  > "$safari_files/server.log" 2>&1 &
safari_server=$!
origin=https://127.0.0.1:8443
curl --fail --silent --show-error --connect-timeout 3 --max-time 8 --retry 10 --retry-connrefused --cacert "$safari_files/root.pem" \
  "$origin/login" > /dev/null
documents="$(xcrun simctl get_app_container "$simulator" "$bundle" data)/Documents"
mkdir -p "$documents"
node clients/ios/Tests/export-fixture.mjs "$origin" "$fixture_expiry" > "$documents/openpass-qa-safari.json"
xcrun simctl openurl "$simulator" "$origin/login"
# Xcode stores simulator entitlements in the executable's __TEXT section.
architecture=$(uname -m)
for bundle_path in "$app" "$provider"; do
  executable=$bundle_path/$(plutil -extract CFBundleExecutable raw -o - "$bundle_path/Info.plist")
  if [[ $(xcrun lipo -archs "$executable") != "$architecture" ]]; then
    xcrun lipo "$executable" -thin "$architecture" -output "$safari_files/entitlements-executable"
    executable=$safari_files/entitlements-executable
  fi
  xcrun otool -l "$executable" | python3 -c '
import pathlib
import plistlib
import re
import sys

section = re.search(r"sectname __entitlements\s+segname __TEXT\s+addr 0x[0-9a-f]+\s+size (0x[0-9a-f]+)\s+offset (\d+)", sys.stdin.read())
if section is None:
    raise SystemExit("No simulator entitlement section in " + pathlib.Path(sys.argv[1]).name)
size, offset = int(section[1], 16), int(section[2])
with open(sys.argv[1], "rb") as executable:
    executable.seek(offset)
    entitlements = plistlib.loads(executable.read(size).rstrip(b"\0"))
assert entitlements.get("com.apple.developer.authentication-services.autofill-credential-provider") is True
assert entitlements.get("com.apple.security.application-groups") == [sys.argv[2]]
' "$executable" "$group"
done
echo "Verified the capability and shared app group in both simulator executables."
if ! run_ui_test "$safari_test"; then
  xcrun simctl spawn "$simulator" log show --last 3m --style compact \
    --predicate '(process == "AuthenticationServicesAgent" OR process == "Preferences" OR process == "SpringBoard") AND (eventMessage CONTAINS[c] "openpass" OR eventMessage CONTAINS[c] "credential provider")' \
    | tail -n 100 >&2 || true
  exit 1
fi
