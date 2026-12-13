// Only the disposable hosted Safari workflow may start or sample VoiceOver.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { promisify } from "node:util";
import { waitFor, requireHostedMac } from "./safari-driver.mjs";

const runSystem = promisify(execFile);

export async function voiceOver(t) {
  requireHostedMac();
  let startedVoiceOver = false;
  t.after(async () => {
    if (!startedVoiceOver) return;
    await runSystem("/usr/bin/osascript", ["-e", 'tell application "VoiceOver" to quit'], { timeout: 5000 }).catch(() => {});
    await runSystem("/usr/bin/defaults",
      ["delete", "com.apple.VoiceOverTraining", "doNotShowSplashScreen"], { timeout: 2000 }).catch(() => {});
  });
  async function startVoiceOver() {
    try {
      await runSystem("/usr/bin/pgrep", ["-x", "VoiceOver"], { timeout: 2000 });
    } catch (error) {
      if (error.code !== 1) throw error;
      startedVoiceOver = true;
      await runSystem("/usr/bin/defaults",
        ["write", "com.apple.VoiceOverTraining", "doNotShowSplashScreen", "-bool", "true"], { timeout: 4000 });
      await runSystem("/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOverStarter",
        [], { timeout: 5000 });
    }
    await waitFor("VoiceOver AppleScript read access", async () => {
      try {
        await runSystem("/usr/bin/osascript", ["-e", 'tell application "VoiceOver" to activate'], { timeout: 5000 });
      } catch (error) {
        if (error.killed) return false;
        throw new Error("VoiceOver could not be activated through AppleScript.");
      }
      return canReadVoiceOver();
    }, 20_000);
    console.log("PASS VoiceOver is running and can report its last phrase");
  }

  async function canReadVoiceOver() {
    const command = 'tell application "VoiceOver" to return length of (content of last phrase as text)';
    try {
      const { stdout } = await runSystem("/usr/bin/osascript", ["-e", command], { timeout: 7000, maxBuffer: 8192 });
      return /^\d+$/.test(stdout.trim());
    } catch (error) {
      const code = String(error.stderr ?? "").match(/\((-\d+)\)\s*$/)?.[1];
      if (code === "-1743" || code === "-1708") {
        throw new Error("VoiceOver AppleScript permission is unavailable on this hosted runner (" + code + ").");
      }
      if (error.killed) return false;
      throw new Error("VoiceOver could not return a phrase through AppleScript.");
    }
  }

  const watchVoiceOver = [
    "on run argv",
    "  set wantedPhrase to item 1 of argv",
    "  set baselineRead to false",
    "  set baselineError to 0",
    "  repeat 4 times",
    "    try",
    "      with timeout of 3 seconds",
    '        tell application "VoiceOver" to set initialPhrase to content of last phrase',
    "      end timeout",
    "      set baselineRead to true",
    "      exit repeat",
    "    on error number errorNumber",
    "      set baselineError to errorNumber",
    "      if errorNumber is not -1712 then exit repeat",
    "    end try",
    "    delay 0.2",
    "  end repeat",
    '  if not baselineRead then return "baseline error " & baselineError',
    '  log "OPENPASS_VOICEOVER_READY"',
    "  set deadline to (current date) + 14",
    "  repeat while (current date) < deadline",
    "    try",
    "      with timeout of 2 seconds",
    '        tell application "VoiceOver" to set spokenPhrase to content of last phrase',
    "      end timeout",
    "      ignoring case",
    '        if spokenPhrase is not initialPhrase and spokenPhrase contains wantedPhrase then return "heard"',
    "      end ignoring",
    "    end try",
    "    delay 0.04",
    "  end repeat",
    '  return "missing"',
    "end run",
  ].join("\n");

  async function hearStatus(marker, action) {
    const probe = spawn("/usr/bin/osascript", ["-e", watchVoiceOver, marker], {
      stdio: ["ignore", "pipe", "pipe"], signal: AbortSignal.timeout(38_000),
    });
    let ready = false;
    let outcome = "";
    const errors = createInterface({ input: probe.stderr });
    let errorCode;
    errors.on("line", line => {
      if (line.includes("OPENPASS_VOICEOVER_READY")) ready = true;
      errorCode = line.match(/\((-?\d+)\)\s*$/)?.[1] ?? errorCode;
    });
    probe.stdout.setEncoding("utf8");
    probe.stdout.on("data", value => { outcome += value; });
    const finished = once(probe, "close").then(([code]) => code === 0, () => false);
    try {
      await waitFor("the VoiceOver sampler", () => ready || probe.exitCode !== null, 18_000);
      if (!ready) {
        await finished;
        const baseline = outcome.match(/^baseline error (-?\d+)\s*$/)?.[1] ?? errorCode;
        assert.fail("The VoiceOver sampler could not read baseline speech" + (baseline ? " (AppleScript " + baseline + ")" : ""));
      }
      await action();
      assert.ok(await finished, "The VoiceOver sampler did not finish");
      assert.ok(outcome.trim() === "heard", "VoiceOver missed " + marker);
      t.diagnostic("VoiceOver announced " + marker);
    } finally {
      if (probe.exitCode === null) probe.kill();
      await finished;
      errors.close();
    }
  }
  await startVoiceOver();
  return hearStatus;
}
