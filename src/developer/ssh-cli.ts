import { privateInput } from "./private-input.ts";
import { connectSshSession, loadSshSession, SshSessionError } from "./ssh-session.ts";

const usage = "node src/developer/ssh-cli.ts <absolute-profile.json>";

try {
  const [profileFile, ...extra] = process.argv.slice(2);
  if (profileFile === "--help" && !extra.length) {
    process.stdout.write(usage + "\n");
  } else {
    if (!profileFile || extra.length) throw new SshSessionError(usage);
    if (!process.stdin.isTTY || !process.stdout.isTTY || !process.stderr.isTTY) {
      throw new SshSessionError("SSH connection requires an attended terminal.");
    }
    const profile = loadSshSession(profileFile);
    process.exitCode = await connectSshSession(profile, async scope => {
      process.stderr.write(JSON.stringify(scope, null, 2) + "\n");
      return (await privateInput("Type CONNECT to approve this SSH session. Press Enter to cancel: ")) === "CONNECT";
    });
  }
} catch (error) {
  process.stderr.write(error instanceof SshSessionError ? error.message + "\n" : "SSH connection failed.\n");
  process.exitCode = 1;
}
