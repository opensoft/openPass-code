import { GitSigningError, loadGitSigning, signGitCommit } from "./git-signing.ts";
import { privateInput } from "./private-input.ts";

const usage = "node src/developer/git-sign-cli.ts <absolute-profile.json> <absolute-request.json>";

try {
  const [profileFile, requestFile, ...extra] = process.argv.slice(2);
  if (profileFile === "--help" && !requestFile) {
    process.stdout.write(usage + "\n");
  } else {
    if (!profileFile || !requestFile || extra.length) throw new GitSigningError(usage);
    if (!process.stdin.isTTY || !process.stderr.isTTY) throw new GitSigningError("Commit signing requires an attended terminal.");
    const profile = loadGitSigning(profileFile, requestFile);
    const commit = await signGitCommit(profile, async scope => {
      process.stderr.write(JSON.stringify(scope, null, 2) + "\n");
      return (await privateInput("Type SIGN to approve this commit. Press Enter to cancel: ")) === "SIGN";
    });
    process.stdout.write(commit + "\n");
  }
} catch (error) {
  process.stderr.write(error instanceof GitSigningError ? error.message + "\n" : "Commit signing failed.\n");
  process.exitCode = 1;
}
