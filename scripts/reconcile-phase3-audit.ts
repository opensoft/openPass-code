import { configuredPath, readBounded } from "../src/config/protected-file.ts";
import { reconcilePilotAudit } from "../src/staging/audit-reconciliation.ts";

try {
  const [database, projection, ...extra] = process.argv.slice(2);
  if (!database || !projection || extra.length) throw new TypeError("Expected two protected file paths");
  const report = reconcilePilotAudit(database, JSON.parse(readBounded(configuredPath(projection)).toString("utf8")));
  process.stdout.write(JSON.stringify(report) + "\n");
  process.exitCode = report.status === "reconciled" ? 0 : report.status === "incomplete" ? 2 : 1;
} catch {
  process.stderr.write("Could not reconcile the protected Phase 3 audit evidence. Check the snapshot and projection.\n");
  process.exitCode = 1;
}
