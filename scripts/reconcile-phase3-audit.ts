import { lstatSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import { configuredPath, readBounded, record } from "../src/config/protected-file.ts";
import { reconcilePilotAudit } from "../src/staging/audit-reconciliation.ts";

type Report = ReturnType<typeof reconcilePilotAudit>;

function loadProjection(path: string) {
  return record(JSON.parse(readBounded(path).toString("utf8")));
}

function print(report: Report) {
  process.stdout.write(JSON.stringify(report) + "\n");
  return report.status === "reconciled" ? 0 : report.status === "incomplete" ? 2 : 1;
}

function milliseconds(raw: string | undefined) {
  const value = Number(raw);
  if (!raw || !/^[1-9]\d*$/.test(raw) || !Number.isSafeInteger(value) || value > 2_147_483_647) {
    throw new TypeError("Expected a positive watch duration in milliseconds");
  }
  return value;
}

function readWatchProjection(path: string) {
  if (!lstatSync(path).isFile()) throw new TypeError("Expected a protected projection file");
  return loadProjection(path);
}

async function watch(database: string, projection: string, deliveryWait: number, totalWait: number) {
  const started = performance.now();
  let current = readWatchProjection(projection);
  const { secretGets: initialReads, ...scope } = current;
  if (!Array.isArray(initialReads)) throw new TypeError("Expected custody reads");
  let reportedGap = false;

  for (;;) {
    const report = reconcilePilotAudit(database, current);
    if (report.status === "conflict") return print(report);
    const elapsed = performance.now() - started;
    if (elapsed >= deliveryWait && report.status === "reconciled") return print(report);
    if (elapsed >= totalWait) {
      return reportedGap ? 2 : print({ status: "incomplete", reason: "watch-deadline-expired" });
    }
    if (elapsed >= deliveryWait && !reportedGap) {
      print(report);
      reportedGap = true;
    }

    const nextDeadline = reportedGap ? totalWait : deliveryWait;
    await delay(Math.min(250, nextDeadline - elapsed));
    current = readWatchProjection(projection);
    const { secretGets, ...currentScope } = current;
    if (!isDeepStrictEqual(scope, currentScope)) {
      return print({ status: "conflict", reason: "projection-scope-changed" });
    }
    if (!Array.isArray(secretGets)) throw new TypeError("Expected custody reads");
  }
}

try {
  const [database, projection, mode, delivery, total, ...extra] = process.argv.slice(2);
  const dbPath = configuredPath(database);
  const projectionPath = configuredPath(projection);
  if (mode === undefined) {
    process.exitCode = print(reconcilePilotAudit(dbPath, loadProjection(projectionPath)));
  } else {
    if (mode !== "--watch" || extra.length) throw new TypeError("Unexpected reconciliation arguments");
    const deliveryWait = milliseconds(delivery);
    const totalWait = milliseconds(total);
    if (totalWait <= deliveryWait) throw new TypeError("Expected recovery time after the delivery deadline");
    process.exitCode = await watch(dbPath, projectionPath, deliveryWait, totalWait);
  }
} catch {
  process.stderr.write("Could not reconcile the protected Phase 3 audit evidence. Check the snapshot and projection.\n");
  process.exitCode = 1;
}
