import { fstatSync, fsyncSync, writeFileSync } from "node:fs";
import { collectEvents, EventCollectorError } from "./event-collector.ts";
import { readMachineToken } from "./machine-credentials.ts";

try {
  const [endpoint, database, tokenFile, flag, reportDay] = process.argv.slice(2);
  const reporting = process.argv.length === 7 && flag === "--report-day" && reportDay;
  if (!endpoint || !database || !tokenFile || (process.argv.length !== 5 && !reporting)) {
    throw new EventCollectorError("Use <HTTPS feed URL> <absolute collector database path> <absolute token file path> " +
      "[--report-day yesterday|YYYY-MM-DD].");
  }
  const result = await collectEvents({ endpoint, database, token: readMachineToken(tokenFile), reportDay });
  if (result.report) {
    // A scheduler treats exit zero as permission to publish the temporary file.
    try {
      writeFileSync(1, JSON.stringify(result.report) + "\n");
      if (fstatSync(1).isFile()) fsyncSync(1);
    } catch {
      throw new EventCollectorError("Could not write the report. Check the output destination and retry the same day.");
    }
  } else {
    console.log(JSON.stringify(result));
  }
} catch (error) {
  console.error(error instanceof EventCollectorError ? error.message :
    "Event collection failed. Check the database and token file. A failed page does not advance the checkpoint.");
  process.exitCode = 1;
}
