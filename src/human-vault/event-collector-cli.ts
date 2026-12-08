import { collectEvents, EventCollectorError } from "./event-collector.ts";
import { readMachineToken } from "./machine-credentials.ts";

try {
  const [endpoint, database, tokenFile] = process.argv.slice(2);
  if (process.argv.length !== 5 || !endpoint || !database || !tokenFile) {
    throw new EventCollectorError("Use <HTTPS feed URL> <absolute collector database path> <absolute token file path>.");
  }
  const result = await collectEvents({ endpoint, database, token: readMachineToken(tokenFile) });
  console.log(JSON.stringify(result));
} catch (error) {
  console.error(error instanceof EventCollectorError ? error.message :
    "Event collection failed. Check the database and token file. A failed page does not advance the checkpoint.");
  process.exitCode = 1;
}
