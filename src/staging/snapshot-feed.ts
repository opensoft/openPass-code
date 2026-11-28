import { request } from "node:https";
import { isIPv4 } from "node:net";
import { createSecureContext } from "node:tls";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";

export const SNAPSHOT_FEED_PATH = "/v1/grant-snapshot";
export const SNAPSHOT_MEDIA_TYPE = "application/jwt";
const maxSnapshotBytes = 24_576;

export function createSnapshotFeedReader(settings: unknown, privateOnly = false) {
  const config = record(settings);
  exact(config, ["origin", "caFile", "clientCertFile", "clientKeyFile"]);
  const origin = new URL(string(config.origin));
  if (origin.protocol !== "https:" || origin.origin !== config.origin) throw new Error("Invalid issuer feed origin");
  if (privateOnly && (!isIPv4(origin.hostname) || !origin.hostname.startsWith("10."))) {
    throw new Error("Pilot grant feed requires a private address");
  }
  const tls = {
    ca: readBounded(configuredPath(config.caFile)),
    cert: readBounded(configuredPath(config.clientCertFile)),
    key: readBounded(configuredPath(config.clientKeyFile)),
  };
  createSecureContext(tls);
  const target = new URL(SNAPSHOT_FEED_PATH, origin);
  return (signal: AbortSignal): Promise<string> => new Promise((resolve, reject) => {
    const outgoing = request(target, { ...tls, agent: false, signal }, response => {
      if (response.statusCode !== 200 || response.headers["content-type"] !== SNAPSHOT_MEDIA_TYPE) {
        response.destroy();
        reject(new Error("Issuer feed response rejected"));
        return;
      }
      const parts: Buffer[] = [];
      let length = 0;
      response.on("data", (part: Buffer) => {
        length += part.length;
        if (length > maxSnapshotBytes) {
          response.destroy(new Error("Issuer feed response exceeds limit"));
          return;
        }
        parts.push(part);
      });
      response.once("error", reject);
      response.once("end", () => resolve(Buffer.concat(parts).toString("ascii")));
    });
    outgoing.once("error", reject);
    outgoing.end();
  });
}
