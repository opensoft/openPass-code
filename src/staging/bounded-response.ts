export async function readBoundedResponse(response: Response, maxBytes: number): Promise<string> {
  if (response.status !== 200 || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") {
    await response.body?.cancel();
    throw new Error("Unexpected service response");
  }
  if (!response.body) throw new Error("Missing service response");
  const reader = response.body.getReader();
  const parts: Buffer[] = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > maxBytes) throw new Error("Service response exceeds limit");
      parts.push(Buffer.from(value));
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts, length));
  } finally {
    await reader.cancel();
    reader.releaseLock();
  }
}
