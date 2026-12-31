import { readFile } from "node:fs/promises";
import { chromium } from "playwright";

export async function openReviewPage() {
  const browser = await chromium.launch(process.env.OPENPASS_TEST_BRAVE_PATH
    ? { executablePath: process.env.OPENPASS_TEST_BRAVE_PATH }
    : { channel: "chromium" });
  const page = await browser.newPage();
  await page.route("https://review.openpass.test/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/") {
      await route.fulfill({ contentType: "text/html", body: '<main id="review" aria-label="Security review"></main>' });
    } else if (/^\/[a-z-]+\.mjs$/.test(path)) {
      const body = await readFile(new URL("../../../../src/human-vault/web" + path, import.meta.url));
      await route.fulfill({ contentType: "text/javascript", body });
    } else {
      await route.fulfill({ status: 404, body: "" });
    }
  });
  await page.goto("https://review.openpass.test/");
  return { browser, page };
}
