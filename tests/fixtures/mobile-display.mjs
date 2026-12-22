import assert from "node:assert/strict";

export async function setBackground(page, hidden) {
  await page.evaluate(hidden => {
    if (hidden) Object.defineProperty(document, "hidden", { configurable: true, value: true });
    else delete document.hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
}

export async function simulateBackground(page) {
  await setBackground(page, true);
  await setBackground(page, false);
}

export async function useInstalledAndroidDisplayMode(page) {
  // Model the installed Android app with touch support and a fine primary pointer.
  await page.evaluate(() => {
    const matchMedia = window.matchMedia.bind(window);
    window.matchMedia = query => {
      const queryResult = matchMedia(query);
      if (query === "(display-mode: standalone)" || query === "(pointer: fine)") {
        Object.defineProperty(queryResult, "matches", { value: true });
      }
      if (query === "(pointer: coarse)") Object.defineProperty(queryResult, "matches", { value: false });
      return queryResult;
    };
  });
  assert.ok(await page.evaluate(() => navigator.maxTouchPoints > 0 && matchMedia("(display-mode: standalone)").matches &&
    matchMedia("(pointer: fine)").matches && !matchMedia("(pointer: coarse)").matches));
}
