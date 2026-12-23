import assert from "node:assert/strict";
import axe from "axe-core";

const wcagTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

export async function scan(page, state) {
  await page.evaluate(axe.source);
  const violations = await page.evaluate(async tags => {
    const result = await window.axe.run({ runOnly: { type: "tag", values: tags } });
    return result.violations.map(rule => ({ rule: rule.id, elements: rule.nodes.map(node => node.target) }));
  }, wcagTags);
  assert.deepEqual(violations, [], state + " accessibility scan");
}

export async function assertFocus(locator) {
  await locator.waitFor();
  const expected = await locator.evaluate(element => element === document.activeElement);
  assert.equal(expected, true, "keyboard focus should be on " + locator.toString());
}

export async function tabTo(page, locator) {
  // Authenticated controls can be in the DOM before the session check shows them.
  await locator.waitFor({ state: "visible" });
  // A hidden control (for example after unlink) can return focus to the
  // document. Recheck after each key instead of assuming Tab will wrap.
  const firefox = page.context().browser()?.browserType().name() === "firefox";
  for (let step = 0; step < 40; step++) {
    const direction = await locator.evaluate((target, reverse) => {
      if (target === document.activeElement) return null;
      const earlier = target.compareDocumentPosition(document.activeElement) & Node.DOCUMENT_POSITION_FOLLOWING;
      return reverse && earlier ? "Shift+Tab" : "Tab";
    }, firefox);
    if (!direction) return;
    await page.keyboard.press(direction);
  }
  assert.fail("Keyboard focus could not reach " + locator.toString());
}

export async function activate(page, locator) {
  await tabTo(page, locator);
  await page.keyboard.press("Enter");
}

export async function enterText(page, locator, value) {
  await tabTo(page, locator);
  await page.keyboard.press("ControlOrMeta+A");
  await page.keyboard.insertText(value);
}

export async function accessibilityTree(page) {
  const devtools = await page.context().newCDPSession(page);
  try {
    const { nodes } = await devtools.send("Accessibility.getFullAXTree");
    return nodes.filter(node => !node.ignored);
  } finally {
    await devtools.detach();
  }
}
