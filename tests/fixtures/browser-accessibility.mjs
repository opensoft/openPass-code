import assert from "node:assert/strict";

export async function assertFocus(locator) {
  await locator.waitFor();
  const expected = await locator.evaluate(element => element === document.activeElement);
  assert.equal(expected, true, "keyboard focus should be on " + locator.toString());
}

export async function tabTo(page, locator) {
  // Each key press changes focus for the next observation.
  for (let step = 0; step < 40; step++) {
    if (await locator.evaluate(element => element === document.activeElement)) return;
    await page.keyboard.press("Tab");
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
