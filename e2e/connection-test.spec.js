"use strict";
const { test, expect } = require("@playwright/test");

test("connection test shows measured results and real failures", async ({ page }) => {
  const id = "a".repeat(32);
  const device = { deviceId: id, name: "<b>Studio PC</b>", deviceType: "desktop", address: "192.168.1.40", port: 47821, online: true, trusted: true, fingerprint: "AAAA-BBBB-CCCC-DDDD" };
  let answer = { json: { deviceId: id, name: device.name, latencyMs: 3.4, slowestMs: 9.1, samples: 5 } };
  await page.route("**/api/bootstrap", async (route) => {
    const data = await (await route.fetch()).json();
    await route.fulfill({ json: { ...data, devices: [device] } });
  });
  await page.route(`**/api/devices/${id}/test`, (route) => route.fulfill(answer));
  await page.goto("/index.html#network");
  if (await page.locator("#continueLocal").isVisible()) await page.locator("#continueLocal").click();
  const button = page.getByRole("button", { name: `Test connection to ${device.name}` });
  await button.click();
  await expect(page.locator(".page[data-page='network']")).toContainText("3.4 ms typical, 9.1 ms slowest");
  await page.screenshot({ path: "shots/verified-connection-test.png", animations: "disabled" });
  answer = { status: 502, json: { error: "Device is no longer online" } };
  await button.click();
  await expect(page.locator(".page[data-page='network']")).toContainText("Failed: Device is no longer online");
});
