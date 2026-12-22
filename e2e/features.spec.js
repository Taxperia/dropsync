"use strict";
const { test, expect } = require("@playwright/test");

const peer = (id, name, extra = {}) => ({ deviceId: id.repeat(32), name, address: "192.168.50.10", port: 47821, online: true, trusted: true, lastSeen: Date.now(), fingerprint: "AAAA-BBBB", deviceType: "desktop", incoming: "default", capabilities: { transferReceive: true }, ...extra });

async function open(page, { language, devices = [], extra = {} } = {}) {
  await page.addInitScript((value) => {
    if (value) localStorage.setItem("dropsync.preferences", JSON.stringify({ language: value }));
    sessionStorage.setItem("dropsync.local-entry", "true");
    window.EventSource = class extends EventTarget { constructor() { super(); window.testEvents = this; } close() {} };
  }, language);
  await page.route("**/api/bootstrap", async (route) => {
    const data = await (await route.fetch()).json();
    await route.fulfill({ json: { ...data, devices, ...extra } });
  });
  await page.goto("/index.html#dashboard");
  await expect(page.locator("#netChip")).toContainText(language === "Türkçe" ? "Yerel ağ" : "Local LAN");
}

test("the interface is Turkish while names and stored values stay as they are", async ({ page }) => {
  const errors = []; page.on("pageerror", (error) => errors.push(error.message));
  await open(page, { language: "Türkçe", devices: [peer("a", "Files")] });
  await expect(page.locator("#pageTitle")).toHaveText("Genel bakış");
  const left = new Set();
  const collect = async () => (await page.evaluate(() => {
    const found = [], walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode, text = node.nodeValue.trim();
      if (/[A-Za-z]{3}/.test(text) && node.parentElement.checkVisibility() && !/[çğıöşüÇĞİÖŞÜ]/.test(text)) found.push(text);
    }
    return found;
  })).forEach((text) => left.add(text));
  for (const name of ["dashboard", "nearby", "transfers", "history", "shared", "favorites", "storage", "network", "account"]) {
    await page.evaluate((value) => { location.hash = `#${value}`; }, name);
    await expect(page.locator(`.page[data-page='${name}']`)).toHaveClass(/is-active/);
    await collect();
  }
  await page.evaluate(() => openModal("settings"));
  for (const id of await page.locator("#settingsNav .set-cat").evaluateAll((items) => items.map((item) => item.dataset.cat))) { await page.locator(`#settingsNav [data-cat='${id}']`).click(); await collect(); }
  await page.evaluate(() => { closeModal($("#ov-settings")); openSend({}); }); await collect();
  await page.evaluate(() => { closeModal($("#ov-send")); openModal("pairing"); }); await expect(page.locator("#pairQr")).toBeAttached(); await collect();
  if (process.env.DROPSYNC_LIST_ENGLISH) console.log([...left].join("\n"));
  await page.evaluate(() => { closeModal($("#ov-pairing")); location.hash = "#nearby"; });
  await expect(page.locator(".device-card h4")).toHaveText("Files");

  await page.evaluate(() => { openModal("settings"); renderSettings("security"); });
  const toggle = page.getByRole("switch", { name: "Dosya almadan önce sor" });
  const before = await toggle.getAttribute("aria-checked") === "true";
  const [request] = await Promise.all([page.waitForRequest((item) => item.url().endsWith("/api/settings") && item.method() === "PUT"), toggle.click()]);
  expect(request.postDataJSON()).toHaveProperty("requireIncomingApproval", !before);
  await Promise.all([page.waitForResponse((item) => item.url().endsWith("/api/settings")), toggle.click()]);
  await page.locator("#settingsNav [data-cat='appearance']").click();
  await page.locator("[data-label='Language'] select").selectOption("English");
  await expect(page.locator("#settingsDialogTitle")).toHaveText("Settings");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await page.locator("[data-label='Language'] select").selectOption("System");
  expect(errors).toEqual([]);
});

test("one send goes to several chosen devices and keeps folders", async ({ page }) => {
  await open(page, { devices: [peer("a", "Studio PC"), peer("b", "Laptop"), peer("c", "Phone")] });
  let sent; const folders = [];
  page.on("request", (request) => { if (request.url().endsWith("/api/stage")) folders.push(Buffer.from(request.headers()["x-dropsync-folder"] || "", "base64url").toString()); });
  await page.route("**/api/transfers/send", async (route) => { sent = route.request().postDataJSON(); await route.fulfill({ status: 202, json: { transfers: [], errors: [{ deviceId: "b".repeat(32), name: "Laptop", error: "Device is not online" }] } }); });
  await page.evaluate(async () => { for (const file of runtimeState.stagedFiles) await apiRequest(`/api/stage/${file.id}`, { method: "DELETE" }); runtimeState.stagedFiles = []; openSend({}); });
  await expect(page.locator("#sendDeviceList .is-selected")).toHaveCount(0);
  await page.evaluate(() => {
    const file = new File(["one"], "a.txt"); Object.defineProperty(file, "webkitRelativePath", { value: "Trip/Day 1/a.txt" });
    return uploadSelectedFiles([file, new File(["two"], "b.txt")]);
  });
  expect(folders).toEqual(["Trip/Day 1", ""]);
  await page.locator("#sendDeviceList .send-device", { hasText: "Studio PC" }).click();
  await page.locator("#sendDeviceList .send-device", { hasText: "Laptop" }).click();
  await page.locator("#sendContinue").click();
  await expect(page.locator("#confirmDevName")).toHaveText("Sending to Studio PC, Laptop");
  await page.locator("#startTransfer").click();
  await expect(page.locator("#toasts")).toContainText("Not sent to Laptop");
  expect(sent.deviceIds).toEqual(["a".repeat(32), "b".repeat(32)]);
  expect(sent.fileIds).toHaveLength(2);
  await page.evaluate(async (ids) => { for (const id of ids) await apiRequest(`/api/stage/${id}`, { method: "DELETE" }); }, sent.fileIds);
});

test("pairing shows a scannable code and device rules are saved", async ({ page }) => {
  await open(page, { devices: [peer("a", "Studio PC")] });
  await page.route("**/api/pairing/session", (route) => route.fulfill({ json: { code: "123456", expiresAt: Date.now() + 300000, self: { fingerprint: "X" }, link: `dropsync://pair?v=1&i=${"a".repeat(32)}&c=123456&a=192.168.50.10:47821` } }));
  let rule;
  await page.route(`**/api/trusted/${"a".repeat(32)}`, async (route) => { rule = route.request().postDataJSON(); await route.fulfill({ json: { incoming: rule.incoming } }); });
  await page.evaluate(() => openModal("pairing"));
  await expect(page.locator("#pairQr svg")).toBeVisible();
  await expect(page.locator(".pairing-code .code")).toHaveText("123-456");
  await expect(page.locator("#pairScan")).toBeHidden();
  await page.evaluate(() => { closeModal($("#ov-pairing")); location.hash = "#nearby"; });
  await page.locator("[data-incoming-rule]").selectOption("block");
  await expect(page.locator("#toasts")).toContainText("Device permission saved");
  expect(rule).toEqual({ incoming: "block" });
  await expect(page.locator("[data-incoming-rule]")).toHaveValue("block");
});

test("a folder arrives as one request and Explorer files open the send window", async ({ page }) => {
  await open(page, { devices: [peer("a", "Studio PC")] });
  await page.evaluate(() => {
    renderIncoming([{ id: "11111111-2222-4333-8444-555555555555", deviceName: "Studio PC", fileName: "a.jpg", folder: "Trip/Day 1", size: 10, batch: { count: 12, size: 4096 }, expiresAt: Date.now() + 90000 }], true);
  });
  await expect(page.locator("#incomingFrom")).toHaveText("Studio PC wants to send 12 files");
  await expect(page.locator("#incomingRequestList")).toContainText("Trip/ · 12 files · 4.00 KB · Studio PC");
  await page.evaluate(() => {
    renderIncoming([]);
    const say = (data) => window.testEvents.dispatchEvent(new MessageEvent("staged", { data: JSON.stringify(data) }));
    say({ busy: true }); say({ busy: false, error: null, stagedFiles: [{ id: "x", name: "plan.pdf", folder: "Docs", size: 5 }] });
  });
  await expect(page.locator("#ov-send")).toBeVisible();
  await expect(page.locator("#pickedList")).toContainText("plan.pdf");
  await expect(page.locator("#pickedList")).toContainText("Docs");
});
