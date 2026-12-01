import { chromium } from "playwright";
import fs from "node:fs/promises";

const baseURL = process.env.BOUNDARYX_BASE_URL || "http://127.0.0.1:4173";
const output = process.env.BOUNDARYX_SCREENSHOT_DIR || "artifacts/ui";
await fs.mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true });
const errors = [];
const pages = [
  "Overview",
  "Programs & Scope",
  "Assets",
  "Recon Jobs",
  "Traffic & API",
  "Test Planner",
  "Findings",
  "Reports",
  "Toolchain",
  "Settings",
];

try {
  for (const viewport of [
    { name: "desktop", width: 1440, height: 960 },
    { name: "mobile", width: 390, height: 844 },
  ]) {
    const page = await browser.newPage({ viewport: { width: viewport.width, height: viewport.height }, deviceScaleFactor: 1 });
    page.on("pageerror", (error) => errors.push(`[${viewport.name}] ${error.message}`));
    await page.goto(baseURL, { waitUntil: "networkidle" });
    await page.screenshot({ path: `${output}/${viewport.name}-overview.png`, fullPage: true });
    const navButtons = page.locator("aside.sidebar nav button");
    const count = await navButtons.count();
    if (count !== pages.length) throw new Error(`Expected ${pages.length} navigation items, got ${count}`);
    for (let i = 0; i < count; i += 1) {
      await navButtons.nth(i).click();
      await page.waitForTimeout(120);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);
      if (overflow) errors.push(`[${viewport.name}] horizontal overflow on ${pages[i]}`);
      await page.screenshot({ path: `${output}/${viewport.name}-${String(i + 1).padStart(2, "0")}-${pages[i].replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.png`, fullPage: true });
    }
    await page.close();
  }
} finally {
  await browser.close();
}
if (errors.length) {
  console.error(errors.join("\\n"));
  process.exitCode = 1;
} else {
  console.log(`UI smoke passed: ${pages.length} pages at desktop and mobile sizes; screenshots saved to ${output}`);
}
