import { chromium } from "playwright";
import fs from "node:fs/promises";

const baseURL = process.env.NEXTRACE_BASE_URL || "http://127.0.0.1:4173";
const output = process.env.NEXTRACE_SCREENSHOT_DIR || "artifacts/ui";
await fs.mkdir(output, { recursive: true });
const browser = await chromium.launch({ headless: true });
const errors = [];
  const pages = [
  "Command Center",
  "Programs & Scope",
  "Attack Surface",
  "Recon Operations",
  "Traffic & APIs",
  "Test Planner",
  "Vulnerabilities",
  "Standards & Recon",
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
    await page.locator(".overview-hero").waitFor();
    await page.getByText("WORKSPACE NOTE", { exact: true }).waitFor();
    await page.locator(".hero-emblem img").waitFor({ state: "attached" });
    if (await page.locator(".hero-emblem img").evaluate((image) => image.naturalWidth) < 1) throw new Error("NEXTRACE emblem failed to load");
    const navButtons = page.locator("aside.sidebar nav button");
    const count = await navButtons.count();
    if (count !== pages.length) throw new Error(`Expected ${pages.length} navigation items, got ${count}`);
    for (let i = 0; i < count; i += 1) {
      await navButtons.nth(i).click();
      await page.waitForTimeout(120);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);
      if (overflow) errors.push(`[${viewport.name}] horizontal overflow on ${pages[i]}`);
      const heading = await page.locator(".page-body h2").first().textContent();
      if (!heading?.trim()) errors.push(`[${viewport.name}] missing page heading on ${pages[i]}`);
      if (viewport.name === "mobile" && pages[i] === "Programs & Scope") {
        const domainInput = page.getByPlaceholder("domain.com or *.domain.com");
        const domainBox = await domainInput.boundingBox();
        if (!domainBox || domainBox.width < 120) errors.push("[mobile] scope domain input is too narrow to use");
      }
      if (viewport.name === "mobile" && pages[i] === "Reports") {
        const exportButton = page.getByRole("button", { name: /Export Report/ });
        const exportBox = await exportButton.boundingBox();
        if (!exportBox || exportBox.x + exportBox.width > viewport.width - 4) {
          errors.push("[mobile] report export button is clipped outside the viewport");
        }
      }
      await page.screenshot({ path: `${output}/${viewport.name}-${String(i + 1).padStart(2, "0")}-${pages[i].replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.png`, fullPage: true });
    }
    await page.close();
  }

  // Verify local HAR parsing redacts secrets from URLs, headers, and response bodies.
  const functionalPage = await browser.newPage({ acceptDownloads: true });
  functionalPage.on("pageerror", (error) => errors.push("[functional] " + error.message));
  await functionalPage.addInitScript(() => {
    localStorage.setItem("nextrace_mock_programs", JSON.stringify([{
      id: "smoke-program",
      name: "Smoke Test Program",
      created_at: new Date().toISOString()
    }]));
    localStorage.setItem("nextrace_mock_assets", JSON.stringify([
      {
        id: "smoke-asset-1", program_id: "smoke-program", asset_type: "url",
        canonical_value: "https://portal.example.com", display_value: "portal.example.com",
        scope_status: "in_scope", importance: 5, created_at: new Date().toISOString()
      },
      {
        id: "smoke-asset-2", program_id: "smoke-program", asset_type: "subdomain",
        canonical_value: "https://api.example.com", display_value: "api.example.com",
        scope_status: "in_scope", importance: 3, created_at: new Date().toISOString()
      }
    ]));
    localStorage.setItem("nextrace_mock_asset_observations", JSON.stringify([{
      id: "smoke-observation-1", asset_id: "smoke-asset-1", source_type: "osint",
      source_name: "fixture-ct", observed_at: new Date().toISOString(), confidence: 0.85,
      summary_json: { collector_name: "MockSubfinder", source: "fixture-ct" }
    }]));
    localStorage.setItem("nextrace_mock_jobs", JSON.stringify([{
      id: "smoke-running-job", program_id: "smoke-program", job_type: "passive_discovery", status: "running",
      created_at: new Date().toISOString(), summary_json: { discovered_count: 0 }
    }]));
    localStorage.setItem("nextrace_mock_job_events", JSON.stringify([
      {
        id: "smoke-job-event-1", job_id: "smoke-running-job", timestamp: new Date().toISOString(),
        level: "info", event_type: "SCOPE_VALIDATION",
        message_safe: "Preflight completed for the in-scope test fixture",
        details_redacted_json: { checked_targets: 1 }
      },
      {
        id: "smoke-job-event-2", job_id: "smoke-running-job", timestamp: new Date().toISOString(),
        level: "warning", event_type: "SCOPE_DENIAL",
        message_safe: "One test target was rejected by the scope guard",
        details_redacted_json: { rejected_targets: 1 }
      }
    ]));
    localStorage.setItem("nextrace_mock_findings", JSON.stringify([{
      id: "smoke-finding",
      program_id: "smoke-program",
      title: '=HYPERLINK("https://attacker.example","click")',
      category: "info_disclosure",
      severity: "high",
      confidence: "high",
      status: "candidate",
      impact: "Bearer smoke-secret",
      evidence_ids: []
    }]));
  });
  await functionalPage.goto(baseURL, { waitUntil: "networkidle" });
  await functionalPage.getByText("passive_discovery").waitFor();
  const searchInput = functionalPage.getByRole("textbox", { name: "Search assets and findings" });
  await searchInput.fill("portal.example");
  await functionalPage.locator("aside.sidebar nav button").nth(2).click();
  await functionalPage.getByText("portal.example.com").waitFor();
  const assetRows = await functionalPage.locator(".page-body tbody").innerText();
  if (assetRows.includes("api.example.com")) throw new Error("Asset search did not filter unrelated results.");
  await functionalPage.locator(".data-table tbody tr").filter({ hasText: "portal.example.com" }).click();
  await functionalPage.getByText("Observation Provenance", { exact: true }).waitFor();
  await functionalPage.getByText("fixture-ct", { exact: true }).waitFor();
  await functionalPage.getByText("MockSubfinder", { exact: true }).waitFor();
  await functionalPage.getByText("Collected At", { exact: true }).waitFor();
  await searchInput.fill("no-such-asset");
  await functionalPage.getByText(/No assets match "no-such-asset"/).waitFor();

  await searchInput.fill("info_disclosure");
  await functionalPage.locator("aside.sidebar nav button").nth(6).click();
  await functionalPage.getByText("=HYPERLINK", { exact: false }).waitFor();
  await functionalPage.locator(".data-table tbody tr").filter({ hasText: "=HYPERLINK" }).click();
  await functionalPage.locator(".card textarea").fill("Reviewed the available record; no supporting evidence is linked.");
  const reviewAction = functionalPage.locator(".card select");
  if (!(await reviewAction.locator('option[value="verified"]').isDisabled())) {
    throw new Error("A finding without linked evidence must not offer verification.");
  }
  if (!(await functionalPage.getByRole("button", { name: "Confirm Review Decision" }).isDisabled())) {
    throw new Error("A finding without linked evidence must not be marked verified.");
  }
  await reviewAction.selectOption("false_positive");
  if (await functionalPage.getByRole("button", { name: "Confirm Review Decision" }).isDisabled()) {
    throw new Error("A non-verification review decision should remain available with a written reason.");
  }
  await searchInput.fill("no-such-finding");
  await functionalPage.getByText(/No findings match "no-such-finding"/).waitFor();
  await searchInput.fill("");

  if (await functionalPage.getByTitle("Cancel Job").count()) throw new Error("Unsupported job cancellation action is still exposed.");
  await functionalPage.locator("aside.sidebar nav button").nth(3).click();
  await functionalPage.getByText("Browser preview — no engine", { exact: true }).waitFor();
  await functionalPage.locator(".data-table tbody tr").filter({ hasText: "passive_discovery" }).click();
  await functionalPage.getByText("Execution Timeline (2)").waitFor();
  await functionalPage.getByText("SCOPE VALIDATION", { exact: true }).waitFor();
  await functionalPage.getByText("Preflight completed for the in-scope test fixture").waitFor();
  await functionalPage.getByText("SCOPE DENIAL", { exact: true }).waitFor();
  const cancelButtons = functionalPage.getByRole("button", { name: /^Cancel$/ });
  if (await cancelButtons.count() !== 1) {
    throw new Error("The Jobs page must expose exactly one cancellable job action.");
  }
  await functionalPage.locator("aside.sidebar nav button").nth(4).click();
  const testHar = {
    log: {
      entries: [{
        request: {
          method: "GET",
          url: "https://alice:password123@example.test/api?token=query-secret&safe=visible",
          headers: [
            { name: "Authorization", value: "Bearer bearer-secret" },
            { name: "X-Api-Key", value: "header-secret" }
          ]
        },
        response: {
          status: 200,
          content: { text: '{"access_token":"body-secret"}' }
        },
        time: 12
      }]
    }
  };
  await functionalPage.locator('input[type="file"]').setInputFiles({
    name: "redaction-test.har",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(testHar))
  });
  await functionalPage.getByText(/redaction-test\.har \(HAR\): 1 records parsed locally/).waitFor();
  await functionalPage.getByText("Secrets redacted").waitFor();
  const trafficText = await functionalPage.locator("body").innerText();
  for (const secret of ["password123", "query-secret", "bearer-secret", "header-secret", "body-secret"]) {
    if (trafficText.includes(secret)) throw new Error("Imported HAR leaked a secret value: " + secret);
  }
  if (!trafficText.includes("[REDACTED]")) throw new Error("HAR redaction marker was not rendered.");

  const apiSpec = {
    openapi: "3.0.3",
    security: [{ bearerAuth: [] }],
    paths: {
      "/users/{user_id}": { get: { security: [], parameters: [{ name: "user_id", in: "path" }] } },
      "/health": { get: { summary: "Health" } },
      "/reports": { get: { security: [{ apiKey: [] }, {}] } }
    }
  };
  const comparisonHar = {
    log: { entries: [
      { request: { method: "GET", url: "https://example.test/users/123?token=private" }, response: { status: 200 }, time: 4 },
      { request: { method: "GET", url: "https://example.test/admin/debug" }, response: { status: 200 }, time: 5 }
    ] }
  };
  await functionalPage.locator('input[type="file"]').setInputFiles([
    { name: "api-spec.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(apiSpec)) },
    { name: "comparison.har", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(comparisonHar)) }
  ]);
  await functionalPage.getByText(/api-spec\.json \(OPENAPI\).*comparison\.har \(HAR\)/).waitFor();
  await functionalPage.getByText("3 operations in spec", { exact: true }).waitFor();
  await functionalPage.getByText("2 with optional or undeclared security", { exact: true }).waitFor();
  await functionalPage.getByText("1 with ID-like parameters", { exact: true }).waitFor();
  await functionalPage.getByText("1 HAR paths absent from spec", { exact: true }).waitFor();
  await functionalPage.getByText(/Missing security declarations do not prove an endpoint/).waitFor();
  const intelligenceText = await functionalPage.locator('[aria-label="Local API intelligence"]').innerText();
  if (!intelligenceText.includes("GET /admin/debug")) throw new Error("HAR-only endpoint was not identified as a comparison candidate.");
  if (intelligenceText.includes("/users/123")) throw new Error("OpenAPI path-template match was incorrectly reported as a shadow endpoint.");

  // Verify exported Markdown and CSV are real downloadable files with correct line endings.
  await functionalPage.locator("aside.sidebar nav button").nth(8).click();
  await functionalPage.locator(".page-body select.form-input").selectOption("markdown");
  const [markdownDownload] = await Promise.all([
    functionalPage.waitForEvent("download"),
    functionalPage.getByRole("button", { name: /Export Report/ }).click()
  ]);
  const markdownPath = output + "/smoke-report.md";
  await markdownDownload.saveAs(markdownPath);
  const markdown = await fs.readFile(markdownPath, "utf8");
  if (!markdown.includes("\nGenerated:")) throw new Error("Markdown report is missing real line breaks.");

  await functionalPage.locator(".page-body select.form-input").selectOption("csv");
  const [csvDownload] = await Promise.all([
    functionalPage.waitForEvent("download"),
    functionalPage.getByRole("button", { name: /Export Report/ }).click()
  ]);
  const csvPath = output + "/smoke-report.csv";
  await csvDownload.saveAs(csvPath);
  const csv = await fs.readFile(csvPath, "utf8");
  if (!csv.includes("\r\n")) throw new Error("CSV report is missing CRLF row separators.");
  if (!csv.includes("'=HYPERLINK")) throw new Error("CSV formula injection guard did not prefix the dangerous cell.");
  if (csv.includes("smoke-secret")) throw new Error("CSV report leaked a bearer credential.");
  await functionalPage.close();
} finally {
  await browser.close();
}
if (errors.length) {
  console.error(errors.join("\n"));
  process.exitCode = 1;
} else {
  console.log(`UI smoke passed: ${pages.length} pages at desktop and mobile sizes; screenshots saved to ${output}`);
}
