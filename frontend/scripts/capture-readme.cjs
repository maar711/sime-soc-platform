const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE = process.env.SOC_BASE_URL || 'http://127.0.0.1:5173';
const USER = process.env.SOC_USER || 'admin';
const PASS = process.env.SOC_PASS;

if (!PASS) {
  throw new Error('SOC_PASS is required (the admin password is never committed).');
}
const OUT = path.resolve(__dirname, '..', '..', 'docs', 'assets', 'screenshots');

fs.mkdirSync(OUT, { recursive: true });

async function shot(page, name, options = {}) {
  const target = path.join(OUT, `${name}.jpg`);
  await page.screenshot({
    path: target,
    type: 'jpeg',
    quality: 88,
    fullPage: options.fullPage === true,
  });
  console.log('captured', path.relative(process.cwd(), target));
}

async function settle(page) {
  await page.waitForTimeout(2600);
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
    locale: 'ar',
    colorScheme: 'dark',
  });
  const page = await context.newPage();

  await page.goto(`${BASE}/login`, { waitUntil: 'domcontentloaded' });
  await settle(page);
  await shot(page, '01-login');

  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 30000 });
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await settle(page);
  await shot(page, '02-dashboard');
  await shot(page, '03-dashboard-full', { fullPage: true });

  for (const [name, route] of [
    ['04-events', '/events'],
    ['05-alerts', '/alerts'],
    ['06-assets', '/assets'],
    ['07-sources', '/sources'],
    ['08-quality', '/quality'],
    ['09-reports', '/reports'],
    ['10-handoff', '/handoff'],
    ['11-permissions', '/admin/permissions'],
    ['12-health', '/system/health'],
  ]) {
    const link = page.locator(`a[href="${route}"]`).first();
    await link.click();
    await page.waitForURL(`**${route}`, { timeout: 20000 });
    await settle(page);
    await shot(page, name);
  }

  await browser.close();
})();
