const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE = 'http://127.0.0.1:5173';
const OUT = path.resolve(__dirname, '..', '..', 'docs', 'figures-ch5-6');
fs.mkdirSync(OUT, { recursive: true });

const USER = process.env.SOC_USER || 'admin';
const PASS = process.env.SOC_PASS;
if (!PASS) {
  throw new Error('SOC_PASS is required (the admin password is never committed).');
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({ viewport: { width: 1600, height: 1000 }, locale: 'ar' });
  const page = await context.newPage();

  await page.goto(`${BASE}/login`, { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 30000 });
  await page.waitForTimeout(2500);

  const routes = [
    ['07-events', '/events'],
    ['08-alerts', '/alerts'],
    ['09-assets', '/assets'],
    ['10-sources', '/sources'],
    ['11-quality', '/quality'],
    ['12-handoff', '/handoff'],
    ['13-reports', '/reports'],
    ['14-settings', '/settings'],
    ['15-permissions', '/admin/permissions'],
    ['16-users', '/admin/users'],
    ['17-health', '/system/health'],
  ];

  for (const [name, route] of routes) {
    const link = page.locator(`a[href="${route}"]`).first();
    await link.click();
    await page.waitForURL(`**${route}`, { timeout: 20000 });
    await page.waitForTimeout(2800);
    await page.screenshot({
      path: path.join(OUT, `${name}.jpg`),
      type: 'jpeg',
      quality: 82,
      fullPage: true,
    });
    console.log('captured', name, 'url', page.url());
  }

  await browser.close();
})();
