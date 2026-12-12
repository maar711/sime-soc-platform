const path = require('path');
const fs = require('fs');
const { chromium } = require('playwright');

const OUT = path.resolve(__dirname, '..', '..', 'docs', 'figures-responsive');
fs.mkdirSync(OUT, { recursive: true });

const USER = process.env.SOC_USER || 'admin';
const PASS = process.env.SOC_PASS;
if (!PASS) {
  throw new Error('SOC_PASS is required (the admin password is never committed).');
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'ar' });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(`console: ${message.text()}`);
  });

  await page.goto('http://127.0.0.1:5173/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 30000 });
  await page.waitForTimeout(1500);

  for (const [name, route] of [['settings', '/settings'], ['health', '/system/health'], ['sources', '/sources']]) {
    await page.locator(`a[href="${route}"]`).first().click();
    await page.waitForURL(`**${route}`, { timeout: 20000 });
    await page.waitForTimeout(2200);
    await page.screenshot({ path: path.join(OUT, `desktop-${name}.jpg`), type: 'jpeg', quality: 82, fullPage: true });
    console.log(name, 'url', page.url(), 'errors', errors.length);
  }

  const lineageRows = await page.locator('table tbody tr').count();
  console.log('table_rows_on_sources', lineageRows);
  console.log('errors', errors.slice(0, 10));
  await browser.close();
})();
