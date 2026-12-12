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

async function login(page) {
  await page.goto(`${BASE}/login`, { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 30000 });
  await page.waitForTimeout(3500);
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });

  for (const [theme, name] of [['light', '18-theme-light'], ['fusion', '19-theme-fusion']]) {
    const context = await browser.newContext({ viewport: { width: 1600, height: 1000 }, locale: 'ar' });
    await context.addInitScript((value) => {
      try { localStorage.setItem('soc-theme', value); } catch (e) { /* ignore */ }
    }, theme);
    const page = await context.newPage();
    await login(page);
    await page.screenshot({ path: path.join(OUT, `${name}.jpg`), type: 'jpeg', quality: 82 });
    console.log('captured', name);
    await context.close();
  }

  const context = await browser.newContext({ viewport: { width: 1600, height: 1000 } });
  const page = await context.newPage();
  await page.goto('http://127.0.0.1:8000/docs', { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(3500);
  await page.screenshot({ path: path.join(OUT, '20-api-docs.jpg'), type: 'jpeg', quality: 82, fullPage: true });
  console.log('captured 20-api-docs');
  await browser.close();
})();
