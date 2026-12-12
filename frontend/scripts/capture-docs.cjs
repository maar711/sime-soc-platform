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

async function shot(page, name, options = {}) {
  const target = path.join(OUT, `${name}.jpg`);
  await page.screenshot({
    path: target,
    type: 'jpeg',
    quality: 82,
    fullPage: options.fullPage === true,
  });
  console.log('captured', target);
}

async function stable(page) {
  await page.waitForTimeout(2200);
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({
    viewport: { width: 1600, height: 1000 },
    deviceScaleFactor: 1,
    locale: 'ar',
  });
  const page = await context.newPage();

  await page.goto(`${BASE}/login`, { waitUntil: 'domcontentloaded' });
  await stable(page);
  await shot(page, '01-login', { fullPage: true });

  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 30000 });
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await stable(page);
  await shot(page, '02-dashboard-top');
  await shot(page, '03-dashboard-full', { fullPage: true });

  const topology = await page.$('.topology-panel');
  if (topology) await topology.screenshot({ path: path.join(OUT, '04-dashboard-topology.jpg'), type: 'jpeg', quality: 82 });
  const pipeline = await page.$('.pipeline-panel');
  if (pipeline) await pipeline.screenshot({ path: path.join(OUT, '05-dashboard-pipeline.jpg'), type: 'jpeg', quality: 82 });
  const apiPanel = await page.$('.api-activity-panel');
  if (apiPanel) await apiPanel.screenshot({ path: path.join(OUT, '06-dashboard-api.jpg'), type: 'jpeg', quality: 82 });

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
    await page.goto(`${BASE}${route}`, { waitUntil: 'domcontentloaded' });
    await stable(page);
    await shot(page, name, { fullPage: true });
  }

  await page.goto(`${BASE}/dashboard`, { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await page.evaluate(() => localStorage.setItem('soc-theme', 'light'));
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await stable(page);
  await shot(page, '18-theme-light');

  await page.evaluate(() => localStorage.setItem('soc-theme', 'fusion'));
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await stable(page);
  await shot(page, '19-theme-fusion');

  await page.evaluate(() => localStorage.setItem('soc-theme', 'dark'));

  await page.goto('http://127.0.0.1:8000/docs', { waitUntil: 'domcontentloaded' });
  await stable(page);
  await shot(page, '20-api-docs', { fullPage: true });

  await browser.close();
})();
