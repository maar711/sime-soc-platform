const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const OUT = path.resolve(__dirname, '..', '..', 'docs', 'assets');

fs.mkdirSync(OUT, { recursive: true });

const shield = `
<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="shieldStroke" x1="3" y1="2" x2="21" y2="22" gradientUnits="userSpaceOnUse">
      <stop stop-color="#7DF9FF"/>
      <stop offset="1" stop-color="#2DE2A6"/>
    </linearGradient>
  </defs>
  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" stroke="url(#shieldStroke)" stroke-width="1.4" stroke-linejoin="round"/>
  <circle cx="12" cy="10" r="3.4" stroke="url(#shieldStroke)" stroke-width="1.1"/>
  <path d="M8.6 17.4A5.4 5.4 0 0 1 12 15.9a5.4 5.4 0 0 1 3.4 1.5" stroke="url(#shieldStroke)" stroke-width="1.1" stroke-linecap="round"/>
  <path d="M12 2v3M4.5 8.5H2M22 8.5h-2.5M12 22v-2" stroke="#7DF9FF" stroke-width="0.9" stroke-linecap="round" opacity="0.7"/>
</svg>`;

const baseCss = `
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { width: 100%; height: 100%; }
  body {
    font-family: "Segoe UI", "Dubai", "Tahoma", sans-serif;
    background: #04080f;
    color: #e8f4ff;
    direction: rtl;
    overflow: hidden;
  }
  .canvas {
    position: relative;
    width: 100%;
    height: 100%;
    overflow: hidden;
    background:
      radial-gradient(1100px 620px at 82% -12%, rgba(45, 226, 166, 0.22), transparent 62%),
      radial-gradient(1000px 700px at 12% 112%, rgba(44, 132, 255, 0.24), transparent 64%),
      linear-gradient(145deg, #050b16 0%, #071325 46%, #04101c 100%);
  }
  .grid {
    position: absolute;
    inset: 0;
    background-image:
      linear-gradient(rgba(125, 249, 255, 0.055) 1px, transparent 1px),
      linear-gradient(90deg, rgba(125, 249, 255, 0.055) 1px, transparent 1px);
    background-size: 56px 56px;
    mask-image: radial-gradient(circle at 50% 48%, black 22%, transparent 78%);
  }
  .noise {
    position: absolute; inset: 0;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='3'/%3E%3C/filter%3E%3Crect width='160' height='160' filter='url(%23n)' opacity='0.5'/%3E%3C/svg%3E");
    opacity: 0.045;
    mix-blend-mode: overlay;
  }
  .glow {
    position: absolute;
    border-radius: 999px;
    filter: blur(90px);
    opacity: 0.55;
  }
  .glow--cyan { width: 380px; height: 380px; background: #0fa4c9; top: -120px; right: 8%; }
  .glow--green { width: 320px; height: 320px; background: #1fbf8f; bottom: -140px; left: 6%; opacity: 0.35; }
  .rule {
    position: absolute;
    height: 2px;
    background: linear-gradient(90deg, transparent, #7df9ff, #2de2a6, transparent);
    opacity: 0.85;
  }
`;

function banner() {
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><style>${baseCss}
    .canvas { padding: 54px 68px; display: flex; align-items: center; justify-content: space-between; gap: 48px; }
    .content { position: relative; z-index: 3; max-width: 940px; }
    .eyebrow {
      display: inline-flex; align-items: center; gap: 10px;
      padding: 9px 18px; border-radius: 999px;
      border: 1px solid rgba(125, 249, 255, 0.38);
      background: rgba(9, 34, 54, 0.62);
      color: #9fe9ff; font-size: 15px; letter-spacing: 2.4px; font-weight: 600;
      box-shadow: 0 0 30px rgba(125, 249, 255, 0.12) inset;
    }
    .eyebrow i { width: 8px; height: 8px; border-radius: 50%; background: #2de2a6; box-shadow: 0 0 14px #2de2a6; }
    h1 {
      margin-top: 26px;
      font-size: 84px; line-height: 1.02; font-weight: 800; letter-spacing: -2px;
      background: linear-gradient(100deg, #ffffff 6%, #c9f6ff 44%, #7df9ff 74%, #57e0b3 100%);
      -webkit-background-clip: text; background-clip: text; color: transparent;
      text-shadow: 0 0 60px rgba(125, 249, 255, 0.16);
    }
    h2 { margin-top: 8px; font-size: 36px; font-weight: 700; color: #d9f1ff; letter-spacing: -0.4px; }
    .lead { margin-top: 22px; font-size: 20px; line-height: 1.75; color: #9db8cc; max-width: 820px; }
    .chips { margin-top: 30px; display: flex; flex-wrap: wrap; gap: 10px; }
    .chip {
      padding: 9px 16px; border-radius: 10px; font-size: 15px; font-weight: 600;
      color: #c9edf8; border: 1px solid rgba(125, 249, 255, 0.18);
      background: linear-gradient(180deg, rgba(16, 44, 66, 0.68), rgba(8, 24, 38, 0.62));
    }
    .mark { position: relative; z-index: 2; width: 330px; height: 330px; flex: 0 0 auto; display: grid; place-items: center; }
    .ring { position: absolute; border-radius: 50%; border: 1px solid rgba(125, 249, 255, 0.2); }
    .ring--1 { inset: 0; border-style: dashed; opacity: 0.55; animation: none; }
    .ring--2 { inset: 34px; border-color: rgba(45, 226, 166, 0.24); }
    .ring--3 { inset: 78px; border-color: rgba(125, 249, 255, 0.12); }
    .mark__core {
      width: 168px; height: 168px; border-radius: 42px;
      display: grid; place-items: center;
      background: linear-gradient(145deg, rgba(12, 42, 62, 0.95), rgba(5, 19, 32, 0.97));
      border: 1px solid rgba(125, 249, 255, 0.34);
      box-shadow: 0 28px 80px rgba(0, 0, 0, 0.55), 0 0 60px rgba(125, 249, 255, 0.16), 0 0 90px rgba(45, 226, 166, 0.1) inset;
    }
    .mark__core svg { width: 92px; height: 92px; filter: drop-shadow(0 0 12px rgba(125, 249, 255, 0.55)); }
    .footer {
      position: absolute; left: 68px; right: 68px; bottom: 30px; z-index: 4;
      display: flex; align-items: center; justify-content: space-between;
      font-size: 14px; letter-spacing: 1.6px; color: #6f8ea3; text-transform: uppercase;
    }
    .footer b { color: #9fe9ff; font-weight: 700; letter-spacing: 2.2px; }
    .rule--top { top: 0; left: 0; right: 0; opacity: 0.7; }
  </style></head><body><div class="canvas">
    <div class="grid"></div><div class="noise"></div>
    <div class="glow glow--cyan"></div><div class="glow glow--green"></div>
    <div class="rule rule--top"></div>
    <div class="content">
      <div class="eyebrow"><i></i>SIME · SOC PLATFORM</div>
      <h1>منصة المراقبة الأمنية</h1>
      <h2>وإدارة السجلات المركزية</h2>
      <p class="lead">من السجل الخام إلى الحدث الموحّد والتنبيه الأوّلي — في مسار واحد، لحظي، وقابل للتدقيق.</p>
      <div class="chips">
        <span class="chip">٨ عائلات مصادر</span>
        <span class="chip">مخطط ECS موحّد</span>
        <span class="chip">كشف بالقواعد</span>
        <span class="chip">بثّ لحظي SSE</span>
        <span class="chip">RBAC + تدقيق</span>
        <span class="chip">تسليم للمشروعين ٢ و٣</span>
      </div>
    </div>
    <div class="mark">
      <div class="ring ring--1"></div><div class="ring ring--2"></div><div class="ring ring--3"></div>
      <div class="mark__core">${shield}</div>
    </div>
    <div class="footer"><span><b>Project 01</b> · SOC Foundation</span><span>1,204 Unit Tests · 21/21 Goals · Docker Ready</span></div>
  </div></body></html>`;
}

function social() {
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><style>${baseCss}
    .canvas { padding: 42px 54px; display: flex; align-items: center; gap: 34px; }
    .content { position: relative; z-index: 3; }
    .eyebrow { color: #9fe9ff; font-size: 13px; letter-spacing: 2.6px; font-weight: 700; }
    h1 { margin-top: 16px; font-size: 62px; line-height: 1.04; font-weight: 800; letter-spacing: -1.4px;
      background: linear-gradient(100deg, #ffffff 8%, #c9f6ff 46%, #7df9ff 78%, #57e0b3 100%);
      -webkit-background-clip: text; background-clip: text; color: transparent; }
    h2 { margin-top: 6px; font-size: 26px; color: #d9f1ff; font-weight: 700; }
    p { margin-top: 14px; font-size: 16px; line-height: 1.7; color: #94b1c6; max-width: 760px; }
    .chips { margin-top: 20px; display: flex; gap: 8px; flex-wrap: wrap; }
    .chip { padding: 7px 12px; border-radius: 8px; font-size: 12.5px; color: #c9edf8;
      border: 1px solid rgba(125, 249, 255, 0.2); background: rgba(12, 38, 56, 0.7); }
    .mark { margin-right: auto; width: 230px; height: 230px; position: relative; display: grid; place-items: center; z-index: 2; }
    .mark__core { width: 132px; height: 132px; border-radius: 34px; display: grid; place-items: center;
      background: linear-gradient(145deg, rgba(12, 42, 62, 0.95), rgba(5, 19, 32, 0.97));
      border: 1px solid rgba(125, 249, 255, 0.34);
      box-shadow: 0 22px 60px rgba(0,0,0,0.5), 0 0 44px rgba(125,249,255,0.18); }
    .mark__core svg { width: 74px; height: 74px; filter: drop-shadow(0 0 10px rgba(125,249,255,0.55)); }
    .ring { position: absolute; border-radius: 50%; border: 1px solid rgba(125,249,255,0.18); }
    .ring--1 { inset: 0; border-style: dashed; }
    .ring--2 { inset: 28px; border-color: rgba(45,226,166,0.24); }
    .rule--top { top: 0; left: 0; right: 0; opacity: 0.7; }
  </style></head><body><div class="canvas">
    <div class="grid"></div><div class="noise"></div>
    <div class="glow glow--cyan"></div><div class="glow glow--green"></div>
    <div class="rule rule--top"></div>
    <div class="content">
      <div class="eyebrow">SIME · SOC PLATFORM</div>
      <h1>منصة المراقبة الأمنية</h1>
      <h2>وإدارة السجلات المركزية</h2>
      <p>جمع، تطبيع ECS، كشف بالقواعد، لوحة لحظية، وتسليم آلي — مشروع تخرّج متكامل.</p>
      <div class="chips"><span class="chip">8 Sources</span><span class="chip">ECS</span><span class="chip">SSE</span><span class="chip">RBAC</span><span class="chip">Handoff 2/3</span></div>
    </div>
    <div class="mark"><div class="ring ring--1"></div><div class="ring ring--2"></div><div class="mark__core">${shield}</div></div>
  </div></body></html>`;
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });

  await pageShot(browser, banner(), 1600, 600, 'banner.png');
  await pageShot(browser, social(), 1280, 640, 'social-preview.png');

  await browser.close();
})();

async function pageShot(browser, html, width, height, name) {
  const context = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: 1,
    locale: 'ar',
  });
  const page = await context.newPage();
  await page.setContent(html, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(350);
  const target = path.join(OUT, name);
  await page.screenshot({ path: target, type: 'png' });
  console.log('captured', path.relative(process.cwd(), target));
  await context.close();
}

