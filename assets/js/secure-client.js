/**
 * AGNI VOLT ELECTRONIC - Royal Tank
 * Shared Multi-Page Security, True WebAPK PNG Manifest Injector,
 * Offline Vault, 7-Second Auto-Hide PWA Install Banner & Push Client
 */

window.RoyalTankCore = (() => {
  let serverClockOffsetMs = 0;
  let deferredInstallPrompt = null;

  // 1. XSS Protection Helper (Security Rule #11)
  function escapeHTML(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"'`]/g, (m) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
      '`': '&#96;',
    }[m]));
  }

  // 2. Server-Locked Time (Immune to user phone clock manipulation)
  function getServerNowMs() {
    return Date.now() + serverClockOffsetMs;
  }

  function syncServerClock(serverNowMs) {
    if (typeof serverNowMs === 'number' && serverNowMs > 0) {
      serverClockOffsetMs = serverNowMs - Date.now();
    }
  }

  // 3. API Fetch Wrapper
  async function apiRequest(endpoint, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    };
    const res = await fetch(`/api/${endpoint}`, {
      ...options,
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (data.serverNowMs || data.serverTimeMs) {
      syncServerClock(data.serverNowMs || data.serverTimeMs);
    }
    if (!res.ok) {
      throw new Error(data.error || 'Request failed');
    }
    return data;
  }

  // 4. Safe WhatsApp Support Launcher (Phone number stays on Cloudflare server)
  function openWhatsAppSupport(message) {
    const q = encodeURIComponent(message || 'Hello AGNI VOLT ELECTRONIC, I need support for Royal Tank.');
    window.open(`/api/whatsapp-support?text=${q}`, '_blank', 'noopener,noreferrer');
  }

  // 5. Offline Local Vault (For viewing saved Warranty & GST Bill without internet on roof/basement)
  const VAULT_KEY = 'rt_offline_warranty_vault_v1';

  function saveWarrantyToOfflineVault(warrantyObj) {
    try {
      const existing = JSON.parse(localStorage.getItem(VAULT_KEY) || '[]');
      const filtered = existing.filter((w) => w.serialNo !== warrantyObj.serialNo);
      filtered.unshift(warrantyObj);
      localStorage.setItem(VAULT_KEY, JSON.stringify(filtered.slice(0, 10)));
    } catch (_) {}
  }

  function getOfflineVaultWarranties() {
    try {
      return JSON.parse(localStorage.getItem(VAULT_KEY) || '[]');
    } catch (_) {
      return [];
    }
  }

  // 6. True Native WebAPK PNG Icon & Manifest Generator (Forces Real App Install instead of Chrome Shortcut)
  function renderCrispPngIconDataUrl(size) {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!ctx) return '';

    // Rounded background gradient
    const grad = ctx.createLinearGradient(0, 0, size, size);
    grad.addColorStop(0, '#0B192C');
    grad.addColorStop(0.55, '#0284C7');
    grad.addColorStop(1, '#06B6D4');

    const r = Math.round(size * 0.22);
    ctx.beginPath();
    ctx.moveTo(r, 0);
    ctx.lineTo(size - r, 0);
    ctx.quadraticCurveTo(size, 0, size, r);
    ctx.lineTo(size, size - r);
    ctx.quadraticCurveTo(size, size, size - r, size);
    ctx.lineTo(r, size);
    ctx.quadraticCurveTo(0, size, 0, size - r);
    ctx.lineTo(0, r);
    ctx.quadraticCurveTo(0, 0, r, 0);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Inner glowing ring
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.28)';
    ctx.lineWidth = Math.max(3, Math.round(size * 0.025));
    ctx.stroke();

    // Water Droplet Emblem
    const cx = size / 2;
    const topY = size * 0.2;
    const botY = size * 0.74;
    const dropR = size * 0.21;

    ctx.beginPath();
    ctx.moveTo(cx, topY);
    ctx.bezierCurveTo(
      cx + dropR * 1.35,
      size * 0.44,
      cx + dropR,
      botY,
      cx,
      botY
    );
    ctx.bezierCurveTo(
      cx - dropR,
      botY,
      cx - dropR * 1.35,
      size * 0.44,
      cx,
      topY
    );
    ctx.closePath();
    ctx.fillStyle = '#FFFFFF';
    ctx.fill();

    // RT Monogram inside droplet
    ctx.fillStyle = '#0284C7';
    ctx.font = `800 ${Math.round(size * 0.16)}px sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('RT', cx, size * 0.55);

    return canvas.toDataURL('image/png');
  }

  function injectTrueNativeAppManifest() {
    try {
      const png192 = renderCrispPngIconDataUrl(192);
      const png512 = renderCrispPngIconDataUrl(512);
      if (!png192 || !png512) return;

      const origin = window.location.origin;
      const dynamicManifest = {
        id: `${origin}/?source=pwa`,
        name: 'Royal Tank — AGNI VOLT ELECTRONIC',
        short_name: 'Royal Tank',
        description: 'Manual Start + Automatic Water Tank Overflow Cut-Off Controller, 6-Month Tamper-Proof Warranty & GST Invoice App.',
        start_url: `${origin}/?source=pwa`,
        scope: `${origin}/`,
        display: 'standalone',
        orientation: 'portrait',
        background_color: '#F4F8FB',
        theme_color: '#0284C7',
        icons: [
          {
            src: png192,
            sizes: '192x192',
            type: 'image/png',
            purpose: 'any',
          },
          {
            src: png512,
            sizes: '512x512',
            type: 'image/png',
            purpose: 'any maskable',
          },
        ],
        shortcuts: [
          { name: '6-Month Warranty & Bill', short_name: 'Warranty', url: `${origin}/warranty` },
          { name: 'Wiring & Savings Tools', short_name: 'Tools', url: `${origin}/tools` },
          { name: 'Our Apps & Tools', short_name: 'Our Apps', url: `${origin}/apps` },
        ],
      };

      const blob = new Blob([JSON.stringify(dynamicManifest)], { type: 'application/manifest+json' });
      const manifestUrl = URL.createObjectURL(blob);

      let linkEl = document.querySelector('link[rel="manifest"]');
      if (!linkEl) {
        linkEl = document.createElement('link');
        linkEl.rel = 'manifest';
        document.head.appendChild(linkEl);
      }
      linkEl.href = manifestUrl;
    } catch (_) {}
  }

  // 7. 7-Second Auto-Hide Native PWA App Install Banner
  function initSevenSecondPwaBanner() {
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      deferredInstallPrompt = e;

      const existing = document.getElementById('rt-pwa-banner');
      if (existing) existing.remove();

      const banner = document.createElement('div');
      banner.id = 'rt-pwa-banner';
      banner.style.cssText = [
        'position:fixed',
        'bottom:78px',
        'left:14px',
        'right:14px',
        'max-width:440px',
        'margin:0 auto',
        'z-index:9999',
        'background:linear-gradient(135deg,#0B192C 0%,#102A43 100%)',
        'color:#FFFFFF',
        'border:1px solid rgba(56,189,248,0.45)',
        'border-radius:18px',
        'padding:12px 14px',
        'box-shadow:0 18px 40px rgba(2,132,199,0.28)',
        'display:flex',
        'align-items:center',
        'justify-content:space-between',
        'gap:10px',
        'transform:translateY(24px)',
        'opacity:0',
        'transition:all 0.35s cubic-bezier(0.22,1,0.36,1)',
      ].join(';');

      banner.innerHTML = `
        <div style="display:flex;align-items:center;gap:10px;">
          <div style="width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#0284C7,#06B6D4);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:15px;color:#FFF;">RT</div>
          <div>
            <div style="font-size:13px;font-weight:800;line-height:1.2;">Install Royal Tank App</div>
            <div style="font-size:11px;color:#BAE6FD;margin-top:2px;">Native App • Offline Warranty & Wiring</div>
          </div>
        </div>
        <button id="rt-pwa-install-btn" style="border:none;border-radius:11px;padding:9px 14px;font-size:12px;font-weight:800;color:#082F49;background:linear-gradient(135deg,#38BDF8,#67E8F9);cursor:pointer;white-space:nowrap;">
          Install App
        </button>
      `;

      document.body.appendChild(banner);
      requestAnimationFrame(() => {
        banner.style.transform = 'translateY(0)';
        banner.style.opacity = '1';
      });

      document.getElementById('rt-pwa-install-btn').addEventListener('click', async () => {
        if (!deferredInstallPrompt) return;
        deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        banner.remove();
      });

      // Strictly auto-hide after 7 seconds
      setTimeout(() => {
        if (document.body.contains(banner)) {
          banner.style.transform = 'translateY(24px)';
          banner.style.opacity = '0';
          setTimeout(() => banner.remove(), 360);
        }
      }, 7000);
    });
  }

  // 8. Service Worker & Auto-Purge Legacy Redirect Caches
  async function initServiceWorkerAndPush() {
    if ('caches' in window) {
      try {
        const keys = await caches.keys();
        await Promise.all(
          keys
            .filter((k) => k === 'royal-tank-crystal-v1' || k === 'royal-tank-crystal-v2')
            .map((k) => caches.delete(k))
        );
      } catch (_) {}
    }

    if (!('serviceWorker' in navigator)) return;
    try {
      const reg = await navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' });
      reg.update().catch(() => {});
    } catch (_) {}
  }

  // 9. Bilingual Helper (Hindi + English Toggle)
  function getLang() {
    return localStorage.getItem('rt_lang') || 'en';
  }

  function setLang(lang) {
    localStorage.setItem('rt_lang', lang === 'hi' ? 'hi' : 'en');
    document.documentElement.setAttribute('data-lang', getLang());
    window.dispatchEvent(new CustomEvent('rt:langchange', { detail: { lang: getLang() } }));
  }

  // Auto-boot shared behaviors
  injectTrueNativeAppManifest();
  document.addEventListener('DOMContentLoaded', () => {
    document.documentElement.setAttribute('data-lang', getLang());
    initSevenSecondPwaBanner();
    initServiceWorkerAndPush();
  });

  return {
    escapeHTML,
    getServerNowMs,
    syncServerClock,
    apiRequest,
    openWhatsAppSupport,
    saveWarrantyToOfflineVault,
    getOfflineVaultWarranties,
    getLang,
    setLang,
  };
})();
