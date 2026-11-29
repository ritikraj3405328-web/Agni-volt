/**
 * AGNI VOLT ELECTRONIC - Royal Tank
 * Shared Multi-Page Security, Offline Vault, 7-Second PWA Banner & Push Client
 */

window.RoyalTankCore = (() => {
  let serverClockOffsetMs = 0;
  let deferredInstallPrompt = null;

  // 1. XSS Protection Helper (Audit #11)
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

  // 6. 7-Second Auto-Hide PWA Install Banner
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
          <div style="width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#0284C7,#06B6D4);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:15px;">RT</div>
          <div>
            <div style="font-size:13px;font-weight:700;line-height:1.2;">Install Royal Tank App</div>
            <div style="font-size:11px;color:#BAE6FD;margin-top:2px;">Offline Warranty Card & Wiring Guide</div>
          </div>
        </div>
        <button id="rt-pwa-install-btn" style="border:none;border-radius:11px;padding:8px 13px;font-size:12px;font-weight:700;color:#082F49;background:linear-gradient(135deg,#38BDF8,#67E8F9);cursor:pointer;white-space:nowrap;">
          Install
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

  // 7. Service Worker & Auto-Purge Legacy Redirect Caches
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

  // 8. Bilingual Helper (Hindi + English Toggle)
  function getLang() {
    return localStorage.getItem('rt_lang') || 'en';
  }

  function setLang(lang) {
    localStorage.setItem('rt_lang', lang === 'hi' ? 'hi' : 'en');
    document.documentElement.setAttribute('data-lang', getLang());
    window.dispatchEvent(new CustomEvent('rt:langchange', { detail: { lang: getLang() } }));
  }

  // Auto-boot shared behaviors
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
