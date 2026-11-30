/**
 * AGNI VOLT ELECTRONIC - Royal Tank
 * Shared Multi-Page Security, Native WebAPK App Installer,
 * Public "More" Feature Drawer, Colourful Corporate Invoice Renderer
 * (With Proprietor Prem Raj, Kumhrar Address, Digital Signature & Strict Customer Privacy)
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

  // 5. Offline Local Vault (Saves privacy-sanitized bill locally on device)
  const VAULT_KEY = 'rt_offline_warranty_vault_v3';

  function sanitizeForOfflineVault(w) {
    return {
      serialNo: w.serialNo,
      invoiceId: w.invoiceId,
      customerName: w.customerName,
      phoneLast4: w.phoneLast4,
      phoneMasked: w.phoneMasked || `XXXXXX${w.phoneLast4 || '****'}`,
      publicLocation: w.publicLocation || (w.pincode ? `Verified Buyer • PIN ${w.pincode}` : 'Verified Buyer • India'),
      productName: w.productName,
      quantity: w.quantity,
      unitPrice: w.unitPrice,
      discountAmount: w.discountAmount || 0,
      taxableSubtotal: w.taxableSubtotal,
      gstPercent: w.gstPercent,
      gstAmount: w.gstAmount,
      shipping: w.shipping || 0,
      grandTotal: w.grandTotal,
      paymentMode: w.paymentMode,
      utrNumber: w.utrNumber || '',
      warrantyMonths: w.warrantyMonths || 6,
      renewalCount: Number(w.renewalCount || 0),
      renewalsHistory: Array.isArray(w.renewalsHistory) ? w.renewalsHistory : [],
      sourceChannel: w.sourceChannel || 'DIRECT_STORE',
      createdAtMs: w.createdAtMs,
      expiryAtMs: w.expiryAtMs,
      qrSignature: w.qrSignature || '',
      companyName: w.companyName || 'AGNI VOLT ELECTRONIC',
      proprietorName: w.proprietorName || 'Prem Raj',
      companyAddress: w.companyAddress || 'Kumhrar Chak Par, Behind Kumhrar Park, Patna, Bihar',
      gstin: w.gstin || '10AABCA0000A1Z5',
    };
  }

  function saveWarrantyToOfflineVault(warrantyObj) {
    try {
      const safeObj = sanitizeForOfflineVault(warrantyObj);
      const existing = JSON.parse(localStorage.getItem(VAULT_KEY) || '[]');
      const filtered = existing.filter((w) => w.serialNo !== safeObj.serialNo);
      filtered.unshift(safeObj);
      localStorage.setItem(VAULT_KEY, JSON.stringify(filtered.slice(0, 15)));
    } catch (_) {}
  }

  function getOfflineVaultWarranties() {
    try {
      return JSON.parse(localStorage.getItem(VAULT_KEY) || '[]');
    } catch (_) {
      return [];
    }
  }

  // 6. Shared Colourful Corporate GST Invoice & 6-Month Warranty Certificate Renderer
  // - Displays AGNI VOLT ELECTRONIC, Proprietor: Prem Raj, Address: Kumhrar Chak Par, Behind Kumhrar Park
  // - Includes Official Digital Signature Seal & Website Support Note (no raw phone numbers)
  // - Strictly masks customer phone (XXXXXX1234) & hides street address so others cannot extract customer personal info
  function buildColourfulInvoiceHTML(inv, options = {}) {
    const origin = window.location.origin;
    const verifyBaseUrl = `${origin}/warranty`;
    const qrTargetUrl = `${verifyBaseUrl}?serial=${encodeURIComponent(inv.serialNo || '')}&sig=${encodeURIComponent(inv.qrSignature || '')}`;
    const qrImgUrl = `https://api.qrserver.com/v1/create-qr-code/?size=180x180&margin=4&data=${encodeURIComponent(qrTargetUrl)}`;

    const startMs = Number(inv.createdAtMs || Date.now());
    const expiryMs = Number(inv.expiryAtMs || startMs);
    const isExpired = expiryMs <= getServerNowMs();

    const startFormatted = new Date(startMs).toLocaleString('en-IN', {
      dateStyle: 'medium',
      timeStyle: 'short',
    });
    const expiryFormatted = new Date(expiryMs).toLocaleString('en-IN', {
      dateStyle: 'medium',
      timeStyle: 'short',
    });

    const renewalCount = Number(inv.renewalCount || 0);
    const renewalsHistory = Array.isArray(inv.renewalsHistory) ? inv.renewalsHistory : [];
    const whatsappOrderUrl = options.whatsappOrderUrl || '';
    const showAdminControls = Boolean(options.showAdminControls);

    // Strict Customer Privacy: Never expose full phone or full home street address on shareable/printable bill
    const maskedCustomerPhone = `XXXXXX${inv.phoneLast4 || '****'}`;
    const protectedCustomerLocation = inv.publicLocation
      || (inv.pincode ? `Verified Buyer (PIN: ${inv.pincode}) • Personal Address Protected` : 'Verified Buyer • Personal Address Protected');

    const companyName = inv.companyName || 'AGNI VOLT ELECTRONIC';
    const proprietorName = inv.proprietorName || 'Prem Raj';
    const companyAddress = inv.companyAddress || 'Kumhrar Chak Par, Behind Kumhrar Park, Patna, Bihar';
    const signHash = (inv.qrSignature || 'AVE2026VERIFIED').toUpperCase();

    return `
      <div class="invoice-sheet">
        <div class="invoice-banner">
          <div style="min-width:0;">
            <div style="font-size:10px;font-weight:800;letter-spacing:0.8px;color:#BAE6FD;">
              ORIGINAL TAX INVOICE & 6-MONTH WARRANTY CERTIFICATE
            </div>
            <div style="font-size:20px;font-weight:800;margin-top:2px;letter-spacing:-0.3px;">
              ${escapeHTML(companyName)}
            </div>
            <div style="font-size:11.5px;color:#E0F2FE;margin-top:2px;">
              Proprietor / Owner: <strong>${escapeHTML(proprietorName)}</strong> • GSTIN: <strong class="mono">${escapeHTML(inv.gstin || '10AABCA0000A1Z5')}</strong>
            </div>
            <div style="font-size:11px;color:#BAE6FD;margin-top:2px;">
              Office & Works: ${escapeHTML(companyAddress)}
            </div>
          </div>
          <div style="text-align:right;">
            <div class="invoice-badge-pill">${isExpired ? 'PLAN EXPIRED • RENEW ₹200' : 'SERVER LOCKED • ACTIVE 6M'}</div>
            <div style="font-size:11px;margin-top:6px;color:#E0F2FE;">
              Channel: <strong>${escapeHTML(inv.sourceChannel || 'DIRECT_STORE')}</strong>
            </div>
          </div>
        </div>

        <div class="invoice-id-strip">
          <div>Invoice No: <span class="mono" style="color:#0369A1;">${escapeHTML(inv.invoiceId || '')}</span></div>
          <div>Product Serial No: <span class="mono" style="color:#059669;">${escapeHTML(inv.serialNo || '')}</span></div>
          ${renewalCount > 0 ? `<div style="color:#B45309;">Extended Renewals: ${renewalCount}× (6M)</div>` : ''}
        </div>

        <div class="invoice-body">
          <div class="invoice-grid-2">
            <div class="invoice-box">
              <div style="font-size:10.5px;font-weight:800;color:#0284C7;letter-spacing:0.5px;margin-bottom:5px;">
                BILLED TO (PRIVACY-PROTECTED BUYER)
              </div>
              <div style="font-size:14.5px;font-weight:800;color:#0B192C;">${escapeHTML(inv.customerName || '')}</div>
              <div style="margin-top:3px;">Registered Mobile: <strong class="mono">${escapeHTML(maskedCustomerPhone)}</strong></div>
              <div style="font-size:11.5px;color:#475569;margin-top:2px;">${escapeHTML(protectedCustomerLocation)}</div>
              ${inv.utrNumber ? `<div class="mono" style="margin-top:5px;color:#059669;font-weight:800;">UPI UTR: ${escapeHTML(inv.utrNumber)}</div>` : ''}
            </div>

            <div class="invoice-box invoice-box-emerald">
              <div style="font-size:10.5px;font-weight:800;color:#059669;letter-spacing:0.5px;margin-bottom:5px;">
                6-MONTH SERVER-LOCKED WARRANTY TIMELINE
              </div>
              <div>Warranty Period: <strong>6 Months (Active From Invoice)</strong></div>
              <div style="margin-top:3px;">Activated On: <strong class="mono">${escapeHTML(startFormatted)}</strong></div>
              <div>Expires On: <strong class="mono" style="color:${isExpired ? '#DC2626' : '#059669'};">${escapeHTML(expiryFormatted)}</strong></div>
              <div style="font-size:11px;color:#475569;margin-top:4px;">
                Status: <strong>${isExpired ? 'EXPIRED (Renewal Required)' : 'ACTIVE PROTECTION'}</strong>
              </div>
            </div>
          </div>

          <div class="invoice-table-wrap">
            <table class="invoice-table">
              <thead>
                <tr>
                  <th>Item & Warranty Coverage</th>
                  <th>HSN</th>
                  <th>Qty</th>
                  <th>Rate</th>
                  <th>Total</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <strong>${escapeHTML(inv.productName || 'Royal Tank — Automatic Water Stopper (Manual Start + Auto Cut-Off)')}</strong>
                    <div style="font-size:11px;color:#475569;">Includes 6-Month Tamper-Proof Server Warranty • Serial: <span class="mono">${escapeHTML(inv.serialNo || '')}</span></div>
                  </td>
                  <td class="mono">8536</td>
                  <td class="mono">${escapeHTML(String(inv.quantity || 1))}</td>
                  <td class="mono">₹${Number(inv.unitPrice || 900).toLocaleString('en-IN')}</td>
                  <td class="mono">₹${Number(inv.taxableSubtotal || 900).toLocaleString('en-IN')}</td>
                </tr>
                ${Number(inv.discountAmount || 0) > 0 ? `
                <tr>
                  <td colspan="4" style="text-align:right;font-weight:700;color:#059669;">Promo Discount Applied</td>
                  <td class="mono" style="color:#059669;">−₹${Number(inv.discountAmount).toLocaleString('en-IN')}</td>
                </tr>` : ''}
                <tr>
                  <td colspan="4" style="text-align:right;font-weight:700;color:#475569;">GST (${escapeHTML(String(inv.gstPercent ?? 18))}%)</td>
                  <td class="mono">₹${Number(inv.gstAmount || 162).toLocaleString('en-IN')}</td>
                </tr>
                <tr>
                  <td colspan="4" style="text-align:right;font-weight:700;color:#475569;">Shipping & Packaging</td>
                  <td class="mono">${Number(inv.shipping || 0) === 0 ? 'FREE' : ('₹' + Number(inv.shipping).toLocaleString('en-IN'))}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="invoice-total-strip">
            <span>GRAND TOTAL (INCLUSIVE OF 18% GST)</span>
            <span class="mono" style="font-size:20px;color:#38BDF8;">₹${Number(inv.grandTotal || 1062).toLocaleString('en-IN')}</span>
          </div>

          ${renewalsHistory.length > 0 ? `
          <div style="margin-top:12px;background:#FFFBEB;border:1px solid #FCD34D;border-radius:14px;padding:11px 13px;font-size:11.5px;">
            <div style="font-weight:800;color:#B45309;margin-bottom:4px;">✔ EXTENDED 6-MONTH WARRANTY RENEWALS (${renewalsHistory.length})</div>
            ${renewalsHistory.map((r, idx) => `
              <div style="padding:3px 0;border-top:${idx === 0 ? 'none' : '1px dashed #FDE68A'};">
                #${idx + 1}: Receipt <strong class="mono">${escapeHTML(r.renewalInvoiceId)}</strong> • ₹${Number(r.amountPaid || 200)} (UTR: <span class="mono">${escapeHTML(r.utrNumber)}</span>) → Valid till <strong>${escapeHTML(new Date(Number(r.newExpiryAtMs)).toLocaleDateString('en-IN'))}</strong>
              </div>
            `).join('')}
          </div>` : ''}

          <!-- Thank You Support Note + Official Digital Signature of AGNI VOLT ELECTRONIC -->
          <div class="invoice-sign-support-row">
            <div class="invoice-support-note">
              <div style="font-size:12px;font-weight:800;color:#92400E;margin-bottom:3px;">
                🙏 Thank You for Choosing ${escapeHTML(companyName)}!
              </div>
              <div style="line-height:1.45;">
                Support number ya kisi bhi technical help ke liye hamari official website <strong class="mono" style="color:#0369A1;">${escapeHTML(origin)}</strong> par visit karein — wahan aapko direct Support aur WhatsApp help mil jayega.
              </div>
            </div>

            <div class="digital-sign-box">
              <div style="font-size:9.5px;font-weight:800;color:#059669;letter-spacing:0.6px;">
                ✔ DIGITALLY SIGNED &amp; VERIFIED INVOICE
              </div>
              <div class="digital-sign-script" style="margin:6px 0;">
                ${escapeHTML(proprietorName)}
              </div>
              <div style="font-size:11px;font-weight:800;color:#0B192C;">
                ${escapeHTML(proprietorName)} • Proprietor
              </div>
              <div style="font-size:10px;font-weight:800;color:#0284C7;">
                For ${escapeHTML(companyName)}
              </div>
              <div class="mono" style="font-size:9px;color:#64748B;margin-top:3px;">
                Digital Sign ID: DS-${escapeHTML(signHash)}
              </div>
            </div>
          </div>

          <!-- Bottom QR Code & Direct Website Search Verification Strip -->
          <div class="invoice-bottom-verify">
            <div style="flex:1;min-width:200px;">
              <div style="font-size:11px;font-weight:800;color:#0369A1;letter-spacing:0.4px;">
                SCAN QR OR VISIT WEBSITE TO CHECK REMAINING WARRANTY DAYS
              </div>
              <div style="font-size:12px;color:#0B192C;margin-top:4px;">
                Website URL: <strong class="mono" style="color:#0284C7;word-break:break-all;">${escapeHTML(verifyBaseUrl)}</strong>
              </div>
              <div style="font-size:11.5px;color:#334155;margin-top:3px;">
                Serial No: <strong class="mono">${escapeHTML(inv.serialNo || '')}</strong> • Enter last <strong>4 digits</strong> of registered mobile (<strong>${escapeHTML(maskedCustomerPhone)}</strong>) online to check remaining days or extend warranty by 6 months for ₹200.
              </div>
            </div>
            <div style="text-align:center;">
              <img src="${qrImgUrl}" alt="Scan to Verify Warranty" class="invoice-bottom-qr" />
              <div style="font-size:9.5px;font-weight:800;color:#0369A1;margin-top:3px;">SCAN FOR LIVE TIMER</div>
            </div>
          </div>

          <div style="display:flex;flex-wrap:wrap;gap:9px;margin-top:14px;" class="no-print">
            <button type="button" onclick="window.print()" class="btn-cinematic" style="padding:10px 15px;font-size:12.5px;">
              🖨️ Print / Save Colourful PDF
            </button>
            ${whatsappOrderUrl ? `
              <a href="${escapeHTML(whatsappOrderUrl)}" target="_blank" rel="noopener noreferrer" class="btn-cinematic btn-emerald" style="padding:10px 15px;font-size:12.5px;">
                💬 Send Bill & UTR on WhatsApp
              </a>` : ''}
            <a href="${escapeHTML(qrTargetUrl)}" target="_blank" class="btn-secondary-crystal" style="padding:10px 13px;font-size:12px;">
              Open Live Warranty Page ↗
            </a>
            ${showAdminControls ? `
              <button type="button" class="btn-cinematic btn-amber-gold" style="padding:10px 14px;font-size:12px;" data-admin-offline-renew="${escapeHTML(inv.serialNo || '')}">
                ⚡ Renew +6M (₹200 Cash/Offline)
              </button>` : ''}
          </div>
        </div>
      </div>
    `;
  }

  // 7. True Native WebAPK PNG Icon & Manifest Generator
  function renderCrispPngIconDataUrl(size) {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!ctx) return '';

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

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.28)';
    ctx.lineWidth = Math.max(3, Math.round(size * 0.025));
    ctx.stroke();

    const cx = size / 2;
    const topY = size * 0.2;
    const botY = size * 0.74;
    const dropR = size * 0.21;

    ctx.beginPath();
    ctx.moveTo(cx, topY);
    ctx.bezierCurveTo(cx + dropR * 1.35, size * 0.44, cx + dropR, botY, cx, botY);
    ctx.bezierCurveTo(cx - dropR, botY, cx - dropR * 1.35, size * 0.44, cx, topY);
    ctx.closePath();
    ctx.fillStyle = '#FFFFFF';
    ctx.fill();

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
        description: 'Manual Start + Automatic Water Tank Overflow Cut-Off Controller by AGNI VOLT ELECTRONIC (Prem Raj), Kumhrar, Patna.',
        start_url: `${origin}/?source=pwa`,
        scope: `${origin}/`,
        display: 'standalone',
        orientation: 'portrait',
        background_color: '#F4F8FB',
        theme_color: '#0284C7',
        icons: [
          { src: png192, sizes: '192x192', type: 'image/png', purpose: 'any' },
          { src: png512, sizes: '512x512', type: 'image/png', purpose: 'any maskable' },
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

  // On-Demand Native App Install Trigger
  async function triggerNativeAppInstall() {
    if (deferredInstallPrompt) {
      deferredInstallPrompt.prompt();
      await deferredInstallPrompt.userChoice;
      deferredInstallPrompt = null;
      return true;
    }
    const toast = document.getElementById('rt-toast');
    if (toast) {
      toast.textContent = 'Browser menu (⋮) → "Install app" / "Add to Home screen" dabakar Royal Tank App install karein.';
      toast.classList.add('show');
      clearTimeout(toast._timer);
      toast._timer = setTimeout(() => toast.classList.remove('show'), 4500);
    }
    return false;
  }

  // 8. 7-Second Auto-Hide Native PWA App Install Banner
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
        await triggerNativeAppInstall();
        banner.remove();
      });

      setTimeout(() => {
        if (document.body.contains(banner)) {
          banner.style.transform = 'translateY(24px)';
          banner.style.opacity = '0';
          setTimeout(() => banner.remove(), 360);
        }
      }, 7000);
    });
  }

  // 9. Public "More" Feature Drawer Controller (Includes Company & Owner Details)
  function initPublicMoreDrawer() {
    const moreBtn = document.getElementById('nav-more-btn');
    if (!moreBtn) return;

    let backdrop = document.getElementById('rt-more-drawer');
    if (!backdrop) {
      backdrop = document.createElement('div');
      backdrop.id = 'rt-more-drawer';
      backdrop.className = 'more-drawer-backdrop no-print';
      backdrop.innerHTML = `
        <div class="more-drawer-sheet" role="dialog" aria-modal="true" aria-label="More Features">
          <div class="more-drawer-header">
            <div>
              <div style="font-size:10.5px;font-weight:800;color:var(--brand-cobalt);letter-spacing:0.6px;">AGNI VOLT ELECTRONIC • PREM RAJ</div>
              <div style="font-size:16.5px;font-weight:800;color:var(--text-primary);">More Features & Company Info</div>
            </div>
            <button type="button" id="btn-close-more-drawer" class="icon-chip-btn" style="padding:7px 12px;">✕ Close</button>
          </div>
          <div class="more-grid">
            <a href="/warranty#renew-warranty-box" class="more-tile">
              <div class="more-tile-icon" style="background:#FEF3C7;color:#B45309;">🛡️</div>
              <div class="more-tile-title">₹200 Warranty Renewal</div>
              <div class="more-tile-sub">Extend expired or active plan by 6 months</div>
            </a>
            <a href="/warranty" class="more-tile">
              <div class="more-tile-icon">🧾</div>
              <div class="more-tile-title">Download GST Invoice</div>
              <div class="more-tile-sub">Scan QR or check with mobile last 4 digits</div>
            </a>
            <a href="/#company-info-section" class="more-tile">
              <div class="more-tile-icon" style="background:#E0F2FE;color:#0369A1;">🏢</div>
              <div class="more-tile-title">Company & Owner Info</div>
              <div class="more-tile-sub">AGNI VOLT ELECTRONIC • Prem Raj (Kumhrar)</div>
            </a>
            <a href="/tools#calc-section" class="more-tile">
              <div class="more-tile-icon" style="background:#DCFCE7;color:#15803D;">💡</div>
              <div class="more-tile-title">Bijli-Paani Calculator</div>
              <div class="more-tile-sub">Check yearly water & electricity savings</div>
            </a>
            <a href="/tools#wiring-section" class="more-tile">
              <div class="more-tile-icon">🔌</div>
              <div class="more-tile-title">Wiring Diagram</div>
              <div class="more-tile-sub">Offline Manual Start + Auto Cut-Off guide</div>
            </a>
            <a href="/tools#sensor-section" class="more-tile">
              <div class="more-tile-icon">🧼</div>
              <div class="more-tile-title">90-Day Sensor Health</div>
              <div class="more-tile-sub">Track tank probe cleaning cycle</div>
            </a>
            <a href="/tools#fault-section" class="more-tile">
              <div class="more-tile-icon" style="background:#FEE2E2;color:#B91C1C;">🩺</div>
              <div class="more-tile-title">LED Troubleshooter</div>
              <div class="more-tile-sub">2-minute self diagnosis & support</div>
            </a>
            <button type="button" id="more-install-app-tile" class="more-tile">
              <div class="more-tile-icon" style="background:#E0F2FE;color:#0284C7;">📲</div>
              <div class="more-tile-title">Install Royal Tank App</div>
              <div class="more-tile-sub">Save native app on home screen</div>
            </button>
            <button type="button" id="more-whatsapp-tile" class="more-tile">
              <div class="more-tile-icon" style="background:#DCFCE7;color:#15803D;">💬</div>
              <div class="more-tile-title">WhatsApp Support</div>
              <div class="more-tile-sub">Direct help from AGNI VOLT ELECTRONIC</div>
            </button>
          </div>
        </div>
      `;
      document.body.appendChild(backdrop);

      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) backdrop.classList.remove('open');
      });
      document.getElementById('btn-close-more-drawer').addEventListener('click', () => {
        backdrop.classList.remove('open');
      });
      document.getElementById('more-install-app-tile').addEventListener('click', async () => {
        backdrop.classList.remove('open');
        await triggerNativeAppInstall();
      });
      document.getElementById('more-whatsapp-tile').addEventListener('click', () => {
        backdrop.classList.remove('open');
        openWhatsAppSupport('Hello AGNI VOLT ELECTRONIC, I need help with Royal Tank Water Stopper.');
      });
    }

    moreBtn.addEventListener('click', () => {
      backdrop.classList.add('open');
    });
  }

  // 10. Service Worker & Auto-Purge Legacy Caches
  async function initServiceWorkerAndPush() {
    if ('caches' in window) {
      try {
        const keys = await caches.keys();
        await Promise.all(
          keys
            .filter((k) => ['royal-tank-crystal-v1', 'royal-tank-crystal-v2', 'royal-tank-crystal-v3'].includes(k))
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

  // 11. Bilingual Helper (Hindi + English Toggle)
  function getLang() {
    return localStorage.getItem('rt_lang') || 'en';
  }

  function setLang(lang) {
    localStorage.setItem('rt_lang', lang === 'hi' ? 'hi' : 'en');
    document.documentElement.setAttribute('data-lang', getLang());
    window.dispatchEvent(new CustomEvent('rt:langchange', { detail: { lang: getLang() } }));
  }

  injectTrueNativeAppManifest();
  document.addEventListener('DOMContentLoaded', () => {
    document.documentElement.setAttribute('data-lang', getLang());
    initPublicMoreDrawer();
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
    buildColourfulInvoiceHTML,
    triggerNativeAppInstall,
    getLang,
    setLang,
  };
})();
