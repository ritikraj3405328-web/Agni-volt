/**
 * AGNI VOLT ELECTRONIC - Royal Tank
 * Zero-Secret Cloudflare Pages Serverless Security Backend
 * Enforces all 12 applicable security rules at the edge:
 * - Zero personal numbers / UPI IDs / emails in frontend code
 * - Server-recomputed pricing (900 + 18% GST) & integer quantity lock (1..50)
 * - Auto-amount UPI deep-link & Desktop QR generator
 * - Anti-UTR-Replay lock (12-digit unique UTR enforcement)
 * - Tamper-proof 6-month server-locked warranty & lifetime archive
 * - Failed-attempt-only Admin brute-force lock + seamless token refresh
 */

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function sanitizeText(input, maxLen = 140) {
  if (typeof input !== 'string') return '';
  return input
    .replace(/[<>`"'&]/g, (ch) => ({
      '<': '&lt;',
      '>': '&gt;',
      '`': '&#96;',
      '"': '&quot;',
      "'": '&#39;',
      '&': '&amp;',
    }[ch]))
    .trim()
    .slice(0, maxLen);
}

function cleanPlainMessage(input, maxLen = 600) {
  if (typeof input !== 'string') return '';
  return input.replace(/[\x00-\x09\x0B-\x1F\x7F]/g, ' ').trim().slice(0, maxLen);
}

function addExactSixMonthsUTC(timestampMs) {
  const d = new Date(timestampMs);
  const targetMonth = d.getUTCMonth() + 6;
  const originalDay = d.getUTCDate();
  d.setUTCMonth(targetMonth);
  if (d.getUTCDate() < originalDay) {
    d.setUTCDate(0);
  }
  return d.getTime();
}

function generateSecureId(prefix) {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const datePart = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  return `${prefix}-${datePart}-${hex}`;
}

async function hmacSign(secret, payload) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

function base64UrlEncode(data) {
  const str = typeof data === 'string'
    ? btoa(unescape(encodeURIComponent(data)))
    : btoa(String.fromCharCode(...new Uint8Array(data)));
  return str.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function getGoogleAccessToken(env) {
  if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY || !env.FIREBASE_PROJECT_ID) {
    throw new Error('Server configuration missing in Cloudflare Environment Variables');
  }
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  };

  const unsignedJwt = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(claim))}`;
  const pemClean = env.FIREBASE_PRIVATE_KEY
    .replace(/\\n/g, '\n')
    .replace('-----BEGIN PRIVATE KEY-----', '')
    .replace('-----END PRIVATE KEY-----', '')
    .replace(/\s+/g, '');

  const binaryDer = Uint8Array.from(atob(pemClean), (c) => c.charCodeAt(0));
  const cryptoKey = await crypto.subtle.importKey(
    'pkcs8',
    binaryDer.buffer,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    cryptoKey,
    new TextEncoder().encode(unsignedJwt)
  );
  const jwt = `${unsignedJwt}.${base64UrlEncode(signature)}`;

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`,
  });
  const tokenJson = await tokenRes.json();
  if (!tokenJson.access_token) throw new Error('Failed to obtain server token');
  return tokenJson.access_token;
}

function toFirestoreFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || v === undefined) fields[k] = { nullValue: null };
    else if (typeof v === 'boolean') fields[k] = { booleanValue: v };
    else if (typeof v === 'number') {
      if (Number.isInteger(v)) fields[k] = { integerValue: String(v) };
      else fields[k] = { doubleValue: v };
    } else if (typeof v === 'string') fields[k] = { stringValue: v };
    else if (Array.isArray(v)) {
      fields[k] = {
        arrayValue: {
          values: v.map((item) =>
            typeof item === 'number'
              ? { integerValue: String(item) }
              : { stringValue: String(item) }
          ),
        },
      };
    } else if (typeof v === 'object') {
      fields[k] = { mapValue: { fields: toFirestoreFields(v) } };
    }
  }
  return fields;
}

function fromFirestoreFields(fields = {}) {
  const out = {};
  for (const [k, val] of Object.entries(fields)) {
    if ('stringValue' in val) out[k] = val.stringValue;
    else if ('integerValue' in val) out[k] = Number(val.integerValue);
    else if ('doubleValue' in val) out[k] = Number(val.doubleValue);
    else if ('booleanValue' in val) out[k] = Boolean(val.booleanValue);
    else if ('nullValue' in val) out[k] = null;
    else if ('mapValue' in val) out[k] = fromFirestoreFields(val.mapValue.fields || {});
    else if ('arrayValue' in val) {
      out[k] = (val.arrayValue.values || []).map((x) =>
        'stringValue' in x ? x.stringValue : Number(x.integerValue || x.doubleValue || 0)
      );
    }
  }
  return out;
}

async function fsGetDoc(env, token, path) {
  const url = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  const data = await res.json();
  if (!data.fields) return null;
  return {
    id: data.name.split('/').pop(),
    _updateTime: data.updateTime || '',
    ...fromFirestoreFields(data.fields),
  };
}

async function fsSetDoc(env, token, path, payload, expectedUpdateTime = null) {
  const cleanPayload = { ...payload };
  delete cleanPayload.id;
  delete cleanPayload._updateTime;

  let url = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
  if (expectedUpdateTime) {
    url += `?currentDocument.updateTime=${encodeURIComponent(expectedUpdateTime)}`;
  }

  const res = await fetch(url, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields: toFirestoreFields(cleanPayload) }),
  });
  return res.ok;
}

async function fsCreateDocStrict(env, token, collectionPath, docId, payload) {
  const url = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${collectionPath}?documentId=${encodeURIComponent(docId)}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields: toFirestoreFields(payload) }),
  });
  return res.ok;
}

async function fsListCollection(env, token, collectionName, limit = 100) {
  const url = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${collectionName}?pageSize=${limit}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return [];
  const data = await res.json();
  return (data.documents || []).map((doc) => ({
    id: doc.name.split('/').pop(),
    ...fromFirestoreFields(doc.fields || {}),
  }));
}

async function fsDeleteDoc(env, token, path) {
  const url = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
  const res = await fetch(url, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` },
  });
  return res.ok;
}

// Security #9: Persistent Edge Brute-Force Rate Limiter
async function enforceEdgeRateLimit(env, token, ip, bucket, maxAttempts = 12, windowMs = 15 * 60 * 1000) {
  const ipHash = (await hmacSign(env.WEBHOOK_SECRET || 'rt-rl', `${bucket}:${ip}`)).slice(0, 24);
  const path = `security_ratelimits/${ipHash}`;
  const now = Date.now();
  const record = await fsGetDoc(env, token, path);

  if (!record || now > Number(record.resetAtMs || 0)) {
    await fsSetDoc(env, token, path, { count: 1, resetAtMs: now + windowMs });
    return true;
  }
  if (Number(record.count) >= maxAttempts) {
    return false;
  }
  await fsSetDoc(env, token, path, {
    count: Number(record.count) + 1,
    resetAtMs: Number(record.resetAtMs),
  });
  return true;
}

async function isLoginLockedOut(env, token, ip) {
  const ipHash = (await hmacSign(env.WEBHOOK_SECRET || 'rt-rl', `admin_fail:${ip}`)).slice(0, 24);
  const record = await fsGetDoc(env, token, `security_ratelimits/${ipHash}`);
  if (!record) return false;
  if (Date.now() > Number(record.resetAtMs || 0)) return false;
  return Number(record.count || 0) >= 8;
}

async function recordFailedLoginAttempt(env, token, ip) {
  await enforceEdgeRateLimit(env, token, ip, 'admin_fail', 8, 15 * 60 * 1000);
}

async function clearFailedLoginAttempts(env, token, ip) {
  const ipHash = (await hmacSign(env.WEBHOOK_SECRET || 'rt-rl', `admin_fail:${ip}`)).slice(0, 24);
  await fsDeleteDoc(env, token, `security_ratelimits/${ipHash}`);
}

// Security #1 & #8: Server-Side Admin Verification
async function verifyAdminRequest(request, env, token) {
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ') || !env.ADMIN_EMAIL || !env.FIREBASE_WEB_API_KEY) {
    return null;
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken) return null;

  const verifyRes = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    }
  );
  if (!verifyRes.ok) return null;
  const verifyData = await verifyRes.json();
  const user = verifyData.users && verifyData.users[0];
  if (!user || !user.email || !user.localId) return null;

  if (user.email.toLowerCase() !== String(env.ADMIN_EMAIL).trim().toLowerCase()) {
    return null;
  }

  const regDoc = await fsGetDoc(env, token, `admin_registry/${user.localId}`);
  if (!regDoc) {
    await fsSetDoc(env, token, `admin_registry/${user.localId}`, {
      role: 'SUPER_ADMIN',
      active: true,
      syncedAtMs: Date.now(),
    });
  }

  return user;
}

async function getStoreSettings(env, token) {
  const saved = await fsGetDoc(env, token, 'config/public_store');
  return {
    basePrice: saved && typeof saved.basePrice === 'number' ? saved.basePrice : 900,
    gstPercent: saved && typeof saved.gstPercent === 'number' ? saved.gstPercent : 18,
    shippingCharge: saved && typeof saved.shippingCharge === 'number' ? saved.shippingCharge : 0,
    stockStatus: saved?.stockStatus || 'IN_STOCK',
    announcement: saved?.announcement || 'Manual Start + Automatic Overflow Cut-Off • 6 Months Server-Locked Warranty',
    gstin: saved?.gstin || '10AABCA0000A1Z5',
    companyName: 'AGNI VOLT ELECTRONIC',
    productName: 'Royal Tank — Automatic Water Stopper (Manual Start + Auto Cut-Off)',
  };
}

async function computeServerOrderQuote(env, token, store, quantity, couponCode, consumeCoupon = false) {
  let discountAmount = 0;
  if (couponCode) {
    const couponDoc = await fsGetDoc(env, token, `coupons/${couponCode}`);
    if (couponDoc && couponDoc.active === true && Number(couponDoc.usesLeft || 0) > 0) {
      const candidateDiscount = Math.min(Number(couponDoc.flatDiscount || 0), store.basePrice * quantity);
      if (consumeCoupon) {
        const locked = await fsSetDoc(
          env,
          token,
          `coupons/${couponCode}`,
          {
            code: couponDoc.code,
            flatDiscount: Number(couponDoc.flatDiscount),
            usesLeft: Number(couponDoc.usesLeft) - 1,
            active: Number(couponDoc.usesLeft) - 1 > 0,
            createdAtMs: Number(couponDoc.createdAtMs || Date.now()),
          },
          couponDoc._updateTime
        );
        if (locked) discountAmount = candidateDiscount;
      } else {
        discountAmount = candidateDiscount;
      }
    }
  }

  const taxableSubtotal = Math.max(0, store.basePrice * quantity - discountAmount);
  const gstAmount = Math.round((taxableSubtotal * store.gstPercent) / 100);
  const shipping = Number(store.shippingCharge || 0);
  const grandTotal = taxableSubtotal + gstAmount + shipping;

  return {
    unitPrice: store.basePrice,
    discountAmount,
    taxableSubtotal,
    gstPercent: store.gstPercent,
    gstAmount,
    shipping,
    grandTotal,
  };
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const route = url.pathname.replace(/^\/api\/?/, '');
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';

  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': url.origin,
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      },
    });
  }

  try {
    // 0. SAFE RUNTIME FIREBASE CLIENT CONFIG SCRIPT (Secrets stay in Cloudflare)
    if (route === 'firebase-client-config.js' && request.method === 'GET') {
      const clientConfig = {
        apiKey: env.FIREBASE_WEB_API_KEY || '',
        authDomain: env.FIREBASE_AUTH_DOMAIN || (env.FIREBASE_PROJECT_ID ? `${env.FIREBASE_PROJECT_ID}.firebaseapp.com` : ''),
        projectId: env.FIREBASE_PROJECT_ID || '',
        messagingSenderId: env.FIREBASE_MESSAGING_SENDER_ID || '',
        appId: env.FIREBASE_APP_ID || '',
      };
      return new Response(`window.__RT_FIREBASE_CONFIG__ = ${JSON.stringify(clientConfig)};`, {
        status: 200,
        headers: {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    // 1. ZERO-SECRET WHATSAPP REDIRECT (Security #3 — Owner WhatsApp stays in Cloudflare Secrets)
    if (route === 'whatsapp-support' && request.method === 'GET') {
      const msg = cleanPlainMessage(
        url.searchParams.get('text') || 'Hello AGNI VOLT ELECTRONIC, I need help with Royal Tank.',
        600
      );
      const waNumber = String(env.SUPPORT_WHATSAPP || '').replace(/\D/g, '');
      if (!waNumber) return jsonResponse({ error: 'Support channel unavailable' }, 503);
      return Response.redirect(`https://wa.me/91${waNumber}?text=${encodeURIComponent(msg)}`, 302);
    }

    const token = await getGoogleAccessToken(env);

    // 1B. DIRECT SERVER-SIDE ADMIN EMAIL & PASSWORD LOGIN (Counts ONLY failed attempts)
    if (route === 'admin-login' && request.method === 'POST') {
      if (await isLoginLockedOut(env, token, ip)) {
        return jsonResponse({ error: 'Too many wrong password attempts. Wait 15 minutes and try again.' }, 429);
      }

      if (!env.ADMIN_EMAIL || !env.FIREBASE_WEB_API_KEY) {
        return jsonResponse({ error: 'Server secrets (ADMIN_EMAIL / FIREBASE_WEB_API_KEY) missing in Cloudflare.' }, 503);
      }

      const body = await request.json();
      const email = String(body.email || '').trim();
      const password = String(body.password || '');

      if (!email || !password) {
        return jsonResponse({ error: 'Please enter both Admin Email and Password.' }, 400);
      }

      if (email.toLowerCase() !== String(env.ADMIN_EMAIL).trim().toLowerCase()) {
        await recordFailedLoginAttempt(env, token, ip);
        return jsonResponse({ error: 'Access Denied: Email does not match ADMIN_EMAIL in Cloudflare Secrets.' }, 403);
      }

      const signInRes = await fetch(
        `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${env.FIREBASE_WEB_API_KEY}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email,
            password,
            returnSecureToken: true,
          }),
        }
      );

      const signInData = await signInRes.json();
      if (!signInRes.ok || !signInData.idToken) {
        await recordFailedLoginAttempt(env, token, ip);
        const fbErr = signInData?.error?.message || 'INVALID_LOGIN_CREDENTIALS';
        return jsonResponse({ error: `Login Failed (${fbErr}). Check password in Firebase Authentication → Users.` }, 401);
      }

      // Reset failure counter on valid login so repeat logins always succeed
      await clearFailedLoginAttempts(env, token, ip);

      await fsSetDoc(env, token, `admin_registry/${signInData.localId}`, {
        role: 'SUPER_ADMIN',
        active: true,
        syncedAtMs: Date.now(),
      });

      return jsonResponse({
        ok: true,
        idToken: signInData.idToken,
        refreshToken: signInData.refreshToken || '',
        email: signInData.email,
      });
    }

    // 1C. SILENT ADMIN TOKEN REFRESH ENDPOINT (Prevents 1-hour expiry logout)
    if (route === 'admin-refresh' && request.method === 'POST') {
      const body = await request.json();
      const refreshToken = String(body.refreshToken || '').trim();
      if (!refreshToken || !env.FIREBASE_WEB_API_KEY) {
        return jsonResponse({ error: 'Missing refresh token' }, 400);
      }

      const refRes = await fetch(
        `https://securetoken.googleapis.com/v1/token?key=${env.FIREBASE_WEB_API_KEY}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: `grant_type=refresh_token&refresh_token=${encodeURIComponent(refreshToken)}`,
        }
      );
      const refData = await refRes.json();
      if (!refRes.ok || !refData.id_token) {
        return jsonResponse({ error: 'Session expired. Please sign in again.' }, 401);
      }

      return jsonResponse({
        ok: true,
        idToken: refData.id_token,
        refreshToken: refData.refresh_token || refreshToken,
      });
    }

    // 2. PUBLIC STORE CONFIG & APPS SHOWCASE LIST
    if (route === 'public-config' && request.method === 'GET') {
      const settings = await getStoreSettings(env, token);
      const apps = await fsListCollection(env, token, 'apps_links', 50);
      return jsonResponse({
        ok: true,
        serverTimeMs: Date.now(),
        store: settings,
        apps: apps.filter((a) => a.active !== false),
      });
    }

    // 3. SERVER-COMPUTED UPI PAYMENT INTENT (Auto-Amount Deep Link + Desktop QR)
    if (route === 'upi-intent' && request.method === 'POST') {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'upi_intent', 25, 15 * 60 * 1000);
      if (!allowed) {
        return jsonResponse({ error: 'Too many payment requests. Please wait 15 minutes.' }, 429);
      }

      const body = await request.json();
      const quantity = Number(body.quantity);
      if (!Number.isInteger(quantity) || quantity < 1 || quantity > 50) {
        return jsonResponse({ error: 'Quantity must be between 1 and 50.' }, 400);
      }

      const customerName = sanitizeText(body.customerName || 'Customer', 60);
      const couponCode = sanitizeText(body.couponCode || '', 20).toUpperCase().replace(/[^A-Z0-9]/g, '');

      const store = await getStoreSettings(env, token);
      if (store.stockStatus === 'OUT_OF_STOCK') {
        return jsonResponse({ error: 'Product is currently out of stock.' }, 400);
      }

      const quote = await computeServerOrderQuote(env, token, store, quantity, couponCode, false);

      const fallbackUpi = env.SUPPORT_WHATSAPP ? `${String(env.SUPPORT_WHATSAPP).replace(/\D/g, '')}@naviaxis` : '';
      const merchantUpi = String(env.MERCHANT_UPI_ID || fallbackUpi).trim();
      if (!merchantUpi || !merchantUpi.includes('@')) {
        return jsonResponse({ error: 'UPI payment gateway not configured on server.' }, 503);
      }

      const refNote = `RoyalTank x${quantity} (${customerName.slice(0, 18)})`;
      const amountFixed = Number(quote.grandTotal).toFixed(2);
      const upiDeepLink = `upi://pay?pa=${encodeURIComponent(merchantUpi)}&pn=${encodeURIComponent('AGNI VOLT ELECTRONIC')}&am=${encodeURIComponent(amountFixed)}&cu=INR&tn=${encodeURIComponent(refNote)}`;
      const qrCodeUrl = `https://api.qrserver.com/v1/create-qr-code/?size=220x220&margin=8&data=${encodeURIComponent(upiDeepLink)}`;

      const [upiUser, upiBank] = merchantUpi.split('@');
      const maskedUpi = upiUser.length > 4
        ? `${upiUser.slice(0, 4)}****${upiUser.slice(-2)}@${upiBank}`
        : `****@${upiBank}`;

      return jsonResponse({
        ok: true,
        serverNowMs: Date.now(),
        quote,
        upiDeepLink,
        qrCodeUrl,
        maskedUpi,
        merchantName: 'AGNI VOLT ELECTRONIC',
      });
    }

    // 4. SERVER-SIDE E-COMMERCE ORDER + ANTI-UTR-REPLAY + TAMPER-PROOF 6-MONTH WARRANTY
    if (route === 'create-order' && request.method === 'POST') {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'create_order', 10, 15 * 60 * 1000);
      if (!allowed) {
        return jsonResponse({ error: 'Too many order attempts. Please wait 15 minutes.' }, 429);
      }

      const body = await request.json();
      const quantity = Number(body.quantity);
      if (!Number.isInteger(quantity) || quantity < 1 || quantity > 50) {
        return jsonResponse({ error: 'Quantity must be a whole number between 1 and 50.' }, 400);
      }

      const customerName = sanitizeText(body.customerName, 80);
      const phone = String(body.phone || '').replace(/\D/g, '');
      const address = sanitizeText(body.address, 240);
      const pincode = String(body.pincode || '').replace(/\D/g, '');
      const paymentMode = body.paymentMode === 'ONLINE_UPI' ? 'ONLINE_UPI' : 'COD';
      const couponCode = sanitizeText(body.couponCode || '', 20).toUpperCase().replace(/[^A-Z0-9]/g, '');
      const utrNumber = String(body.utrNumber || '').replace(/\D/g, '');

      if (customerName.length < 2 || phone.length !== 10 || address.length < 6 || pincode.length !== 6) {
        return jsonResponse({ error: 'Please provide valid Name, 10-digit Mobile, Address, and 6-digit Pincode.' }, 400);
      }

      if (paymentMode === 'ONLINE_UPI') {
        if (!/^[0-9]{12}$/.test(utrNumber)) {
          return jsonResponse({ error: 'Please enter a valid 12-digit UPI UTR / Reference Number.' }, 400);
        }
      }

      const store = await getStoreSettings(env, token);
      if (store.stockStatus === 'OUT_OF_STOCK') {
        return jsonResponse({ error: 'Product is currently out of stock.' }, 400);
      }

      const invoiceId = generateSecureId('AVE');
      const serialNo = generateSecureId('RT');
      const serverCreatedAtMs = Date.now();

      if (paymentMode === 'ONLINE_UPI') {
        const utrLocked = await fsCreateDocStrict(env, token, 'used_utrs', utrNumber, {
          utrNumber,
          invoiceId,
          serialNo,
          submittedAtMs: serverCreatedAtMs,
        });
        if (!utrLocked) {
          return jsonResponse({ error: 'This 12-digit UTR number has already been used on another order.' }, 409);
        }
      }

      const quote = await computeServerOrderQuote(env, token, store, quantity, couponCode, true);
      const serverExpiryAtMs = addExactSixMonthsUTC(serverCreatedAtMs);
      const qrVerifyToken = await hmacSign(env.WEBHOOK_SECRET || 'rt-lock', `${serialNo}:${serverCreatedAtMs}`);

      const paymentStatus = paymentMode === 'ONLINE_UPI'
        ? 'UTR_SUBMITTED_VERIFYING'
        : 'PENDING_VERIFICATION';

      const orderRecord = {
        invoiceId,
        serialNo,
        customerName,
        phone,
        phoneLast4: phone.slice(-4),
        address,
        pincode,
        quantity,
        unitPrice: quote.unitPrice,
        discountAmount: quote.discountAmount,
        taxableSubtotal: quote.taxableSubtotal,
        gstPercent: quote.gstPercent,
        gstAmount: quote.gstAmount,
        shipping: quote.shipping,
        grandTotal: quote.grandTotal,
        paymentMode,
        utrNumber: paymentMode === 'ONLINE_UPI' ? utrNumber : '',
        paymentStatus,
        orderStatus: 'ORDER_PLACED',
        sourceChannel: 'DIRECT_STORE',
        createdAtMs: serverCreatedAtMs,
        createdAtISO: new Date(serverCreatedAtMs).toISOString(),
      };

      const warrantyRecord = {
        serialNo,
        invoiceId,
        customerName,
        phoneLast4: phone.slice(-4),
        phoneHash: await hmacSign(env.WEBHOOK_SECRET || 'rt-lock', phone),
        productName: store.productName,
        quantity,
        unitPrice: quote.unitPrice,
        discountAmount: quote.discountAmount,
        taxableSubtotal: quote.taxableSubtotal,
        gstPercent: quote.gstPercent,
        gstAmount: quote.gstAmount,
        shipping: quote.shipping,
        grandTotal: quote.grandTotal,
        paymentMode,
        utrNumber: paymentMode === 'ONLINE_UPI' ? utrNumber : '',
        warrantyMonths: 6,
        sourceChannel: 'DIRECT_STORE',
        createdAtMs: serverCreatedAtMs,
        expiryAtMs: serverExpiryAtMs,
        createdAtISO: new Date(serverCreatedAtMs).toISOString(),
        expiryAtISO: new Date(serverExpiryAtMs).toISOString(),
        qrSignature: qrVerifyToken.slice(0, 16),
        permanentArchive: true,
      };

      await fsSetDoc(env, token, `orders/${invoiceId}`, orderRecord);
      await fsSetDoc(env, token, `warranties/${serialNo}`, warrantyRecord);

      const waSummary = [
        `NEW ORDER - ROYAL TANK (AGNI VOLT ELECTRONIC)`,
        `Name: ${customerName}`,
        `Mobile: ${phone}`,
        `Address: ${address} - ${pincode}`,
        `Product: Royal Tank Water Stopper x${quantity}`,
        `Amount: Rs.${quote.grandTotal} (Incl. ${quote.gstPercent}% GST)`,
        paymentMode === 'ONLINE_UPI' ? `Payment: ONLINE UPI (UTR: ${utrNumber})` : `Payment: Cash on Delivery (COD)`,
        `Invoice ID: ${invoiceId}`,
        `Serial No: ${serialNo}`,
      ].join('\n');

      const whatsappOrderUrl = `/api/whatsapp-support?text=${encodeURIComponent(waSummary)}`;

      return jsonResponse({
        ok: true,
        serverNowMs: serverCreatedAtMs,
        whatsappOrderUrl,
        invoice: {
          ...warrantyRecord,
          address,
          pincode,
          gstin: store.gstin,
          companyName: store.companyName,
          paymentStatus,
        },
      });
    }

    // 5. ANTI-IDOR & RATE-LIMITED WARRANTY VERIFICATION (Security #2 & #9)
    if (route === 'verify-warranty' && request.method === 'POST') {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'verify_warranty', 15, 15 * 60 * 1000);
      if (!allowed) {
        return jsonResponse({ error: 'Too many verification attempts. Locked for 15 minutes.' }, 429);
      }

      const body = await request.json();
      const serialNo = sanitizeText(body.serialNo || '', 40).toUpperCase();
      const phoneLast4 = String(body.phoneLast4 || '').replace(/\D/g, '');
      const qrSig = sanitizeText(body.qrSig || '', 32);

      if (!serialNo || (phoneLast4.length !== 4 && !qrSig)) {
        return jsonResponse({ error: 'Enter Serial No and last 4 digits of mobile number.' }, 400);
      }

      const doc = await fsGetDoc(env, token, `warranties/${serialNo}`);
      if (!doc) {
        return jsonResponse({ error: 'Warranty record not found.' }, 404);
      }

      const validByQr = qrSig && doc.qrSignature === qrSig;
      const validByPhone = phoneLast4.length === 4 && doc.phoneLast4 === phoneLast4;
      if (!validByQr && !validByPhone) {
        return jsonResponse({ error: 'Verification failed. Mobile digits do not match.' }, 403);
      }

      const serverNowMs = Date.now();
      const remainingMs = Math.max(0, Number(doc.expiryAtMs) - serverNowMs);

      return jsonResponse({
        ok: true,
        serverNowMs,
        status: remainingMs === 0 ? 'EXPIRED' : 'ACTIVE',
        remainingMs,
        warranty: {
          serialNo: doc.serialNo,
          invoiceId: doc.invoiceId,
          customerName: doc.customerName,
          phoneMasked: `XXXXXX${doc.phoneLast4}`,
          productName: doc.productName,
          quantity: doc.quantity,
          unitPrice: doc.unitPrice,
          discountAmount: doc.discountAmount || 0,
          taxableSubtotal: doc.taxableSubtotal,
          gstPercent: doc.gstPercent,
          gstAmount: doc.gstAmount,
          shipping: doc.shipping || 0,
          grandTotal: doc.grandTotal,
          paymentMode: doc.paymentMode || 'DIRECT',
          utrNumber: doc.utrNumber || '',
          warrantyMonths: doc.warrantyMonths,
          createdAtMs: doc.createdAtMs,
          expiryAtMs: doc.expiryAtMs,
          createdAtISO: doc.createdAtISO,
          expiryAtISO: doc.expiryAtISO,
          qrSignature: doc.qrSignature,
        },
      });
    }

    // 6. SIGNED PAYMENT WEBHOOK (Security #6)
    if (route === 'payment-webhook' && request.method === 'POST') {
      const signature = request.headers.get('X-Webhook-Signature') || '';
      const rawBody = await request.text();
      const expectedSig = await hmacSign(env.WEBHOOK_SECRET || '', rawBody);
      if (!signature || signature !== expectedSig) {
        return jsonResponse({ error: 'Invalid webhook signature' }, 401);
      }

      const event = JSON.parse(rawBody);
      const invoiceId = sanitizeText(event.invoiceId || '', 40);
      if (!invoiceId || event.status !== 'CAPTURED') {
        return jsonResponse({ error: 'Ignored event' }, 400);
      }

      const order = await fsGetDoc(env, token, `orders/${invoiceId}`);
      if (!order) return jsonResponse({ error: 'Order not found' }, 404);

      await fsSetDoc(env, token, `orders/${invoiceId}`, {
        ...order,
        paymentStatus: 'PAID_VERIFIED',
        paidAtMs: Date.now(),
      });
      return jsonResponse({ ok: true });
    }

    // 7. SAVE PUSH NOTIFICATION SUBSCRIBER TOKEN
    if (route === 'register-push' && request.method === 'POST') {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'register_push', 10, 15 * 60 * 1000);
      if (!allowed) return jsonResponse({ error: 'Rate limit exceeded' }, 429);

      const body = await request.json();
      const fcmToken = sanitizeText(body.token || '', 300);
      const role = body.role === 'admin' ? 'admin' : 'customer';
      if (fcmToken.length < 20) return jsonResponse({ error: 'Invalid token' }, 400);

      const id = await hmacSign('push', fcmToken);
      await fsSetDoc(env, token, `push_subscribers/${id.slice(0, 24)}`, {
        token: fcmToken,
        role,
        updatedAtMs: Date.now(),
      });
      return jsonResponse({ ok: true });
    }

    // =========================================================================
    // PROTECTED ADMIN ROUTES (/api/admin/*) — STRICT SERVER-SIDE ROLE CHECK
    // =========================================================================
    if (route.startsWith('admin/')) {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'admin_api', 120, 15 * 60 * 1000);
      if (!allowed) return jsonResponse({ error: 'Admin rate limit exceeded' }, 429);

      const adminUser = await verifyAdminRequest(request, env, token);
      if (!adminUser) {
        return jsonResponse({ error: 'Unauthorized: Admin verification failed' }, 403);
      }

      const adminSub = route.slice(6);

      if (adminSub === 'dashboard' && request.method === 'GET') {
        const [settings, orders, warranties, apps, coupons] = await Promise.all([
          getStoreSettings(env, token),
          fsListCollection(env, token, 'orders', 250),
          fsListCollection(env, token, 'warranties', 250),
          fsListCollection(env, token, 'apps_links', 100),
          fsListCollection(env, token, 'coupons', 50),
        ]);
        const serverNowMs = Date.now();
        const enrichedWarranties = warranties.map((w) => ({
          ...w,
          liveStatus: Number(w.expiryAtMs) > serverNowMs ? 'ACTIVE' : 'EXPIRED',
        }));

        return jsonResponse({
          ok: true,
          serverNowMs,
          settings,
          orders,
          warranties: enrichedWarranties,
          apps,
          coupons,
        });
      }

      if (adminSub === 'update-settings' && request.method === 'POST') {
        const body = await request.json();
        const current = await getStoreSettings(env, token);
        const basePrice = Math.max(1, Math.min(100000, Math.round(Number(body.basePrice ?? current.basePrice))));
        const gstPercent = Math.max(0, Math.min(50, Math.round(Number(body.gstPercent ?? current.gstPercent))));
        const shippingCharge = Math.max(0, Math.min(5000, Math.round(Number(body.shippingCharge ?? current.shippingCharge))));
        const stockStatus = ['IN_STOCK', 'LIMITED_STOCK', 'OUT_OF_STOCK'].includes(body.stockStatus)
          ? body.stockStatus
          : current.stockStatus;
        const announcement = sanitizeText(body.announcement ?? current.announcement, 200);
        const gstin = sanitizeText(body.gstin ?? current.gstin, 20).toUpperCase();

        const updated = {
          ...current,
          basePrice,
          gstPercent,
          shippingCharge,
          stockStatus,
          announcement,
          gstin,
          updatedAtMs: Date.now(),
        };
        await fsSetDoc(env, token, 'config/public_store', updated);
        return jsonResponse({ ok: true, settings: updated });
      }

      if (adminSub === 'create-manual-invoice' && request.method === 'POST') {
        const body = await request.json();
        const store = await getStoreSettings(env, token);
        const customerName = sanitizeText(body.customerName, 80);
        const phone = String(body.phone || '').replace(/\D/g, '');
        const address = sanitizeText(body.address || 'Patna, Bihar', 240);
        const quantity = Math.max(1, Math.min(50, parseInt(body.quantity || '1', 10)));
        const channel = sanitizeText(body.channel || 'OFFLINE_DIRECT', 30).toUpperCase();

        if (!customerName || phone.length !== 10) {
          return jsonResponse({ error: 'Valid customer name and 10-digit phone required.' }, 400);
        }

        const serverCreatedAtMs = Date.now();
        const serverExpiryAtMs = addExactSixMonthsUTC(serverCreatedAtMs);
        const invoiceId = generateSecureId('AVE');
        const serialNo = generateSecureId('RT');
        const qrVerifyToken = await hmacSign(env.WEBHOOK_SECRET || 'rt-lock', `${serialNo}:${serverCreatedAtMs}`);

        const discountAmount = 0;
        const shipping = 0;
        const taxableSubtotal = store.basePrice * quantity;
        const gstAmount = Math.round((taxableSubtotal * store.gstPercent) / 100);
        const grandTotal = taxableSubtotal + gstAmount + shipping;

        const warrantyRecord = {
          serialNo,
          invoiceId,
          customerName,
          phoneLast4: phone.slice(-4),
          phoneHash: await hmacSign(env.WEBHOOK_SECRET || 'rt-lock', phone),
          productName: store.productName,
          quantity,
          unitPrice: store.basePrice,
          discountAmount,
          taxableSubtotal,
          gstPercent: store.gstPercent,
          gstAmount,
          shipping,
          grandTotal,
          paymentMode: channel,
          utrNumber: '',
          warrantyMonths: 6,
          sourceChannel: channel,
          createdAtMs: serverCreatedAtMs,
          expiryAtMs: serverExpiryAtMs,
          createdAtISO: new Date(serverCreatedAtMs).toISOString(),
          expiryAtISO: new Date(serverExpiryAtMs).toISOString(),
          qrSignature: qrVerifyToken.slice(0, 16),
          permanentArchive: true,
        };

        await fsSetDoc(env, token, `warranties/${serialNo}`, warrantyRecord);
        await fsSetDoc(env, token, `orders/${invoiceId}`, {
          ...warrantyRecord,
          phone,
          address,
          paymentStatus: 'PAID_VERIFIED',
          orderStatus: 'DELIVERED',
        });

        return jsonResponse({ ok: true, invoice: { ...warrantyRecord, address, gstin: store.gstin } });
      }

      if (adminSub === 'update-order' && request.method === 'POST') {
        const body = await request.json();
        const invoiceId = sanitizeText(body.invoiceId || '', 40);
        const order = await fsGetDoc(env, token, `orders/${invoiceId}`);
        if (!order) return jsonResponse({ error: 'Order not found' }, 404);

        const allowedOrderStatuses = ['ORDER_PLACED', 'PACKED', 'SHIPPED', 'DELIVERED', 'CANCELLED'];
        const allowedPayStatuses = ['PENDING_VERIFICATION', 'UTR_SUBMITTED_VERIFYING', 'PAID_VERIFIED', 'REFUNDED'];

        const updated = {
          ...order,
          orderStatus: allowedOrderStatuses.includes(body.orderStatus) ? body.orderStatus : order.orderStatus,
          paymentStatus: allowedPayStatuses.includes(body.paymentStatus) ? body.paymentStatus : order.paymentStatus,
          updatedAtMs: Date.now(),
        };
        await fsSetDoc(env, token, `orders/${invoiceId}`, updated);
        return jsonResponse({ ok: true, order: updated });
      }

      if (adminSub === 'save-app-link' && request.method === 'POST') {
        const body = await request.json();
        if (body.deleteId) {
          await fsDeleteDoc(env, token, `apps_links/${sanitizeText(body.deleteId, 40)}`);
          return jsonResponse({ ok: true });
        }

        const id = sanitizeText(body.id || '', 40) || generateSecureId('APP');
        const title = sanitizeText(body.title || '', 60);
        const category = sanitizeText(body.category || 'Web Tool', 30);
        const description = sanitizeText(body.description || '', 180);
        const badge = sanitizeText(body.badge || 'LIVE', 20);
        const targetUrl = String(body.url || '').trim();

        if (!title || !/^https:\/\//i.test(targetUrl)) {
          return jsonResponse({ error: 'Valid Title and HTTPS URL required.' }, 400);
        }

        const linkDoc = {
          id,
          title,
          category,
          description,
          badge,
          url: targetUrl.slice(0, 300),
          active: body.active !== false,
          updatedAtMs: Date.now(),
        };
        await fsSetDoc(env, token, `apps_links/${id}`, linkDoc);
        return jsonResponse({ ok: true, link: linkDoc });
      }

      if (adminSub === 'save-coupon' && request.method === 'POST') {
        const body = await request.json();
        const code = sanitizeText(body.code || '', 20).toUpperCase().replace(/[^A-Z0-9]/g, '');
        const flatDiscount = Math.max(10, Math.min(500, Math.round(Number(body.flatDiscount || 50))));
        const usesLeft = Math.max(1, Math.min(1000, Math.round(Number(body.usesLeft || 25))));
        if (code.length < 3) return jsonResponse({ error: 'Invalid coupon code' }, 400);

        await fsSetDoc(env, token, `coupons/${code}`, {
          code,
          flatDiscount,
          usesLeft,
          active: true,
          createdAtMs: Date.now(),
        });
        return jsonResponse({ ok: true });
      }
    }

    return jsonResponse({ error: 'Route not found' }, 404);
  } catch (err) {
    return jsonResponse({ error: err && err.message ? err.message : 'Internal server error' }, 500);
  }
}
