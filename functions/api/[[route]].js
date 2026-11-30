/**
 * AGNI VOLT ELECTRONIC - Royal Tank
 * Zero-Secret Cloudflare Pages Serverless Security Backend
 * Direct Firebase Firestore Security + Live Health Diagnostics
 * + Simple Single+Single=Double Digit Anti-Tamper Math Quiz
 * + 12-Char Strong Password + Strict 5 Failed Attempts = 15-Minute Firebase Lockout
 * + All 12 Security Rules Intact & Uncut
 */

const MAX_ADMIN_FAILED_ATTEMPTS = 5;
const ADMIN_LOCKOUT_MS = 15 * 60 * 1000;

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

function isStrong12CharPassword(pwd) {
  if (typeof pwd !== 'string' || pwd.length < 12) return false;
  const hasUpper = /[A-Z]/.test(pwd);
  const hasLower = /[a-z]/.test(pwd);
  const hasDigit = /[0-9]/.test(pwd);
  const hasSpecial = /[^A-Za-z0-9]/.test(pwd);
  return hasUpper && hasLower && hasDigit && hasSpecial;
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

function randomIntBetween(min, max) {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return min + (arr[0] % (max - min + 1));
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

async function timingSafeEqualStrings(a, b) {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(String(a))),
    crypto.subtle.digest('SHA-256', enc.encode(String(b))),
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < viewA.length; i++) {
    diff |= viewA[i] ^ viewB[i];
  }
  return diff === 0;
}

function base64UrlEncode(data) {
  const str = typeof data === 'string'
    ? btoa(unescape(encodeURIComponent(data)))
    : btoa(String.fromCharCode(...new Uint8Array(data)));
  return str.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecodeString(b64Url) {
  const padLen = (4 - (b64Url.length % 4)) % 4;
  const b64 = (b64Url + '='.repeat(padLen)).replace(/-/g, '+').replace(/_/g, '/');
  return decodeURIComponent(escape(atob(b64)));
}

function getEdgeSigningSecret(env) {
  return String(env.WEBHOOK_SECRET || env.FIREBASE_PRIVATE_KEY || 'rt-edge-secret').trim();
}

// Create Simple Single-Digit + Single-Digit = Double-Digit Server-Signed Quiz (e.g. 7 + 8 = 15)
async function createSignedMathChallenge(env) {
  let a = randomIntBetween(5, 9);
  let b = randomIntBetween(5, 9);
  if (a + b < 10) {
    a = 8;
    b = 7;
  }
  const answer = a + b;
  const question = `${a} + ${b} = ?`;

  const cid = generateSecureId('MTH');
  const exp = Date.now() + 10 * 60 * 1000;
  const secret = getEdgeSigningSecret(env);
  const ansHash = await hmacSign(secret, `MATH_ANS:${cid}:${answer}`);
  const payloadEncoded = base64UrlEncode(JSON.stringify({ cid, ansHash, exp }));
  const sig = await hmacSign(secret, `MATH_TOK:${payloadEncoded}`);

  return {
    question,
    challengeToken: `${payloadEncoded}.${sig}`,
    expiresInSec: 600,
  };
}

// Verify Server-Signed Math Quiz Answer & Enforce Single-Use in Firebase Firestore
async function verifyAndConsumeMathChallenge(env, token, challengeToken, userAnswerRaw) {
  if (!challengeToken || typeof challengeToken !== 'string') {
    return { valid: false, reason: 'Math challenge token missing. Refresh page.' };
  }
  const parts = challengeToken.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'Invalid math challenge signature format.' };
  }

  const [payloadEncoded, providedSig] = parts;
  const secret = getEdgeSigningSecret(env);
  const expectedSig = await hmacSign(secret, `MATH_TOK:${payloadEncoded}`);
  if (!(await timingSafeEqualStrings(providedSig, expectedSig))) {
    return { valid: false, reason: 'Math challenge signature tampered.' };
  }

  let parsed;
  try {
    parsed = JSON.parse(base64UrlDecodeString(payloadEncoded));
  } catch (_) {
    return { valid: false, reason: 'Corrupted math challenge payload.' };
  }

  if (!parsed || !parsed.cid || !parsed.ansHash || typeof parsed.exp !== 'number') {
    return { valid: false, reason: 'Incomplete math challenge token.' };
  }
  if (Date.now() > parsed.exp) {
    return { valid: false, reason: 'Math challenge expired. Naya sawal solve karein.' };
  }

  const cleanedAns = String(userAnswerRaw ?? '').trim();
  if (!/^[0-9]{1,3}$/.test(cleanedAns)) {
    return { valid: false, reason: 'Math answer sirf digits me likhein.' };
  }
  const parsedNum = parseInt(cleanedAns, 10);

  // Verify mathematical answer FIRST before touching Firestore
  const expectedAnsHash = await hmacSign(secret, `MATH_ANS:${parsed.cid}:${parsedNum}`);
  const answerMatches = await timingSafeEqualStrings(parsed.ansHash, expectedAnsHash);
  if (!answerMatches) {
    return { valid: false, reason: 'WRONG_MATH_ANSWER' };
  }

  // Atomic single-use lock in Firebase Firestore
  const writeRes = await fsCreateIfNotExistsDetailed(env, token, `used_challenges/${parsed.cid}`, {
    cid: parsed.cid,
    usedAtMs: Date.now(),
  });

  if (!writeRes.ok) {
    if (writeRes.status === 409 || writeRes.status === 412) {
      return { valid: false, reason: 'Math challenge already used. Naya sawal solve karein.' };
    }
    return {
      valid: false,
      firestoreError: true,
      reason: `Firebase Firestore Error (${writeRes.status}): ${writeRes.errorMessage}`,
    };
  }

  return { valid: true };
}

// Create Cryptographically Signed Edge Admin Session Token (7 Days Validity)
async function createAdminSessionToken(env, email) {
  const nowMs = Date.now();
  const payloadObj = {
    email: email.toLowerCase(),
    role: 'SUPER_ADMIN',
    iat: nowMs,
    exp: nowMs + 7 * 24 * 60 * 60 * 1000,
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(payloadObj));
  const signature = await hmacSign(getEdgeSigningSecret(env), `RT_ADMIN_V1:${encodedPayload}`);
  return `rt_adm.${encodedPayload}.${signature}`;
}

async function verifyAdminRequest(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ') || !env.ADMIN_EMAIL) {
    return null;
  }
  const rawToken = authHeader.slice(7).trim();
  const parts = rawToken.split('.');
  if (parts.length !== 3 || parts[0] !== 'rt_adm') {
    return null;
  }

  const [, encodedPayload, providedSig] = parts;
  const expectedSig = await hmacSign(getEdgeSigningSecret(env), `RT_ADMIN_V1:${encodedPayload}`);

  if (!(await timingSafeEqualStrings(providedSig, expectedSig))) {
    return null;
  }

  try {
    const payload = JSON.parse(base64UrlDecodeString(encodedPayload));
    if (!payload || payload.role !== 'SUPER_ADMIN') return null;
    if (typeof payload.exp !== 'number' || Date.now() > payload.exp) return null;
    if (String(payload.email || '').toLowerCase() !== String(env.ADMIN_EMAIL).trim().toLowerCase()) {
      return null;
    }
    return payload;
  } catch (_) {
    return null;
  }
}

async function getGoogleAccessToken(env) {
  if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY || !env.FIREBASE_PROJECT_ID) {
    throw new Error('Server secrets missing in Cloudflare (FIREBASE_CLIENT_EMAIL / FIREBASE_PRIVATE_KEY / FIREBASE_PROJECT_ID)');
  }
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const clientEmail = String(env.FIREBASE_CLIENT_EMAIL).trim();
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claim = {
    iss: clientEmail,
    scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  };

  const unsignedJwt = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(claim))}`;
  const pemClean = String(env.FIREBASE_PRIVATE_KEY)
    .replace(/^["']|["']$/g, '')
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
  if (!tokenJson.access_token) {
    throw new Error(`Google OAuth failed for project "${projectId}": ${tokenJson.error_description || tokenJson.error || 'Unknown error'}`);
  }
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

async function parseFirestoreError(res) {
  try {
    const errJson = await res.json();
    return errJson?.error?.message || errJson?.error?.status || `HTTP ${res.status}`;
  } catch (_) {
    return `HTTP ${res.status}`;
  }
}

async function fsGetDoc(env, token, path) {
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}`;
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

async function fsSetDocDetailed(env, token, path, payload, expectedUpdateTime = null) {
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const cleanPayload = { ...payload };
  delete cleanPayload.id;
  delete cleanPayload._updateTime;

  let url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}`;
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
  if (res.ok) return { ok: true, status: res.status };
  return { ok: false, status: res.status, errorMessage: await parseFirestoreError(res) };
}

async function fsSetDoc(env, token, path, payload, expectedUpdateTime = null) {
  const r = await fsSetDocDetailed(env, token, path, payload, expectedUpdateTime);
  return r.ok;
}

async function fsCreateIfNotExistsDetailed(env, token, path, payload) {
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const cleanPayload = { ...payload };
  delete cleanPayload.id;
  delete cleanPayload._updateTime;

  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}?currentDocument.exists=false`;
  const res = await fetch(url, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields: toFirestoreFields(cleanPayload) }),
  });
  if (res.ok) return { ok: true, status: res.status };
  return { ok: false, status: res.status, errorMessage: await parseFirestoreError(res) };
}

async function fsListCollection(env, token, collectionName, limit = 100) {
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${collectionName}?pageSize=${limit}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return [];
  const data = await res.json();
  return (data.documents || []).map((doc) => ({
    id: doc.name.split('/').pop(),
    ...fromFirestoreFields(doc.fields || {}),
  }));
}

async function fsDeleteDoc(env, token, path) {
  const projectId = String(env.FIREBASE_PROJECT_ID).trim();
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}`;
  const res = await fetch(url, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` },
  });
  return res.ok;
}

// Security #9: Persistent Firebase Edge Brute-Force Rate Limiter
async function enforceEdgeRateLimit(env, token, ip, bucket, maxAttempts = 12, windowMs = 15 * 60 * 1000) {
  const ipHash = (await hmacSign(getEdgeSigningSecret(env), `${bucket}:${ip}`)).slice(0, 24);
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

// Direct Firebase 5-Attempt / 15-Minute Admin Lockout Tracker
const ADMIN_GATE_LOCK_PATH = 'security_ratelimits/admin_gate_lock_v1';

async function getAdminLoginLockState(env, token) {
  const record = await fsGetDoc(env, token, ADMIN_GATE_LOCK_PATH);
  const now = Date.now();

  if (!record || now > Number(record.resetAtMs || 0)) {
    return { locked: false, count: 0, retryAfterSec: 0 };
  }
  const count = Number(record.count || 0);
  if (count >= MAX_ADMIN_FAILED_ATTEMPTS) {
    const retryAfterSec = Math.max(1, Math.ceil((Number(record.resetAtMs) - now) / 1000));
    return { locked: true, count, retryAfterSec };
  }
  return { locked: false, count, retryAfterSec: 0 };
}

async function incrementAdminFailedAttempt(env, token, ip, reason) {
  const state = await getAdminLoginLockState(env, token);
  const now = Date.now();
  const newCount = state.count + 1;
  const resetAtMs = now + ADMIN_LOCKOUT_MS;

  const saveRes = await fsSetDocDetailed(env, token, ADMIN_GATE_LOCK_PATH, {
    count: newCount,
    resetAtMs,
    lastReason: reason,
    updatedAtMs: now,
  });

  if (!saveRes.ok) {
    return {
      firestoreError: true,
      errorMessage: `Firebase Firestore Error (${saveRes.status}): ${saveRes.errorMessage}`,
      locked: false,
      attemptsRemaining: Math.max(0, MAX_ADMIN_FAILED_ATTEMPTS - newCount),
      retryAfterSec: 0,
    };
  }

  const ipTag = (await hmacSign(getEdgeSigningSecret(env), ip)).slice(0, 10).toUpperCase();
  const logId = generateSecureId('SEC');
  await fsSetDoc(env, token, `admin_audit_logs/${logId}`, {
    logId,
    event: newCount >= MAX_ADMIN_FAILED_ATTEMPTS ? 'BLOCKED_15MIN_LOCKOUT' : 'FAILED_LOGIN_ATTEMPT',
    reason,
    attemptNo: newCount,
    ipSignature: ipTag,
    createdAtMs: now,
    createdAtISO: new Date(now).toISOString(),
  });

  return {
    firestoreError: false,
    locked: newCount >= MAX_ADMIN_FAILED_ATTEMPTS,
    attemptsRemaining: Math.max(0, MAX_ADMIN_FAILED_ATTEMPTS - newCount),
    retryAfterSec: newCount >= MAX_ADMIN_FAILED_ATTEMPTS ? Math.ceil(ADMIN_LOCKOUT_MS / 1000) : 0,
  };
}

async function clearAdminFailedAttempts(env, token, ip) {
  await fsDeleteDoc(env, token, ADMIN_GATE_LOCK_PATH);

  const now = Date.now();
  const ipTag = (await hmacSign(getEdgeSigningSecret(env), ip)).slice(0, 10).toUpperCase();
  const logId = generateSecureId('SEC');
  await fsSetDoc(env, token, `admin_audit_logs/${logId}`, {
    logId,
    event: 'ADMIN_LOGIN_SUCCESS',
    reason: 'VERIFIED_MATH_AND_12CHAR_SECRET',
    attemptNo: 0,
    ipSignature: ipTag,
    createdAtMs: now,
    createdAtISO: new Date(now).toISOString(),
  });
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

    // 1A. SERVER-SIGNED SIMPLE MATH SECURITY QUIZ + LIVE FIREBASE CONNECTION CHECK
    if (route === 'admin-challenge' && request.method === 'GET') {
      const lockState = await getAdminLoginLockState(env, token);
      const challenge = await createSignedMathChallenge(env);

      // Verify Firebase Firestore read/write health right away
      const pingCheck = await fsSetDocDetailed(env, token, 'security_ratelimits/edge_ping', {
        lastPingAtMs: Date.now(),
      });

      return jsonResponse({
        ok: true,
        firestoreConnected: pingCheck.ok,
        firestoreError: pingCheck.ok
          ? ''
          : `Firebase Firestore Error (${pingCheck.status}): ${pingCheck.errorMessage}`,
        projectId: String(env.FIREBASE_PROJECT_ID || '').trim(),
        locked: lockState.locked,
        retryAfterSec: lockState.retryAfterSec,
        attemptsRemaining: Math.max(0, MAX_ADMIN_FAILED_ATTEMPTS - lockState.count),
        question: challenge.question,
        challengeToken: challenge.challengeToken,
      });
    }

    // 1B. HARDENED FIREBASE-CONNECTED ADMIN LOGIN (Simple Math Quiz + 12-Char Strong Password + 5-Fail = 15-Min Block)
    if (route === 'admin-login' && request.method === 'POST') {
      const lockState = await getAdminLoginLockState(env, token);
      if (lockState.locked) {
        return jsonResponse({
          error: `5 galat attempts ke karan Admin Gate 15 minute ke liye blocked hai. (${lockState.retryAfterSec}s bache hain)`,
          locked: true,
          retryAfterSec: lockState.retryAfterSec,
          attemptsRemaining: 0,
        }, 429);
      }

      if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) {
        return jsonResponse({
          error: 'Cloudflare Pages Settings → Variables and secrets me ADMIN_EMAIL aur ADMIN_PASSWORD add karein.',
        }, 503);
      }

      const expectedEmail = String(env.ADMIN_EMAIL).trim().toLowerCase();
      const expectedPass = String(env.ADMIN_PASSWORD).trim();

      if (!isStrong12CharPassword(expectedPass)) {
        return jsonResponse({
          error: 'Security Policy: Cloudflare Secret ADMIN_PASSWORD kam se kam 12 characters (A-Z, a-z, 0-9, @#$%) ka hona chahiye.',
        }, 503);
      }

      const body = await request.json();
      const inputEmail = String(body.email || '').trim().toLowerCase();
      const inputPass = String(body.password || '').trim();
      const challengeToken = String(body.challengeToken || '');
      const mathAnswer = body.mathAnswer;

      // Step 1: Verify Server-Signed Math Quiz FIRST (Single-use in Firebase Firestore)
      const mathCheck = await verifyAndConsumeMathChallenge(env, token, challengeToken, mathAnswer);
      const nextChallenge = await createSignedMathChallenge(env);

      if (!mathCheck.valid) {
        if (mathCheck.firestoreError) {
          return jsonResponse({
            error: `${mathCheck.reason} — Firebase Console me Firestore Database (Production Mode) create/enable karein.`,
            nextChallenge,
          }, 503);
        }

        const failInfo = await incrementAdminFailedAttempt(env, token, ip, mathCheck.reason || 'WRONG_MATH_QUIZ');
        if (failInfo.firestoreError) {
          return jsonResponse({
            error: failInfo.errorMessage,
            nextChallenge,
          }, 503);
        }

        const baseMsg = mathCheck.reason === 'WRONG_MATH_ANSWER'
          ? 'Galat Math Security Answer!'
          : mathCheck.reason;

        return jsonResponse({
          error: failInfo.locked
            ? '5 galat attempts poore! Firebase Security block 15 minute ke liye active ho gaya hai.'
            : `${baseMsg} (${failInfo.attemptsRemaining} attempts bache hain)`,
          locked: failInfo.locked,
          retryAfterSec: failInfo.retryAfterSec,
          attemptsRemaining: failInfo.attemptsRemaining,
          nextChallenge,
        }, failInfo.locked ? 429 : 401);
      }

      // Step 2: Enforce 12-Character Strong Password Length
      if (!inputEmail || inputPass.length < 12) {
        const failInfo = await incrementAdminFailedAttempt(env, token, ip, 'PASSWORD_UNDER_12_CHARS');
        return jsonResponse({
          error: failInfo.locked
            ? '5 galat attempts poore! Firebase Security block 15 minute ke liye active ho gaya hai.'
            : `Password kam se kam 12 characters ka hona chahiye! (${failInfo.attemptsRemaining} attempts bache hain)`,
          locked: failInfo.locked,
          retryAfterSec: failInfo.retryAfterSec,
          attemptsRemaining: failInfo.attemptsRemaining,
          nextChallenge,
        }, failInfo.locked ? 429 : 401);
      }

      // Step 3: Constant-Time Email & Password Verification
      const emailMatch = await timingSafeEqualStrings(inputEmail, expectedEmail);
      const passMatch = await timingSafeEqualStrings(inputPass, expectedPass);

      if (!emailMatch || !passMatch) {
        const failInfo = await incrementAdminFailedAttempt(env, token, ip, 'INVALID_ADMIN_CREDENTIALS');
        return jsonResponse({
          error: failInfo.locked
            ? '5 galat attempts poore! Firebase Security block 15 minute ke liye active ho gaya hai.'
            : `Galat Admin Email ya Password! (${failInfo.attemptsRemaining} attempts bache hain)`,
          locked: failInfo.locked,
          retryAfterSec: failInfo.retryAfterSec,
          attemptsRemaining: failInfo.attemptsRemaining,
          nextChallenge,
        }, failInfo.locked ? 429 : 401);
      }

      // Step 4: Clear Failure Counter, Save Login Audit in Firebase & Issue 7-Day HMAC Session Token
      await clearAdminFailedAttempts(env, token, ip);
      await fsSetDoc(env, token, 'admin_registry/edge_super_admin', {
        role: 'SUPER_ADMIN',
        active: true,
        lastLoginAtMs: Date.now(),
      });

      const sessionToken = await createAdminSessionToken(env, expectedEmail);

      return jsonResponse({
        ok: true,
        sessionToken,
        email: expectedEmail,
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
        const utrRes = await fsCreateIfNotExistsDetailed(env, token, `used_utrs/${utrNumber}`, {
          utrNumber,
          invoiceId,
          serialNo,
          submittedAtMs: serverCreatedAtMs,
        });
        if (!utrRes.ok) {
          if (utrRes.status === 409 || utrRes.status === 412) {
            return jsonResponse({ error: 'This 12-digit UTR number has already been used on another order.' }, 409);
          }
          return jsonResponse({ error: `Database Error (${utrRes.status}): ${utrRes.errorMessage}` }, 503);
        }
      }

      const quote = await computeServerOrderQuote(env, token, store, quantity, couponCode, true);
      const serverExpiryAtMs = addExactSixMonthsUTC(serverCreatedAtMs);
      const qrVerifyToken = await hmacSign(getEdgeSigningSecret(env), `${serialNo}:${serverCreatedAtMs}`);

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
        phoneHash: await hmacSign(getEdgeSigningSecret(env), phone),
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

      const orderSave = await fsSetDocDetailed(env, token, `orders/${invoiceId}`, orderRecord);
      const warrantySave = await fsSetDocDetailed(env, token, `warranties/${serialNo}`, warrantyRecord);
      if (!orderSave.ok || !warrantySave.ok) {
        return jsonResponse({
          error: `Database write failed (${orderSave.errorMessage || warrantySave.errorMessage}). Please try again.`,
        }, 503);
      }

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
      const expectedSig = await hmacSign(getEdgeSigningSecret(env), rawBody);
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
    // PROTECTED ADMIN ROUTES (/api/admin/*) — HMAC-SHA256 EDGE ROLE CHECK
    // =========================================================================
    if (route.startsWith('admin/')) {
      const allowed = await enforceEdgeRateLimit(env, token, ip, 'admin_api', 150, 15 * 60 * 1000);
      if (!allowed) return jsonResponse({ error: 'Admin rate limit exceeded' }, 429);

      const adminUser = await verifyAdminRequest(request, env);
      if (!adminUser) {
        return jsonResponse({ error: 'Session expired or unauthorized. Please login again.' }, 403);
      }

      const adminSub = route.slice(6);

      if (adminSub === 'dashboard' && request.method === 'GET') {
        const [settings, orders, warranties, apps, coupons, auditLogs] = await Promise.all([
          getStoreSettings(env, token),
          fsListCollection(env, token, 'orders', 250),
          fsListCollection(env, token, 'warranties', 250),
          fsListCollection(env, token, 'apps_links', 100),
          fsListCollection(env, token, 'coupons', 50),
          fsListCollection(env, token, 'admin_audit_logs', 40),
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
          auditLogs,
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
        const saveRes = await fsSetDocDetailed(env, token, 'config/public_store', updated);
        if (!saveRes.ok) {
          return jsonResponse({ error: `Firestore Error: ${saveRes.errorMessage}` }, 503);
        }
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
        const qrVerifyToken = await hmacSign(getEdgeSigningSecret(env), `${serialNo}:${serverCreatedAtMs}`);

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
          phoneHash: await hmacSign(getEdgeSigningSecret(env), phone),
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

        const wSave = await fsSetDocDetailed(env, token, `warranties/${serialNo}`, warrantyRecord);
        const oSave = await fsSetDocDetailed(env, token, `orders/${invoiceId}`, {
          ...warrantyRecord,
          phone,
          address,
          paymentStatus: 'PAID_VERIFIED',
          orderStatus: 'DELIVERED',
        });

        if (!wSave.ok || !oSave.ok) {
          return jsonResponse({ error: `Firestore Error: ${wSave.errorMessage || oSave.errorMessage}` }, 503);
        }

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
        const saveRes = await fsSetDocDetailed(env, token, `orders/${invoiceId}`, updated);
        if (!saveRes.ok) {
          return jsonResponse({ error: `Firestore Error: ${saveRes.errorMessage}` }, 503);
        }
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
        const saveRes = await fsSetDocDetailed(env, token, `apps_links/${id}`, linkDoc);
        if (!saveRes.ok) {
          return jsonResponse({ error: `Firestore Error: ${saveRes.errorMessage}` }, 503);
        }
        return jsonResponse({ ok: true, link: linkDoc });
      }

      if (adminSub === 'save-coupon' && request.method === 'POST') {
        const body = await request.json();
        const code = sanitizeText(body.code || '', 20).toUpperCase().replace(/[^A-Z0-9]/g, '');
        const flatDiscount = Math.max(10, Math.min(500, Math.round(Number(body.flatDiscount || 50))));
        const usesLeft = Math.max(1, Math.min(1000, Math.round(Number(body.usesLeft || 25))));
        if (code.length < 3) return jsonResponse({ error: 'Invalid coupon code' }, 400);

        const saveRes = await fsSetDocDetailed(env, token, `coupons/${code}`, {
          code,
          flatDiscount,
          usesLeft,
          active: true,
          createdAtMs: Date.now(),
        });
        if (!saveRes.ok) {
          return jsonResponse({ error: `Firestore Error: ${saveRes.errorMessage}` }, 503);
        }
        return jsonResponse({ ok: true });
      }
    }

    return jsonResponse({ error: 'Route not found' }, 404);
  } catch (err) {
    return jsonResponse({ error: err && err.message ? err.message : 'Internal server error' }, 500);
  }
}
