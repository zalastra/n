const crypto = require('crypto');
const nodemailer = require('nodemailer');
const { authSecret } = require('./security');

// ---------- Database: Supabase (free) REST API, server-side only ----------
function dbConfigured() {
  return !!(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
}
async function sb(path, options = {}) {
  const res = await fetch(`${process.env.SUPABASE_URL.replace(/\/$/, '')}/rest/v1/${path}`, {
    ...options,
    headers: {
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) { data = text; }
  if (!res.ok) throw new Error(`Database error (${res.status}): ${typeof data === 'string' ? data : JSON.stringify(data)}`);
  return data;
}
async function getUserByEmail(email) {
  const rows = await sb(`users?email=eq.${encodeURIComponent(email)}&select=*&limit=1`);
  return rows && rows[0] ? rows[0] : null;
}
async function createUser(row) {
  const rows = await sb('users', { method: 'POST', headers: { Prefer: 'return=representation' }, body: JSON.stringify(row) });
  return rows[0];
}
async function claimOtpAttempt(user) {
  // Atomic slot claim BEFORE checking the OTP: parallel guesses cannot exceed 5 checks.
  const rows = await sb(`users?id=eq.${encodeURIComponent(user.id)}&otp_attempts=eq.${Number(user.otp_attempts||0)}&otp_hash=eq.${encodeURIComponent(user.otp_hash)}`,
    { method: 'PATCH', headers: { Prefer: 'return=representation' }, body: JSON.stringify({ otp_attempts: Number(user.otp_attempts||0) + 1 }) });
  return Array.isArray(rows) && rows.length > 0;
}
async function updateUser(id, patch) {
  const rows = await sb(`users?id=eq.${encodeURIComponent(id)}`, { method: 'PATCH', headers: { Prefer: 'return=representation' }, body: JSON.stringify(patch) });
  return rows && rows[0] ? rows[0] : null;
}
async function insertPurchase(row) {
  // payment_id unique: returns true only for the caller that actually inserted (race-safe claim).
  const rows = await sb('purchases', {
    method: 'POST',
    headers: { Prefer: 'resolution=ignore-duplicates,return=representation' },
    body: JSON.stringify(row),
  });
  return Array.isArray(rows) && rows.length > 0;
}
async function updatePurchaseStatus(paymentId, status) {
  try { await sb(`purchases?payment_id=eq.${encodeURIComponent(paymentId)}`, { method:'PATCH', headers:{Prefer:'return=minimal'}, body: JSON.stringify({ status }) }); }
  catch(e){ console.error('Purchase status update failed (run status SQL?):', e.message); }
}
async function getPurchaseByPaymentId(paymentId) {
  const rows = await sb(`purchases?payment_id=eq.${encodeURIComponent(paymentId)}&select=*&limit=1`);
  return rows && rows[0] ? rows[0] : null;
}
async function getAllPurchases() {
  return sb(`purchases?select=*&order=created_at.desc&limit=200`);
}
async function getPurchases(email) {
  return sb(`purchases?email=eq.${encodeURIComponent(email)}&select=*&order=created_at.desc&limit=50`);
}

// ---------- Password hash (scrypt, Node ke andar hi hai) ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

// ---------- OTP ----------
function makeOtp() {
  return String(crypto.randomInt(100000, 1000000));
}
function hashOtp(email, otp, purpose) {
  const secret = authSecret(); if (!secret) throw new Error('AUTH_SECRET (16+ characters) is not set in Vercel.');
  return crypto.createHmac('sha256', secret)
    .update(`${email.toLowerCase()}:${purpose||''}:${otp}`).digest('hex');
}

// ---------- Login token (signed cookie) ----------
function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function pwFingerprint(user){ return crypto.createHash('sha256').update(String(user.password_hash||'')).digest('hex').slice(0,16); }
function signToken(user) {
  const secret = authSecret(); if (!secret) throw new Error('AUTH_SECRET (16+ characters) is not set in Vercel.');
  const payload = { sub: user.id, email: user.email, name: user.name, pwf: pwFingerprint(user), exp: Math.floor(Date.now() / 1000) + 30 * 24 * 3600 };
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const parts = token.split('.'); if (parts.length !== 2) return null; const [body, sig] = parts;
  const secret = authSecret(); if (!secret) return null;
  const expected = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch (e) { return null; }
}
function setAuthCookie(res, user) {
  res.setHeader('Set-Cookie', `zalastra_auth=${signToken(user)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${30 * 24 * 3600}`);
}
function clearAuthCookie(res) {
  res.setHeader('Set-Cookie', 'zalastra_auth=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0');
}
function readAuthCookie(req) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)zalastra_auth=([^;]+)/);
  return match ? verifyToken(decodeURIComponent(match[1])) : null;
}

// ---------- Email (nodemailer, Gmail App Password) ----------
async function sendMail(to, subject, html) {
  if (!process.env.SMTP_USER || !process.env.SMTP_PASS) {
    throw new Error('Email is not configured. Add SMTP_USER and SMTP_PASS in Vercel.');
  }
  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
  await transporter.sendMail({ from: `"ZALASTRAA" <${process.env.SMTP_USER}>`, to, subject, html });
}
async function sendOtpEmail(email, otp, purpose) {
  const title = purpose === 'reset' ? 'Password reset OTP' : 'Email verification OTP';
  await sendMail(email, `ZALASTRAA ${title}`, `
    <div style="background:#09090b;color:#e4e4e7;padding:28px;font-family:sans-serif;text-align:center;">
      <h2 style="letter-spacing:4px;color:#ffffff;">ZALASTRAA</h2>
      <p>${title}:</p>
      <p style="font-size:36px;font-weight:700;letter-spacing:8px;color:#d4af37;">${otp}</p>
      <p style="color:#a1a1aa;font-size:13px;">This OTP expires in 10 minutes. Do not share it with anyone.</p>
    </div>`);
}

function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, email_verified: !!user.email_verified };
}

module.exports = {
  dbConfigured, getUserByEmail, createUser, updateUser, claimOtpAttempt, insertPurchase, updatePurchaseStatus, getPurchases, getPurchaseByPaymentId, getAllPurchases,
  hashPassword, verifyPassword, makeOtp, hashOtp,
  setAuthCookie, clearAuthCookie, readAuthCookie, sendMail, sendOtpEmail, publicUser, pwFingerprint,
};
