const crypto = require('crypto');
// Shared security helpers: fail-closed secret, origin check, rate limit, signed download tokens.
function authSecret(){
  const s = process.env.AUTH_SECRET || '';
  return s.length >= 16 ? s : null; // never fall back to a known default
}
function clientIp(req){
  const real = req.headers['x-real-ip'];
  if (real) return String(real).trim();
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(x=>x.trim()).filter(Boolean);
  return xff.length ? xff[xff.length-1] : 'unknown'; // last hop is set by the platform, first can be spoofed
}
// CSRF defence-in-depth: if Origin/Referer present on a state-changing request, it must match Host.
function originOk(req){
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').toLowerCase();
  const src = req.headers.origin || req.headers.referer;
  if (!src || !host) return true; // non-browser clients (webhook has its own signature; exempted by caller)
  try { return new URL(src).host.toLowerCase() === host; } catch(e){ return false; }
}
const buckets = new Map();
function rateLimited(key, max, windowMs){
  const now = Date.now();
  const rec = buckets.get(key) || { count:0, reset:now+windowMs };
  if (rec.reset < now) { rec.count = 0; rec.reset = now + windowMs; }
  rec.count += 1; buckets.set(key, rec);
  if (buckets.size > 5000) { for (const [k,v] of buckets) if (v.reset < now) buckets.delete(k); if (buckets.size > 10000) buckets.delete(buckets.keys().next().value); }
  return rec.count > max;
}
// Signed, expiring download token bound to one product + buyer email.
function signDownload(productId, email, days){
  const secret = authSecret(); if (!secret) return '';
  const body = Buffer.from(JSON.stringify({ p:productId, e:String(email||'').toLowerCase(),
    exp: Math.floor(Date.now()/1000) + (days||30)*24*3600 })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update('dl.'+body).digest('base64url');
  return body + '.' + sig;
}
function verifyDownload(token){
  const secret = authSecret(); if (!secret || !token || !String(token).includes('.')) return null;
  const parts = String(token).split('.'); if (parts.length !== 2) return null; const [body, sig] = parts;
  const expected = crypto.createHmac('sha256', secret).update('dl.'+body).digest('base64url');
  const a = Buffer.from(sig||''), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a,b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body,'base64url').toString('utf8'));
    if (!p.p || !p.exp || p.exp < Math.floor(Date.now()/1000)) return null;
    return p;
  } catch(e){ return null; }
}
function bodyTooLarge(req, max){ const limit=max||100000; const n = Number(req.headers && req.headers['content-length'] || 0); if(n>limit) return true; try{ return req.body!=null && JSON.stringify(req.body).length>limit; }catch(e){ return true; } } // header can be absent/chunked: measure parsed body too
module.exports = { authSecret, clientIp, originOk, rateLimited, signDownload, verifyDownload, bodyTooLarge };
