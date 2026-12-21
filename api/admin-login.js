const crypto = require('crypto');
const { signAdmin, verifyAdmin } = require('../lib/admin-auth');
const { originOk, clientIp, bodyTooLarge, authSecret } = require('../lib/security');
// Admin password only from Vercel env ADMIN_PASSWORD. No default in code.
// On success: signed HttpOnly cookie (browser JS cannot read or forge it).
const attempts = new Map();
function sha(x){ return crypto.createHash('sha256').update(String(x)).digest(); }
module.exports = async (req, res) => {
  if (req.method === 'GET') return res.status(200).json({ ok: verifyAdmin(req) });
  if (req.method !== 'POST') return res.status(405).json({ ok:false, error:'Method not allowed' });
  if (!originOk(req)) return res.status(403).json({ ok:false, error:'Bad origin.' });
  if (bodyTooLarge(req, 10000)) return res.status(413).json({ ok:false, error:'Request too large.' });
  if (req.body && req.body.action === 'logout') {
    res.setHeader('Set-Cookie', 'zalastraa_admin=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');
    return res.status(200).json({ ok:true });
  }
  const expected = process.env.ADMIN_PASSWORD;
  if (!authSecret()) return res.status(503).json({ ok:false, error:'AUTH_SECRET (16+ characters) is not set in Vercel. Add it and redeploy.' });
  if (!expected) return res.status(503).json({ ok:false, error:'Admin password is not set. Add ADMIN_PASSWORD in Vercel and redeploy.' });
  const ip = clientIp(req);
  const now = Date.now();
  const rec = attempts.get(ip) || { count:0, until:0 };
  if (rec.until > now) return res.status(429).json({ ok:false, error:'Too many wrong attempts. Wait 15 minutes.' });
  const entered = (req.body && req.body.password) || '';
  const ok = crypto.timingSafeEqual(sha(entered), sha(expected));
  if (!ok) {
    rec.count += 1;
    if (rec.count >= 5) { rec.until = now + 15*60*1000; rec.count = 0; }
    if (attempts.size > 5000) attempts.clear();
    attempts.set(ip, rec);
    await new Promise(r=>setTimeout(r,800));
    return res.status(401).json({ ok:false, error:'Incorrect password' });
  }
  attempts.delete(ip);
  const token = signAdmin();
  res.setHeader('Set-Cookie', `zalastraa_admin=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${4*3600}`);
  return res.status(200).json({ ok:true });
};
