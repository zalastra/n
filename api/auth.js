const {
  dbConfigured, getUserByEmail, createUser, updateUser, claimOtpAttempt, getPurchases,
  hashPassword, verifyPassword, makeOtp, hashOtp, pwFingerprint,
  setAuthCookie, clearAuthCookie, readAuthCookie, sendMail, sendOtpEmail, publicUser,
} = require('../lib/auth-lib');

const { originOk, clientIp, rateLimited, bodyTooLarge } = require('../lib/security');
const crypto = require('crypto');
const DUMMY_HASH = '00'.repeat(16)+':'+'00'.repeat(64);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_TTL_MS = 10 * 60 * 1000;
const loginAttempts = new Map();
function esc(x){ return String(x==null?'':x).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function issueOtp(user, purpose) {
  const otp = makeOtp();
  await updateUser(user.id, {
    otp_hash: hashOtp(user.email, otp, purpose),
    otp_purpose: purpose,
    otp_expires: new Date(Date.now() + OTP_TTL_MS).toISOString(),
    otp_sent_at: new Date().toISOString(),
    otp_attempts: 0,
  });
  await sendOtpEmail(user.email, otp, purpose);
}

async function checkOtp(user, otp, purpose) {
  if (!user.otp_hash || user.otp_purpose !== purpose) return 'OTP not found. Request a new OTP.';
  if (!user.otp_expires || new Date(user.otp_expires).getTime() < Date.now()) return 'OTP expired. Request a new OTP.';
  if ((user.otp_attempts || 0) >= 5) return 'Too many incorrect OTP attempts. Request a new OTP.';
  if (!(await claimOtpAttempt(user))) return 'Too many incorrect OTP attempts. Request a new OTP.';
  const given = Buffer.from(hashOtp(user.email, String(otp || '').trim(), purpose));
  const stored = Buffer.from(String(user.otp_hash));
  if (given.length !== stored.length || !crypto.timingSafeEqual(given, stored)) return 'Incorrect OTP.';
  return null;
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method Not Allowed' });
  if (!originOk(req)) return res.status(403).json({ error: 'Bad origin.' });
  if (bodyTooLarge(req, 20000)) return res.status(413).json({ error: 'Request too large.' });
  if (!dbConfigured()) {
    return res.status(500).json({ error: 'Login setup incomplete. Add SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in Vercel.' });
  }
  const { action } = req.body || {};
  try {
    // ---------- Signup ----------
    if (['verify-otp','reset-password'].includes(action) && rateLimited('otpcheck:'+clientIp(req), 20, 15*60*1000)) return res.status(429).json({ error: 'Too many OTP attempts. Please wait 15 minutes.' });
    if (['signup','resend-otp','forgot'].includes(action) && rateLimited('otp:'+clientIp(req), 10, 60*60*1000)) return res.status(429).json({ error: 'Too many OTP requests. Please wait an hour.' });
    if (action === 'signup') {
      const name = String(req.body.name || '').trim();
      const email = String(req.body.email || '').trim().toLowerCase();
      const password = String(req.body.password || '');
      if (!name || name.length > 80) return res.status(400).json({ error: 'Please enter your name (maximum 80 characters).' });
      if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email.' });
      if (password.length < 6 || password.length > 200) return res.status(400).json({ error: 'Password must be 6 to 200 characters.' });
      if (req.body.ageConfirmed !== true || req.body.policyAccepted !== true) return res.status(400).json({ error: 'Please confirm 18+ and accept the Terms/Privacy Policy.' });
      let user = await getUserByEmail(email);
      if (user && user.email_verified) return res.status(400).json({ error: 'An account with this email already exists. Please log in.' });
      if (user) {
        // Pre-hijack guard: an unverified account's password/name is NEVER overwritten
        // by a fresh signup. Only a new OTP goes to the real email owner.
        if (user.otp_sent_at && Date.now() - new Date(user.otp_sent_at).getTime() < 60*1000)
          return res.status(200).json({ ok: true, needOtp: true, email, message: 'An OTP has already been sent. Please check your email.' });
        await issueOtp(user, 'signup');
        return res.status(200).json({ ok: true, needOtp: true, email, message: 'An OTP has been sent to your email.' });
      } else {
        try { user = await createUser({ name, email, password_hash: hashPassword(password), email_verified: false }); }
        catch(e){ user = await getUserByEmail(email); if(!user) throw e; // signup race: other request created it
          if (user.email_verified) return res.status(400).json({ error: 'An account with this email already exists. Please log in.' });
          if (!(user.otp_sent_at && Date.now() - new Date(user.otp_sent_at).getTime() < 60*1000)) await issueOtp(user, 'signup');
          return res.status(200).json({ ok: true, needOtp: true, email, message: 'An OTP has been sent to your email.' }); }
      }
      await issueOtp(user, 'signup');
      return res.status(200).json({ ok: true, needOtp: true, email, message: 'An OTP has been sent to your email.' });
    }

    // ---------- OTP pakka karo (signup) ----------
    if (action === 'verify-otp') {
      const email = String(req.body.email || '').trim().toLowerCase();
      const user = await getUserByEmail(email);
      if (!user) return res.status(400).json({ error: 'Invalid or expired OTP. Request a new OTP.' });
      const err = await checkOtp(user, req.body.otp, 'signup');
      if (err) return res.status(400).json({ error: err });
      const updated = await updateUser(user.id, { email_verified: true, otp_hash: null, otp_purpose: null, otp_expires: null, otp_attempts: 0 });
      setAuthCookie(res, updated);
      return res.status(200).json({ ok: true, user: publicUser(updated), message: 'Email verified. You are logged in.' });
    }

    // ---------- Login ----------
    if (action === 'login') {
      const email = String(req.body.email || '').trim().toLowerCase();
      const password = String(req.body.password || '');
      const key = email + '|' + clientIp(req);
      const rec = loginAttempts.get(key) || { count:0, until:0 };
      if (rec.until > Date.now()) return res.status(429).json({ error: 'Too many incorrect login attempts. Wait 15 minutes or use Forgot password.' });
      const user = await getUserByEmail(email);
      const passOk = verifyPassword(password.slice(0,200), user ? user.password_hash : DUMMY_HASH);
      if (!user || password.length > 200 || !passOk) {
        rec.count += 1; if (rec.count >= 10) { rec.until = Date.now() + 15*60*1000; rec.count = 0; }
        if (loginAttempts.size > 5000) loginAttempts.clear();
        loginAttempts.set(key, rec);
        return res.status(400).json({ error: 'Incorrect email or password.' });
      }
      loginAttempts.delete(key);
      if (!user.email_verified) {
        if (!(user.otp_sent_at && Date.now() - new Date(user.otp_sent_at).getTime() < 60*1000) && !rateLimited('otp:'+clientIp(req), 10, 60*60*1000)) await issueOtp(user, 'signup');
        return res.status(200).json({ ok: true, needOtp: true, email, message: 'Email verification pending. An OTP has been sent.' });
      }
      setAuthCookie(res, user);
      return res.status(200).json({ ok: true, user: publicUser(user) });
    }

    // ---------- Naya OTP ----------
    if (action === 'resend-otp') {
      const email = String(req.body.email || '').trim().toLowerCase();
      const purpose = req.body.purpose === 'reset' ? 'reset' : 'signup';
      const user = await getUserByEmail(email);
      if (!user) return res.status(200).json({ ok: true, message: 'If an account exists, an OTP has been sent.' });
      // Same reply whether account exists / OTP just sent: no account enumeration.
      if (!(user.otp_sent_at && Date.now() - new Date(user.otp_sent_at).getTime() < 60 * 1000)) await issueOtp(user, purpose);
      return res.status(200).json({ ok: true, message: 'If an account exists, an OTP has been sent.' });
    }

    // ---------- Password bhool gaye ----------
    if (action === 'forgot') {
      const email = String(req.body.email || '').trim().toLowerCase();
      if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email.' });
      const user = await getUserByEmail(email);
      if (user && !(user.otp_sent_at && Date.now() - new Date(user.otp_sent_at).getTime() < 60 * 1000)) await issueOtp(user, 'reset');
      return res.status(200).json({ ok: true, needOtp: true, email, message: 'If an account exists for this email, an OTP has been sent.' });
    }

    // ---------- Naya password (OTP se) ----------
    if (action === 'reset-password') {
      const email = String(req.body.email || '').trim().toLowerCase();
      const newPassword = String(req.body.newPassword || '');
      if (newPassword.length < 6 || newPassword.length > 200) return res.status(400).json({ error: 'Password must be 6 to 200 characters.' });
      const user = await getUserByEmail(email);
      if (!user) return res.status(400).json({ error: 'Invalid or expired OTP. Request a new OTP.' });
      const err = await checkOtp(user, req.body.otp, 'reset');
      if (err) return res.status(400).json({ error: err });
      const updated = await updateUser(user.id, {
        password_hash: hashPassword(newPassword), email_verified: true,
        otp_hash: null, otp_purpose: null, otp_expires: null, otp_attempts: 0,
      });
      setAuthCookie(res, updated);
      return res.status(200).json({ ok: true, user: publicUser(updated), message: 'Password changed. You are logged in.' });
    }

    // ---------- Mera khata ----------
    if (action === 'me') {
      const auth = readAuthCookie(req);
      if (!auth) return res.status(200).json({ ok: true, user: null });
      const user = await getUserByEmail(auth.email);
      if (!user || auth.pwf !== pwFingerprint(user)) return res.status(200).json({ ok: true, user: null });
      let purchases = [];
      try { purchases = await getPurchases(user.email); } catch (e) { purchases = []; }
      return res.status(200).json({ ok: true, user: publicUser(user), purchases });
    }

    // ---------- Data access / correction / delete request ----------
    if (action === 'data-request') {
      const auth = readAuthCookie(req);
      if (!auth) return res.status(401).json({ error: 'Please log in first.' });
      if (rateLimited('datareq:'+auth.email, 5, 24*60*60*1000)) return res.status(429).json({ error: 'Too many requests today.' });
      const requester = await getUserByEmail(auth.email);
      if (!requester || auth.pwf !== pwFingerprint(requester)) return res.status(401).json({ error: 'Session expired. Please log in again.' });
      const kind = req.body.kind === 'delete' ? 'delete' : 'access';
      const subject = kind === 'delete' ? 'Data Delete Request' : 'Data Access / Correction Request';
      await sendMail(process.env.SMTP_USER, `[ZALASTRAA] ${subject}`,
        `<p><b>${subject}</b></p><p>Name: ${esc(auth.name)}</p><p>Email: ${esc(auth.email)}</p><p>Time: ${new Date().toISOString()}</p><p>Verify identity and reply within 90 days.</p>`);
      return res.status(200).json({ ok: true, message: 'Request sent. We will reply by email within 90 days.' });
    }

    // ---------- Logout ----------
    if (action === 'logout') {
      clearAuthCookie(res);
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: 'Invalid action.' });
  } catch (error) {
    console.error('Auth Error:', error);
    return res.status(500).json({ error: /AUTH_SECRET|Email is not configured/.test(error.message||'') ? error.message : 'Something went wrong. Please try again.' });
  }
};
