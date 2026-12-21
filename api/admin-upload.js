const { verifyAdmin } = require('../lib/admin-auth');
const { originOk, bodyTooLarge, rateLimited, clientIp } = require('../lib/security');
const {
  MAX_BYTES, MIME, storageConfigured, sanitizeFilename, extOf,
  makeObjectPath, makeRef, ensureBucket, createSignedUpload,
} = require('../lib/storage-lib');

// Admin-only: returns a signed Supabase upload URL for one product file.
// The file itself is PUT by the browser straight to Supabase Storage,
// never through this function. No new env vars: reuses SUPABASE_URL +
// SUPABASE_SERVICE_ROLE_KEY, and the private bucket is auto-created.
module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
  if (!originOk(req)) return res.status(403).json({ ok: false, error: 'Bad origin.' });
  if (bodyTooLarge(req, 10000)) return res.status(413).json({ ok: false, error: 'Request too large.' });
  if (!verifyAdmin(req)) return res.status(401).json({ ok: false, error: 'Admin login required. Open #admin and log in again.' });
  if (rateLimited('admin-upload:' + clientIp(req), 30, 60 * 60 * 1000))
    return res.status(429).json({ ok: false, error: 'Too many uploads. Please wait a while.' });
  if (!storageConfigured())
    return res.status(503).json({ ok: false, error: 'Storage is not configured on the server.' });

  const filename = req.body && req.body.filename;
  const size = Number(req.body && req.body.size);
  const safeName = sanitizeFilename(filename);
  if (!safeName)
    return res.status(400).json({ ok: false, error: 'Only these files are allowed: ZIP, PDF, HTML, TXT, CSS, JS, MD, XLSX, DOCX.' });
  if (!Number.isFinite(size) || size <= 0)
    return res.status(400).json({ ok: false, error: 'File size is missing.' });
  if (size > MAX_BYTES)
    return res.status(413).json({ ok: false, error: 'File is too big. Maximum size is 100 MB.' });

  try {
    await ensureBucket();
    const objectPath = makeObjectPath(safeName);
    const uploadUrl = await createSignedUpload(objectPath);
    return res.status(200).json({
      ok: true,
      uploadUrl,
      ref: makeRef(objectPath),
      filename: safeName,
      contentType: MIME[extOf(safeName)] || 'application/octet-stream',
      maxBytes: MAX_BYTES,
    });
  } catch (e) {
    console.error('Admin upload sign error:', e.message);
    return res.status(500).json({ ok: false, error: 'Upload could not start. Please try again.' });
  }
};
