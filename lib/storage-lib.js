const crypto = require('crypto');
// Supabase Storage (private bucket) for admin-uploaded product files.
// Server-side only: the service-role key never reaches the browser.
// The browser uploads straight to Supabase with a short-lived signed URL,
// so big files never pass through a Vercel function body.
const BUCKET = 'product-files';
const MAX_BYTES = 100 * 1024 * 1024; // 100 MB (also set as the bucket file_size_limit)
const MIME = {
  zip: 'application/zip',
  pdf: 'application/pdf',
  html: 'text/html',
  txt: 'text/plain',
  css: 'text/css',
  js: 'text/javascript',
  md: 'text/markdown',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
};
const ALLOWED_EXT = Object.keys(MIME);

function storageConfigured() {
  return !!(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
}
function baseUrl() {
  return String(process.env.SUPABASE_URL || '').replace(/\/$/, '');
}
async function storageFetch(path, options = {}) {
  const res = await fetch(`${baseUrl()}/storage/v1${path}`, {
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
  return { ok: res.ok, status: res.status, data };
}

// "My Pack (final).ZIP" -> "my-pack-final.zip"; returns null for bad names/types.
function sanitizeFilename(name) {
  const raw = String(name || '').split(/[\\/]/).pop().trim(); // basename only, no traversal
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const ext = raw.slice(dot + 1).toLowerCase();
  if (!ALLOWED_EXT.includes(ext)) return null;
  let stem = raw.slice(0, dot).toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
    .replace(/-+$/g, '');
  if (!stem) stem = 'file';
  return `${stem}.${ext}`;
}
function extOf(name) {
  const m = String(name || '').toLowerCase().match(/\.([a-z0-9]+)$/);
  return m ? m[1] : '';
}
// Unique object path inside the bucket: no collisions, no overwrite.
function makeObjectPath(safeName) {
  const rand = crypto.randomBytes(4).toString('hex');
  return `${Date.now()}-${rand}-${safeName}`;
}
function makeRef(objectPath) { return `storage:${BUCKET}/${objectPath}`; }
// Parse a stored reference. Only our own bucket + safe single-segment path.
function parseRef(ref) {
  const m = String(ref || '').trim().match(/^storage:product-files\/([A-Za-z0-9][A-Za-z0-9._-]*)$/);
  if (!m || m[1].includes('..')) return null;
  if (!ALLOWED_EXT.includes(extOf(m[1]))) return null;
  return { bucket: BUCKET, path: m[1] };
}

// Create the private bucket if missing. No manual Supabase step for the owner.
async function ensureBucket() {
  const r = await storageFetch('/bucket', {
    method: 'POST',
    body: JSON.stringify({ id: BUCKET, name: BUCKET, public: false, file_size_limit: MAX_BYTES }),
  });
  if (r.ok) return true;
  const msg = JSON.stringify(r.data || '');
  if (r.status === 400 || r.status === 409) {
    if (/already exists|duplicate/i.test(msg)) {
      // Bucket is already there: raise its per-file limit to the current cap.
      // Best-effort — if the Supabase plan caps files lower, the upload
      // itself returns a size error which the admin page shows clearly.
      await storageFetch(`/bucket/${BUCKET}`, {
        method: 'PUT',
        body: JSON.stringify({ public: false, file_size_limit: MAX_BYTES }),
      }).catch(() => null);
      return true;
    }
  }
  throw new Error(`Storage bucket setup failed (${r.status})`);
}

// Signed upload URL: browser PUTs the file bytes directly to Supabase.
async function createSignedUpload(objectPath) {
  const r = await storageFetch(`/object/upload/sign/${BUCKET}/${encodeURIComponent(objectPath)}`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
  if (!r.ok || !r.data || !r.data.url) throw new Error(`Could not create upload link (${r.status})`);
  const url = String(r.data.url);
  return url.startsWith('http') ? url : `${baseUrl()}/storage/v1${url.startsWith('/') ? '' : '/'}${url}`;
}

// Signed download URL (5 minutes), minted only after purchase checks pass.
async function createSignedDownload(objectPath, downloadName) {
  const r = await storageFetch(`/object/sign/${BUCKET}/${encodeURIComponent(objectPath)}`, {
    method: 'POST',
    body: JSON.stringify({ expiresIn: 300 }),
  });
  const signed = r.data && (r.data.signedURL || r.data.signedUrl || r.data.url);
  if (!r.ok || !signed) throw new Error(`Could not create download link (${r.status})`);
  let url = String(signed).startsWith('http') ? String(signed) : `${baseUrl()}/storage/v1${String(signed).startsWith('/') ? '' : '/'}${signed}`;
  if (downloadName) url += `${url.includes('?') ? '&' : '?'}download=${encodeURIComponent(downloadName)}`;
  return url;
}

module.exports = {
  BUCKET, MAX_BYTES, MIME, ALLOWED_EXT,
  storageConfigured, sanitizeFilename, extOf, makeObjectPath, makeRef, parseRef,
  ensureBucket, createSignedUpload, createSignedDownload,
};
