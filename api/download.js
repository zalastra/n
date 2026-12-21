const fs = require('fs');
const path = require('path');
const { getProducts } = require('../lib/products-lib');
const { verifyDownload } = require('../lib/security');
const { dbConfigured, getPurchases, getUserByEmail, readAuthCookie } = require('../lib/auth-lib');
const { parseRef, createSignedDownload } = require('../lib/storage-lib');

// Paid files are NOT public static files. Access needs either:
//  (a) a signed expiring token from the receipt email / payment success screen, or
//  (b) a logged-in account whose purchases include this product (My Purchases).
module.exports = async function handler(req, res){
  if (req.method !== 'GET') return res.status(405).json({ error:'Method not allowed' });
  try {
    const q = req.query || {};
    const tokenPayload = q.t ? verifyDownload(q.t) : null;
    const productId = String(q.product || (tokenPayload && tokenPayload.p) || '');
    if (!productId) return res.status(400).json({ error:'Missing product.' });
    if (q.t && (!tokenPayload || tokenPayload.p !== productId))
      return res.status(403).json({ error:'This download link is invalid or expired. Log in and use My Purchases, or email us.' });

    let allowed = !!tokenPayload;
    if (allowed && dbConfigured() && tokenPayload.e) {
      try { const ps = await getPurchases(tokenPayload.e);
        const mine = (ps||[]).filter(p => (p.items||[]).some(i => i.id === productId));
        if (mine.length && mine.every(p => p.status === 'refunded' || p.status === 'disputed'))
          return res.status(403).json({ error:'This purchase was refunded, so the download is closed. Email us if this is wrong.' });
      } catch(e){}
    }
    if (!allowed) {
      const auth = readAuthCookie(req);
      if (!auth || !dbConfigured()) return res.status(401).json({ error:'Please log in first, then download from My Purchases.' });
      const user = await getUserByEmail(auth.email);
      if (!user || auth.pwf !== require('../lib/auth-lib').pwFingerprint(user))
        return res.status(401).json({ error:'Session expired. Please log in again.' });
      const purchases = await getPurchases(user.email);
      allowed = (purchases||[]).some(p => p.status !== 'refunded' && p.status !== 'disputed' && (p.items||[]).some(i => i.id === productId));
      if (!allowed) {
        // Older purchases may only carry titles; match by title too.
        const { products } = await getProducts();
        const prod = products.find(p=>p.id===productId);
        if (prod) allowed = (purchases||[]).some(p => p.status !== 'refunded' && p.status !== 'disputed' && (p.items||[]).some(i => i.title === prod.title));
      }
    }
    if (!allowed) return res.status(403).json({ error:'No purchase found for this product on your account.' });

    const { products } = await getProducts();
    const product = products.find(p=>p.id===productId);
    if (!product || !product.downloadUrl || product.downloadUrl.includes('example.com') || product.downloadUrl==='https://zalastra.com')
      return res.status(404).json({ error:'File will be emailed to you. Please contact us if it has not arrived.' });

    const url = String(product.downloadUrl).trim();
    const stored = parseRef(url);
    if (stored) { // admin-uploaded file in the private Supabase bucket: short-lived signed link, only after the check above
      const niceName = stored.path.replace(/^\d+-[0-9a-f]{8}-/, '');
      const signedUrl = await createSignedDownload(stored.path, niceName);
      res.setHeader('Cache-Control','private, no-store');
      res.writeHead(302, { Location: signedUrl }); return res.end();
    }
    if (/^https:\/\//i.test(url)) { // admin-set external file (e.g. Drive): redirect only after the check above
      res.setHeader('Cache-Control','private, no-store');
      res.writeHead(302, { Location: url }); return res.end();
    }
    // Local file: only a bare filename inside files/ (no path traversal, no public URL)
    const name = path.basename(url);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\.(zip|pdf|html|txt|css|js|md|xlsx|docx)$/i.test(name) || name.includes('..'))
      return res.status(404).json({ error:'File not found.' });
    const filePath = path.join(process.cwd(), 'files', name);
    if (!fs.existsSync(filePath)) return res.status(404).json({ error:'File not found. Please email us with your Payment ID.' });
    const data = fs.readFileSync(filePath);
    res.setHeader('Content-Type','application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
    res.setHeader('Cache-Control','private, no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    return res.status(200).send(data);
  } catch(e){
    console.error('Download error:', e.message);
    return res.status(500).json({ error:'Download failed. Please try again or email us.' });
  }
};
