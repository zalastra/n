const nodemailer = require('nodemailer');
const { getProducts } = require('./products-lib');
const { signDownload } = require('./security');
function esc(x){ return String(x==null?'':x).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function siteBase(req){
  if(process.env.SITE_URL && /^https:\/\//i.test(process.env.SITE_URL)) return process.env.SITE_URL.replace(/\/$/,'');
  const host = String((req && req.headers && (req.headers['x-forwarded-host'] || req.headers.host)) || '').toLowerCase();
  // Host header is attacker-controlled: only trust our own Vercel domains in emailed links.
  return /^[a-z0-9-]+\.vercel\.app$/.test(host) ? `https://${host}` : 'https://zalastraa.vercel.app';
}
function absoluteUrl(req, url){
  if(!url || url.includes('example.com') || url==='https://zalastra.com') return '';
  if(/^https?:\/\//i.test(url)) return url;
  return siteBase(req) + (url.startsWith('/') ? url : '/'+url);
}
async function itemsWithDownloads(req, noteItems, buyerEmail){
  const {products} = await getProducts();
  return (noteItems||[]).map(raw=>{ const i = Array.isArray(raw) ? {id:raw[0], qty:raw[1]} : raw;
    const p = products.find(x=>x.id===i.id) || products.find(x=>x.title===i.title);
    const usable = p && p.downloadUrl && !p.downloadUrl.includes('example.com') && p.downloadUrl!=='https://zalastra.com';
    // Never expose the raw file location: signed expiring link through the gated endpoint.
    const token = (usable && buyerEmail) ? signDownload(p.id, buyerEmail, 30) : ''; // unbound token would skip refund check
    return { id:p?p.id:(i.id||''), title:p?p.title:(i.title||'Digital Purchase'), quantity:i.qty||i.quantity||1,
             downloadUrl: token ? `${siteBase(req)}/api/download?product=${encodeURIComponent(p.id)}&t=${token}` : '' };
  });
}
async function sendReceiptEmail(req, {to, orderId, paymentId, amountPaise, items}){
  if(!process.env.SMTP_USER || !process.env.SMTP_PASS || !to) return false;
  const rows = items.map(item=>`<tr><td style="padding:14px;border-bottom:1px solid #27272a;"><strong style="color:#ffffff;font-size:14px;">${esc(item.title)}</strong><div style="color:#a1a1aa;font-size:12px;">Qty: ${esc(item.quantity)}</div></td><td style="padding:14px;border-bottom:1px solid #27272a;text-align:right;">${item.downloadUrl?`<a href="${esc(item.downloadUrl)}" style="display:inline-block;background:#d4af37;color:#09090b;padding:9px 16px;text-decoration:none;font-weight:700;font-size:12px;border-radius:6px;">Download Now</a>`:'<span style="color:#a1a1aa;font-size:12px;">File will be emailed</span>'}</td></tr>`).join('');
  const transporter = nodemailer.createTransport({service:'gmail',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});
  await transporter.sendMail({ from:`"ZALASTRAA Digital" <${process.env.SMTP_USER}>`, to,
    subject:`Your ZALASTRAA Order & Download Links (${orderId})`,
    html:`<div style="background:#09090b;color:#e4e4e7;font-family:sans-serif;padding:32px 16px;"><div style="max-width:580px;margin:0 auto;background:#121215;border:1px solid #27272a;border-radius:10px;overflow:hidden;"><div style="padding:24px;border-bottom:1px solid #27272a;text-align:center;"><h1 style="margin:0;letter-spacing:5px;font-size:20px;color:#ffffff;">ZALASTRAA</h1><p style="margin:6px 0 0;color:#d4af37;font-size:11px;letter-spacing:2px;">INSTANT DIGITAL DELIVERY</p></div><div style="padding:24px;"><p style="font-size:14px;color:#d4d4d8;">Payment verified! Your digital assets are ready below.</p><div style="background:#09090b;border:1px solid #27272a;border-radius:6px;padding:12px;margin:16px 0;font-size:12px;"><div><strong>Order ID:</strong> ${esc(orderId)}</div><div><strong>Payment ID:</strong> ${esc(paymentId)}</div><div><strong>Amount Paid:</strong> ₹${(Number(amountPaise)/100).toLocaleString('en-IN')}</div></div><table style="width:100%;border-collapse:collapse;">${rows}</table></div></div></div>`});
  return true;
}
module.exports = { esc, absoluteUrl, itemsWithDownloads, sendReceiptEmail };
