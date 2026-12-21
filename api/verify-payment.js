const crypto = require('crypto');
const { dbConfigured, insertPurchase, getPurchaseByPaymentId } = require('../lib/auth-lib');
const { itemsWithDownloads, sendReceiptEmail } = require('../lib/delivery');
const { originOk, bodyTooLarge, rateLimited, clientIp } = require('../lib/security');

async function razorpayReq(path, options={}){
  const auth = Buffer.from(`${process.env.RAZORPAY_KEY_ID}:${process.env.RAZORPAY_KEY_SECRET}`).toString('base64');
  const res = await fetch(`https://api.razorpay.com/v1/${path}`, { ...options,
    headers:{ Authorization:`Basic ${auth}`, 'Content-Type':'application/json', ...(options.headers||{}) } });
  const data = await res.json().catch(()=>({}));
  if(!res.ok) throw new Error(`Razorpay check failed (${res.status})${data && data.error && data.error.description ? ': '+data.error.description : ''}`);
  return data;
}
const razorpayGet = (path)=>razorpayReq(path);

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method Not Allowed' });
  if (!originOk(req)) return res.status(403).json({ error: 'Bad origin.' });
  if (bodyTooLarge(req, 20000)) return res.status(413).json({ error: 'Request too large.' });
  if (rateLimited('verify:'+clientIp(req), 30, 10*60*1000)) return res.status(429).json({ error: 'Too many verification attempts. Please wait a few minutes.' });
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
    if (!process.env.RAZORPAY_KEY_ID || !process.env.RAZORPAY_KEY_SECRET)
      return res.status(500).json({ error: 'Razorpay keys are not configured in Vercel.' });
    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature)
      return res.status(400).json({ error: 'Missing payment details.' });
    if (!/^[A-Za-z0-9_]{1,64}$/.test(String(razorpay_order_id)) || !/^[A-Za-z0-9_]{1,64}$/.test(String(razorpay_payment_id)) || !/^[a-f0-9]{64}$/i.test(String(razorpay_signature)))
      return res.status(400).json({ error: 'Invalid payment details.' });

    const generated = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`).digest('hex');
    const a = Buffer.from(generated), b = Buffer.from(String(razorpay_signature));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
      return res.status(400).json({ error: 'Invalid payment signature. Verification failed.' });

    // Never trust client-sent amount/items/email: read the real order + payment from Razorpay.
    const [order, payment0] = await Promise.all([
      razorpayGet(`orders/${encodeURIComponent(razorpay_order_id)}`),
      razorpayGet(`payments/${encodeURIComponent(razorpay_payment_id)}`),
    ]);
    let payment = payment0;
    if (payment.order_id !== razorpay_order_id || payment.currency !== 'INR' || order.currency !== 'INR')
      return res.status(400).json({ error: 'Payment details do not match this order. Do not pay again — email us with your Payment ID.' });
    if (Number(payment.amount) !== Number(order.amount))
      return res.status(400).json({ error: 'Payment amount does not match the order. Do not pay again — email us with your Payment ID.' });
    // Money deducted but only 'authorized' (auto-capture off / delayed): capture it now
    // instead of telling the buyer to wait or pay again.
    if (payment.status === 'authorized') {
      try {
        payment = await razorpayReq(`payments/${encodeURIComponent(razorpay_payment_id)}/capture`, {
          method:'POST', body: JSON.stringify({ amount:Number(payment.amount), currency:'INR' }) });
      } catch(e) {
        // Capture may race Razorpay auto-capture; re-read before giving up.
        payment = await razorpayGet(`payments/${encodeURIComponent(razorpay_payment_id)}`).catch(()=>payment);
        if (payment.status !== 'captured')
          return res.status(502).json({ error:'Payment received but capture is pending. Do NOT pay again — tap Retry Verify in a minute.', retryable:true });
      }
    }
    if (payment.status !== 'captured')
      return res.status(400).json({ error: 'Payment is not confirmed yet. Do NOT pay again — tap Retry Verify in a minute.', retryable:true });
    const notes = order.notes || {};
    if (!notes.itemsJson) return res.status(400).json({ error: 'This payment is not a ZALASTRAA store order.' });
    const customerEmail = String(notes.customerEmail || payment.email || '').trim().toLowerCase();
    let noteItems = [];
    try { noteItems = notes.itemsJson ? JSON.parse(notes.itemsJson) : []; } catch(e) {}
    const items = await itemsWithDownloads(req, noteItems, customerEmail);

    let already = null; let claimed = !dbConfigured();
    if (dbConfigured() && customerEmail) {
      try { claimed = await insertPurchase({ email: customerEmail, order_id: razorpay_order_id, payment_id: razorpay_payment_id,
          amount_paise: Number(payment.amount), items: items.map(i=>({id:i.id,title:i.title,qty:i.quantity})) }); }
      catch(e) { console.error('Purchase save error:', e.message); claimed = true; }
      already = !claimed;
    }
    let emailSent = false;
    if (claimed) {
      try { emailSent = await sendReceiptEmail(req, { to: customerEmail, orderId: razorpay_order_id, paymentId: razorpay_payment_id, amountPaise: payment.amount, items }); }
      catch(e) { console.error('Receipt email error:', e.message); }
    }
    const outItems = already ? items.map(i=>({...i, downloadUrl:''})) : items; // replay must not mint fresh 30-day tokens
    return res.status(200).json({ verified:true, emailSent, duplicate: !!already, items: outItems, amount: Number(payment.amount), customerEmail });
  } catch (error) {
    console.error('Verify Payment Error:', error.message);
    return res.status(500).json({ error: 'Server error during payment verification. If money was deducted, check My Purchases or email us with your Payment ID.' });
  }
};
