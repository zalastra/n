const crypto = require('crypto');
const { dbConfigured, insertPurchase, getPurchaseByPaymentId, updatePurchaseStatus } = require('../lib/auth-lib');
const { itemsWithDownloads, sendReceiptEmail } = require('../lib/delivery');
async function getRawBody(req){ const c=[]; let n=0; for await (const ch of req){ const b=typeof ch==='string'?Buffer.from(ch):ch; n+=b.length; if(n>262144) throw new Error('Webhook body too large'); c.push(b);} return Buffer.concat(c); }
module.exports = async function handler(req, res) {
  if (req.method === 'GET') return res.status(200).json({ ok:true, message:'ZALASTRAA webhook is live' });
  if (req.method !== 'POST') return res.status(405).json({ error:'Method Not Allowed' });
  try {
    const rawBody = await getRawBody(req);
    const signature = req.headers['x-razorpay-signature'];
    if (!signature || !process.env.RAZORPAY_WEBHOOK_SECRET)
      return res.status(400).json({ error:'Missing webhook signature or secret.' });
    const expected = crypto.createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET).update(rawBody).digest('hex');
    const a=Buffer.from(expected), b=Buffer.from(String(signature));
    if (a.length!==b.length || !crypto.timingSafeEqual(a,b))
      return res.status(401).json({ error:'Invalid webhook signature.' });
    const event = JSON.parse(rawBody.toString('utf8'));
    if (event.event === 'payment.authorized') {
      // Capture so payment.captured follows and purchase+receipt happen even
      // if the buyer's browser never completes verify. Only our store orders.
      const payment = event.payload.payment && event.payload.payment.entity;
      const notes = (payment && payment.notes) || {};
      if (payment && notes.itemsJson && process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET) {
        try {
          const auth = Buffer.from(`${process.env.RAZORPAY_KEY_ID}:${process.env.RAZORPAY_KEY_SECRET}`).toString('base64');
          const r = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(payment.id)}/capture`, {
            method:'POST', headers:{ Authorization:`Basic ${auth}`, 'Content-Type':'application/json' },
            body: JSON.stringify({ amount:Number(payment.amount), currency: payment.currency || 'INR' }) });
          if (!r.ok) console.error('Webhook capture failed:', r.status);
        } catch(e){ console.error('Webhook capture error:', e.message); }
      }
      return res.status(200).json({ status:'ok' });
    }
    if (event.event === 'payment.captured') {
      const payment = event.payload.payment && event.payload.payment.entity;
      if (!payment) return res.status(200).json({ status:'ok', ignored:true });
      const notes = payment.notes || {};
      if (!notes.itemsJson) return res.status(200).json({ status:'ok', ignored:true }); // payment-link/other orders on same account
      const customerEmail = String(notes.customerEmail || payment.email || '').trim().toLowerCase();
      let noteItems=[]; try{ noteItems = notes.itemsJson ? JSON.parse(notes.itemsJson) : []; }catch(e){}
      const items = await itemsWithDownloads(req, noteItems, customerEmail);
      let claimed = !dbConfigured();
      if (dbConfigured() && customerEmail) {
        try { claimed = await insertPurchase({ email:customerEmail, order_id:payment.order_id, payment_id:payment.id,
          amount_paise:payment.amount, items:items.map(i=>({id:i.id,title:i.title,qty:i.quantity})) }); }
        catch(e){ console.error('Purchase save error:', e.message); claimed = true; }
      }
      if (!claimed) return res.status(200).json({ status:'ok', duplicate:true });
      try { await sendReceiptEmail(req, { to:customerEmail, orderId:payment.order_id, paymentId:payment.id, amountPaise:payment.amount, items }); }
      catch(e){ console.error('Receipt email error:', e.message); }
    }
    if (['refund.created','refund.processed'].includes(event.event)) {
      const refund = event.payload && event.payload.refund && event.payload.refund.entity;
      if (refund && refund.payment_id && dbConfigured()) {
        const pur = await getPurchaseByPaymentId(refund.payment_id).catch(()=>null);
        if (!pur || Number(refund.amount) >= Number(pur.amount_paise||0)) await updatePurchaseStatus(refund.payment_id, 'refunded'); // partial refund keeps download
      }
    }
    if (['payment.dispute.created','payment.dispute.won','payment.dispute.lost'].includes(event.event)) {
      const dispute = event.payload && event.payload.dispute && event.payload.dispute.entity;
      if (dispute && dispute.payment_id && dbConfigured())
        await updatePurchaseStatus(dispute.payment_id, event.event.endsWith('.won') ? 'paid' : 'disputed');
    }
    return res.status(200).json({ status:'ok' });
  } catch(error){ console.error('Webhook Error:', error.message); return res.status(500).json({ error:'Webhook processing error.' }); }
};
