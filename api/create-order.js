const Razorpay = require('razorpay');
const { getProducts } = require('../lib/products-lib');
const { originOk, clientIp, rateLimited, bodyTooLarge } = require('../lib/security');

// Fallback catalog (same prices are returned by getProducts() when DB is empty/unconfigured):
const CATALOG = {
  'ZALASTRAA Starter Pack': 1,
  'Obsidian Design System v4': 2499,
  'Autonomous Agent Starter Kit': 3999,
  'Monolith Landing Page Template': 1499,
};


module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  if (!originOk(req)) return res.status(403).json({ error: 'Bad origin.' });
  if (bodyTooLarge(req, 20000)) return res.status(413).json({ error: 'Request too large.' });
  if (rateLimited('order:'+clientIp(req), 20, 10*60*1000)) return res.status(429).json({ error: 'Too many orders. Please wait a few minutes.' });
  try {
    const { items, customerEmail } = req.body || {};

    if (!customerEmail || String(customerEmail).length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customerEmail)) {
      return res.status(400).json({ error: 'Valid customer email is required.' });
    }

    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Cart cannot be empty.' });
    }

    const { products: liveProducts, source } = await getProducts();
    if (source === 'error') return res.status(503).json({ error: 'Catalog is temporarily unavailable. Please try again in a minute.' }); // never charge stale default prices
    const byId = {}, byTitle = {};
    for (const p of liveProducts) { byId[p.id] = p; byTitle[p.title] = p; }
    let totalINR = 0;
    const summaryList = [];
    const compactItems = [];

    if (items.length > 10) return res.status(400).json({ error: 'Too many different products in one order.' });
    const seenIds = new Set();
    for (const item of items) {
      const product = (item && byId[item.id]) || (item && byTitle[item.title]);
      if (product && seenIds.has(product.id)) return res.status(400).json({ error: 'Same product twice in cart. Please refresh and try again.' });
      if (product) seenIds.add(product.id);
      const qty = Number(item && item.quantity);
      if (!product || !Number.isInteger(qty) || qty < 1 || qty > 10 || !(Number(product.price) > 0)) {
        return res.status(400).json({ error: 'Invalid product data in cart. Please refresh the page and try again.' });
      }
      totalINR += Number(product.price) * qty;
      summaryList.push(`${product.title} (x${qty})`);
      compactItems.push([product.id, qty]); // compact tuple so notes JSON never truncates mid-item
    }
    if (JSON.stringify(compactItems).length > 240) return res.status(400).json({ error: 'Cart is too large for one order. Please split it.' });

    if (!process.env.RAZORPAY_KEY_ID || !process.env.RAZORPAY_KEY_SECRET) {
      return res.status(500).json({ error: 'Razorpay API keys are not configured in Vercel Environment Variables.' });
    }

    const razorpay = new Razorpay({
      key_id: process.env.RAZORPAY_KEY_ID,
      key_secret: process.env.RAZORPAY_KEY_SECRET,
    });

    const options = {
      amount: Math.round(totalINR * 100), // Paise
      currency: 'INR',
      payment_capture: 1, // capture immediately; 'authorized'-only payments broke verify
      receipt: `zalastra_${Date.now()}`,
      notes: {
        customerEmail: String(customerEmail).trim().toLowerCase(),
        summary: summaryList.join(', ').slice(0, 240),
        itemsJson: JSON.stringify(compactItems)
      }
    };

    const order = await razorpay.orders.create(options);

    return res.status(200).json({
      order_id: order.id,
      amount: order.amount,
      currency: order.currency,
      key_id: process.env.RAZORPAY_KEY_ID
    });
  } catch (error) {
    console.error('Create Order Error:', error);
    return res.status(500).json({ error: 'Failed to create order. Please try again.' });
  }
};
