const Razorpay = require('razorpay');
const { getProducts } = require('../lib/products-lib');
const { originOk, clientIp, rateLimited, bodyTooLarge } = require('../lib/security');
const { dbConfigured, readAuthCookie, getUserByEmail, pwFingerprint } = require('../lib/auth-lib');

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

    // Login compulsory (user order 21 Dec 2026): no guest checkout.
    // Server-enforced — a valid session cookie for a real account is required,
    // and the order is always tied to that account's email.
    const auth = readAuthCookie(req);
    if (!auth || !auth.email || !dbConfigured())
      return res.status(401).json({ error: 'Login required to buy. Please log in first.', loginRequired: true });
    let accountUser = null;
    try { accountUser = await getUserByEmail(String(auth.email).trim().toLowerCase()); } catch (e) { accountUser = null; }
    if (!accountUser || auth.pwf !== pwFingerprint(accountUser) || accountUser.email_verified === false)
      return res.status(401).json({ error: 'Login required to buy. Please log in first.', loginRequired: true });
    const accountEmail = String(accountUser.email).trim().toLowerCase();
    if (customerEmail && String(customerEmail).trim().toLowerCase() !== accountEmail)
      return res.status(400).json({ error: 'Order email must match your logged-in account email.' });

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
        customerEmail: accountEmail,
        userId: String(accountUser.id || '').slice(0, 64),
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
