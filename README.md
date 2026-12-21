# ZALASTRA — Complete Production E-Commerce Store (Vercel + Razorpay + Admin Panel)

## Folder Structure
- `public/index.html`: Storefront + Built-in Admin Control Studio + Real Razorpay Checkout
- `api/create-order.js`: Creates secure Razorpay order IDs using `RAZORPAY_KEY_ID` & `RAZORPAY_KEY_SECRET`
- `api/verify-payment.js`: Verifies payment HMAC signature & sends automated email receipt via Nodemailer
- `api/webhook.js`: Listens to Razorpay `payment.captured` webhook events as a backup delivery trigger
- `vercel.json`: Routes `/api/*` to serverless functions and `/` to `public/index.html`

## Vercel Deployment & Environment Variables
1. Extract this ZIP and push/upload the folder to Vercel.
2. Go to **Vercel Project Settings -> Environment Variables** and add:
   - `RAZORPAY_KEY_ID`
   - `RAZORPAY_KEY_SECRET`
   - `RAZORPAY_WEBHOOK_SECRET`
   - `SMTP_USER` (Your Gmail address)
   - `SMTP_PASS` (Your 16-digit Google App Password)
3. Redeploy the project once after saving Environment Variables.
4. In Razorpay Dashboard -> Webhooks, set URL to `https://YOUR-DOMAIN.vercel.app/api/webhook` and enable `payment.captured`.
5. Open your live site -> Click **Admin Panel** (password Vercel ke ADMIN_PASSWORD se set hota hai) to manage products and connect Supabase for multi-device cloud sync.
