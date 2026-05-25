/**
 * SellerOps AI — Shopify OAuth Backend
 * 
 * Handles:
 *  1. OAuth install flow  → /shopify/install
 *  2. OAuth callback      → /shopify/callback
 *  3. API proxy           → /shopify/api  (forwards GraphQL to Shopify, keeps token server-side)
 *  4. Session check       → /shopify/session
 *  5. Disconnect          → /shopify/disconnect
 * 
 * Deploy free on: Railway / Render / Fly.io / Vercel
 * 
 * ENV variables required:
 *   SHOPIFY_API_KEY       — from Shopify Partner Dashboard (public app client ID)
 *   SHOPIFY_API_SECRET    — from Shopify Partner Dashboard (client secret)
 *   SCOPES                — comma-separated scopes
 *   APP_URL               — your deployed backend URL  e.g. https://sellerops.railway.app
 *   FRONTEND_URL          — your SellerOps HTML tool URL (for CORS + redirect)
 *   SESSION_SECRET        — any random 32+ char string for signing cookies
 */

const express    = require('express');
const crypto     = require('crypto');
const fetch      = require('node-fetch');
const cookieParser = require('cookie-parser');
const cors       = require('cors');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Config ─────────────────────────────────────────────────────
const {
  SHOPIFY_API_KEY    = '',
  SHOPIFY_API_SECRET = '',
  SCOPES             = 'read_orders,read_products,read_inventory,read_customers,read_locations,read_fulfillments',
  APP_URL            = 'http://localhost:3000',
  FRONTEND_URL       = 'http://localhost:8080',
  SESSION_SECRET     = 'change-this-to-a-random-secret-in-production',
} = process.env;

// ── In-memory token store (use Redis/Postgres in production) ───
// Map: shopDomain → { accessToken, installedAt, shop }
const tokenStore = new Map();

// ── Middleware ─────────────────────────────────────────────────
app.use(express.json());
app.use(cookieParser(SESSION_SECRET));
app.use(cors({
  origin: [FRONTEND_URL, 'http://localhost:8080', 'http://127.0.0.1:8080', /\.github\.io$/, /\.netlify\.app$/, /\.vercel\.app$/],
  credentials: true,
}));

// ── Helpers ────────────────────────────────────────────────────
function generateNonce() {
  return crypto.randomBytes(16).toString('hex');
}

function validateHmac(query) {
  const { hmac, ...rest } = query;
  const msg = Object.keys(rest).sort().map(k => `${k}=${rest[k]}`).join('&');
  const digest = crypto.createHmac('sha256', SHOPIFY_API_SECRET).update(msg).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(hmac));
}

function shopSession(req) {
  return req.signedCookies?.shop_session || null;
}

// ── Routes ─────────────────────────────────────────────────────

// Health check
app.get('/', (req, res) => res.json({ status: 'ok', service: 'SellerOps AI — Shopify Backend' }));

/**
 * STEP 1 — Install (generate OAuth URL)
 * Frontend calls: GET /shopify/install?shop=mystore.myshopify.com
 * Server redirects user to Shopify OAuth consent screen
 */
app.get('/shopify/install', (req, res) => {
  const { shop } = req.query;
  if (!shop || !shop.includes('myshopify.com')) {
    return res.status(400).json({ error: 'Missing or invalid shop parameter. Must be yourstore.myshopify.com' });
  }

  const nonce = generateNonce();
  // Store nonce in a signed cookie (expires in 10 min)
  res.cookie('shopify_nonce', nonce, { signed: true, httpOnly: true, maxAge: 600000, sameSite: 'lax' });

  const installUrl =
    `https://${shop}/admin/oauth/authorize` +
    `?client_id=${SHOPIFY_API_KEY}` +
    `&scope=${SCOPES}` +
    `&redirect_uri=${APP_URL}/shopify/callback` +
    `&state=${nonce}` +
    `&grant_options[]=value`;

  res.redirect(installUrl);
});

/**
 * STEP 2 — Callback (exchange code for access token)
 * Shopify redirects here after user approves the app
 */
app.get('/shopify/callback', async (req, res) => {
  const { shop, hmac, code, state } = req.query;

  // 1. Validate nonce
  const savedNonce = req.signedCookies?.shopify_nonce;
  if (!savedNonce || savedNonce !== state) {
    return res.status(403).send('Invalid state parameter. Please try connecting again.');
  }

  // 2. Validate HMAC
  if (!validateHmac(req.query)) {
    return res.status(403).send('HMAC validation failed.');
  }

  // 3. Exchange code for access token
  try {
    const tokenRes = await fetch(`https://${shop}/admin/oauth/access_token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: SHOPIFY_API_KEY, client_secret: SHOPIFY_API_SECRET, code }),
    });
    const tokenData = await tokenRes.json();

    if (!tokenData.access_token) throw new Error(tokenData.error_description || 'Failed to get access token');

    // 4. Get shop info
    const shopRes = await fetch(`https://${shop}/admin/api/2024-01/shop.json`, {
      headers: { 'X-Shopify-Access-Token': tokenData.access_token },
    });
    const shopData = await shopRes.json();

    // 5. Store token
    tokenStore.set(shop, {
      accessToken: tokenData.access_token,
      installedAt: new Date().toISOString(),
      shop: shopData.shop || { myshopify_domain: shop },
    });

    // 6. Set session cookie
    res.cookie('shop_session', shop, {
      signed: true, httpOnly: true,
      maxAge: 30 * 24 * 60 * 60 * 1000, // 30 days
      sameSite: 'lax',
    });
    res.clearCookie('shopify_nonce');

    // 7. Redirect back to frontend with success
    return res.redirect(`${FRONTEND_URL}#shopify-connected?shop=${encodeURIComponent(shop)}`);

  } catch (err) {
    console.error('Callback error:', err);
    return res.redirect(`${FRONTEND_URL}#shopify-error?message=${encodeURIComponent(err.message)}`);
  }
});

/**
 * SESSION CHECK — Is this browser's shop still connected?
 * Frontend calls: GET /shopify/session
 * Returns: { connected: true/false, shop: "...", storeName: "..." }
 */
app.get('/shopify/session', (req, res) => {
  const shop = shopSession(req);
  if (!shop || !tokenStore.has(shop)) {
    return res.json({ connected: false });
  }
  const entry = tokenStore.get(shop);
  res.json({
    connected: true,
    shop,
    storeName: entry.shop?.name || shop,
    currency: entry.shop?.currency || 'INR',
    installedAt: entry.installedAt,
  });
});

/**
 * API PROXY — Forward GraphQL queries to Shopify
 * Frontend calls: POST /shopify/api  { query: "...", variables: {...} }
 * Server adds the access token and proxies to Shopify GraphQL API
 * Token NEVER leaves the server
 */
app.post('/shopify/api', async (req, res) => {
  const shop = shopSession(req);
  if (!shop || !tokenStore.has(shop)) {
    return res.status(401).json({ error: 'Not authenticated. Please connect your store.' });
  }

  const { query, variables } = req.body;
  if (!query) return res.status(400).json({ error: 'Missing GraphQL query' });

  const entry = tokenStore.get(shop);

  try {
    const shopifyRes = await fetch(`https://${shop}/admin/api/2024-01/graphql.json`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Access-Token': entry.accessToken,
      },
      body: JSON.stringify({ query, variables }),
    });
    const data = await shopifyRes.json();
    res.json(data);
  } catch (err) {
    console.error('API proxy error:', err);
    res.status(500).json({ error: 'Failed to fetch from Shopify: ' + err.message });
  }
});

/**
 * DISCONNECT — Remove stored token and clear session
 */
app.post('/shopify/disconnect', (req, res) => {
  const shop = shopSession(req);
  if (shop) tokenStore.delete(shop);
  res.clearCookie('shop_session');
  res.json({ success: true });
});

// ── Start server ───────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n✅ SellerOps AI — Shopify Backend running on port ${PORT}`);
  console.log(`   Install URL: ${APP_URL}/shopify/install?shop=yourstore.myshopify.com`);
  console.log(`   Callback URL to register in Shopify Partner Dashboard:`);
  console.log(`   ${APP_URL}/shopify/callback\n`);
});
