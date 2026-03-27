// ================================================================
//  CommentIQ — server.js
//  Stack: Node.js + Express + Claude AI + Razorpay + PostgreSQL
//  Hosted on Render (free tier)
// ================================================================

require('dotenv').config();

const express   = require('express');
const cors      = require('cors');
const bcrypt    = require('bcryptjs');
const jwt       = require('jsonwebtoken');
const crypto    = require('crypto');
const { Pool }  = require('pg');
const Anthropic = require('@anthropic-ai/sdk');
const Razorpay  = require('razorpay');
const path      = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Clients ───────────────────────────────────────────────────────
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

const razorpay = new Razorpay({
  key_id:     process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});

const JWT_SECRET = process.env.JWT_SECRET;

// ── PostgreSQL (DATABASE_URL injected by Render automatically) ────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

// ── Middleware ────────────────────────────────────────────────────
app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── Create tables on first boot ───────────────────────────────────
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id            SERIAL PRIMARY KEY,
      name          TEXT    NOT NULL,
      email         TEXT    UNIQUE NOT NULL,
      password_hash TEXT    NOT NULL,
      platform      TEXT    DEFAULT 'instagram',
      created_at    TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS subscriptions (
      id                   SERIAL PRIMARY KEY,
      user_id              INTEGER UNIQUE NOT NULL REFERENCES users(id),
      plan                 TEXT    DEFAULT 'free',
      razorpay_order_id    TEXT,
      razorpay_payment_id  TEXT,
      razorpay_signature   TEXT,
      status               TEXT    DEFAULT 'active',
      current_period_end   TIMESTAMP,
      created_at           TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS analyses (
      id            SERIAL PRIMARY KEY,
      user_id       INTEGER NOT NULL REFERENCES users(id),
      platform      TEXT,
      source        TEXT    DEFAULT 'paste',
      source_url    TEXT,
      comment_count INTEGER,
      themes        TEXT,
      ideas         TEXT,
      created_at    TIMESTAMP DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS saved_ideas (
      id          SERIAL PRIMARY KEY,
      user_id     INTEGER NOT NULL REFERENCES users(id),
      analysis_id INTEGER,
      title       TEXT,
      type        TEXT,
      description TEXT,
      hooks       TEXT,
      demand      TEXT,
      created_at  TIMESTAMP DEFAULT NOW()
    );
  `);
  console.log('✅  Database tables ready');
}

// ── Usage tracking ────────────────────────────────────────────────
const usageMap = new Map();
function monthKey(userId) { const d = new Date(); return `${userId}-${d.getFullYear()}-${d.getMonth()}`; }
function getUsage(userId, plan) {
  const used  = usageMap.get(monthKey(userId)) || 0;
  const limit = plan === 'free' ? 5 : 99999;
  return { used, limit, allowed: used < limit };
}
function bumpUsage(userId) { const k = monthKey(userId); usageMap.set(k, (usageMap.get(k) || 0) + 1); }

// ── Auth middleware ───────────────────────────────────────────────
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Token invalid or expired' }); }
}

// ════════════════════════════════════════════════════════════════
//  AUTH
// ════════════════════════════════════════════════════════════════

app.post('/api/auth/signup', async (req, res) => {
  const { name, email, password, platform } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email and password required' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  try {
    const hash   = await bcrypt.hash(password, 10);
    const result = await pool.query('INSERT INTO users (name,email,password_hash,platform) VALUES ($1,$2,$3,$4) RETURNING id', [name, email.toLowerCase(), hash, platform || 'instagram']);
    const userId = result.rows[0].id;
    await pool.query('INSERT INTO subscriptions (user_id,plan) VALUES ($1,$2)', [userId, 'free']);
    const token = jwt.sign({ id: userId, email: email.toLowerCase(), name, plan: 'free' }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: userId, name, email, plan: 'free' } });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Email already registered — please log in' });
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const result = await pool.query('SELECT * FROM users WHERE email=$1', [email.toLowerCase()]);
  const user   = result.rows[0];
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });
  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid email or password' });
  const sub  = await pool.query('SELECT plan FROM subscriptions WHERE user_id=$1', [user.id]);
  const plan = sub.rows[0]?.plan || 'free';
  const token = jwt.sign({ id: user.id, email: user.email, name: user.name, plan }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, plan } });
});

app.get('/api/auth/me', auth, async (req, res) => {
  const user  = await pool.query('SELECT id,name,email,platform,created_at FROM users WHERE id=$1', [req.user.id]);
  const sub   = await pool.query('SELECT plan,status FROM subscriptions WHERE user_id=$1', [req.user.id]);
  const plan  = sub.rows[0]?.plan || 'free';
  res.json({ ...user.rows[0], plan, ...getUsage(req.user.id, plan) });
});

// ════════════════════════════════════════════════════════════════
//  ANALYSE  ← Claude API called here
// ════════════════════════════════════════════════════════════════

app.post('/api/analyse', auth, async (req, res) => {
  const { comments, platform, postDescription, sourceUrl } = req.body;
  if (!comments || !Array.isArray(comments) || comments.length < 2)
    return res.status(400).json({ error: 'Please provide at least 2 comments' });

  const sub   = await pool.query('SELECT plan FROM subscriptions WHERE user_id=$1', [req.user.id]);
  const plan  = sub.rows[0]?.plan || 'free';
  const usage = getUsage(req.user.id, plan);
  if (!usage.allowed)
    return res.status(429).json({ error: `Monthly limit reached (${usage.used}/${usage.limit}). Please upgrade.`, upgrade: true });

  const trimmed  = comments.slice(0, plan === 'free' ? 50 : 500);
  const maxIdeas = plan === 'free' ? 3 : 10;

  try {
    const message = await anthropic.messages.create({
      model:      'claude-sonnet-4-6',
      max_tokens: 2500,
      messages:   [{ role: 'user', content: buildPrompt(trimmed, platform, postDescription, maxIdeas) }]
    });

    const parsed = parseAI(message.content[0].text);
    const ins    = await pool.query(
      'INSERT INTO analyses (user_id,platform,source,source_url,comment_count,themes,ideas) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id',
      [req.user.id, platform||'instagram', sourceUrl?'url':'paste', sourceUrl||null, trimmed.length, JSON.stringify(parsed.themes), JSON.stringify(parsed.ideas)]
    );

    bumpUsage(req.user.id);
    res.json({ analysisId: ins.rows[0].id, themes: parsed.themes, ideas: parsed.ideas, sentiments: parsed.sentiments || defaultSentiments(), commentCount: trimmed.length, usage: getUsage(req.user.id, plan), plan });
  } catch (err) {
    console.error('Claude API error:', err);
    res.status(500).json({ error: 'AI analysis failed. Check ANTHROPIC_API_KEY in environment variables.' });
  }
});

function buildPrompt(comments, platform, context, maxIdeas) {
  return `You are an expert content strategy AI for ${platform||'Instagram/YouTube'} creators.
${context ? `Post context: "${context}"` : ''}
Analyse these ${comments.length} comments and return ONLY valid JSON — no markdown, no extra text:
${comments.map((c,i) => `${i+1}. ${c}`).join('\n')}
Return this exact JSON:
{"themes":[{"emoji":"emoji","label":"max 5 words","count":number,"sentiment":"positive|negative|request|question"}],"sentiments":[{"label":"name","pct":number,"color":"hex"}],"ideas":[{"id":"uid","title":"title","type":"Reel|Post|Carousel|Story","description":"2-3 sentences","commentCount":number,"demand":"🔥 High demand|📈 High saves|✅ Easy win|❤️ Engagement|💰 Revenue","hooks":["hook1","hook2","hook3"],"whyItWorks":"one sentence"}]}
Rules: exactly ${maxIdeas} ideas ordered by demand. 3-6 themes. sentiments: exactly 4 items summing to 100 (Positive reactions, Questions/requests, Wants more, Criticism). Base on ACTUAL comments. Understand Hindi/Hinglish. Return ONLY the JSON.`;
}

function parseAI(text) {
  try { return JSON.parse(text.replace(/```json\n?|\n?```/g,'').trim()); }
  catch { return { themes:[{emoji:'💬',label:'General feedback',count:5,sentiment:'mixed'}], sentiments:defaultSentiments(), ideas:[{id:'fb',type:'Post',title:'Answer your top comments',description:'Turn most-asked questions into dedicated content.',commentCount:5,demand:'✅ Easy win',hooks:['"You asked, I answered..."'],whyItWorks:'Response content builds community loyalty'}] }; }
}
function defaultSentiments() { return [{label:'Positive reactions',pct:45,color:'#34d399'},{label:'Questions / requests',pct:30,color:'#a7a5ff'},{label:'Wants more',pct:18,color:'#ff9dd1'},{label:'Criticism',pct:7,color:'#ff6e84'}]; }

// ════════════════════════════════════════════════════════════════
//  HISTORY & SAVED IDEAS
// ════════════════════════════════════════════════════════════════

app.get('/api/analyses', auth, async (req, res) => {
  const rows = await pool.query('SELECT id,platform,source,source_url,comment_count,themes,created_at FROM analyses WHERE user_id=$1 ORDER BY created_at DESC LIMIT 20', [req.user.id]);
  res.json(rows.rows.map(r => ({ ...r, themes: JSON.parse(r.themes||'[]') })));
});

app.get('/api/analyses/:id', auth, async (req, res) => {
  const row = await pool.query('SELECT * FROM analyses WHERE id=$1 AND user_id=$2', [req.params.id, req.user.id]);
  if (!row.rows[0]) return res.status(404).json({ error: 'Not found' });
  const r = row.rows[0];
  res.json({ ...r, themes: JSON.parse(r.themes||'[]'), ideas: JSON.parse(r.ideas||'[]') });
});

app.post('/api/ideas', auth, async (req, res) => {
  const { analysisId, title, type, description, hooks, demand } = req.body;
  const result = await pool.query('INSERT INTO saved_ideas (user_id,analysis_id,title,type,description,hooks,demand) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id', [req.user.id, analysisId, title, type, description, JSON.stringify(hooks||[]), demand]);
  res.json({ id: result.rows[0].id, saved: true });
});

app.get('/api/ideas', auth, async (req, res) => {
  const rows = await pool.query('SELECT * FROM saved_ideas WHERE user_id=$1 ORDER BY created_at DESC', [req.user.id]);
  res.json(rows.rows.map(r => ({ ...r, hooks: JSON.parse(r.hooks||'[]') })));
});

app.delete('/api/ideas/:id', auth, async (req, res) => {
  await pool.query('DELETE FROM saved_ideas WHERE id=$1 AND user_id=$2', [req.params.id, req.user.id]);
  res.json({ deleted: true });
});

// ════════════════════════════════════════════════════════════════
//  RAZORPAY PAYMENTS
// ════════════════════════════════════════════════════════════════

const PRICES = { pro: 69900, agency: 249900 };

app.post('/api/billing/create-order', auth, async (req, res) => {
  const { plan } = req.body;
  if (!PRICES[plan]) return res.status(400).json({ error: 'Invalid plan' });
  try {
    const order = await razorpay.orders.create({ amount: PRICES[plan], currency: 'INR', receipt: `rcpt_${req.user.id}_${Date.now()}`, notes: { userId: String(req.user.id), plan, email: req.user.email } });
    res.json({ orderId: order.id, amount: order.amount, currency: order.currency, keyId: process.env.RAZORPAY_KEY_ID, plan, userName: req.user.name, userEmail: req.user.email });
  } catch (err) {
    console.error('Razorpay error:', err);
    res.status(500).json({ error: 'Could not create payment order. Check RAZORPAY keys.' });
  }
});

app.post('/api/billing/verify', auth, async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature, plan } = req.body;
  const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET).update(`${razorpay_order_id}|${razorpay_payment_id}`).digest('hex');
  if (expected !== razorpay_signature) return res.status(400).json({ error: 'Payment verification failed' });
  const periodEnd = new Date(); periodEnd.setMonth(periodEnd.getMonth() + 1);
  await pool.query(`INSERT INTO subscriptions (user_id,plan,razorpay_order_id,razorpay_payment_id,razorpay_signature,status,current_period_end) VALUES ($1,$2,$3,$4,$5,'active',$6) ON CONFLICT (user_id) DO UPDATE SET plan=$2,razorpay_order_id=$3,razorpay_payment_id=$4,razorpay_signature=$5,status='active',current_period_end=$6`, [req.user.id, plan, razorpay_order_id, razorpay_payment_id, razorpay_signature, periodEnd]);
  res.json({ success: true, plan });
});

app.get('/api/billing/status', auth, async (req, res) => {
  const sub  = await pool.query('SELECT * FROM subscriptions WHERE user_id=$1', [req.user.id]);
  const plan = sub.rows[0]?.plan || 'free';
  res.json({ plan, status: sub.rows[0]?.status || 'active', periodEnd: sub.rows[0]?.current_period_end, usage: getUsage(req.user.id, plan) });
});

// ── Serve frontend ────────────────────────────────────────────────
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// ── Start ─────────────────────────────────────────────────────────
initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`\n✅  CommentIQ → http://localhost:${PORT}`);
    console.log(`    Claude API  : ${process.env.ANTHROPIC_API_KEY ? '✓' : '✗ MISSING — add to environment variables'}`);
    console.log(`    Razorpay    : ${process.env.RAZORPAY_KEY_ID   ? '✓' : '✗ MISSING — add to environment variables'}`);
    console.log(`    Database    : ${process.env.DATABASE_URL       ? '✓' : '✗ MISSING — add to environment variables'}\n`);
  });
}).catch(err => { console.error('❌  Database failed:', err.message); process.exit(1); });
