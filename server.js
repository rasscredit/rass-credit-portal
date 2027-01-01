'use strict';
/*
 * Rass Credit Client Portal, standalone public version.
 * Single file Express app. SQLite via node:sqlite (built in, Node 22+).
 * Uploaded files live on disk under DATA_DIR/uploads. Email via SMTP env vars.
 * No prices for program tiers anywhere. No owner phone number anywhere.
 * No guaranteed results or score promises anywhere.
 */
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const nodemailer = require('nodemailer');
const { DatabaseSync } = require('node:sqlite');

// ---------- Config ----------
const PORT = parseInt(process.env.PORT || '3000', 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || '';
const OWNER_ALERT_EMAIL = process.env.OWNER_ALERT_EMAIL || 'rasscredit@gmail.com';
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-only-change-me';
const FROM_NAME = process.env.SMTP_FROM_NAME || 'Rass Credit Mission';
const MAX_FILE_BYTES = 25 * 1024 * 1024;

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ---------- Database ----------
const db = new DatabaseSync(path.join(DATA_DIR, 'portal.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT NOT NULL DEFAULT '',
  dob TEXT NOT NULL DEFAULT '',
  ssn_last4 TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL DEFAULT 'tier_1',
  referred_by TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  access_code TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id),
  round INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'collecting',
  ready_at TEXT,
  completed_at TEXT,
  UNIQUE(client_id, round)
);
CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id),
  submission_id INTEGER NOT NULL REFERENCES submissions(id),
  doc_type TEXT NOT NULL,
  original_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS call_bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  date TEXT NOT NULL,
  time_slot TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  message TEXT NOT NULL,
  client_id INTEGER,
  is_read INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS email_notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  to_email TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS password_reset_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id),
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS referral_payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_client_id INTEGER NOT NULL REFERENCES clients(id),
  referred_client_id INTEGER NOT NULL REFERENCES clients(id),
  amount INTEGER NOT NULL DEFAULT 45,
  status TEXT NOT NULL DEFAULT 'owed',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS client_signatures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL UNIQUE REFERENCES clients(id),
  original_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  consent_text TEXT NOT NULL DEFAULT '',
  consented_at TEXT NOT NULL,
  uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS round_proofs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  submission_id INTEGER NOT NULL UNIQUE REFERENCES submissions(id),
  work_items TEXT NOT NULL DEFAULT '',
  tracking TEXT NOT NULL DEFAULT '',
  main_issues TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  client_id INTEGER,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`);

// ---------- Small helpers ----------
const nowIso = () => new Date().toISOString();
const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
function ctDateTime(iso) {
  if (!iso) return '';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Chicago', dateStyle: 'medium', timeStyle: 'short'
  }).format(new Date(iso)) + ' CT';
}
function ctDate(iso) {
  if (!iso) return '';
  return new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Chicago', dateStyle: 'medium'
  }).format(new Date(iso));
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512');
  return `pbkdf2$100000$${salt.toString('hex')}$${hash.toString('hex')}`;
}
function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
    const iterations = parseInt(parts[1], 10);
    const salt = Buffer.from(parts[2], 'hex');
    const expected = Buffer.from(parts[3], 'hex');
    const actual = crypto.pbkdf2Sync(password, salt, iterations, expected.length, 'sha512');
    return crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}
function hashCode(code) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(String(code)).digest('hex');
}
function makeAccessCode() {
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  let out = '';
  const bytes = crypto.randomBytes(10);
  for (let i = 0; i < 10; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

// ---------- One time correction, Jaron Moore updated reports ----------
// Jaron uploaded his fresh Dec 29, 2026 reports into Round 2 while Round 1
// was still only ready, not complete. Move those three reports into Round 1,
// remove the older Round 1 report set and the duplicate Round 2 ID and bill
// copies, and reset Round 2. This only runs while the exact file names from
// that mix up are still in those rounds, so it is safe to leave in place.
(function fixJaronUpdatedReports() {
  try {
    const client = db.prepare('SELECT * FROM clients WHERE email = ?').get('jaron370@gmail.com');
    if (!client) return;
    const round1 = db.prepare('SELECT * FROM submissions WHERE client_id = ? AND round = 1').get(client.id);
    const round2 = db.prepare('SELECT * FROM submissions WHERE client_id = ? AND round = 2').get(client.id);
    if (!round1 || !round2) return;
    const newNames = ['Experian trans 2.0.pdf', 'Experian Fx 2.0.pdf', 'Experian 2.0.pdf'];
    const oldNames = ['Experian EF.pdf', 'Experian EX.pdf', 'Experian 3.pdf'];
    const newDocs = db.prepare(
      'SELECT * FROM documents WHERE client_id = ? AND submission_id = ? AND doc_type = ? AND original_name IN (?, ?, ?)'
    ).all(client.id, round2.id, 'credit_report', ...newNames);
    const oldDocs = db.prepare(
      'SELECT * FROM documents WHERE client_id = ? AND submission_id = ? AND doc_type = ? AND original_name IN (?, ?, ?)'
    ).all(client.id, round1.id, 'credit_report', ...oldNames);
    if (newDocs.length !== 3 || oldDocs.length !== 3) return;
    const removeDoc = (doc) => {
      fs.rmSync(path.join(UPLOAD_DIR, String(client.id), doc.stored_name), { force: true });
      db.prepare('DELETE FROM documents WHERE id = ?').run(doc.id);
    };
    oldDocs.forEach(removeDoc);
    db.prepare('UPDATE documents SET submission_id = ? WHERE client_id = ? AND submission_id = ? AND doc_type = ? AND original_name IN (?, ?, ?)')
      .run(round1.id, client.id, round2.id, 'credit_report', ...newNames);
    db.prepare('SELECT * FROM documents WHERE client_id = ? AND submission_id = ?').all(client.id, round2.id).forEach(removeDoc);
    db.prepare("UPDATE submissions SET status = 'collecting', ready_at = NULL, completed_at = NULL WHERE id = ?").run(round2.id);
    if (round1.status !== 'done') {
      db.prepare("UPDATE submissions SET status = 'ready', ready_at = COALESCE(ready_at, ?) WHERE id = ?").run(nowIso(), round1.id);
    }
    console.log('[fix] Jaron Moore updated reports moved from Round 2 to Round 1, old Round 1 reports removed, Round 2 reset.');
  } catch (err) {
    console.error('[fix] Jaron Moore report correction failed:', err.message || err);
  }
})();

// ---------- Tiers (no prices, ever) ----------
const TIERS = {
  tier_1: { name: 'Tier 1, Basic Credit Education and Improvement', includes: [
    'Credit education in plain words', 'Review of all three credit reports',
    'Dispute rounds as needed', 'Portal and learning access' ] },
  tier_2: { name: 'Tier 2, Rapid Credit Mastery', includes: [
    'Everything in Tier 1', 'Faster round handling',
    'One authorized user tradeline, subject to eligibility and availability' ] },
  tier_3: { name: 'Tier 3, Super Rapid Credit Mastery', includes: [
    'Everything in Tier 2',
    'Two authorized user tradelines, subject to eligibility and availability' ] },
  tier_4: { name: 'Tier 4, Authorized User Tradeline Support', includes: [
    'Tradeline options matched by account age and limit',
    'Subject to eligibility and availability' ] }
};
const DOC_TYPES = {
  credit_report: 'Credit report',
  photo_id: 'Photo ID',
  proof_of_address: 'Proof of address bill',
  other: 'Other file'
};
const ROUND_STATUS_LABEL = {
  collecting: 'Collecting your files', ready: 'Ready for review',
  in_review: 'In review', done: 'Complete'
};

// ---------- Email ----------
const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
let transporter = null;
if (smtpConfigured) {
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: parseInt(process.env.SMTP_PORT || '465', 10),
    secure: String(process.env.SMTP_PORT || '465') === '465',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}
async function sendNotice(kind, toEmail, subject, body) {
  const info = db.prepare(
    'INSERT INTO email_notices (kind, to_email, subject, body, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(kind, toEmail, subject, body, 'queued', nowIso());
  const id = Number(info.lastInsertRowid);
  if (!smtpConfigured) {
    db.prepare("UPDATE email_notices SET status = 'logged' WHERE id = ?").run(id);
    console.log(`[email not configured] notice #${id} kind=${kind} to=${toEmail} subject="${subject}"\n${body}\n[/email]`);
    return { id, status: 'logged' };
  }
  try {
    await transporter.sendMail({
      from: `"${FROM_NAME}" <${process.env.SMTP_USER}>`,
      to: toEmail, subject, text: body
    });
    db.prepare("UPDATE email_notices SET status = 'sent' WHERE id = ?").run(id);
    return { id, status: 'sent' };
  } catch (err) {
    db.prepare("UPDATE email_notices SET status = 'failed', error = ? WHERE id = ?").run(String(err.message || err), id);
    console.error(`[email failed] notice #${id}:`, err.message || err);
    return { id, status: 'failed' };
  }
}
const SIGNATURE_CONSENT_TEXT = 'I consent to Rass Credit Mission placing my signature picture on my credit repair letters and documents prepared for me, including dispute letters to the credit bureaus and letters to collectors and creditors, so they can be mailed with my signature on them. I understand my signature picture will be used only for my credit repair work, stored privately, and seen only by me and the Rass Credit Mission team. I can replace it or remove it at any time.';
function getSignature(clientId) { return db.prepare('SELECT * FROM client_signatures WHERE client_id = ?').get(clientId); }
function getProof(submissionId) { return db.prepare('SELECT * FROM round_proofs WHERE submission_id = ?').get(submissionId); }
function proofLines(text) { return String(text || '').split('\n').map(x => x.trim()).filter(Boolean); }
function proofHtml(proof, round) {
  if (!proof) return '';
  const work = proofLines(proof.work_items);
  const tracking = proofLines(proof.tracking);
  const issues = proofLines(proof.main_issues);
  if (!work.length && !tracking.length && !issues.length) return '';
  const workHtml = work.length ? `<p><strong>Work completed in this round:</strong></p><ul>${work.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
  const trackHtml = tracking.length ? `<p><strong>Your mail tracking numbers:</strong></p><ul>${tracking.map(x => {
    const m = x.match(/\b(\d{16,})\b/);
    return m ? `<li>${esc(x.replace(m[1], '').replace(/[:\s]+$/, ''))}: <a href="https://tools.usps.com/go/TrackConfirmAction?tLabels=${m[1]}" target="_blank" rel="noopener">${esc(m[1])}</a></li>` : `<li>${esc(x)}</li>`;
  }).join('')}</ul>` : '';
  const issuesHtml = issues.length ? `<p><strong>The main issues holding your credit back in this round:</strong></p><ul>${issues.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
  return `<div class="proof"><h4>Proof of work, Round ${round}</h4>${workHtml}${trackHtml}${issuesHtml}<p class="hint">Questions about any of this? Book a free call on the Book a Call page.</p></div>`;
}
function notifyOwner(kind, message, clientId) {
  db.prepare('INSERT INTO notifications (kind, message, client_id, created_at) VALUES (?, ?, ?, ?)')
    .run(kind, message, clientId || null, nowIso());
}

// ---------- App and sessions ----------
const app = express();
app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}
function currentSession(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const row = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  return row;
}
function startSession(res, role, clientId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 1000 * 60 * 60 * 24 * 7).toISOString();
  db.prepare('INSERT INTO sessions (token, role, client_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(token, role, clientId || null, expires, nowIso());
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 7}`);
}
function endSession(req, res) {
  const token = parseCookies(req).sid;
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
}
function requireClient(req, res, next) {
  const s = currentSession(req);
  if (!s || s.role !== 'client' || !s.client_id) return res.redirect('/login');
  req.clientId = s.client_id;
  next();
}
function requireOwner(req, res, next) {
  const s = currentSession(req);
  if (!s || s.role !== 'owner') return res.redirect('/owner/login');
  next();
}

// ---------- Page layout ----------
function layout(title, body, opts = {}) {
  const nav = opts.owner
    ? `<a href="/owner">Owner Home</a><a href="/">Client Site</a>`
    : `<a href="/">Home</a><a href="/learn">Learn</a><a href="/reports">Get Your Reports</a><a href="/optout">Opt Out</a><a href="/book">Book a Free Call</a><a href="/portal">My File</a>`;
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} | Rass Credit Mission</title>
<link rel="stylesheet" href="/style.css"></head>
<body>
<header class="site"><div class="wrap">
<a class="brand" href="/">Rass Credit <span>Mission</span></a>
<span class="tagline">Rebuild. Educate. Elevate.</span>
<nav class="main">${nav}</nav>
</div></header>
<main class="wrap">${body}</main>
<footer class="site"><div class="wrap">
Rass Credit Mission. Credit education and credit improvement help, in plain words.<br>
We never promise a specific score increase, a guaranteed approval, or a guaranteed removal. Nobody can promise that, and anyone who does is not being straight with you.
</div></footer>
</body></html>`;
}
function flash(query) {
  if (query.ok) return `<div class="msg ok">${esc(query.ok)}</div>`;
  if (query.err) return `<div class="msg err">${esc(query.err)}</div>`;
  return '';
}

// ---------- Public pages ----------
app.get('/', (req, res) => {
  res.send(layout('Home', `
  <div class="hero">
    <h1>Take control of your credit, one simple step at a time.</h1>
    <p>This is your private client portal. Upload your credit reports and documents, follow your rounds, learn the basics, and book a free 10 minute call when you need one.</p>
    <div class="big-actions">
      <a class="btn" href="/signup">Get Started</a>
      <a class="btn navy" href="/login">Client Login</a>
      <a class="btn ghost" href="/book">Book a Free Call</a>
    </div>
  </div>
  <div class="grid">
    <div class="card"><h2>How it works</h2>
      <p>1. Create your free client file and login.<br>
      2. Upload your three credit reports, your photo ID, and a bill with your address on it.<br>
      3. Tap I am Ready on Round 1. We get an alert and go to work.<br>
      4. When a round is done, we mark it Complete and email you. Upload fresh reports for the next round.</p></div>
    <div class="card"><h2>Your file stays private</h2>
      <p>Only you and the owner can see your file. Never send your ID or credit reports by text, social media, or regular email. Upload them here, where they belong.</p></div>
    <div class="card"><h2>Learn the basics</h2>
      <p>Short, simple lessons on how credit works, what helps, and what hurts. Start with the Learn page, it takes a few minutes.</p>
      <p><a class="btn small navy" href="/learn">Open Learn</a></p></div>
  </div>`));
});

app.get('/learn', (req, res) => {
  res.send(layout('Learn', `
  <div class="card"><h2>Learn, the super simple basics</h2>
  <h3>Did you know?</h3>
  <ul class="plain">
    <li>Your credit report and your credit score are two different things. The report is the full list. The score is a number made from that list.</li>
    <li>There are three big credit bureaus: Experian, Equifax, and TransUnion. Each one can hold a different report on you.</li>
    <li>Paying on time is the single biggest thing that helps your credit over time.</li>
    <li>Using a small part of your credit card limit helps more than using almost all of it.</li>
    <li>Most negative items fall off a report after about 7 years. Bankruptcy can stay up to 10 years.</li>
    <li>You can see your own reports free every week at AnnualCreditReport.com. Checking your own credit does not hurt it.</li>
    <li>Wrong information on a report can be disputed. That is your legal right, and it is free to do yourself.</li>
    <li>Closing your oldest card can shorten your credit history. Think twice before closing old cards.</li>
  </ul>
  <h3>Do this</h3>
  <ul class="plain">
    <li>Pay every bill on time, every time. Set up autopay for at least the minimum.</li>
    <li>Keep credit card balances low compared to the limit.</li>
    <li>Check all three reports for mistakes, wrong addresses, and accounts that are not yours.</li>
    <li>Keep paperwork. Save letters from bureaus and collectors.</li>
    <li>Upload fresh reports when a new round starts, so the work is based on what is current.</li>
  </ul>
  <h3>Do not do this</h3>
  <ul class="plain">
    <li>Do not pay anybody who promises a set score increase or guaranteed deletions. Nobody can promise that.</li>
    <li>Do not share your credit site passwords with anyone, including us. We will never ask for them.</li>
    <li>Do not open a bunch of new cards at one time just to chase a score.</li>
    <li>Do not ignore a letter about your credit. Bring it to us instead.</li>
    <li>Do not use a fake Social Security number or someone else's number, ever. That is fraud.</li>
  </ul>
  <h3>Quick tips</h3>
  <ul class="plain">
    <li>Pay cards down right before the statement closes if you can, so a lower balance gets reported.</li>
    <li>Ask a family member with a strong, old card about authorized user options only if everyone understands the risk. It is never guaranteed to help.</li>
    <li>Small steady habits beat one big move. On time, low balance, every month.</li>
  </ul></div>`));
});

app.get('/reports', (req, res) => {
  res.send(layout('Get Your Credit Reports', `
  <div class="card"><h2>Get your credit reports, step by step</h2>
  <p>We need all three bureau reports to work your file: Experian, Equifax, and TransUnion. Pick one way below, download your reports as PDF files, then upload them in your portal file in the right round.</p>
  <p class="hint">Prices checked December 2026. Prices can change, so confirm the price on the site when you sign up. One honest note first: the same reports are also free every week at <a href="https://www.annualcreditreport.com" target="_blank" rel="noopener">AnnualCreditReport.com</a>, the official free site.</p>

  <h3>Way 1, Experian.com</h3>
  <p><strong>Cost:</strong> the free account only shows your Experian report. For all 3 bureaus you need the Premium membership, $24.99 a month after a 7 day free trial. Inside Premium, the full 3 bureau report refreshes once a quarter.</p>
  <ol class="steps">
    <li>Go to experian.com and create an account.</li>
    <li>Choose the Premium membership.</li>
    <li>Sign in and open the credit reports section.</li>
    <li>Open each report: Experian, Equifax, and TransUnion.</li>
    <li>Download or print each one to a PDF file and save it.</li>
    <li>Come back to this portal, open My File, and upload each PDF in the right round.</li>
    <li>Never share your Experian password with anybody, including us.</li>
  </ol>

  <h3>Way 2, IdentityIQ.com</h3>
  <p><strong>Cost:</strong> Secure Pro is $21.49 a month and gives 3 bureau reports twice a year. Secure Max is $31.49 a month and gives 3 bureau reports every month, which is the better one for round updates. Careful: the homepage trial offer can renew at $34.99 a month, so confirm the plan name and the price at checkout.</p>
  <ol class="steps">
    <li>Go to identityiq.com and pick Secure Max or Secure Pro.</li>
    <li>Create your account and sign in.</li>
    <li>Open Credit Reports.</li>
    <li>Download the 3 bureau report as a PDF file and save it.</li>
    <li>Come back to this portal, open My File, and upload it in the right round.</li>
    <li>Never share your IdentityIQ password with anybody, including us.</li>
  </ol></div>`));
});

app.get('/optout', (req, res) => {
  res.send(layout('Opt Out of Third Parties', `
  <div class="card"><h2>Opt out of third parties</h2>
  <p>Companies sell and share your information for marketing and data lists. Opting out and freezing your credit makes it harder for strangers to open accounts in your name and cuts down junk offers. Do these one at a time, and keep any confirmation page or letter.</p>

  <h3>Stop preapproved credit and insurance offers</h3>
  <ol class="steps">
    <li>Go to <a href="https://www.optoutprescreen.com" target="_blank" rel="noopener">OptOutPrescreen.com</a>, the official site run for the bureaus.</li>
    <li>Choose opt out for 5 years online, or print the form to opt out for good by mail.</li>
  </ol>

  <h3>Stop telemarketing calls</h3>
  <ol class="steps">
    <li>Go to <a href="https://www.donotcall.gov" target="_blank" rel="noopener">DoNotCall.gov</a> and register your phone number.</li>
    <li>Confirm from the email they send you within 72 hours.</li>
  </ol>

  <h3>Cut junk mail and data sharing</h3>
  <ol class="steps">
    <li>Go to <a href="https://dmachoice.org" target="_blank" rel="noopener">DMAchoice.org</a> and create an account.</li>
    <li>Opt out of the mail categories you do not want. There is a small fee for the online option.</li>
  </ol>

  <h3>Freeze your credit at all three bureaus (free)</h3>
  <p>A freeze blocks new accounts in your name until you lift it with your PIN or password. Keep those PINs somewhere safe, and never share them with us.</p>
  <ol class="steps">
    <li>Experian: <a href="https://www.experian.com/freeze/center.html" target="_blank" rel="noopener">experian.com/freeze</a>, create an account and turn the freeze on.</li>
    <li>Equifax: <a href="https://www.equifax.com/personal/credit-report-services/credit-freeze/" target="_blank" rel="noopener">equifax.com credit freeze page</a>, create an account and turn the freeze on.</li>
    <li>TransUnion: <a href="https://www.transunion.com/credit-freeze" target="_blank" rel="noopener">transunion.com/credit-freeze</a>, create an account and turn the freeze on.</li>
    <li>Also worth doing: Innovis at <a href="https://www.innovis.com/personal/securityFreeze" target="_blank" rel="noopener">innovis.com</a> and ChexSystems at <a href="https://www.chexsystems.com/security-freeze" target="_blank" rel="noopener">chexsystems.com</a>, which covers bank account openings.</li>
  </ol>

  <h3>Watch your free reports</h3>
  <ol class="steps">
    <li>Go to <a href="https://www.annualcreditreport.com" target="_blank" rel="noopener">AnnualCreditReport.com</a> every so often and pull all three reports free.</li>
    <li>Look for accounts you do not know, wrong addresses, and wrong late payments. Upload anything new in your portal file.</li>
  </ol></div>`));
});

// ---------- Client auth ----------
function tierOptions(selected) {
  return Object.entries(TIERS).map(([key, t]) => `
    <div class="tier ${selected === key ? 'sel' : ''}">
      <label style="margin:0"><input type="radio" name="tier" value="${key}" style="width:auto" ${selected === key ? 'checked' : ''}> ${esc(t.name)}</label>
      <ul>${t.includes.map(i => `<li>${esc(i)}</li>`).join('')}</ul>
    </div>`).join('');
}

app.get('/signup', (req, res) => {
  res.send(layout('Get Started', `${flash(req.query)}
  <div class="card"><h2>Create your client file</h2>
  <p>Fill this in one time. You will pick a password for your login and get a private access code as a backup way in. Write the access code down somewhere safe.</p>
  <form method="post" action="/signup">
    <label>Full name</label><input name="full_name" required autocomplete="name">
    <label>Email (this is your login)</label><input name="email" type="email" required autocomplete="email">
    <label>Phone number</label><input name="phone" required autocomplete="tel">
    <label>Date of birth</label><input name="dob" placeholder="MM/DD/YYYY" required>
    <label>Last 4 of your Social Security number only</label><input name="ssn_last4" maxlength="4" inputmode="numeric" required>
    <p class="hint">Last 4 only. Never type your full Social Security number here.</p>
    <label>Mailing address</label><textarea name="address" rows="2" required></textarea>
    <label>Pick the program you want (no prices, pick what fits, you can talk it over on your free call)</label>
    <div class="grid">${tierOptions('tier_1')}</div>
    <label>Who referred you? (name, if somebody sent you)</label><input name="referred_by">
    <label>Create a password (at least 8 characters)</label><input name="password" type="password" minlength="8" required autocomplete="new-password">
    <label>Type the password again</label><input name="password2" type="password" minlength="8" required autocomplete="new-password">
    <p style="margin-top:20px"><button class="btn" type="submit">Create My File</button></p>
  </form></div>`));
});

app.post('/signup', (req, res) => {
  const b = req.body;
  const email = String(b.email || '').trim().toLowerCase();
  const fail = (m) => res.redirect('/signup?err=' + encodeURIComponent(m));
  if (!b.full_name || !email || !b.phone) return fail('Please fill in your name, email, and phone number.');
  if (!/^\d{4}$/.test(String(b.ssn_last4 || ''))) return fail('Last 4 of Social means exactly 4 numbers.');
  if (!TIERS[b.tier]) return fail('Please pick a program.');
  if (!b.password || b.password.length < 8) return fail('Your password needs at least 8 characters.');
  if (b.password !== b.password2) return fail('The two passwords do not match. Type them again.');
  if (db.prepare('SELECT id FROM clients WHERE email = ?').get(email)) {
    return fail('That email already has a file. Use Client Login, or Forgot Password if you need a new password.');
  }
  const accessCode = makeAccessCode();
  const info = db.prepare(`INSERT INTO clients
    (full_name, email, phone, dob, ssn_last4, address, tier, referred_by, password_hash, access_code, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(String(b.full_name).trim(), email, String(b.phone).trim(), String(b.dob || '').trim(),
      String(b.ssn_last4), String(b.address || '').trim(), b.tier, String(b.referred_by || '').trim(),
      hashPassword(b.password), accessCode, nowIso());
  const clientId = Number(info.lastInsertRowid);
  const insSub = db.prepare('INSERT INTO submissions (client_id, round, status) VALUES (?, ?, ?)');
  for (const r of [1, 2, 3]) insSub.run(clientId, r, 'collecting');
  // Referral match: a referrer name that matches a client already on file earns that client a $45 referral fee owed.
  const refName = String(b.referred_by || '').trim().toLowerCase();
  if (refName) {
    const referrer = db.prepare('SELECT * FROM clients WHERE lower(trim(full_name)) = ? AND id != ?').get(refName, clientId);
    if (referrer) {
      db.prepare('INSERT INTO referral_payments (referrer_client_id, referred_client_id, amount, status, created_at) VALUES (?, ?, 45, ?, ?)')
        .run(referrer.id, clientId, 'owed', nowIso());
      notifyOwner('referral', `New referral: ${b.full_name} named ${referrer.full_name}. $45 referral fee owed to ${referrer.full_name}.`, referrer.id);
    }
  }
  notifyOwner('new_client', `New client file: ${b.full_name} (${TIERS[b.tier].name}).`, clientId);
  startSession(res, 'client', clientId);
  res.redirect('/portal?ok=' + encodeURIComponent(`Your file is open. Your private access code is ${accessCode}. Write it down, it is your backup way in.`));
});

app.get('/login', (req, res) => {
  res.send(layout('Client Login', `${flash(req.query)}
  <div class="card"><h2>Client login</h2>
  <form method="post" action="/login">
    <label>Email</label><input name="email" type="email" required autocomplete="email">
    <label>Password</label><input name="password" type="password" required autocomplete="current-password">
    <p style="margin-top:18px"><button class="btn" type="submit">Sign In</button></p>
  </form>
  <p><a href="/forgot">Forgot your password?</a></p>
  <hr>
  <h3>No password handy? Use your access code</h3>
  <form method="post" action="/login-code">
    <label>Email</label><input name="email" type="email" required>
    <label>Private access code</label><input name="access_code" required>
    <p style="margin-top:14px"><button class="btn ghost" type="submit">Sign In With Access Code</button></p>
  </form>
  <p class="hint">New here? <a href="/signup">Create your client file</a>.</p></div>`));
});

app.post('/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const client = db.prepare('SELECT * FROM clients WHERE email = ?').get(email);
  if (!client || !verifyPassword(String(req.body.password || ''), client.password_hash)) {
    return res.redirect('/login?err=' + encodeURIComponent('That email and password do not match. Try again, or use Forgot Password.'));
  }
  startSession(res, 'client', client.id);
  res.redirect('/portal');
});

app.post('/login-code', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.access_code || '').trim().toUpperCase();
  const client = db.prepare('SELECT * FROM clients WHERE email = ?').get(email);
  if (!client || client.access_code !== code) {
    return res.redirect('/login?err=' + encodeURIComponent('That email and access code do not match.'));
  }
  startSession(res, 'client', client.id);
  res.redirect('/portal');
});

app.post('/logout', (req, res) => { endSession(req, res); res.redirect('/'); });

// ---------- Forgot password ----------
app.get('/forgot', (req, res) => {
  res.send(layout('Forgot Password', `${flash(req.query)}
  <div class="card"><h2>Forgot your password?</h2>
  <p>Type the email on your file. If that email is on file, we email you a 6 digit code. The code works for about 30 minutes and can be used one time. Then you pick a new password.</p>
  <form method="post" action="/forgot">
    <label>Email on your file</label><input name="email" type="email" required>
    <p style="margin-top:16px"><button class="btn" type="submit">Email Me a Code</button></p>
  </form>
  <p class="hint">Got a code already? <a href="/reset">Enter it here</a>.</p></div>`));
});

app.post('/forgot', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const client = db.prepare('SELECT * FROM clients WHERE email = ?').get(email);
  if (client) {
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    const expires = new Date(Date.now() + 30 * 60 * 1000).toISOString();
    db.prepare('UPDATE password_reset_codes SET used = 1 WHERE client_id = ? AND used = 0').run(client.id);
    db.prepare('INSERT INTO password_reset_codes (client_id, code_hash, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)')
      .run(client.id, hashCode(code), expires, nowIso());
    await sendNotice('password_reset', client.email, 'Your password reset code, Rass Credit Mission',
      `Rass Credit Mission\n\nYour one time password reset code is: ${code}\n\nIt works for about 30 minutes and can be used one time. Enter it on the portal reset page and pick a new password.\n\nIf you did not ask for this code, ignore this email. Your password has not changed.\n\nRass Credit Mission`);
  }
  // Same answer either way, so nobody can use this page to check who is a client.
  res.redirect('/reset?ok=' + encodeURIComponent('If that email is on file, your code is on its way. Check your inbox, then enter the code below.'));
});

app.get('/reset', (req, res) => {
  res.send(layout('Reset Password', `${flash(req.query)}
  <div class="card"><h2>Enter your code and pick a new password</h2>
  <form method="post" action="/reset">
    <label>Email on your file</label><input name="email" type="email" required>
    <label>6 digit code from the email</label><input name="code" maxlength="6" inputmode="numeric" required>
    <label>New password (at least 8 characters)</label><input name="password" type="password" minlength="8" required autocomplete="new-password">
    <label>Type the new password again</label><input name="password2" type="password" minlength="8" required autocomplete="new-password">
    <p style="margin-top:16px"><button class="btn" type="submit">Set My New Password</button></p>
  </form></div>`));
});

app.post('/reset', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.code || '').trim();
  const fail = (m) => res.redirect('/reset?err=' + encodeURIComponent(m));
  if (!req.body.password || req.body.password.length < 8) return fail('Your new password needs at least 8 characters.');
  if (req.body.password !== req.body.password2) return fail('The two passwords do not match.');
  const client = db.prepare('SELECT * FROM clients WHERE email = ?').get(email);
  if (!client) return fail('That code does not work. Check the email and code and try again, or ask for a new code.');
  const row = db.prepare('SELECT * FROM password_reset_codes WHERE client_id = ? AND used = 0 ORDER BY id DESC').get(client.id);
  if (!row || row.code_hash !== hashCode(code) || new Date(row.expires_at).getTime() < Date.now()) {
    return fail('That code does not work. It may be wrong, expired, or already used. Ask for a new code on the Forgot Password page.');
  }
  db.prepare('UPDATE password_reset_codes SET used = 1 WHERE id = ?').run(row.id);
  db.prepare('UPDATE clients SET password_hash = ? WHERE id = ?').run(hashPassword(req.body.password), client.id);
  res.redirect('/login?ok=' + encodeURIComponent('Your new password is set. Sign in with it now.'));
});

// ---------- Client file ----------
const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      const dir = path.join(UPLOAD_DIR, String(req.clientId));
      fs.mkdirSync(dir, { recursive: true });
      cb(null, dir);
    },
    filename: (req, file, cb) => {
      const safe = path.basename(file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
      cb(null, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${safe}`);
    }
  }),
  limits: { fileSize: MAX_FILE_BYTES },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const okTypes = ['.pdf', '.jpg', '.jpeg', '.png'];
    if (okTypes.includes(ext)) return cb(null, true);
    cb(new Error('Only PDF, JPG, and PNG files are allowed.'));
  }
});

function getClient(id) { return db.prepare('SELECT * FROM clients WHERE id = ?').get(id); }
function getSubmissions(clientId) {
  return db.prepare('SELECT * FROM submissions WHERE client_id = ? ORDER BY round').all(clientId);
}
function getDocuments(submissionId) {
  return db.prepare('SELECT * FROM documents WHERE submission_id = ? ORDER BY uploaded_at').all(submissionId);
}
function isRoundUnlocked(sub) {
  if (!sub || sub.round === 1) return true;
  const prev = db.prepare('SELECT * FROM submissions WHERE client_id = ? AND round = ?').get(sub.client_id, sub.round - 1);
  return Boolean(prev && prev.status === 'done');
}

app.get('/portal', requireClient, (req, res) => {
  const client = getClient(req.clientId);
  const subs = getSubmissions(client.id);
  const sig = getSignature(client.id);
  const sigForm = `
      <form method="post" action="/portal/signature" enctype="multipart/form-data">
        <label>Pick the picture of your signature (JPG or PNG, up to 25 MB)</label>
        <input type="file" name="file" accept=".jpg,.jpeg,.png" required>
        <label style="display:block;margin-top:12px"><input type="checkbox" name="consent" value="yes" required style="width:auto;margin-right:8px">${esc(SIGNATURE_CONSENT_TEXT)}</label>
        <p style="margin-top:12px"><button class="btn small navy" type="submit">${sig ? 'Replace My Signature' : 'Save My Signature'}</button></p>
      </form>`;
  const signatureHtml = `
  <div class="card"><h2>Your Signature, For Your Letters</h2>
  <p>We prepare your dispute letters for you. If you give us a picture of your signature, we can place it on your letters so they go out signed by you, with no printing, signing, and mailing papers back and forth.</p>
  <p><strong>How to make it:</strong> sign your name on a plain white sheet of paper, take a clear photo of it straight on, and upload that photo here.</p>
  <p><strong>What it is used for:</strong> only your credit repair letters and documents we prepare for you, like dispute letters to the credit bureaus and letters to collectors and creditors. It is stored privately. Only you and the owner can see it. You can replace it or remove it at any time.</p>
  ${sig ? `<p><span class="badge done">Signature on file</span> Uploaded ${esc(ctDate(sig.uploaded_at))}. Consent recorded ${esc(ctDateTime(sig.consented_at))}.</p>
  <p><img src="/portal/signature" alt="Your signature on file" style="max-width:320px;max-height:110px;background:#fff;border:1px solid #ccc;padding:6px"></p>
  ${sigForm}
  <form method="post" action="/portal/signature/remove" onsubmit="return confirm('Remove your signature from your file? Your letters would then need your hand signature again.')"><p><button class="btn small danger" type="submit">Remove My Signature</button></p></form>`
    : `<p><span class="badge">No signature on file yet</span></p>${sigForm}`}
  </div>`;
  const roundsHtml = subs.map((s) => {
    const prev = subs.find(x => x.round === s.round - 1);
    const unlocked = s.round === 1 || (prev && prev.status === 'done');
    const docs = getDocuments(s.id);
    const docRows = docs.length
      ? docs.map(d => `<div class="docrow"><span>${esc(DOC_TYPES[d.doc_type] || 'File')}: <a href="/portal/doc/${d.id}">${esc(d.original_name)}</a> <span class="kv">(${Math.max(1, Math.round(d.size / 1024))} KB, ${esc(ctDate(d.uploaded_at))})</span></span>
        ${s.status === 'collecting' && unlocked ? `<form method="post" action="/portal/delete-doc" onsubmit="return confirm('Remove this file?')"><input type="hidden" name="doc_id" value="${d.id}"><button class="btn small danger" type="submit">Remove</button></form>` : ''}</div>`).join('')
      : '<p class="hint">No files yet in this round.</p>';
    const uploadForm = s.status === 'collecting' && unlocked ? `
      <form method="post" action="/portal/upload" enctype="multipart/form-data">
        <input type="hidden" name="submission_id" value="${s.id}">
        <label>What is this file?</label>
        <select name="doc_type">
          <option value="credit_report">Credit report</option>
          <option value="photo_id">Photo ID</option>
          <option value="proof_of_address">Proof of address bill</option>
          <option value="other">Other file</option>
        </select>
        <label>Pick the file (PDF, JPG, or PNG, up to 25 MB)</label>
        <input type="file" name="file" accept=".pdf,.jpg,.jpeg,.png" required>
        <p style="margin-top:12px"><button class="btn small navy" type="submit">Upload File</button></p>
      </form>
      <form method="post" action="/portal/ready" onsubmit="return confirm('Ready means your side of this round is finished. Send it?')">
        <input type="hidden" name="submission_id" value="${s.id}">
        <p><button class="btn" type="submit">I am Ready, Round ${s.round} Is Finished On My Side</button></p>
      </form>` : '';
    const statusNote = s.status === 'done'
      ? `<p><span class="badge done">Complete</span> Finished on ${esc(ctDate(s.completed_at))}.</p>`
      : !unlocked
        ? `<p><span class="badge">Locked</span> This round opens only after the owner marks Round ${s.round - 1} complete.</p>`
        : s.status === 'ready' || s.status === 'in_review'
          ? `<p><span class="badge ready">${esc(ROUND_STATUS_LABEL[s.status])}</span> You marked this round ready on ${esc(ctDateTime(s.ready_at))}. It is with us now.</p>`
          : `<p><span class="badge">Collecting your files</span></p>`;
    const proofBlock = s.status === 'done' ? proofHtml(getProof(s.id), s.round) : '';
    return `<div class="round"><h3>Round ${s.round}</h3>${statusNote}${docRows}${uploadForm}${proofBlock}</div>`;
  }).join('');
  res.send(layout('My File', `${flash(req.query)}
  <div class="card"><h2>My File, ${esc(client.full_name)}</h2>
  <p class="kv">File number ${client.id} &nbsp;|&nbsp; ${esc(TIERS[client.tier] ? TIERS[client.tier].name : '')} &nbsp;|&nbsp; ${esc(client.email)}</p>
  <p>Upload your files round by round. Round 1 needs your three credit reports, your photo ID, and a bill with your address on it. When your side of a round is done, tap I am Ready. You get a receipt email listing everything you sent, and we get an alert to go to work. Rounds open in order: the next round stays locked until the owner marks the round before it complete.</p>
  <p class="hint">Need your reports? <a href="/reports">Get your credit reports, step by step</a>. Want to cut junk offers and freeze your credit? <a href="/optout">Opt out page</a>.</p>
  </div>
  ${signatureHtml}
  ${roundsHtml}
  <div class="card"><form method="post" action="/logout"><button class="btn ghost" type="submit">Sign Out</button></form></div>`));
});

app.post('/portal/upload', requireClient, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) return res.redirect('/portal?err=' + encodeURIComponent(err.message || 'That upload did not work.'));
    const sub = db.prepare('SELECT * FROM submissions WHERE id = ? AND client_id = ?').get(req.body.submission_id, req.clientId);
    if (!sub || !req.file) {
      if (req.file) fs.rmSync(req.file.path, { force: true });
      return res.redirect('/portal?err=' + encodeURIComponent('That round is not open for uploads right now.'));
    }
    if (!isRoundUnlocked(sub)) {
      fs.rmSync(req.file.path, { force: true });
      return res.redirect('/portal?err=' + encodeURIComponent(`Round ${sub.round} is locked. It opens only after the owner marks Round ${sub.round - 1} complete.`));
    }
    if (sub.status !== 'collecting') {
      fs.rmSync(req.file.path, { force: true });
      return res.redirect('/portal?err=' + encodeURIComponent('That round is not open for uploads right now.'));
    }
    const docType = DOC_TYPES[req.body.doc_type] ? req.body.doc_type : 'other';
    db.prepare('INSERT INTO documents (client_id, submission_id, doc_type, original_name, stored_name, size, uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(req.clientId, sub.id, docType, req.file.originalname, path.basename(req.file.path), req.file.size, nowIso());
    res.redirect('/portal?ok=' + encodeURIComponent(`Uploaded ${req.file.originalname} to Round ${sub.round}.`));
  });
});

app.post('/portal/signature', requireClient, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) return res.redirect('/portal?err=' + encodeURIComponent(err.message || 'That upload did not work.'));
    if (!req.file) return res.redirect('/portal?err=' + encodeURIComponent('Pick a picture of your signature first.'));
    const ext = path.extname(req.file.originalname).toLowerCase();
    if (!['.jpg', '.jpeg', '.png'].includes(ext)) {
      fs.rmSync(req.file.path, { force: true });
      return res.redirect('/portal?err=' + encodeURIComponent('Your signature needs to be a JPG or PNG picture.'));
    }
    if (req.body.consent !== 'yes') {
      fs.rmSync(req.file.path, { force: true });
      return res.redirect('/portal?err=' + encodeURIComponent('Please check the consent box so we can use your signature on your letters.'));
    }
    const existing = getSignature(req.clientId);
    if (existing) fs.rmSync(path.join(UPLOAD_DIR, String(req.clientId), existing.stored_name), { force: true });
    const ts = nowIso();
    db.prepare(`INSERT INTO client_signatures (client_id, original_name, stored_name, size, consent_text, consented_at, uploaded_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(client_id) DO UPDATE SET original_name = excluded.original_name, stored_name = excluded.stored_name, size = excluded.size, consent_text = excluded.consent_text, consented_at = excluded.consented_at, uploaded_at = excluded.uploaded_at`)
      .run(req.clientId, req.file.originalname, path.basename(req.file.path), req.file.size, SIGNATURE_CONSENT_TEXT, ts, ts);
    const me = getClient(req.clientId);
    notifyOwner('signature', `${me.full_name} ${existing ? 'replaced' : 'uploaded'} a signature picture and consented to its use on their repair letters.`, req.clientId);
    res.redirect('/portal?ok=' + encodeURIComponent('Your signature is saved. We will use it only on your repair letters, as you consented.'));
  });
});

app.get('/portal/signature', requireClient, (req, res) => {
  const sig = getSignature(req.clientId);
  if (!sig) return res.status(404).send('No signature on file');
  const file = path.join(UPLOAD_DIR, String(req.clientId), sig.stored_name);
  if (!fs.existsSync(file)) return res.status(404).send('File missing');
  res.sendFile(file);
});

app.post('/portal/signature/remove', requireClient, (req, res) => {
  const sig = getSignature(req.clientId);
  if (sig) {
    fs.rmSync(path.join(UPLOAD_DIR, String(req.clientId), sig.stored_name), { force: true });
    db.prepare('DELETE FROM client_signatures WHERE client_id = ?').run(req.clientId);
    const me = getClient(req.clientId);
    notifyOwner('signature', `${me.full_name} removed the signature picture from their file.`, req.clientId);
  }
  res.redirect('/portal?ok=' + encodeURIComponent('Your signature was removed from your file.'));
});

app.post('/portal/delete-doc', requireClient, (req, res) => {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ? AND client_id = ?').get(req.body.doc_id, req.clientId);
  if (doc) {
    const sub = db.prepare('SELECT * FROM submissions WHERE id = ?').get(doc.submission_id);
    if (sub && sub.status === 'collecting' && isRoundUnlocked(sub)) {
      fs.rmSync(path.join(UPLOAD_DIR, String(req.clientId), doc.stored_name), { force: true });
      db.prepare('DELETE FROM documents WHERE id = ?').run(doc.id);
      return res.redirect('/portal?ok=' + encodeURIComponent('File removed.'));
    }
  }
  res.redirect('/portal?err=' + encodeURIComponent('That file cannot be removed now.'));
});

app.get('/portal/doc/:id', requireClient, (req, res) => {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ? AND client_id = ?').get(req.params.id, req.clientId);
  if (!doc) return res.status(404).send('Not found');
  const file = path.join(UPLOAD_DIR, String(req.clientId), doc.stored_name);
  if (!fs.existsSync(file)) return res.status(404).send('File missing');
  res.download(file, doc.original_name);
});

app.post('/portal/ready', requireClient, async (req, res) => {
  const client = getClient(req.clientId);
  const sub = db.prepare('SELECT * FROM submissions WHERE id = ? AND client_id = ?').get(req.body.submission_id, req.clientId);
  if (!sub || sub.status !== 'collecting') {
    return res.redirect('/portal?err=' + encodeURIComponent('That round is already sent in.'));
  }
  if (!isRoundUnlocked(sub)) {
    return res.redirect('/portal?err=' + encodeURIComponent(`Round ${sub.round} is locked. It opens only after the owner marks Round ${sub.round - 1} complete.`));
  }
  const readyAt = nowIso();
  db.prepare("UPDATE submissions SET status = 'ready', ready_at = ? WHERE id = ?").run(readyAt, sub.id);
  const docs = getDocuments(sub.id);
  const list = docs.length
    ? docs.map(d => `- ${DOC_TYPES[d.doc_type] || 'File'}: ${d.original_name}`).join('\n')
    : '- No files were uploaded in this round.';
  notifyOwner('ready', `Client ready: ${client.full_name}, Round ${sub.round}.`, client.id);
  await sendNotice('ready', OWNER_ALERT_EMAIL, `Client ready: ${client.full_name}, Round ${sub.round}`,
    `Rass Credit Mission, Client Ready Alert\n\n${client.full_name} finished their side of Round ${sub.round} on ${ctDateTime(readyAt)}.\n\nOpen the owner side of the portal to work the file.\n\nRass Credit Mission`);
  await sendNotice('receipt', client.email, `Your receipt: Round ${sub.round} finished on your side, File #${client.id}, Rass Credit Mission`,
    `Rass Credit Mission\n\nThis is your receipt, ${client.full_name}.\n\nYou finished your side of Round ${sub.round} on ${ctDateTime(readyAt)}.\nFile number: ${client.id}\n\nWhat you sent in this round:\n${list}\n\nYour file is complete on your side and is now with us for review and work. We will email you when this round is complete and tell you the next step.\n\nRass Credit Mission`);
  res.redirect('/portal?ok=' + encodeURIComponent(`Round ${sub.round} is sent in. Your receipt email is on its way to ${client.email}.`));
});

// ---------- Free call scheduler ----------
// Open hours Central: Mon to Fri 12pm to 8pm, Sat 12pm to 5pm, Sun closed. Starts every 30 minutes.
function slotsForDate(dateStr) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr || '')) return { closed: true, slots: [] };
  const day = new Date(dateStr + 'T12:00:00Z').getUTCDay(); // 0 Sun .. 6 Sat
  if (day === 0) return { closed: true, slots: [] };
  const lastStart = day === 6 ? 16.5 : 19.5; // Sat last start 4:30 PM, weekdays 7:30 PM
  const slots = [];
  for (let t = 12; t <= lastStart; t += 0.5) {
    const h24 = Math.floor(t);
    const min = t % 1 ? '30' : '00';
    const ampm = h24 >= 12 ? 'PM' : 'AM';
    const h12 = h24 > 12 ? h24 - 12 : h24;
    slots.push(`${h12}:${min} ${ampm}`);
  }
  return { closed: false, slots };
}

app.get('/book', (req, res) => {
  const todayCT = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Chicago' }).format(new Date());
  res.send(layout('Book a Free Call', `${flash(req.query)}
  <div class="card"><h2>Book a free 10 minute call</h2>
  <p>Pick a day and a time. Open hours, Central Time: Monday to Friday 12pm to 8pm, Saturday 12pm to 5pm, closed Sunday. We call you at the number you give us.</p>
  <form method="post" action="/book">
    <label>Your name</label><input name="full_name" required>
    <label>Your phone number (we call this number)</label><input name="phone" required autocomplete="tel">
    <label>Your email</label><input name="email" type="email" required>
    <label>Day</label><input name="date" type="date" id="bookDate" min="${todayCT}" required>
    <label>Time (Central)</label><select name="time_slot" id="bookSlot"><option value="">Pick a day first</option></select>
    <p style="margin-top:16px"><button class="btn" type="submit">Book My Call</button></p>
  </form></div>
  <script>
  const dateEl = document.getElementById('bookDate');
  const slotEl = document.getElementById('bookSlot');
  async function loadSlots() {
    slotEl.innerHTML = '<option value="">Loading...</option>';
    const r = await fetch('/api/slots?date=' + encodeURIComponent(dateEl.value));
    const data = await r.json();
    if (data.closed) { slotEl.innerHTML = '<option value="">Closed that day, pick another day</option>'; return; }
    if (!data.open.length) { slotEl.innerHTML = '<option value="">All times taken that day</option>'; return; }
    slotEl.innerHTML = data.open.map(s => '<option>' + s + '</option>').join('');
  }
  dateEl.addEventListener('change', loadSlots);
  </script>`));
});

app.get('/api/slots', (req, res) => {
  const { closed, slots } = slotsForDate(String(req.query.date || ''));
  if (closed) return res.json({ closed: true, open: [] });
  const taken = db.prepare("SELECT time_slot FROM call_bookings WHERE date = ? AND status != 'cancelled'").all(String(req.query.date))
    .map(r => r.time_slot);
  res.json({ closed: false, open: slots.filter(s => !taken.includes(s)) });
});

app.post('/book', async (req, res) => {
  const b = req.body;
  const date = String(b.date || '');
  const slot = String(b.time_slot || '');
  const { closed, slots } = slotsForDate(date);
  const fail = (m) => res.redirect('/book?err=' + encodeURIComponent(m));
  if (!b.full_name || !b.phone || !b.email) return fail('Please fill in your name, phone number, and email.');
  if (closed || !slots.includes(slot)) return fail('That day or time is not open. Pick another time.');
  const taken = db.prepare("SELECT id FROM call_bookings WHERE date = ? AND time_slot = ? AND status != 'cancelled'").get(date, slot);
  if (taken) return fail('That time was just taken. Pick another time.');
  const info = db.prepare('INSERT INTO call_bookings (full_name, phone, email, date, time_slot, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(String(b.full_name).trim(), String(b.phone).trim(), String(b.email).trim().toLowerCase(), date, slot, 'requested', nowIso());
  notifyOwner('booking', `Free 10 min call booked: ${b.full_name}, ${date} at ${slot} CT, phone ${b.phone}.`, null);
  await sendNotice('booking', OWNER_ALERT_EMAIL, `Free 10 min call booked: ${b.full_name}, ${date} at ${slot} CT`,
    `Rass Credit Mission, Call Booking Alert\n\nA free 10 minute call was booked.\n\nName: ${b.full_name}\nPhone: ${b.phone}\nEmail: ${b.email}\nWhen: ${date} at ${slot} Central Time\nBooking number: ${Number(info.lastInsertRowid)}\n\nCall them at their number at that time.\n\nRass Credit Mission`);
  res.redirect('/book?ok=' + encodeURIComponent(`You are booked for ${date} at ${slot} Central Time. We will call ${b.phone}.`));
});

// ---------- Owner side ----------
app.get('/owner/login', (req, res) => {
  res.send(layout('Owner Login', `${flash(req.query)}
  <div class="card"><h2>Owner login</h2>
  ${OWNER_PASSWORD ? `<form method="post" action="/owner/login">
    <label>Owner password</label><input name="password" type="password" required autocomplete="current-password">
    <p style="margin-top:16px"><button class="btn" type="submit">Open Owner Side</button></p></form>`
    : '<p>The owner password is not set on this server yet (OWNER_PASSWORD). Set it and restart the app.</p>'}
  </div>`, { owner: true }));
});

app.post('/owner/login', (req, res) => {
  if (!OWNER_PASSWORD) return res.redirect('/owner/login');
  const given = Buffer.from(String(req.body.password || ''));
  const expected = Buffer.from(OWNER_PASSWORD);
  const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected);
  if (!ok) return res.redirect('/owner/login?err=' + encodeURIComponent('That password does not match.'));
  startSession(res, 'owner', null);
  res.redirect('/owner');
});

app.post('/owner/logout', (req, res) => { endSession(req, res); res.redirect('/'); });

app.get('/owner', requireOwner, (req, res) => {
  const clients = db.prepare('SELECT * FROM clients ORDER BY created_at DESC').all();
  const clientRows = clients.map(c => {
    const subs = getSubmissions(c.id);
    const stat = subs.map(s => `R${s.round}: ${ROUND_STATUS_LABEL[s.status]}`).join('<br>');
    return `<tr><td><a href="/owner/client/${c.id}">${esc(c.full_name)}</a><br><span class="kv">File #${c.id}, ${esc(c.email)}<br>${esc(c.phone)}</span></td>
      <td>${esc(TIERS[c.tier] ? TIERS[c.tier].name : c.tier)}</td><td>${stat}</td>
      <td class="kv">${esc(ctDate(c.created_at))}</td></tr>`;
  }).join('') || '<tr><td colspan="4">No clients yet.</td></tr>';
  const bookings = db.prepare('SELECT * FROM call_bookings ORDER BY date, time_slot').all();
  const bookingRows = bookings.map(bk => `<tr><td>${esc(bk.date)}<br>${esc(bk.time_slot)} CT</td>
    <td>${esc(bk.full_name)}<br><span class="kv">${esc(bk.phone)}<br>${esc(bk.email)}</span></td>
    <td><span class="badge">${esc(bk.status)}</span></td>
    <td><form method="post" action="/owner/booking-status">
      <input type="hidden" name="booking_id" value="${bk.id}">
      <select name="status">${['requested', 'confirmed', 'done', 'cancelled'].map(s => `<option ${s === bk.status ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <button class="btn small navy" type="submit" style="margin-top:6px">Save</button></form></td></tr>`).join('')
    || '<tr><td colspan="4">No calls booked yet.</td></tr>';
  const referrals = db.prepare(`SELECT rp.*, a.full_name AS referrer_name, b.full_name AS referred_name
    FROM referral_payments rp JOIN clients a ON a.id = rp.referrer_client_id JOIN clients b ON b.id = rp.referred_client_id
    ORDER BY rp.created_at DESC`).all();
  const totalOwed = referrals.filter(r => r.status === 'owed').reduce((sum, r) => sum + r.amount, 0);
  const referralRows = referrals.map(r => `<tr><td>${esc(r.referrer_name)}</td><td>${esc(r.referred_name)}</td>
    <td>$${r.amount}</td><td><span class="badge">${esc(r.status)}</span></td>
    <td><form method="post" action="/owner/referral-status"><input type="hidden" name="referral_id" value="${r.id}">
      <input type="hidden" name="status" value="${r.status === 'owed' ? 'paid' : 'owed'}">
      <button class="btn small ${r.status === 'owed' ? 'navy' : 'ghost'}" type="submit">${r.status === 'owed' ? 'Mark Paid' : 'Back to Owed'}</button></form></td></tr>`).join('')
    || '<tr><td colspan="5">No referrals yet.</td></tr>';
  const notices = db.prepare('SELECT * FROM email_notices ORDER BY id DESC LIMIT 60').all();
  const noticeRows = notices.map(n => `<tr><td>${n.id}</td><td>${esc(n.kind)}</td><td>${esc(n.to_email)}</td>
    <td>${esc(n.subject)}</td><td><span class="badge">${esc(n.status)}</span>${n.error ? `<br><span class="kv">${esc(n.error)}</span>` : ''}</td>
    <td class="kv">${esc(ctDateTime(n.created_at))}</td></tr>`).join('')
    || '<tr><td colspan="6">No email notices yet.</td></tr>';
  const alerts = db.prepare('SELECT * FROM notifications ORDER BY id DESC LIMIT 25').all();
  const alertRows = alerts.map(a => `<tr><td>${esc(a.kind)}</td><td>${esc(a.message)}</td><td class="kv">${esc(ctDateTime(a.created_at))}</td></tr>`).join('')
    || '<tr><td colspan="3">No alerts yet.</td></tr>';
  res.send(layout('Owner', `${flash(req.query)}
  <div class="card"><h2>Clients</h2>
  <p class="kv">Owner alerts go to ${esc(OWNER_ALERT_EMAIL)}. Email sending is ${smtpConfigured ? 'on (SMTP set)' : 'off (SMTP not set, notices are logged)'}.</p>
  <table><tr><th>Client</th><th>Program</th><th>Rounds</th><th>Joined</th></tr>${clientRows}</table></div>
  <div class="card"><h2>Booked calls</h2><table><tr><th>When</th><th>Caller</th><th>Status</th><th>Set status</th></tr>${bookingRows}</table></div>
  <div class="card"><h2>Referrals, $45 each</h2><p>Total owed right now: <strong>$${totalOwed}</strong></p>
  <table><tr><th>Referrer (gets $45)</th><th>New client</th><th>Fee</th><th>Status</th><th></th></tr>${referralRows}</table></div>
  <div class="card"><h2>Portal alerts</h2><table><tr><th>Kind</th><th>Message</th><th>When</th></tr>${alertRows}</table></div>
  <div class="card"><h2>Email notices</h2><table><tr><th>#</th><th>Kind</th><th>To</th><th>Subject</th><th>Status</th><th>When</th></tr>${noticeRows}</table></div>
  <div class="card"><form method="post" action="/owner/logout"><button class="btn ghost" type="submit">Sign Out</button></form></div>`, { owner: true }));
});

app.get('/owner/client/:id', requireOwner, (req, res) => {
  const client = getClient(req.params.id);
  if (!client) return res.status(404).send('Not found');
  const subs = getSubmissions(client.id);
  const roundsHtml = subs.map(s => {
    const docs = getDocuments(s.id);
    const unlocked = isRoundUnlocked(s);
    const docRows = docs.length
      ? docs.map(d => `<div class="docrow"><span>${esc(DOC_TYPES[d.doc_type] || 'File')}: <a href="/owner/doc/${d.id}">${esc(d.original_name)}</a> <span class="kv">(${esc(ctDateTime(d.uploaded_at))})</span></span></div>`).join('')
      : '<p class="hint">No files in this round.</p>';
    const completeForm = unlocked ? `
      <form method="post" action="/owner/complete" onsubmit="return confirm('Mark Round ${s.round} complete and email the client?')" style="display:inline">
        <input type="hidden" name="submission_id" value="${s.id}">
        <button class="btn small" type="submit">Complete Round ${s.round}</button></form>` : `<span class="badge">Locked</span> <span class="kv">Opens after Round ${s.round - 1} is complete.</span> `;
    const actions = s.status !== 'done' ? `${completeForm}
      <form method="post" action="/owner/round-status" style="display:inline">
        <input type="hidden" name="submission_id" value="${s.id}">
        <select name="status" style="width:auto;display:inline-block">${['collecting', 'ready', 'in_review'].map(x => `<option ${x === s.status ? 'selected' : ''}>${x}</option>`).join('')}</select>
        <button class="btn small ghost" type="submit">Set Status</button></form>`
      : `<p><span class="badge done">Complete</span> ${esc(ctDate(s.completed_at))}</p>`;
    const proof = getProof(s.id);
    const proofForm = `<form method="post" action="/owner/proof" style="margin-top:12px">
      <input type="hidden" name="submission_id" value="${s.id}">
      <p><strong>Proof of work, Round ${s.round}</strong> <span class="kv">The client sees this on their file only after this round is marked complete.</span></p>
      <label>Work completed, one item per line, plain words, no tactics</label>
      <textarea name="work_items" rows="5" style="width:100%">${esc(proof ? proof.work_items : '')}</textarea>
      <label>Tracking numbers, one per line, like Experian: 9214890142980421863032</label>
      <textarea name="tracking" rows="4" style="width:100%">${esc(proof ? proof.tracking : '')}</textarea>
      <label>Main issues holding the client back, one per line</label>
      <textarea name="main_issues" rows="4" style="width:100%">${esc(proof ? proof.main_issues : '')}</textarea>
      <p><button class="btn small navy" type="submit">Save Round ${s.round} Proof</button>${proof ? ` <span class="kv">Last saved ${esc(ctDateTime(proof.updated_at))}</span>` : ''}</p>
    </form>`;
    return `<div class="round"><h3>Round ${s.round}, ${esc(ROUND_STATUS_LABEL[s.status])}</h3>${docRows}<p>${actions}</p>${proofForm}</div>`;
  }).join('');
  const sig = getSignature(client.id);
  const signatureHtml = `
  <div class="card"><h2>Client Signature</h2>
  ${sig ? `<p><span class="badge done">Signature on file</span> Uploaded ${esc(ctDateTime(sig.uploaded_at))}. <a href="/owner/signature/${client.id}">View or download the signature picture</a></p>
  <p><img src="/owner/signature/${client.id}/img" alt="Client signature" style="max-width:320px;max-height:110px;background:#fff;border:1px solid #ccc;padding:6px"></p>
  <p class="kv">Consent recorded ${esc(ctDateTime(sig.consented_at))}. Consent text on file: ${esc(sig.consent_text)}</p>`
    : '<p><span class="badge">No signature on file</span> The client has not uploaded a signature picture yet. Their letters need a hand signature until they do.</p>'}
  </div>`;
  res.send(layout(`Client ${client.full_name}`, `${flash(req.query)}
  <div class="card"><h2>${esc(client.full_name)}, File #${client.id}</h2>
  <p class="kv">Email ${esc(client.email)} &nbsp;|&nbsp; Phone ${esc(client.phone)} &nbsp;|&nbsp; DOB ${esc(client.dob)} &nbsp;|&nbsp; Last 4 ${esc(client.ssn_last4)}<br>
  Address ${esc(client.address)}<br>
  Program ${esc(TIERS[client.tier] ? TIERS[client.tier].name : client.tier)} &nbsp;|&nbsp; Referred by ${esc(client.referred_by || 'nobody')} &nbsp;|&nbsp; Access code ${esc(client.access_code)} &nbsp;|&nbsp; Joined ${esc(ctDateTime(client.created_at))}</p>
  <p><a href="/owner">Back to all clients</a></p></div>
  ${signatureHtml}
  ${roundsHtml}`, { owner: true }));
});

app.get('/owner/signature/:clientId', requireOwner, (req, res) => {
  const sig = getSignature(req.params.clientId);
  if (!sig) return res.status(404).send('No signature on file');
  const file = path.join(UPLOAD_DIR, String(sig.client_id), sig.stored_name);
  if (!fs.existsSync(file)) return res.status(404).send('File missing');
  res.download(file, sig.original_name);
});

app.get('/owner/signature/:clientId/img', requireOwner, (req, res) => {
  const sig = getSignature(req.params.clientId);
  if (!sig) return res.status(404).send('No signature on file');
  const file = path.join(UPLOAD_DIR, String(sig.client_id), sig.stored_name);
  if (!fs.existsSync(file)) return res.status(404).send('File missing');
  res.sendFile(file);
});

app.get('/owner/doc/:id', requireOwner, (req, res) => {
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(req.params.id);
  if (!doc) return res.status(404).send('Not found');
  const file = path.join(UPLOAD_DIR, String(doc.client_id), doc.stored_name);
  if (!fs.existsSync(file)) return res.status(404).send('File missing');
  res.download(file, doc.original_name);
});

app.post('/owner/proof', requireOwner, (req, res) => {
  const sub = db.prepare('SELECT * FROM submissions WHERE id = ?').get(req.body.submission_id);
  if (!sub) return res.redirect('/owner?err=' + encodeURIComponent('That round was not found.'));
  db.prepare(`INSERT INTO round_proofs (submission_id, work_items, tracking, main_issues, updated_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(submission_id) DO UPDATE SET work_items = excluded.work_items, tracking = excluded.tracking, main_issues = excluded.main_issues, updated_at = excluded.updated_at`)
    .run(sub.id, String(req.body.work_items || '').trim(), String(req.body.tracking || '').trim(), String(req.body.main_issues || '').trim(), nowIso());
  res.redirect(`/owner/client/${sub.client_id}?ok=` + encodeURIComponent(`Round ${sub.round} proof saved. The client sees it once the round is marked complete.`));
});

app.post('/owner/complete', requireOwner, async (req, res) => {
  const sub = db.prepare('SELECT * FROM submissions WHERE id = ?').get(req.body.submission_id);
  if (!sub) return res.redirect('/owner');
  if (!isRoundUnlocked(sub)) {
    return res.redirect(`/owner/client/${sub.client_id}?err=` + encodeURIComponent(`Round ${sub.round} cannot be completed before Round ${sub.round - 1} is complete.`));
  }
  const client = getClient(sub.client_id);
  const completedAt = nowIso();
  db.prepare("UPDATE submissions SET status = 'done', completed_at = ? WHERE id = ?").run(completedAt, sub.id);
  const nextStep = sub.round < 3
    ? `Your next step: upload updated credit reports for Round ${sub.round + 1} in your portal file when you are ready, and tap I am Ready on that round.`
    : 'All three rounds are complete. There is no next upload. We will reach out with anything else your file needs.';
  await sendNotice('round_complete', client.email, `Round ${sub.round} is complete, Rass Credit Mission`,
    `Rass Credit Mission\n\nGood news, ${client.full_name}. Round ${sub.round} of your file was completed on ${ctDate(completedAt)}.\n\n${nextStep}\n\nRass Credit Mission`);
  notifyOwner('round_complete', `You marked Round ${sub.round} complete for ${client.full_name}.`, client.id);
  res.redirect(`/owner/client/${client.id}?ok=` + encodeURIComponent(`Round ${sub.round} marked complete and the client was emailed.`));
});

app.post('/owner/round-status', requireOwner, (req, res) => {
  const sub = db.prepare('SELECT * FROM submissions WHERE id = ?').get(req.body.submission_id);
  if (!sub) return res.redirect('/owner');
  const status = ['collecting', 'ready', 'in_review'].includes(req.body.status) ? req.body.status : 'collecting';
  db.prepare('UPDATE submissions SET status = ? WHERE id = ?').run(status, sub.id);
  res.redirect(`/owner/client/${sub.client_id}`);
});

app.post('/owner/booking-status', requireOwner, (req, res) => {
  const status = ['requested', 'confirmed', 'done', 'cancelled'].includes(req.body.status) ? req.body.status : 'requested';
  db.prepare('UPDATE call_bookings SET status = ? WHERE id = ?').run(status, req.body.booking_id);
  res.redirect('/owner');
});

app.post('/owner/referral-status', requireOwner, (req, res) => {
  const status = req.body.status === 'paid' ? 'paid' : 'owed';
  db.prepare('UPDATE referral_payments SET status = ? WHERE id = ?').run(status, req.body.referral_id);
  res.redirect('/owner');
});

// ---------- Start ----------
app.listen(PORT, () => {
  console.log(`Rass Credit Client Portal running on port ${PORT}`);
  console.log(`Data dir: ${DATA_DIR}`);
  console.log(`Owner alerts to: ${OWNER_ALERT_EMAIL}`);
  console.log(smtpConfigured ? 'Email: SMTP configured.' : 'Email: SMTP NOT configured, notices will be logged server side.');
  console.log(OWNER_PASSWORD ? 'Owner side: password set.' : 'Owner side: OWNER_PASSWORD not set, owner login is locked.');
});
