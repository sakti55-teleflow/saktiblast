'use strict';
/*
 * WAFLUX -> waxum adapter.
 * Exposes the exact gateway contract app.py expects
 *   GET  /session/:id        -> { status, qr, error }   (?start=1 to begin pairing)
 *   POST /send               -> { status:'submitted', message_id }
 *   POST /disconnect/:id     -> { status:'disconnected' }
 *   GET  /health             -> ok (no auth)
 *   POST /waxum-webhook      -> receives waxum events, forwards ACK to dashboard
 * Backed by the waxum REST API (/api/v1). Keeps WAFLUX app.py unchanged.
 */
const express = require('express');
const QRCode = require('qrcode');

const app = express();
app.use(express.json({ limit: '1mb' }));

const PORT = Number(process.env.PORT || 3361);
const SECRET = process.env.WA_GATEWAY_SECRET || '';
const DASHBOARD_URL = (process.env.DASHBOARD_URL || '').replace(/\/$/, '');
const WAXUM_BASE = (process.env.WAXUM_BASE || 'http://127.0.0.1:3451/api/v1').replace(/\/$/, '');
const WAXUM_TOKEN = process.env.WAXUM_TOKEN || '';
const WEBHOOK_SECRET = process.env.WAXUM_WEBHOOK_SECRET || '';
// waxum refuses loopback/private webhook URLs, so it must call us through a public
// host. The random path token is the shared secret that gates the endpoint.
const PUBLIC_WEBHOOK_BASE = (process.env.PUBLIC_WEBHOOK_BASE || '').replace(/\/$/, '');
const WH_PATH = process.env.WAXUM_WEBHOOK_PATH || '';

const sessionName = id => 'waflux-' + String(id).replace(/[^0-9A-Za-z_-]/g, '');
const toJid = phone => String(phone).replace(/\D/g, '') + '@s.whatsapp.net';
const sleep = ms => new Promise(r => setTimeout(r, ms));
// Sessions with a blast in progress: name -> { jobId, text }. Auto-logout guard:
// while a blast runs, a manual outgoing chat or message deletion severs the session.
const activeBlasts = new Map();

function mapStatus(s) {
  switch (s) {
    case 'logged_in':
    case 'connected': return 'ready';
    case 'waiting_for_qr': return 'scan_required';
    case 'waiting_for_pair_code':
    case 'connecting': return 'initializing';
    case 'disconnected': return 'disconnected';
    default: return s || 'unknown';
  }
}

async function waxum(method, path, body) {
  const headers = { 'Authorization': 'Bearer ' + WAXUM_TOKEN };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const res = await fetch(WAXUM_BASE + path, {
      method, headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal
    });
    let json = null;
    const txt = await res.text();
    try { json = txt ? JSON.parse(txt) : null; } catch (_) { json = { raw: txt }; }
    return { ok: res.ok, status: res.status, json };
  } finally { clearTimeout(timer); }
}

// A session can be logged-in but have a dropped socket ("connecting"); waxum then
// rejects sends with 503 "Client not connected". Force a connect and wait briefly.
async function sessionStatus(name) {
  const r = await waxum('GET', `/sessions/${name}/status`);
  return r.json || {};
}
// Ready = paired AND socket live. Reconnect ONLY a logged-in session whose socket
// died; never poke one that is mid-pairing (waiting_for_qr) or it resets the QR,
// and never blindly reconnect (that can make WhatsApp kick the linked device).
async function ensureConnected(name) {
  const ready = x => x && x.is_logged_in && x.socket_alive !== false && !x.paused;
  let st = await sessionStatus(name);
  if (ready(st)) return true;
  if (!st.is_logged_in) return false; // needs QR scan
  await waxum('POST', `/sessions/${name}/connect`, { device: null }).catch(() => {});
  for (let i = 0; i < 6; i++) {
    await sleep(1500);
    st = await sessionStatus(name);
    if (ready(st)) return true;
  }
  return false;
}

// --- auth for WAFLUX-facing routes ---
app.get('/health', (req, res) => res.json({ service: 'waflux-waxum-adapter', status: 'ok' }));

// webhook receiver BEFORE auth gate (waxum uses its own secret, not X-Gateway-Key)
const fs = require('fs');
const WH_LOG = '/root/otp/gateway/waxum-webhook.log';
function logwh(obj) {
  try { fs.appendFileSync(WH_LOG, new Date().toISOString() + ' ' + JSON.stringify(obj) + '\n'); } catch (_) {}
}
// receipt type -> WhatsApp ACK level (app.py accepts 1..4; credits on >=1 server ack)
function receiptAck(type) {
  const t = String(type || '').toLowerCase();
  if (t.includes('read') || t.includes('played')) return 3;
  if (t.includes('deliver')) return 2;
  if (t.includes('server') || t.includes('sent') || t.includes('inactive') || t.includes('active')) return 1;
  return 1; // any receipt implies the server received it
}
async function forwardAck(messageId, ack) {
  if (!DASHBOARD_URL || !SECRET || !messageId) return;
  try {
    await fetch(DASHBOARD_URL + '/gateway/ack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gateway-Key': SECRET },
      body: JSON.stringify({ message_id: messageId, ack })
    });
  } catch (err) { console.error('ack forward', err.message); }
}
async function notifyLogout(sessionId, reason, detail) {
  if (!DASHBOARD_URL || !SECRET) return;
  try {
    await fetch(DASHBOARD_URL + '/gateway/logout-event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gateway-Key': SECRET },
      body: JSON.stringify({ session_id: sessionId, reason, detail: String(detail || '').slice(0, 300) })
    });
  } catch (err) { console.error('logout notify', err.message); }
}
// Sever a WhatsApp session that broke the blast rules, cancel its blast, force re-scan.
async function triggerAutoLogout(name, reason, detail) {
  const info = activeBlasts.get(name);
  activeBlasts.delete(name);
  logwh({ auto_logout: name, reason, detail });
  try {
    if (info && info.jobId) await waxum('POST', `/sessions/${name}/blasts/${info.jobId}/cancel`).catch(() => {});
    await waxum('POST', `/sessions/${name}/logout`).catch(() => {});
    await waxum('DELETE', `/sessions/${name}`).catch(() => {});
  } catch (_) {}
  await notifyLogout(name.replace(/^waflux-/, ''), reason, detail);
}
app.post('/waxum-webhook/:token', async (req, res) => {
  if (!WH_PATH || req.params.token !== WH_PATH) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true }); // ack fast
  const body = req.body || {};
  logwh(body);
  try {
    const event = body.event || body.type || (body.payload && body.payload.event);
    const p = body.payload || body.data || body;
    const evn = String(event || '').toLowerCase();
    if (evn === 'incoming_call') {
      const sid = String(body.session_id || p.session_id || body.session || p.session || '').trim();
      const caller = String(p.from || p.call_creator || p.from_jid || '').trim();
      const callId = String(p.call_id || p.id || '').trim();
      if (sid && caller && callId) {
        let enabled = true;
        try {
          const sr = await fetch(DASHBOARD_URL + '/gateway/auto-reject-calls', {
            headers: { 'X-Gateway-Key': SECRET }, signal: AbortSignal.timeout(5000)
          });
          if (sr.ok) { const setting = await sr.json(); enabled = setting.enabled === true; }
        } catch (err) { console.error('auto reject setting lookup', err.message); }
        if (enabled) {
          const name = sessionName(sid.replace(/^waflux-/, ''));
          const result = await waxum('POST', `/sessions/${name}/calls/reject`, { from: caller, call_id: callId });
          logwh({ auto_reject_call: name, caller, call_id: callId, ok: result.ok, response: result.json });
        }
      } else {
        logwh({ auto_reject_call_skipped: true, missing_session: !sid, missing_caller: !caller, missing_call_id: !callId });
      }
    }
    if (event && String(event).toLowerCase().includes('receipt')) {
      const ack = receiptAck(p.type || p.receipt_type || p.status || body.type);
      // message ids may arrive as array or single under various keys
      let ids = p.message_ids || p.ids || p.message_id || p.id || (p.message && p.message.id);
      if (!Array.isArray(ids)) ids = ids ? [ids] : [];
      for (const mid of ids) await forwardAck(String(mid), ack);
    }
    // Auto-logout guard: only while a blast is active on this session.
    if (evn.includes('message') || evn.includes('revoke') || evn.includes('delete')) {
      const name = String(p.session_id || p.session || p.session_name || body.session_id || body.session || '').trim();
      const info = name && activeBlasts.get(name);
      if (info) {
        const dir = String(p.direction || p.dir || p.from_me === true && 'out' || (p.message && (p.message.direction || (p.message.from_me === true && 'out'))) || '').toLowerCase();
        const mtype = String(p.msg_type || p.type || '').toLowerCase();
        const bodyText = p.body || p.text || (p.message && (p.message.body || p.message.text)) || '';
        const origin = String(p.origin || p.source || p.message_source || '').toLowerCase();
        if (evn.includes('revoke') || mtype.includes('revok') || mtype.includes('delete') || mtype.includes('protocol')) {
          await triggerAutoLogout(name, 'delete_message', 'msg_type=' + (mtype || evn));
        } else if (dir === 'out' && bodyText && bodyText !== info.text && !['blast','campaign','api','waxum_blast'].includes(origin)) {
          await triggerAutoLogout(name, 'manual_chat', String(bodyText).slice(0, 80));
        }
      }
    }
  } catch (err) { console.error('webhook handle', err.message); }
});

app.use((req, res, next) => {
  if (!SECRET || req.get('X-Gateway-Key') !== SECRET) return res.status(401).json({ error: 'unauthorized' });
  next();
});

async function ensureSession(id) {
  const name = sessionName(id);
  const got = await waxum('GET', `/sessions/${name}`);
  if (got.ok) return { name, created: false, session: got.json };
  // create (reuse if it half-exists)
  const made = await waxum('POST', '/sessions', { id: name, name: 'WAFLUX ' + id, reuse: true });
  if (!made.ok && made.status !== 409) throw new Error('create_failed:' + made.status + ':' + JSON.stringify(made.json));
  return { name, created: true, session: made.json && made.json.session };
}

async function ensureWebhook(name) {
  if (!PUBLIC_WEBHOOK_BASE || !WH_PATH) return; // webhook crediting not configured yet
  const list = await waxum('GET', `/sessions/${name}/webhooks`);
  const url = PUBLIC_WEBHOOK_BASE + '/waxum-webhook/' + WH_PATH;
  const arr = (list.json && (list.json.webhooks || list.json)) || [];
  const existing = Array.isArray(arr) ? arr.find(w => w && w.url === url) : null;
  const wanted = ['receipt', 'message', 'connected', 'disconnected', 'logged_out', 'incoming_call'];
  if (existing) {
    const current = Array.isArray(existing.events) ? existing.events : [];
    if (current.includes('all') || wanted.every(e => current.includes(e))) return;
    if (existing.id) await waxum('DELETE', `/sessions/${name}/webhooks/${encodeURIComponent(existing.id)}`).catch(() => {});
  }
  await waxum('POST', `/sessions/${name}/webhooks`, {
    url, events: wanted, secret: WEBHOOK_SECRET || undefined
  });
}

app.get('/session/:id', async (req, res) => {
  try {
    const { name } = await ensureSession(req.params.id);
    let st = await sessionStatus(name);
    if (st.is_logged_in && st.socket_alive !== false) {
      return res.json({ status: 'ready', qr: null, error: null });
    }
    if (req.query.start === '1') {
      ensureWebhook(name).catch(err => console.error('webhook setup', err.message));
      // Create-session already starts the connection. Only explicitly connect a
      // dormant/disconnected session; calling connect while waiting_for_qr can
      // invalidate the QR currently being scanned.
      if (st.status === 'disconnected' && !st.is_logged_in) {
        const started = await waxum('POST', `/sessions/${name}/connect`, {});
        if (!started.ok && started.status !== 409) {
          return res.status(502).json({ status: 'gateway_error', qr: null, error: 'WAXUM gagal memulai sesi (' + started.status + ')' });
        }
      }
    }
    let q = null;
    // QR may be generated asynchronously after the session starts. Poll briefly
    // instead of returning an empty QR on the first request.
    for (let attempt = 0; attempt < (req.query.start === '1' ? 7 : 1); attempt++) {
      q = await waxum('GET', `/sessions/${name}/qr`);
      const codes = q.ok && q.json && Array.isArray(q.json.qr_codes) ? q.json.qr_codes : [];
      if (codes.length) {
        const qr = await QRCode.toDataURL(codes[0], { errorCorrectionLevel: 'M', margin: 2, width: 320 });
        return res.json({ status: 'scan_required', qr, error: null, timeout_seconds: q.json.timeout_seconds || 60 });
      }
      st = await sessionStatus(name);
      if (st.is_logged_in && st.socket_alive !== false) return res.json({ status: 'ready', qr: null, error: null });
      if (attempt < 6) await sleep(900);
    }
    const status = (q && q.json && q.json.status) || st.status || 'connecting';
    const detail = q && !q.ok ? ('WAXUM QR endpoint HTTP ' + q.status) : null;
    return res.json({ status: mapStatus(status), qr: null, error: detail || (status === 'waiting_for_qr' ? 'QR sedang disiapkan. Coba perbarui sebentar lagi.' : null) });
  } catch (e) {
    res.status(502).json({ status: 'unavailable', qr: null, error: e.message });
  }
});

// Pairing code: WAFLUX-facing contract consumed by app.py.
// WAXUM's documented endpoint is POST /sessions/{session_id}/pair.
app.post('/pair/:id', async (req, res) => {
  try {
    const phone = String((req.body || {}).phone_number || '').trim();
    if (!/^\+?[0-9]{8,16}$/.test(phone)) return res.status(400).json({ error: 'invalid_phone' });
    const { name } = await ensureSession(req.params.id);
    ensureWebhook(name).catch(err => console.error('webhook setup', err.message));
    const result = await waxum('POST', `/sessions/${name}/pair`, {
      phone_number: phone,
      show_push_notification: true,
      device: { os: 'Windows', platform: 'desktop' }
    });
    if (!result.ok) {
      const message = result.json && (result.json.message || result.json.error) || 'WAXUM menolak permintaan pairing';
      return res.status(result.status).json({ error: 'pair_failed', message, detail: result.json });
    }
    const code = result.json && (result.json.code || result.json.pairing_code);
    if (!code) return res.status(502).json({ error: 'pair_code_missing', message: 'WAXUM tidak mengembalikan kode pairing.', detail: result.json });
    return res.json({ status: 'pair_code_ready', code, timeout_seconds: result.json.timeout_seconds || 60 });
  } catch (e) {
    console.error('pair request failed', e);
    return res.status(502).json({ error: 'pair_failed', message: e.message });
  }
});

app.post('/send', async (req, res) => {
  try {
    const { user_id, phone, message } = req.body || {};
    if (!/^\+?\d{8,16}$/.test(String(phone)) || typeof message !== 'string' || !message.trim() || message.length > 2000) {
      return res.status(400).json({ error: 'invalid_input' });
    }
    const name = sessionName(user_id);
    await ensureConnected(name).catch(() => {});
    let r = await waxum('POST', `/sessions/${name}/messages/text`, { to: toJid(phone), text: message });
    if (!r.ok && (r.status === 503 || r.status === 409)) {
      await ensureConnected(name).catch(() => {});
      r = await waxum('POST', `/sessions/${name}/messages/text`, { to: toJid(phone), text: message });
    }
    if (!r.ok) {
      const code = (r.status === 404 || r.status === 409 || r.status === 503) ? 409 : 500;
      return res.status(code).json({ error: code === 409 ? 'sender_not_ready' : 'send_failed', detail: r.json });
    }
    const mid = r.json && (r.json.message_id || r.json.id);
    res.json({ status: 'submitted', message_id: mid || '' });
  } catch (e) {
    res.status(500).json({ error: 'send_failed', detail: e.message });
  }
});

app.post('/disconnect/:id', async (req, res) => {
  const name = sessionName(req.params.id);
  try {
    await waxum('POST', `/sessions/${name}/disconnect`).catch(() => {});
    await waxum('DELETE', `/sessions/${name}`).catch(() => {});
    res.json({ status: 'disconnected' });
  } catch (e) {
    res.status(500).json({ error: 'disconnect_failed' });
  }
});

// --- auto blast (fan one text out to many, paced) ---
app.post('/blast', async (req, res) => {
  try {
    const { user_id, recipients, message, delay_ms, jitter_ms, max_attempts, send_at } = req.body || {};
    if (!Array.isArray(recipients) || !recipients.length || typeof message !== 'string' || !message.trim() || message.length > 4000) {
      return res.status(400).json({ error: 'invalid_input' });
    }
    const name = sessionName(user_id);
    await ensureConnected(name).catch(() => {});
    const jids = recipients.map(toJid);
    const r = await waxum('POST', `/sessions/${name}/blast`, {
      endpoint: 'text',
      body: { to: jids[0], text: message },
      recipients: jids,
      delay_ms: Number(delay_ms) >= 1000 ? Number(delay_ms) : 1000,
      jitter_ms: Number(jitter_ms) >= 0 ? Number(jitter_ms) : 0,
      max_attempts: Number(max_attempts) > 0 ? Number(max_attempts) : 1,
      dedup_across_jobs: true,
      send_at: send_at || undefined
    });
    if (!r.ok) {
      const code = r.status === 404 || r.status === 409 ? 409 : 500;
      return res.status(code).json({ error: code === 409 ? 'sender_not_ready' : 'blast_failed', detail: r.json });
    }
    if (r.json && r.json.job_id) activeBlasts.set(name, { jobId: r.json.job_id, text: message });
    res.json(r.json); // { job_id, total, skipped_dup, status }
  } catch (e) {
    res.status(500).json({ error: 'blast_failed', detail: e.message });
  }
});

app.get('/blast/:id/:job', async (req, res) => {
  try {
    const name = sessionName(req.params.id);
    const r = await waxum('GET', `/sessions/${name}/blasts/${req.params.job}`);
    if (!r.ok) return res.status(r.status === 404 ? 404 : 502).json({ error: 'not_found', detail: r.json });
    const stt = r.json && r.json.status;
    if (['completed', 'completed_with_failures', 'cancelled', 'failed'].includes(stt)) activeBlasts.delete(sessionName(req.params.id));
    res.json(r.json); // { status, total, sent_count, failed_count, ... }
  } catch (e) {
    res.status(500).json({ error: 'status_failed', detail: e.message });
  }
});

app.get('/blast/:id/:job/recipients', async (req, res) => {
  try {
    const name = sessionName(req.params.id);
    const r = await waxum('GET', `/sessions/${name}/blasts/${req.params.job}/recipients`);
    if (!r.ok) return res.status(r.status === 404 ? 404 : 502).json({ error: 'not_found', detail: r.json });
    res.json(r.json); // { count, recipients:[{recipient,status,message_id,...}] }
  } catch (e) {
    res.status(500).json({ error: 'recipients_failed', detail: e.message });
  }
});

app.post('/blast/:id/:job/cancel', async (req, res) => {
  try {
    const name = sessionName(req.params.id);
    const r = await waxum('POST', `/sessions/${name}/blasts/${req.params.job}/cancel`);
    res.status(r.ok ? 200 : 502).json(r.json || { ok: r.ok });
  } catch (e) {
    res.status(500).json({ error: 'cancel_failed' });
  }
});

app.get('/ready/:id', async (req, res) => {
  try {
    const name = sessionName(req.params.id);
    const ok = await ensureConnected(name);
    res.json({ status: ok ? 'ready' : 'not_ready' });
  } catch (e) {
    res.status(200).json({ status: 'not_ready', error: e.message });
  }
});

app.use((req, res) => res.status(404).json({ error: 'route_not_found' }));

app.listen(PORT, '0.0.0.0', () => console.log('WAFLUX->waxum adapter on ' + PORT + ' -> ' + WAXUM_BASE));
