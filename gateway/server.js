
'use strict';

const express = require('express');
const { Client, RemoteAuth } = require('whatsapp-web.js');
const SupabaseRemoteStore = require('./supabaseRemoteStore');
const QRCode = require('qrcode');
const fs = require('fs');

const app = express();
app.use(express.json({ limit: '20kb' }));

const PORT = Number(process.env.PORT || 3001);
const SECRET = process.env.WA_GATEWAY_SECRET || '';
const DASHBOARD_URL = (process.env.DASHBOARD_URL || '').replace(/\/$/, '');
const DATA = process.env.WA_SESSION_DIR || '/tmp/wa_sessions';
const REMOTE_BACKUP_INTERVAL = Math.max(60000, Number(process.env.WA_REMOTE_BACKUP_INTERVAL_MS || 300000));
const remoteStore = new SupabaseRemoteStore({ dataPath: DATA });

// A failed backup must not crash an already linked browser or discard the
// last encrypted remote backup. RemoteAuth still emits its success event
// only when its save actually succeeds.
class SafeBackupRemoteAuth extends RemoteAuth {
  async storeRemoteSession(options) {
    if (this.backupInFlight) return this.backupInFlight;
    const task = super.storeRemoteSession(options).catch(err => {
      console.error('[RemoteAuth] backup failed; keeping previous archive:', err.code || err.message);
    });
    this.backupInFlight = task;
    try {
      return await task;
    } finally {
      if (this.backupInFlight === task) this.backupInFlight = null;
    }
  }
}

const clients = new Map();
const pendingAcks = new Map();
const MAX_ACTIVE_INITIALIZATIONS = Math.max(1, Number(process.env.WA_MAX_INITIALIZATIONS || 1));
let initializingCount = 0;
const initializeQueue = [];
const RETRY_MS = 60000;

fs.mkdirSync(DATA, { recursive: true });

// Log request tanpa mencetak secret atau isi pesan.
app.use((req, res, next) => {
  console.log(`[Gateway] ${req.method} ${req.path}`);
  next();
});

// Endpoint pemeriksaan server, tanpa autentikasi.
app.get('/health', (req, res) => {
  res.json({
    service: 'waflux-wa-gateway',
    version: 'multi-session-poll-fix-2',
    status: 'ok'
  });
});

// Endpoint lainnya wajib menggunakan secret.
app.use((req, res, next) => {
  if (!SECRET || req.get('X-Gateway-Key') !== SECRET) {
    return res.status(401).json({
      error: 'unauthorized'
    });
  }

  next();
});

// Kirim konfirmasi ACK WhatsApp ke dashboard Python.
async function notifyAck(messageId, ack) {
  if (!DASHBOARD_URL || !SECRET) {
    console.error('DASHBOARD_URL or WA_GATEWAY_SECRET missing');
    return;
  }

  const body = JSON.stringify({
    message_id: messageId,
    ack
  });

  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);

      let response;

      try {
        response = await fetch(DASHBOARD_URL + '/gateway/ack', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Gateway-Key': SECRET
          },
          body,
          signal: controller.signal
        });
      } finally {
        clearTimeout(timer);
      }

      if (response.ok) {
        pendingAcks.delete(messageId);
        return;
      }

      console.error('ACK callback status:', response.status);
    } catch (err) {
      console.error('ACK callback error:', err.message);
    }

    await new Promise(resolve =>
      setTimeout(resolve, 1000 * (attempt + 1))
    );
  }

  // Retry sementara. Data ini tidak bertahan saat restart.
  pendingAcks.set(messageId, ack);
}

setInterval(() => {
  for (const [id, ack] of pendingAcks) {
    pendingAcks.delete(id);
    notifyAck(id, ack).catch(console.error);
  }
}, 60000).unref();

function getClient(id) {
  id = String(id);

  if (!/^\d{1,12}$/.test(id)) {
    throw new Error('invalid user id');
  }

  if (clients.has(id)) {
    return clients.get(id);
  }

  const state = {
    status: 'initializing',
    qr: null,
    client: null,
    error: null,
    started: false,
    retryAfter: 0
  };

  const puppeteerOptions = {
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage'
    ]
  };

  if (process.env.CHROME_EXECUTABLE_PATH) {
    puppeteerOptions.executablePath =
      process.env.CHROME_EXECUTABLE_PATH;
  }

  const client = new Client({
    authStrategy: new SafeBackupRemoteAuth({
      clientId: 'worker_' + id,
      dataPath: DATA,
      store: remoteStore,
      backupSyncIntervalMs: REMOTE_BACKUP_INTERVAL
    }),
    puppeteer: puppeteerOptions
  });

  state.client = client;

  client.on('qr', async qr => {
    try {
      state.qr = await QRCode.toDataURL(qr, { errorCorrectionLevel: 'Q', margin: 4, width: 600 });
      state.status = 'scan_required';
      state.error = null;
      console.log(`[WA ${id}] QR generated`);
    } catch (err) {
      state.status = 'error';
      state.error = 'qr_generation_failed';
      console.error(`[WA ${id}] QR error:`, err.message);
    }
  });

  client.on('authenticated', () => {
    state.status = 'authenticated';
    state.qr = null;
    console.log(`[WA ${id}] authenticated`);
  });

  client.on('ready', () => {
    state.status = 'ready';
    state.qr = null;
    state.error = null;
    console.log(`[WA ${id}] ready`);
  });

  client.on('auth_failure', message => {
    state.status = 'auth_failed';
    state.qr = null;
    state.error = 'authentication_failed';
    console.error(`[WA ${id}] auth failure:`, message);
  });

  client.on('disconnected', reason => {
    state.status = 'disconnected';
    state.qr = null;
    console.warn(`[WA ${id}] disconnected:`, reason);
  });

  client.on('message_ack', (msg, ack) => {
    // ACK_SERVER = 1.
    // ACK_DEVICE/READ juga menunjukkan server sudah menerima.
    if (
      ack >= 1 &&
      ack <= 4 &&
      msg.fromMe &&
      msg.id &&
      msg.id._serialized
    ) {
      notifyAck(msg.id._serialized, ack).catch(console.error);
    }
  });

  clients.set(id, state);
  state.status = 'idle';
  return state;
}

// Limit concurrent Chrome startups; a status check must never launch Chrome.
function drainQueue() {
  while (initializingCount < MAX_ACTIVE_INITIALIZATIONS && initializeQueue.length) {
    const id = initializeQueue.shift();
    const state = clients.get(id);
    if (!state || state.started) continue;
    state.started = true;
    state.status = 'initializing';
    initializingCount++;
    console.log(`[WA ${id}] initializing`);
    let released = false;
    const watchdog = setTimeout(() => {
      if (!released) {
        state.status = 'error';
        state.error = 'initialization_timeout';
        console.error(`[WA ${id}] initialization timeout after 90s`);
        release();
      }
    }, 90000);
    const release = () => {
      clearTimeout(watchdog);
      if (released) return;
      released = true;
      initializingCount = Math.max(0, initializingCount - 1);
      drainQueue();
    };
    state.client.once('qr', release);
    state.client.once('ready', release);
    state.client.once('auth_failure', release);
    state.client.once('disconnected', release);
    state.client.initialize().catch(err => {
      state.status = 'error';
      state.qr = null;
      state.error = 'initialization_failed: ' + String(err.message).slice(0, 180);
      state.retryAfter = Date.now() + RETRY_MS;
      console.error(`[WA ${id}] initialize failed:`, err.stack || err.message);
      release();
    });
  }
}

// GET /session/:id?start=1 explicitly queues a connection.
app.get('/session/:id', (req, res) => {
  try {
    const id = String(req.params.id);
    const state = getClient(id);
    if (req.query.start === '1' && !state.started && Date.now() >= state.retryAfter) {
      state.status = 'queued';
      initializeQueue.push(id);
      drainQueue();
    }
    res.json({status:state.status,qr:state.qr,error:state.error});
  } catch (err) {
    res.status(400).json({error:err.message});
  }
});

// Kirim kode pairing WhatsApp untuk tautan perangkat (alt device linking).
app.post('/pair/:id', async (req, res) => {
  try {
    const id = String(req.params.id);
    const phone = String((req.body || {}).phone_number || '').replace(/\D/g, '');
    if (!/^\d{8,16}$/.test(phone)) {
      return res.status(400).json({ error: 'invalid_phone' });
    }

    const state = getClient(id);
    if (state.status === 'ready') {
      return res.json({ status: 'ready' });
    }

    if (!state.started && Date.now() >= state.retryAfter) {
      state.status = 'queued';
      initializeQueue.push(id);
      drainQueue();
    }

    const deadline = Date.now() + 20000;
    while (Date.now() < deadline) {
      if (state.status === 'ready') {
        return res.json({ status: 'ready' });
      }
      if (state.status === 'error' || state.status === 'auth_failed') {
        return res.status(502).json({
          error: 'pair_failed',
          message: state.error || 'Gateway initialization failed'
        });
      }

      if (state.client && (
        state.status === 'scan_required' ||
        state.status === 'authenticated' ||
        state.status === 'initializing'
      )) {
        try {
          const code = await state.client.requestPairingCode(phone, true, 180000);
          if (code) {
            return res.json({ status: 'pair_code_ready', code, timeout_seconds: 60 });
          }
        } catch (err) {
          if (state.status === 'error' || state.status === 'auth_failed') {
            return res.status(502).json({
              error: 'pair_failed',
              message: String(err.message).slice(0, 180)
            });
          }
          // Belum siap; ulangi pada tick berikutnya.
        }
      }

      await new Promise(resolve => setTimeout(resolve, 1000));
    }

    return res.status(504).json({ error: 'pair_timeout', message: 'Gateway belum siap. Coba lagi.' });
  } catch (err) {
    return res.status(502).json({ error: 'pair_failed', message: String(err.message).slice(0, 180) });
  }
});

// Putuskan koneksi WhatsApp.
app.post('/disconnect/:id', async (req, res) => {
  const id = String(req.params.id);
  console.log(`[WA ${id}] disconnect requested`);
  const state = clients.get(id);

  try {
    for (let i = initializeQueue.length - 1; i >= 0; i--) {
      if (initializeQueue[i] === id) initializeQueue.splice(i, 1);
    }
    if (state && state.client) {
      // Destroy the browser/client first. logout() can fail when the browser
      // has already gone away, so cleanup must continue regardless.
      try { await state.client.logout(); }
      catch (err) { console.warn(`[WA ${id}] logout during disconnect:`, err.message); }
      try { await state.client.destroy(); }
      catch (err) { console.warn(`[WA ${id}] destroy during disconnect:`, err.message); }
    }
    // Always remove in-memory state, including partially initialized sessions.
    clients.delete(id);

    // RemoteAuth archives live in private Supabase Storage. Removing only the
    // local folder would let a deleted/revoked session reappear after restart.
    await remoteStore.delete({ session: 'worker_' + id });
    await fs.promises.rm(require('path').join(DATA, 'session-' + id), { recursive: true, force: true });

    res.json({ status: 'disconnected' });
  } catch (err) {
    console.error('Disconnect error:', err.message);

    res.status(500).json({
      error: 'disconnect_failed'
    });
  }
});

// Kirim satu pesan WhatsApp.
app.post('/send', async (req, res) => {
  try {
    const { user_id, phone, message } = req.body || {};

    if (
      !/^\+?\d{8,16}$/.test(String(phone)) ||
      typeof message !== 'string' ||
      !message.trim() ||
      message.length > 2000
    ) {
      return res.status(400).json({
        error: 'invalid_input'
      });
    }

    const state = clients.get(String(user_id));

    if (!state || state.status !== 'ready') {
      return res.status(409).json({
        error: 'sender_not_ready'
      });
    }

    const digits = String(phone).replace(/\D/g, '');

    const number = await state.client.getNumberId(digits);

    if (!number) {
      return res.status(400).json({
        error: 'recipient_not_on_whatsapp'
      });
    }

    const result = await state.client.sendMessage(
      number._serialized,
      message
    );

    res.json({
      status: 'submitted',
      message_id: result.id._serialized
    });
  } catch (err) {
    console.error('Send error:', err.message);

    res.status(500).json({
      error: 'send_failed'
    });
  }
});

// Tampilkan error khusus jika route tidak ditemukan.
app.use((req, res) => {
  console.warn('Unmatched gateway route:', req.method, req.path);

  res.status(404).json({
    error: 'gateway_route_not_found'
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`WAFLUX Gateway listening on port ${PORT}`);
});