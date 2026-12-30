'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const BUCKET = process.env.SUPABASE_SESSION_BUCKET || 'waflux-sessions';
const PREFIX = (process.env.SUPABASE_SESSION_PREFIX || 'remote-auth').replace(/^\/+|\/+$/g, '');

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function getKey() {
  const raw = required('WA_SESSION_ENCRYPTION_KEY').trim();
  let key;
  if (/^[a-f0-9]{64}$/i.test(raw)) key = Buffer.from(raw, 'hex');
  else key = Buffer.from(raw, 'base64');
  if (key.length !== 32) {
    throw new Error('WA_SESSION_ENCRYPTION_KEY must be 32 bytes encoded as 64-char hex or base64');
  }
  return key;
}

function safeSession(session) {
  const value = String(session || '');
  if (!/^[A-Za-z0-9_-]{1,100}$/.test(value)) throw new Error('Invalid RemoteAuth session identifier');
  return value;
}

class SupabaseRemoteStore {
  constructor({ dataPath } = {}) {
    // RemoteAuth 1.34.8 creates archives under its configured dataPath.
    this.zipDir = path.resolve(dataPath || process.env.WA_SESSION_DIR || '/tmp/wa_sessions');
    this.supabase = createClient(required('SUPABASE_URL'), required('SUPABASE_SERVICE_ROLE_KEY'), {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
    });
    this.key = getKey();
    this.bucket = BUCKET;
    this.prefix = PREFIX;
  }

  objectPath(session) {
    return `${this.prefix}/${safeSession(session)}.zip.enc`;
  }

  zipPath(session) {
    return path.join(this.zipDir, `${safeSession(session)}.zip`);
  }

  async sessionExists({ session }) {
    const object = this.objectPath(session);
    const folder = path.posix.dirname(object);
    const filename = path.posix.basename(object);
    const { data, error } = await this.supabase.storage.from(this.bucket).list(folder, {
      search: filename, limit: 100
    });
    if (error) throw new Error(`Supabase session lookup failed: ${error.message}`);
    return (data || []).some(item => item.name === filename);
  }

  encrypt(plain) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
    const encrypted = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([Buffer.from('WAF1'), iv, tag, encrypted]);
  }

  decrypt(payload) {
    if (payload.length < 32 || payload.subarray(0, 4).toString() !== 'WAF1') {
      throw new Error('Invalid encrypted WhatsApp session archive');
    }
    const iv = payload.subarray(4, 16);
    const tag = payload.subarray(16, 32);
    const body = payload.subarray(32);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  }

  async save({ session }) {
    const localPath = this.zipPath(session);
    const plain = await fs.promises.readFile(localPath);
    if (plain.length < 22 || plain.readUInt32LE(0) !== 0x04034b50) {
      throw new Error('RemoteAuth backup is not a non-empty ZIP; existing remote archive retained');
    }
    const encrypted = this.encrypt(plain);
    const { error } = await this.supabase.storage.from(this.bucket).upload(
      this.objectPath(session), encrypted,
      { contentType: 'application/octet-stream', upsert: true, cacheControl: '0' }
    );
    if (error) throw new Error(`Supabase session backup failed: ${error.message}`);
  }

  async extract({ session, path: targetPath }) {
    const { data, error } = await this.supabase.storage.from(this.bucket).download(this.objectPath(session));
    if (error) throw new Error(`Supabase session restore failed: ${error.message}`);
    const encrypted = Buffer.from(await data.arrayBuffer());
    const plain = this.decrypt(encrypted);
    // RemoteAuth expects store.extract to create the ZIP FILE it passed in.
    // The library owns unpacking and removing that file after a successful restore.
    const expected = this.zipPath(session);
    if (!targetPath || path.resolve(targetPath) !== expected) {
      throw new Error('Invalid RemoteAuth restore target');
    }
    if (plain.length < 22 || plain.readUInt32LE(0) !== 0x04034b50) {
      throw new Error('RemoteAuth restore archive is not a non-empty ZIP');
    }
    await fs.promises.mkdir(path.dirname(expected), { recursive: true, mode: 0o700 });
    const tempZip = expected + '.restore-' + crypto.randomBytes(8).toString('hex');
    try {
      await fs.promises.writeFile(tempZip, plain, { mode: 0o600, flag: 'wx' });
      await fs.promises.rename(tempZip, expected);
    } finally {
      await fs.promises.rm(tempZip, { force: true });
    }
  }

  async delete({ session }) {
    const { error } = await this.supabase.storage.from(this.bucket).remove([this.objectPath(session)]);
    if (error && !/not found|does not exist/i.test(error.message)) {
      throw new Error(`Supabase session delete failed: ${error.message}`);
    }
  }
}

module.exports = SupabaseRemoteStore;