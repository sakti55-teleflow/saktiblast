# syntax=docker/dockerfile:1
FROM fdciabdul/waxum:latest@sha256:185e82f1df3c85c58d6b58ec962fe6fa5051fb0de748992e69b4e8456655f8bc AS upstream
FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3t64 libsqlite3-0 libgcc-s1 libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY --from=upstream /app/waxum /usr/local/bin/waxum
RUN pip install --no-cache-dir flask==3.1.2 waitress==3.0.2 'qrcode[pil]==8.2' cryptography==46.0.3
WORKDIR /app
RUN mkdir -p /tmp/waxum-pilot/sessions && chown -R 10001:10001 /tmp/waxum-pilot
COPY <<'PY' /app/pilot.py
import os, secrets, hmac, json, io, base64, subprocess, urllib.request, urllib.error, signal, hashlib, threading, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, request, render_template_string, Response, abort, redirect
from waitress import create_server
import qrcode

# Single owner-controlled test session. Encrypted backup uses a scoped relay; no direct database credentials.
app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 4096
PASSWORD = os.environ.get('PILOT_PASSWORD', '')
TOKEN = secrets.token_urlsafe(48)
CSRF = secrets.token_urlsafe(32)
BASE = 'http://127.0.0.1:3451'
SESSION = '/api/v1/sessions/skblast-pilot'
BACKUP_URL = 'https://saktiblast.onrender.com/internal/waxum-pilot-backup'
BACKUP_TOKEN = os.environ.get('WAXUM_PILOT_BACKUP_TOKEN','')
BACKUP_KEY = os.environ.get('PILOT_BACKUP_KEY','')
LIMIT = 1572864
AAD = b'SKBLAST:single-owner-qr-pilot:v1'
KEY = hashlib.sha256(AAD + BACKUP_KEY.encode()).digest() if len(BACKUP_KEY)>=32 else None
LOCK = threading.Lock()
ACTIVE = {'connected','logged_in','authenticated'}
STORAGE_CACHE = (0,False)
SELF_TEST_ATTEMPTED = False

ALLOWED = {('GET','/health'), ('GET', SESSION+'/status'), ('GET', SESSION), ('GET', SESSION+'/qr'), ('POST','/api/v1/sessions'), ('POST', SESSION+'/connect'), ('POST', SESSION+'/disconnect'), ('POST', SESSION+'/messages/text')}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
def call(method, path, body=None, timeout=8):
    if (method,path) not in ALLOWED:
        raise ValueError('Unsupported pilot operation')
    payload = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE+path, data=payload, method=method, headers={'Authorization':'Bearer '+TOKEN,'Content-Type':'application/json'})
    try:
        with opener.open(req, timeout=timeout) as res:
            try: data = json.loads(res.read(65536))
            except (ValueError, UnicodeError): data = {}
            return res.status, data if isinstance(data,dict) else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {}
    except (OSError, ValueError):
        return 503, {}


# Only a bounded encrypted envelope may leave this service. The native credential
# archive is never returned to browsers, logged, or written by this wrapper.
def storage(method, body=None):
    if KEY is None or len(BACKUP_TOKEN)<32 or method not in ('HEAD','GET','PUT'):
        return 503,b'',False
    headers={'Authorization':'Bearer '+BACKUP_TOKEN,'Accept':'application/octet-stream'}
    if method=='PUT': headers['Content-Type']='application/octet-stream'
    req=urllib.request.Request(BACKUP_URL,data=body,method=method,headers=headers)
    try:
        with opener.open(req,timeout=12) as res:
            ready=res.headers.get('X-Waxum-Pilot-Storage')=='ready'
            blob=res.read(LIMIT+1) if method=='GET' else b''
            if len(blob)>LIMIT: return 413,b'',False
            return res.status,blob,ready
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code,b'',exc.headers.get('X-Waxum-Pilot-Storage')=='ready'
    except (OSError,ValueError): return 503,b'',False

def storage_ready():
    global STORAGE_CACHE
    if time.monotonic()-STORAGE_CACHE[0]<45: return STORAGE_CACHE[1]
    code,_,ready=storage('HEAD')
    result=ready and code in (200,404)
    STORAGE_CACHE=(time.monotonic(),result)
    return result

def native_archive(action, archive=None):
    if action=='export':
        payload=b'{}'; content_type='application/json'
    elif action=='import' and archive is not None:
        boundary='pilot-'+secrets.token_hex(16)
        content_type='multipart/form-data; boundary='+boundary
        payload=(('--'+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="session.zip"\r\nContent-Type: application/zip\r\n\r\n').encode()+archive+('\r\n--'+boundary+'--\r\n').encode())
    else: return 400,b''
    req=urllib.request.Request(BASE+SESSION+'/'+action,data=payload,method='POST',headers={'Authorization':'Bearer '+TOKEN,'Content-Type':content_type})
    try:
        with opener.open(req,timeout=25) as res:
            blob=res.read(LIMIT+1) if action=='export' else b''
            if len(blob)>LIMIT-32: return 413,b''
            return res.status,blob
    except urllib.error.HTTPError as exc:
        with exc: return exc.code,b''
    except (OSError,ValueError): return 503,b''

def owner_authorized():
    if request.form.get('consent')!='yes' or not hmac.compare_digest(request.form.get('csrf',''),CSRF): abort(403)

def outcome(message): return redirect('/?result='+message,303)

@app.after_request
def security(resp):
    resp.headers['Cache-Control'] = 'no-store'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'no-referrer'
    resp.headers['Content-Security-Policy'] = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    return resp

@app.before_request
def require_operator():
    if request.path == '/health' and request.method == 'GET': return
    if request.path not in ('/', '/connect', '/save-backup', '/restore-backup', '/send-test'): abort(404)
    auth = request.authorization
    if len(PASSWORD)<24 or auth is None or auth.type!='basic' or auth.username!='admin' or not hmac.compare_digest((auth.password or '').encode(), PASSWORD.encode()):
        return Response('Pilot operator access required.',401,{'WWW-Authenticate':'Basic realm="SKBLAST pilot"'})

@app.get('/health')
def health():
    # Keep the public probe bounded; a slow storage relay must not block Render health checks.
    status,_ = call('GET','/health',timeout=1.25)
    cached_storage = STORAGE_CACHE[1] if STORAGE_CACHE[0] and time.monotonic()-STORAGE_CACHE[0]<45 else None
    return {'ok':status==200,'mode':'isolated-qr-pilot','storage_ready':cached_storage,'self_test_enabled':True}, 200 if status==200 else 503

@app.get('/')
def index():
    global STORAGE_CACHE
    code,data = call('GET',SESSION+'/status')
    state = str(data.get('status','not_started' if code==404 else 'unavailable'))[:80]
    sc,_,sr=storage('HEAD')
    ready=sr and sc in (200,404)
    STORAGE_CACHE=(time.monotonic(),ready)
    saved=ready and sc==200
    messages={'saved':'Cadangan terenkripsi tersimpan. Pilih sambungkan bila koneksi terputus.','restored':'Cadangan telah dipulihkan; segarkan status untuk memeriksa koneksi.','failed':'Operasi gagal atau storage belum siap. Cadangan yang sudah tersimpan tidak dihapus.','invalid':'Cadangan tidak dapat divalidasi. Jangan gunakan kunci enkripsi yang berbeda.','busy':'Operasi lain sedang berlangsung.','use_restore':'Gunakan Pulihkan sesi setelah restart bila cadangan sudah ada.','test_ok':'Waxum menerima permintaan pesan uji. Periksa chat diri sendiri di WhatsApp.','test_not_ready':'Sesi akun uji belum terhubung atau identitas akun belum terverifikasi.','test_failed':'Permintaan uji gagal atau hasil belum pasti. Periksa chat diri sendiri; tidak ada pengiriman ulang otomatis.','test_done':'Uji sudah dicoba pada runtime ini.'}
    message=messages.get(request.args.get('result'),'')
    storage_label='Tersimpan' if saved else ('Siap (belum ada cadangan)' if ready else 'Belum siap')
    png = None
    if state=='waiting_for_qr':
        status,result = call('GET',SESSION+'/qr')
        codes = result.get('qr_codes',[])
        if status==200 and isinstance(codes,list) and codes and isinstance(codes[0],str) and len(codes[0])<2048:
            out=io.BytesIO(); qrcode.make(codes[0]).save(out,format='PNG'); png=base64.b64encode(out.getvalue()).decode()
    return render_template_string('''<!doctype html><html lang="id"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SKBLAST · Waxum pilot</title><style>body{background:#151411;color:#f3e5b8;font:16px system-ui;margin:32px auto;max-width:560px;padding:20px}main{border:1px solid #a88a38;padding:24px;border-radius:12px}button,a{display:inline-block;background:#e4bc5c;color:#151411;padding:12px;border-radius:8px;text-decoration:none;border:0;font-weight:700}img{display:block;margin:20px auto;width:min(100%,320px);height:auto}label{display:block;margin:16px 0}small{color:#ddd}</style><main><h1>Waxum · Pengujian QR</h1><p>Terpisah dari SKBLAST produksi. Uji hanya satu pesan tetap ke akun sendiri; tidak ada pengiriman kampanye atau impor kontak.</p><p>Status: <strong>{{state}}</strong></p>{% if png %}<img alt="QR perangkat uji" src="data:image/png;base64,{{png}}"><p>Scan sendiri dari menu Perangkat tertaut pada akun uji milik Anda.</p>{% endif %}<p>Cadangan Supabase: <strong>{{storage_label}}</strong></p>{% if message %}<p role="status">{{message}}</p>{% endif %}<div id="send-test"><h2>Uji pengiriman</h2>{% if state in active and not attempted %}<form method="post" action="/send-test"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" name="consent" value="yes" required> Saya pemilik akun uji dan setuju mengirim satu pesan tes ke chat diri sendiri.</label><button>SEND UJI</button></form>{% elif attempted %}<p>Uji telah dicoba. Periksa chat diri sendiri.</p>{% else %}<p>Hubungkan akun uji sendiri sebelum SEND UJI.</p>{% endif %}</div>{% if ready and state in active %}<form method="post" action="/save-backup"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" name="consent" value="yes" required> Saya pemilik akun uji dan menyetujui pencadangan terenkripsi. Koneksi dapat terputus sementara.</label><button>Simpan sesi ke Supabase</button></form>{% endif %}{% if ready and saved and state in ['not_started','disconnected'] %}<form method="post" action="/restore-backup"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" name="consent" value="yes" required> Pulihkan sesi akun uji saya yang tersimpan.</label><button>Pulihkan sesi</button></form>{% endif %}{% if ready and (state=='disconnected' or (state=='not_started' and not saved)) %}<form method="post" action="/connect"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" name="consent" value="yes" required> Saya pemilik akun uji dan ingin menautkannya.</label><button>Mulai pengujian QR</button></form>{% endif %}<p><a href="/">Segarkan status/QR</a></p><small>Cadangan hanya satu akun uji. Setelah scan, simpan sesi; setelah restart, pilih Pulihkan sesi. WhatsApp masih dapat mencabut sesi. Untuk mencabut akses, keluar dari perangkat uji di menu Perangkat tertaut.</small></main></html>''',state=state,png=png,csrf=CSRF,ready=ready,saved=saved,active=ACTIVE,message=message,storage_label=storage_label,attempted=SELF_TEST_ATTEMPTED)

@app.post('/connect')
def connect():
    owner_authorized()
    if not LOCK.acquire(blocking=False): return outcome('busy')
    try:
        code,data=call('GET',SESSION+'/status')
        if code==404:
            sc,_,sr=storage('HEAD')
            if not sr or sc not in (200,404): return outcome('failed')
            if sc==200: return outcome('use_restore')
            result,_=call('POST','/api/v1/sessions',{'id':'skblast-pilot','name':'SKBLAST QR pilot'})
        elif code==200 and data.get('status')=='disconnected':
            result,_=call('POST',SESSION+'/connect',{})
        else: result=code
        if result>=400: return outcome('failed')
        return redirect('/',303)
    finally: LOCK.release()

@app.post('/save-backup')
def save_backup():
    owner_authorized()
    if not LOCK.acquire(blocking=False): return outcome('busy')
    try:
        sc,_,sr=storage('HEAD')
        code,data=call('GET',SESSION+'/status')
        if not sr or sc not in (200,404) or code!=200 or data.get('status') not in ACTIVE:
            return outcome('failed')
        code,archive=native_archive('export')
        if not 200<=code<300 or not archive.startswith(b'PK\x03\x04') or len(archive)>LIMIT-32:
            return outcome('failed')
        nonce=secrets.token_bytes(12)
        encrypted=b'WXP1'+nonce+AESGCM(KEY).encrypt(nonce,archive,AAD)
        code,_,ready=storage('PUT',encrypted)
        if code!=204 or not ready: return outcome('failed')
        return outcome('saved')
    finally: LOCK.release()

@app.post('/restore-backup')
def restore_backup():
    owner_authorized()
    if not LOCK.acquire(blocking=False): return outcome('busy')
    try:
        code,blob,ready=storage('GET')
        if code!=200 or not ready or len(blob)<32 or not blob.startswith(b'WXP1'):
            return outcome('failed')
        try:
            archive=AESGCM(KEY).decrypt(blob[4:16],blob[16:],AAD)
        except Exception:
            return outcome('invalid')
        if not archive.startswith(b'PK\x03\x04') or len(archive)>LIMIT-32: return outcome('invalid')
        code,data=call('GET',SESSION+'/status')
        if code==404:
            result,_=call('POST','/api/v1/sessions',{'id':'skblast-pilot','name':'SKBLAST QR pilot'})
            if not 200<=result<300: return outcome('failed')
            # New session creation may initiate a QR connection; stop it before import.
            call('POST',SESSION+'/disconnect',{})
        elif code!=200 or data.get('status')!='disconnected': return outcome('failed')
        for _ in range(5):
            code,data=call('GET',SESSION+'/status')
            if code==200 and data.get('status')=='disconnected': break
            time.sleep(0.5)
        else: return outcome('failed')
        result,_=native_archive('import',archive)
        if not 200<=result<300: return outcome('failed')
        result,_=call('POST',SESSION+'/connect',{})
        return outcome('restored' if 200<=result<300 else 'failed')
    finally: LOCK.release()


# One manually confirmed self-chat test per process. No recipient/message input,
# contact lookup, campaign integration, scheduling, or automatic retry.
@app.post('/send-test')
def send_test():
    global SELF_TEST_ATTEMPTED
    owner_authorized()
    if not LOCK.acquire(blocking=False): return outcome('busy')
    try:
        if SELF_TEST_ATTEMPTED: return outcome('test_done')
        status,info=call('GET',SESSION)
        phone=info.get('phone_number')
        if (status!=200 or info.get('id')!='skblast-pilot' or
                info.get('status') not in ACTIVE or info.get('is_logged_in') is not True or
                not isinstance(phone,str) or not phone.isascii() or
                not phone.isdigit() or not 8<=len(phone)<=15):
            return outcome('test_not_ready')
        SELF_TEST_ATTEMPTED=True
        code,result=call('POST',SESSION+'/messages/text',{'to':phone,'text':'SKBLAST Waxum Pilot - tes koneksi akun sendiri.'})
        return outcome('test_ok' if 200<=code<300 and result.get('success') is not False else 'test_failed')
    finally: LOCK.release()

if __name__=='__main__':
    os.makedirs('/tmp/waxum-pilot/sessions', exist_ok=True)
    # Generate internal credentials per process; do not share them or reuse production credentials.
    env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':'/tmp/waxum-pilot','PORT':'3451','SUPERADMIN_TOKEN':TOKEN,'JWT_SECRET':secrets.token_hex(48),'WHATSAPP_STORAGE_PATH':'/tmp/waxum-pilot/sessions','RUST_LOG':'error'}
    # Bind the Render-facing port before launching the private upstream.
    public_port=int(os.environ.get('PORT','10000'))
    server=create_server(app,host='0.0.0.0',port=public_port,threads=4)
    print(f'Pilot wrapper listening on 0.0.0.0:{public_port}',flush=True)
    child=subprocess.Popen(['/usr/local/bin/waxum'],cwd='/tmp/waxum-pilot',env=env)
    def stop(*_):
        child.terminate()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop)
    server.run()
PY
USER 10001:10001
EXPOSE 10000
CMD ["python","/app/pilot.py"]
