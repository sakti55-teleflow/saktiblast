# syntax=docker/dockerfile:1
FROM fdciabdul/waxum:latest@sha256:185e82f1df3c85c58d6b58ec962fe6fa5051fb0de748992e69b4e8456655f8bc AS upstream
FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3t64 libsqlite3-0 libgcc-s1 libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY --from=upstream /app/waxum /usr/local/bin/waxum
RUN pip install --no-cache-dir flask==3.1.2 waitress==3.0.2 'qrcode[pil]==8.2'
WORKDIR /app
RUN mkdir -p /tmp/waxum-pilot/sessions && chown -R 10001:10001 /tmp/waxum-pilot
COPY <<'PY' /app/pilot.py
import os, secrets, hmac, json, io, base64, subprocess, urllib.request, urllib.error, signal
from flask import Flask, request, render_template_string, Response, abort, redirect
from waitress import serve
import qrcode

# Single operator-controlled test session. Never connects the production database.
app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 4096
PASSWORD = os.environ.get('PILOT_PASSWORD', '')
TOKEN = secrets.token_urlsafe(48)
CSRF = secrets.token_urlsafe(32)
BASE = 'http://127.0.0.1:3451'
SESSION = '/api/v1/sessions/skblast-pilot'
ALLOWED = {('GET','/health'), ('GET', SESSION+'/status'), ('GET', SESSION+'/qr'), ('POST','/api/v1/sessions'), ('POST', SESSION+'/connect')}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
def call(method, path, body=None):
    if (method,path) not in ALLOWED:
        raise ValueError('Unsupported pilot operation')
    payload = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE+path, data=payload, method=method, headers={'Authorization':'Bearer '+TOKEN,'Content-Type':'application/json'})
    try:
        with opener.open(req, timeout=8) as res:
            try: data = json.loads(res.read(65536))
            except (ValueError, UnicodeError): data = {}
            return res.status, data if isinstance(data,dict) else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {}
    except (OSError, ValueError):
        return 503, {}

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
    if request.path not in ('/', '/connect'): abort(404)
    auth = request.authorization
    if len(PASSWORD)<24 or auth is None or auth.type!='basic' or auth.username!='admin' or not hmac.compare_digest((auth.password or '').encode(), PASSWORD.encode()):
        return Response('Pilot operator access required.',401,{'WWW-Authenticate':'Basic realm="SKBLAST pilot"'})

@app.get('/health')
def health():
    status,_ = call('GET','/health')
    return {'ok':status==200,'mode':'isolated-qr-pilot'}, 200 if status==200 else 503

@app.get('/')
def index():
    code,data = call('GET',SESSION+'/status')
    state = str(data.get('status','not_started' if code==404 else 'unavailable'))[:80]
    png = None
    if state=='waiting_for_qr':
        status,result = call('GET',SESSION+'/qr')
        codes = result.get('qr_codes',[])
        if status==200 and isinstance(codes,list) and codes and isinstance(codes[0],str) and len(codes[0])<2048:
            out=io.BytesIO(); qrcode.make(codes[0]).save(out,format='PNG'); png=base64.b64encode(out.getvalue()).decode()
    return render_template_string('''<!doctype html><html lang="id"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SKBLAST · Waxum pilot</title><style>body{background:#151411;color:#f3e5b8;font:16px system-ui;margin:32px auto;max-width:560px;padding:20px}main{border:1px solid #a88a38;padding:24px;border-radius:12px}button,a{display:inline-block;background:#e4bc5c;color:#151411;padding:12px;border-radius:8px;text-decoration:none;border:0;font-weight:700}img{display:block;margin:20px auto;width:min(100%,320px);height:auto}label{display:block;margin:16px 0}small{color:#ddd}</style><main><h1>Waxum · Pengujian QR</h1><p>Terpisah dari SKBLAST produksi. Tidak ada pengiriman pesan atau impor kontak.</p><p>Status: <strong>{{state}}</strong></p>{% if png %}<img alt="QR perangkat uji" src="data:image/png;base64,{{png}}"><p>Scan sendiri dari menu Perangkat tertaut pada akun uji milik Anda.</p>{% endif %}{% if state in ['not_started','disconnected'] %}<form method="post" action="/connect"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" name="consent" value="yes" required> Saya pemilik akun uji dan ingin menautkannya.</label><button>Mulai pengujian QR</button></form>{% endif %}<p><a href="/">Segarkan status/QR</a></p><small>Render Free: sesi uji dapat hilang saat layanan restart. Untuk mencabut akses, buka Perangkat tertaut di WhatsApp dan keluar dari perangkat uji.</small></main></html>''',state=state,png=png,csrf=CSRF)

@app.post('/connect')
def connect():
    if request.form.get('consent')!='yes' or not hmac.compare_digest(request.form.get('csrf',''),CSRF): abort(403)
    code,data = call('GET',SESSION+'/status')
    if code==404:
        result,_=call('POST','/api/v1/sessions',{'id':'skblast-pilot','name':'SKBLAST QR pilot'})
    elif code==200 and data.get('status')=='disconnected':
        result,_=call('POST',SESSION+'/connect',{})
    else:
        result=code
    if result>=400: return Response('Waxum belum siap. Coba lagi setelah memeriksa health.',503)
    return redirect('/',303)

if __name__=='__main__':
    os.makedirs('/tmp/waxum-pilot/sessions', exist_ok=True)
    # Generate internal credentials per process; do not share them or reuse production credentials.
    env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':'/tmp/waxum-pilot','PORT':'3451','SUPERADMIN_TOKEN':TOKEN,'JWT_SECRET':secrets.token_hex(48),'WHATSAPP_STORAGE_PATH':'/tmp/waxum-pilot/sessions','RUST_LOG':'error'}
    child=subprocess.Popen(['/usr/local/bin/waxum'],cwd='/tmp/waxum-pilot',env=env)
    def stop(*_):
        child.terminate()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop)
    serve(app,host='0.0.0.0',port=int(os.environ.get('PORT','10000')),threads=4)
PY
USER 10001:10001
EXPOSE 10000
CMD ["python","/app/pilot.py"]
