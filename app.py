import os, sqlite3, secrets, csv, io, re, json, urllib.request, urllib.error, hmac
from datetime import datetime, timezone, time as clock_time
from zoneinfo import ZoneInfo
from functools import wraps
from flask import Flask, request, session, redirect, url_for, flash, render_template_string, Response, abort, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app=Flask(__name__)
app.secret_key=os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.environ.get('RENDER')=='true',MAX_CONTENT_LENGTH=2*1024*1024)
PUBLIC_BASE_URL=os.environ.get('PUBLIC_BASE_URL','https://saktiblast.my.id').rstrip('/')
DB_URL=os.environ.get('DATABASE_URL','')
SQLITE=os.environ.get('SQLITE_PATH','/tmp/wa_sender.db')

def connect():
    if DB_URL:
        import psycopg
        from psycopg.rows import dict_row
        conn = psycopg.connect(DB_URL, row_factory=dict_row)
        try:
            # Keep upgraded tables isolated; never alter the legacy public schema.
            conn.execute("SET LOCAL search_path TO skblast")
        except Exception:
            conn.close()
            raise
        return conn
    c=sqlite3.connect(SQLITE);c.row_factory=sqlite3.Row;return c

def sql(q):return q.replace('?', '%s') if DB_URL else q

def contact_fingerprint_key(c, *, required=False):
    """Verify the persistent secret once per import or retirement transaction."""
    key=os.environ.get('CONTACT_RETIREMENT_HASH_KEY') or os.environ.get('SECRET_KEY')
    if not key:
        if required or c.execute('SELECT 1 FROM retired_contact_fingerprints LIMIT 1').fetchone():
            raise ValueError('Kunci arsip kontak belum dikonfigurasi; data kontak tidak diubah.')
        return None
    key=key.encode('utf-8')
    check=hmac.new(key,b'skblast/contact-fingerprint/key-check/v1','sha256').hexdigest()
    c.execute(sql('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING'),
              ('contact_fingerprint_key_check',check))
    saved=c.execute(sql('SELECT value FROM settings WHERE key=?'),('contact_fingerprint_key_check',)).fetchone()
    if not saved or not hmac.compare_digest(saved['value'],check):
        raise ValueError('Kunci arsip kontak berubah; impor dan penghapusan ditahan agar data aman.')
    return key

def contact_fingerprint(phone,key):
    digits=phone.lstrip('+')
    return hmac.new(key,('skblast/contact-fingerprint/v1:'+digits).encode('ascii'),'sha256').hexdigest()

def previously_retired(c, phone, key):
    return bool(key and c.execute(sql('SELECT 1 FROM retired_contact_fingerprints WHERE fingerprint=?'),
                                  (contact_fingerprint(phone,key),)).fetchone())

def import_contact_if_new(c, phone, name, source, tariff_id=None, *, fingerprint_key=None):
    """Skip duplicates across tariffs, including opt-out and retired records."""
    if previously_retired(c,phone,fingerprint_key):
        return False
    digits=phone.lstrip('+')
    existing=c.execute(sql('SELECT id FROM contacts WHERE phone IN (?,?) LIMIT 1'),(digits,'+'+digits)).fetchone()
    if existing:
        return False
    inserted=c.execute(sql('INSERT INTO contacts (name,phone,opted_in,source,tariff_id) VALUES (?,?,1,?,?) ON CONFLICT(phone) DO NOTHING'),
                       (name or phone,phone,source,tariff_id))
    return inserted.rowcount == 1

def query(q,args=(),one=False):
    with connect() as c:
        cur=c.execute(sql(q),args)
        if q.lstrip().upper().startswith('SELECT'):
            result=cur.fetchone() if one else cur.fetchall()
            return dict(result) if one and result else ([dict(x) for x in result] if not one else None)
        c.commit()

def init():
    stmts=[
    'CREATE TABLE IF NOT EXISTS waxum_pilot_backup (backup_id TEXT PRIMARY KEY, encrypted_blob TEXT NOT NULL, updated_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS waxum_pilot_status (pilot_id TEXT PRIMARY KEY, gateway_status TEXT NOT NULL, checked_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL, referral_code TEXT, own_referral_code TEXT, referred_by_user_id INTEGER)',
    'CREATE TABLE IF NOT EXISTS senders (id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, display_name TEXT NOT NULL, phone TEXT, consent INTEGER NOT NULL DEFAULT 0, consent_at TEXT, revoked_at TEXT, connection_status TEXT NOT NULL DEFAULT \'not_connected\', deleted_at TEXT)',
    'CREATE TABLE IF NOT EXISTS wa_sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, label TEXT NOT NULL, phone TEXT, created_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS contacts (id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL, opted_in INTEGER NOT NULL DEFAULT 0, source TEXT, opted_out INTEGER NOT NULL DEFAULT 0, tariff_id INTEGER)',
    'CREATE TABLE IF NOT EXISTS retired_contact_fingerprints (fingerprint TEXT PRIMARY KEY, retired_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS tariffs (id INTEGER PRIMARY KEY, name TEXT NOT NULL, fee INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1)',
    'CREATE TABLE IF NOT EXISTS campaigns (id INTEGER PRIMARY KEY, title TEXT NOT NULL, message TEXT NOT NULL, created_by INTEGER NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT \'draft\')',
    'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY, contact_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, message TEXT NOT NULL, status TEXT NOT NULL, fee INTEGER NOT NULL, created_at TEXT NOT NULL, provider_id TEXT)',
    'CREATE TABLE IF NOT EXISTS reviewed_send_requests (request_key TEXT PRIMARY KEY, user_id INTEGER NOT NULL, session_id INTEGER NOT NULL, contact_id INTEGER NOT NULL, campaign_id INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(campaign_id,contact_id))',
    'CREATE TABLE IF NOT EXISTS reviewed_send_limits (user_id INT PRIMARY KEY, next_allowed_at TEXT NOT NULL, request_key TEXT)',
    'CREATE TABLE IF NOT EXISTS single_contact_review (selection_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, contact_id INTEGER NOT NULL, tariff_id INTEGER NOT NULL, campaign_id INTEGER NOT NULL, review_id TEXT NOT NULL, selected_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS manual_review_goals (user_id INTEGER NOT NULL, campaign_id INTEGER NOT NULL, target_count INTEGER NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(user_id,campaign_id))',
    'CREATE TABLE IF NOT EXISTS auto_blast_runs (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, session_id INTEGER NOT NULL, tariff_id INTEGER NOT NULL, campaign_id INTEGER NOT NULL, message TEXT NOT NULL, fee INTEGER NOT NULL, target_count INTEGER NOT NULL, delay_seconds INTEGER NOT NULL, status TEXT NOT NULL DEFAULT \'queued\', sent_count INTEGER NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0, uncertain_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, started_at TEXT, next_attempt_at TEXT, paused_at TEXT, finished_at TEXT, paused_reason TEXT, last_error TEXT)',
    'CREATE TABLE IF NOT EXISTS auto_blast_recipients (id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, contact_id INTEGER NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, provider_id TEXT, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(run_id, contact_id))',
    'CREATE TABLE IF NOT EXISTS auto_blast_worker (id INTEGER PRIMARY KEY CHECK(id=1), last_seen TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY, actor INTEGER, action TEXT NOT NULL, details TEXT, created_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS referral_commission_rates (id INTEGER PRIMARY KEY, amount INTEGER NOT NULL CHECK(amount>=0 AND amount<=1000000), effective_at TEXT NOT NULL, admin_id INTEGER NOT NULL)',
    'CREATE TABLE IF NOT EXISTS referral_commissions (provider_id TEXT PRIMARY KEY, partner_id INTEGER NOT NULL, referred_user_id INTEGER NOT NULL, rate_id INTEGER NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), credited_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS worker_earnings (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, amount INTEGER NOT NULL, note TEXT NOT NULL, created_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS withdrawals (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, payout_account_id INTEGER NOT NULL, amount INTEGER NOT NULL, status TEXT NOT NULL DEFAULT \'pending\', requested_at TEXT NOT NULL, processed_at TEXT, processed_by INTEGER, admin_note TEXT)'
    ,'CREATE TABLE IF NOT EXISTS message_acks (provider_id TEXT PRIMARY KEY, ack INTEGER NOT NULL, received_at TEXT NOT NULL)'
    ,'CREATE TABLE IF NOT EXISTS credited_messages (provider_id TEXT PRIMARY KEY, sender_id INTEGER NOT NULL, amount INTEGER NOT NULL, credited_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS telegram_chats (id INTEGER PRIMARY KEY, chat_id TEXT UNIQUE NOT NULL, username TEXT, full_name TEXT, last_message TEXT, last_at TEXT, unread INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT \'open\')',
    'CREATE TABLE IF NOT EXISTS telegram_messages (id INTEGER PRIMARY KEY, chat_id TEXT NOT NULL, direction TEXT NOT NULL, text TEXT NOT NULL, created_at TEXT NOT NULL, update_id TEXT UNIQUE)',
    'CREATE TABLE IF NOT EXISTS inbox_replies (id INTEGER PRIMARY KEY, title TEXT NOT NULL, trigger_text TEXT, message TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, kind TEXT NOT NULL DEFAULT \'quick\')',
    'CREATE TABLE IF NOT EXISTS password_reset_logs (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, admin_id INTEGER NOT NULL, created_at TEXT NOT NULL)']
    if DB_URL:stmts=[x.replace('INTEGER PRIMARY KEY','SERIAL PRIMARY KEY') for x in stmts]
    with connect() as c:
        # Gunicorn and the background process can initialize concurrently.
        # Serialize schema setup to avoid PostgreSQL catalog unique-key races.
        if DB_URL:
            c.execute('SELECT pg_advisory_xact_lock(719302)')
        for stmt in stmts:c.execute(stmt)
        # One persistent rollout timestamp: never retroactively erase pre-rollout contacts.
        c.execute(sql('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING'),
                  ('contact_retirement_start_at',now()))
        # Migrate existing installations without deleting users or other data.
        if DB_URL:
            c.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS referral_code TEXT')
            c.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS own_referral_code TEXT')
            c.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS referred_by_user_id INTEGER')
            c.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_username TEXT')
            c.execute('ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password INTEGER NOT NULL DEFAULT 0')
            c.execute('ALTER TABLE contacts ADD COLUMN IF NOT EXISTS tariff_id INTEGER')
            c.execute('ALTER TABLE tariffs ADD COLUMN IF NOT EXISTS campaign_id INTEGER REFERENCES campaigns(id) ON DELETE SET NULL')
            c.execute('ALTER TABLE senders ADD COLUMN IF NOT EXISTS deleted_at TEXT')
        else:
            cols=[row[1] for row in c.execute('PRAGMA table_info(users)').fetchall()]
            if 'referral_code' not in cols:
                c.execute('ALTER TABLE users ADD COLUMN referral_code TEXT')
            if 'own_referral_code' not in cols:c.execute('ALTER TABLE users ADD COLUMN own_referral_code TEXT')
            if 'referred_by_user_id' not in cols:c.execute('ALTER TABLE users ADD COLUMN referred_by_user_id INTEGER')
            if 'telegram_username' not in cols:c.execute('ALTER TABLE users ADD COLUMN telegram_username TEXT')
            if 'must_change_password' not in cols:c.execute('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0')
            sender_cols=[row[1] for row in c.execute('PRAGMA table_info(senders)').fetchall()]
            if 'deleted_at' not in sender_cols:c.execute('ALTER TABLE senders ADD COLUMN deleted_at TEXT')
            contact_cols=[row[1] for row in c.execute('PRAGMA table_info(contacts)').fetchall()]
            if 'tariff_id' not in contact_cols:c.execute('ALTER TABLE contacts ADD COLUMN tariff_id INTEGER')
            tariff_cols=[row[1] for row in c.execute('PRAGMA table_info(tariffs)').fetchall()]
            if 'campaign_id' not in tariff_cols:c.execute('ALTER TABLE tariffs ADD COLUMN campaign_id INTEGER REFERENCES campaigns(id) ON DELETE SET NULL')
        c.commit()
    if not query('SELECT id FROM tariffs LIMIT 1',one=True):
        old=query('SELECT value FROM settings WHERE key=?',('message_fee',),True)
        query('INSERT INTO tariffs (name,fee,active) VALUES (?,?,1)',('Tarif Reguler',int(old['value']) if old else 700))
    admin=os.environ.get('ADMIN_USERNAME','admin')
    if not query('SELECT id FROM users WHERE username=?',(admin,),True):
        password=os.environ.get('ADMIN_PASSWORD')
        if not password:raise RuntimeError('Set ADMIN_PASSWORD environment variable before starting.')
        query('INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,?)',(admin,generate_password_hash(password),'admin',now()))

def now():return datetime.now(timezone.utc).isoformat(timespec='seconds')
def audit(action,detail=''):
    query('INSERT INTO audit_logs (actor,action,details,created_at) VALUES (?,?,?,?)',(session.get('uid'),action,detail,now()))

def login_required(fn):
    @wraps(fn)
    def inner(*a,**kw):
        if not session.get('uid'):return redirect(url_for('login'))
        return fn(*a,**kw)
    return inner

def admin_only(fn):
    @wraps(fn)
    @login_required
    def inner(*a,**kw):
        if session.get('role')!='admin':abort(403)
        return fn(*a,**kw)
    return inner

BASE='''<!doctype html>
<html lang="{{ ui_lang }}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0a0a0a"><meta name="description" content="SKBLAST — Smart Sender Management">
<link rel="icon" type="image/png" href="{{ url_for('static',filename='skblast-shield-hd.png') }}">
<link rel="stylesheet" href="{{ url_for('static',filename='style.css') }}">
<title>SKBLAST | Smart Sender Management</title>
<style id="sk-sidebar-style">
.signed-in .sidebar-heading{display:flex;align-items:center;gap:8px;min-width:0}
.signed-in .sidebar-heading .brand{flex:1;min-width:0;margin:0;padding:3px 0;border:0;gap:8px}
.signed-in .sidebar-heading .brand img{flex:none;width:43px;height:43px}
.signed-in .sidebar-heading .brand-copy small{letter-spacing:.6px}
.signed-in .sidebar-collapse-toggle{display:none}
.signed-in .navlinks.sk-sidebar{align-items:stretch;gap:5px;overflow-x:hidden}
.signed-in .sk-sidebar .sidebar-group{margin:0;border:0}
.signed-in .sk-sidebar .sidebar-group>summary{display:flex;align-items:center;gap:11px;min-height:46px;padding:10px 11px;border:1px solid transparent;border-radius:10px;color:#ddd5bd;font-size:13px;font-weight:750;cursor:pointer;list-style:none;user-select:none;transition:background .18s,border-color .18s,color .18s}
.signed-in .sk-sidebar .sidebar-group>summary::-webkit-details-marker{display:none}
.signed-in .sk-sidebar .sidebar-group>summary:hover{background:#dcae4212;border-color:#dbab3a33;color:#ffe6a4}
.signed-in .sk-sidebar .sidebar-group[open]>summary{color:#ffd66b;background:#dcae420d;border-color:#dcae4225}
.signed-in .sk-sidebar .sidebar-icon{width:22px;flex:0 0 22px;display:inline-flex;align-items:center;justify-content:center;font-size:17px;font-weight:650;color:#d9ae52;line-height:1}
.signed-in .sk-sidebar .sidebar-label{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.signed-in .sk-sidebar .sidebar-chevron{margin-left:auto;font-size:19px;line-height:1;color:#baa16a;transition:transform .18s}
.signed-in .sk-sidebar .sidebar-group[open]>summary .sidebar-chevron{transform:rotate(90deg)}
.signed-in .sk-sidebar .sidebar-submenu{display:flex;flex-direction:column;gap:3px;margin:5px 0 7px 21px;padding:0 0 0 10px;border-left:1px solid #bf903144}
.signed-in .sk-sidebar .sidebar-group:not([open])>.sidebar-submenu{display:none}
.signed-in .sk-sidebar a.sidebar-link,.signed-in .sk-sidebar a.sidebar-link:first-child{display:flex;align-items:center;gap:11px;min-height:43px;padding:10px 11px;color:#ded7c5;border:1px solid transparent;border-radius:10px;background:transparent;box-shadow:none;font-size:13px;font-weight:650;text-decoration:none;white-space:normal}
.signed-in .sk-sidebar .sidebar-submenu a.sidebar-link{padding:9px 9px;min-height:40px;font-size:12.5px;gap:8px}
.signed-in .sk-sidebar .sidebar-submenu .sidebar-icon{font-size:13px;flex-basis:17px;width:17px;color:#ab935c}
.signed-in .sk-sidebar a.sidebar-link:hover,.signed-in .sk-sidebar a.sidebar-link:first-child:hover{color:#ffe6aa;background:#dcae4212;border-color:#dcae4233;box-shadow:none}
.signed-in .sk-sidebar a.sidebar-link.is-active,.signed-in .sk-sidebar a.sidebar-link.is-active:first-child{color:#ffdb78;background:linear-gradient(100deg,#493719aa,#211b10);border-color:#c99a3b70;box-shadow:inset 3px 0 #e5ad42}
.signed-in .sk-sidebar a.sidebar-link.is-active .sidebar-icon{color:#ffe298}
.signed-in .sk-sidebar .sidebar-logout{margin-top:9px;border-top:1px solid #bd963c2e;padding-top:9px}
.signed-in .sk-sidebar .sidebar-logout a.sidebar-link{color:#f2cc87}
.signed-in .sk-sidebar summary:focus-visible,.signed-in .sk-sidebar a:focus-visible,.signed-in .sidebar-collapse-toggle:focus-visible{outline:2px solid #ffd46b;outline-offset:2px}
.signed-in .sk-sidebar .wd-nav-count:not([hidden]){margin:0 0 0 auto;flex:none}
@media(min-width:981px){
 .signed-in .app-shell{--sk-sidebar-width:258px;grid-template-columns:var(--sk-sidebar-width) minmax(0,1fr);transition:grid-template-columns .2s ease}
 .signed-in .app-shell.sidebar-collapsed{--sk-sidebar-width:74px}
 .signed-in .topbar{height:100vh;height:100dvh;overflow:hidden}
 .signed-in nav{height:100%;min-height:0;gap:15px;padding:18px 12px;overflow:hidden}
 .signed-in .sidebar-heading{padding:1px 0 13px;border-bottom:1px solid #c49a4140}
 .signed-in .sidebar-collapse-toggle{display:inline-flex;align-items:center;justify-content:center;flex:0 0 33px;width:33px;height:34px;padding:0;border-radius:8px;color:#f4d384;background:#54401850;border:1px solid #bd973f50;box-shadow:none;font-size:24px;font-weight:500;line-height:1}
 .signed-in .sidebar-collapse-toggle:hover{background:#71562675;transform:none;box-shadow:none}
 .signed-in .sk-sidebar{flex:1 1 auto;min-height:0;overflow-y:auto;overflow-x:hidden;padding:1px 2px 8px;scrollbar-width:thin;scrollbar-color:#5d4925 transparent}
 .signed-in nav .nav-language{flex:none;margin:0;padding:11px 5px 0}
 .sidebar-collapsed .sidebar-heading{flex-direction:column;gap:10px;padding-bottom:13px}
 .sidebar-collapsed .sidebar-heading .brand{flex:none;justify-content:center;padding:0}
 .sidebar-collapsed .sidebar-heading .brand img{width:39px;height:39px}
 .sidebar-collapsed .brand-copy,.sidebar-collapsed .sk-sidebar .sidebar-label,.sidebar-collapsed .sk-sidebar .sidebar-chevron,.sidebar-collapsed .nav-language,.sidebar-collapsed .sk-sidebar .wd-nav-count{display:none!important}
 .sidebar-collapsed .sidebar-collapse-toggle{flex-basis:auto;width:42px}
 .sidebar-collapsed .sidebar-collapse-toggle span{transform:rotate(180deg)}
 .sidebar-collapsed .sk-sidebar .sidebar-group>summary,.sidebar-collapsed .sk-sidebar a.sidebar-link{justify-content:center;padding:10px 0;gap:0;min-width:0}
 .sidebar-collapsed .sk-sidebar .sidebar-group>.sidebar-submenu{display:none}
 .sidebar-collapsed .sk-sidebar .sidebar-group[open]>summary{color:#ffd46b;border-color:#c99a3b55}
 .sidebar-collapsed .sk-sidebar .sidebar-icon{font-size:20px}
 .sidebar-collapsed .sk-sidebar .sidebar-logout{margin-top:5px}
}
@media(max-width:980px){
 .signed-in .sidebar-heading{min-width:0;width:100%}
 .signed-in .sidebar-heading .brand{border:0;padding:0}
 .signed-in .sidebar-heading .brand-copy strong{font-size:clamp(17px,4.4vw,22px)}
 .signed-in .sk-sidebar{max-height:min(68vh,560px);padding:7px 1px;gap:4px;overflow-y:auto}
 .signed-in .sk-sidebar .sidebar-group>summary,.signed-in .sk-sidebar a.sidebar-link{min-height:46px}
 .signed-in .sk-sidebar .sidebar-submenu a.sidebar-link{min-height:44px;font-size:13px}
}
@media(prefers-reduced-motion:reduce){.signed-in .app-shell,.signed-in .sk-sidebar .sidebar-chevron{transition:none}}
.signed-in .sk-sidebar .sidebar-group-count{flex:none;min-width:19px;padding:2px 5px;text-align:center;border-radius:8px;background:#ffc85b;color:#211707;font-size:10px;font-weight:800}
.signed-in .sk-sidebar .sidebar-group-count[hidden],.signed-in .sk-sidebar details[open] .sidebar-group-count{display:none}
@media(min-width:981px){.sidebar-collapsed .sk-sidebar .sidebar-group>summary{position:relative}.sidebar-collapsed .sk-sidebar details[open] .sidebar-group-count:not([hidden]),.sidebar-collapsed .sk-sidebar .sidebar-group-count:not([hidden]){display:block;position:absolute;top:4px;right:3px;min-width:8px;width:8px;height:8px;padding:0;font-size:0;border-radius:50%}}
</style>
</head>
<body class="{{ 'guest' if not session.uid else 'signed-in' }}">
<div class="ambient ambient-one" aria-hidden="true"></div><div class="ambient ambient-two" aria-hidden="true"></div>
<div class="sparkles" aria-hidden="true"></div><div class="royal-art" aria-hidden="true"></div>
{% macro side_link(endpoint,label,icon,related=[],badge='') %}{% set active=(request.endpoint==endpoint or request.endpoint in related) %}<a class="sidebar-link{{ ' is-active' if active else '' }}" href="{{ url_for(endpoint) }}" title="{{ label }}" aria-label="{{ label }}"{% if active %} aria-current="page"{% endif %}><span class="sidebar-icon" aria-hidden="true">{{ icon }}</span><span class="sidebar-label">{{ label }}</span>{% if badge %}<span id="{{ badge }}" class="wd-nav-count" hidden></span>{% endif %}</a>{% endmacro %}
{% macro worker_link(endpoint,label,icon,related=[]) %}{% set active=(request.endpoint==endpoint or request.endpoint in related) %}<a class="worker-nav-item{{ ' is-active' if active else '' }}" href="{{ url_for(endpoint) }}"{% if active %} aria-current="page"{% endif %}><span class="worker-nav-icon" aria-hidden="true">{{ icon }}</span><span>{{ label }}</span></a>{% endmacro %}
<div class="app-shell{{ ' worker-app' if session.uid and session.role=='worker' else '' }}"><header class="topbar"><nav aria-label="{{ 'Navigasi utama' if ui_lang=='id' else 'Main navigation' }}">
{% if session.uid %}<div class="sidebar-heading">{% endif %}
<a class="brand" href="{{url_for('dashboard') if session.uid else url_for('login')}}" aria-label="SKBLAST Beranda"><img src="{{url_for('static',filename='waflux-icon.svg')}}" alt="" width="54" height="54"><span class="brand-copy"><strong>SK<span>BLAST</span></strong><small>SMART SENDER MANAGEMENT</small></span></a>
{% if session.uid %}<button class="sidebar-collapse-toggle" type="button" aria-controls="main-navigation" aria-expanded="true" aria-label="{{ 'Perkecil sidebar' if ui_lang=='id' else 'Collapse sidebar' }}" title="{{ 'Perkecil sidebar' if ui_lang=='id' else 'Collapse sidebar' }}"><span aria-hidden="true">‹</span></button></div>
<button class="mobile-menu-toggle" type="button" aria-expanded="false" aria-controls="main-navigation" aria-label="{{ 'Buka menu' if ui_lang=='id' else 'Open menu' }}"><span aria-hidden="true">☰</span> <span>Menu</span></button>
<div class="navlinks sk-sidebar" id="main-navigation">
{{ side_link('dashboard',ui_text['Dashboard'],'⌂') }}
{% if session.role=='admin' %}
<details class="sidebar-group"{% if request.endpoint in ['campaigns','deliveries_view'] %} open{% endif %}><summary title="{{ 'Operasional' if ui_lang=='id' else 'Operations' }}" aria-label="{{ 'Operasional' if ui_lang=='id' else 'Operations' }}"><span class="sidebar-icon" aria-hidden="true">▤</span><span class="sidebar-label">{{ 'Operasional' if ui_lang=='id' else 'Operations' }}</span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('campaigns',ui_text['Kampanye'],'•') }}{{ side_link('deliveries_view',ui_text['Pengiriman'],'•') }}</div></details>
<details class="sidebar-group"{% if request.endpoint in ['database_pusat','tariff','contacts'] %} open{% endif %}><summary title="{{ 'Database & Tarif' if ui_lang=='id' else 'Database & Rates' }}" aria-label="{{ 'Database & Tarif' if ui_lang=='id' else 'Database & Rates' }}"><span class="sidebar-icon" aria-hidden="true">▦</span><span class="sidebar-label">{{ 'Database & Tarif' if ui_lang=='id' else 'Database & Rates' }}</span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('database_pusat',ui_text['Database Pusat'],'•') }}{{ side_link('tariff',ui_text['Tarif Pesan'],'•',['contacts']) }}</div></details>
<details class="sidebar-group"{% if request.endpoint in ['telegram_inbox','inbox_settings'] %} open{% endif %}><summary title="Customer Service" aria-label="Customer Service"><span class="sidebar-icon" aria-hidden="true">◉</span><span class="sidebar-label">Customer Service</span><span class="sidebar-group-count" data-sidebar-badge="tg-nav-count" hidden></span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('telegram_inbox',ui_text['Telegram Inbox'],'•',[],'tg-nav-count') }}{{ side_link('inbox_settings',ui_text['Setting Inbox'],'•') }}</div></details>
<details class="sidebar-group"{% if request.endpoint in ['member_admin','referral_admin'] %} open{% endif %}><summary title="{{ 'Member & Partner' if ui_lang=='id' else 'Members & Partners' }}" aria-label="{{ 'Member & Partner' if ui_lang=='id' else 'Members & Partners' }}"><span class="sidebar-icon" aria-hidden="true">◎</span><span class="sidebar-label">{{ 'Member & Partner' if ui_lang=='id' else 'Members & Partners' }}</span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('member_admin',ui_text['Member'],'•') }}{{ side_link('referral_admin','Referral Partner','•') }}</div></details>
<details class="sidebar-group"{% if request.endpoint=='withdraw_admin' %} open{% endif %}><summary title="{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}" aria-label="{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}"><span class="sidebar-icon" aria-hidden="true">◇</span><span class="sidebar-label">{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}</span><span class="sidebar-group-count" data-sidebar-badge="wd-nav-count" hidden></span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('withdraw_admin',ui_text['Withdraw'],'•',[],'wd-nav-count') }}</div></details>
{{ side_link('audit_view',ui_text['Audit'],'≡') }}
{% else %}
<details class="sidebar-group"{% if request.endpoint in ['sender','blast_simulator','auto_blast','member_tariff'] %} open{% endif %}><summary title="{{ 'Perangkat & Pesan' if ui_lang=='id' else 'Devices & Messages' }}" aria-label="{{ 'Perangkat & Pesan' if ui_lang=='id' else 'Devices & Messages' }}"><span class="sidebar-icon" aria-hidden="true">▤</span><span class="sidebar-label">{{ 'Perangkat & Pesan' if ui_lang=='id' else 'Devices & Messages' }}</span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('sender',ui_text['Sender Saya'],'•',['blast_simulator','auto_blast','auto_blast_status']) }}{{ side_link('member_tariff',ui_text['Tarif Pesan'],'•') }}</div></details>
<details class="sidebar-group"{% if request.endpoint=='withdraw_worker' %} open{% endif %}><summary title="{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}" aria-label="{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}"><span class="sidebar-icon" aria-hidden="true">◇</span><span class="sidebar-label">{{ 'Keuangan' if ui_lang=='id' else 'Finance' }}</span><span class="sidebar-chevron" aria-hidden="true">›</span></summary><div class="sidebar-submenu">{{ side_link('withdraw_worker',ui_text['Withdraw'],'•') }}</div></details>
{% endif %}
<div class="sidebar-logout">{{ side_link('logout',ui_text['Keluar'],'↪') }}</div></div>
<form class="nav-language" action="{{url_for('set_language')}}" method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label for="ui-language">{{ 'Bahasa' if ui_lang=='id' else 'Language' }}</label><select id="ui-language" name="language" onchange="this.form.submit()" aria-label="{{ 'Pilih bahasa' if ui_lang=='id' else 'Choose language' }}"><option value="id" {% if ui_lang=='id' %}selected{% endif %}>🇮🇩 Indonesia</option><option value="en" {% if ui_lang=='en' %}selected{% endif %}>🇬🇧 English</option></select></form>
{% else %}<div class="navlinks" id="main-navigation"><a class="{{ 'is-active' if request.endpoint=='login' else '' }}" href="{{url_for('login')}}">{{ ui_text['Masuk'] }}</a><a class="{{ 'is-active' if request.endpoint=='register' else '' }}" href="{{url_for('register')}}">{{ ui_text['Daftar'] }}</a></div>{% endif %}
</nav></header>
{% if session.uid and session.role=='worker' %}
<header class="worker-topbar"><a class="worker-brand" href="{{url_for('dashboard')}}" aria-label="SKBLAST Beranda"><img src="{{url_for('static',filename='waflux-icon.svg')}}" alt="" width="42" height="42"><span><strong>SK<span>BLAST</span></strong><small>SMART SENDER MANAGEMENT</small></span></a><div class="worker-top-actions"><form class="worker-language" action="{{url_for('set_language')}}" method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label class="sr-only" for="worker-language">{{ 'Bahasa' if ui_lang=='id' else 'Language' }}</label><select id="worker-language" name="language" onchange="this.form.submit()" aria-label="{{ 'Pilih bahasa' if ui_lang=='id' else 'Choose language' }}"><option value="id" {% if ui_lang=='id' %}selected{% endif %}>ID</option><option value="en" {% if ui_lang=='en' %}selected{% endif %}>EN</option></select></form><a class="worker-logout" href="{{url_for('logout')}}">{{ui_text['Keluar']}}</a></div></header>
{% endif %}
<script>document.addEventListener('DOMContentLoaded',function(){const shell=document.querySelector('.app-shell'),menu=document.getElementById('main-navigation'),desktop=document.querySelector('.sidebar-collapse-toggle'),mobile=document.querySelector('.mobile-menu-toggle');if(!shell||!menu||!desktop||!mobile)return;const isId=document.documentElement.lang==='id';const desktopView=()=>window.matchMedia('(min-width:981px)').matches;let collapsed=false;try{collapsed=sessionStorage.getItem('sk_sidebar_collapsed')==='1'}catch(e){}function setCollapsed(value){collapsed=value;shell.classList.toggle('sidebar-collapsed',value);desktop.setAttribute('aria-expanded',String(!value));const label=value?(isId?'Perluas sidebar':'Expand sidebar'):(isId?'Perkecil sidebar':'Collapse sidebar');desktop.setAttribute('aria-label',label);desktop.title=label;try{sessionStorage.setItem('sk_sidebar_collapsed',value?'1':'0')}catch(e){}}setCollapsed(collapsed);menu.querySelectorAll('[data-sidebar-badge]').forEach(target=>{const source=document.getElementById(target.dataset.sidebarBadge);if(!source)return;const mirror=()=>{target.hidden=source.hidden;target.textContent=source.textContent;};mirror();new MutationObserver(mirror).observe(source,{attributes:true,childList:true,characterData:true,subtree:true});});desktop.addEventListener('click',()=>setCollapsed(!collapsed));menu.querySelectorAll('.sidebar-group>summary').forEach(summary=>{summary.addEventListener('click',event=>{if(collapsed&&desktopView()){event.preventDefault();setCollapsed(false);summary.parentElement.open=true;}})});function setMobile(open){mobile.setAttribute('aria-expanded',String(open));menu.classList.toggle('mobile-open',open);mobile.setAttribute('aria-label',open?(isId?'Tutup menu':'Close menu'):(isId?'Buka menu':'Open menu'))}mobile.addEventListener('click',()=>setMobile(mobile.getAttribute('aria-expanded')!=='true'));document.addEventListener('keydown',event=>{if(event.key==='Escape')setMobile(false)});menu.querySelectorAll('a').forEach(a=>a.addEventListener('click',()=>{if(!desktopView())setMobile(false)}));});</script>
<main><div class="welcome-banner"><div><span class="welcome-eyebrow">✦ SKBLAST ROYAL EXPERIENCE</span><h1>{{ 'Selamat Datang di' if ui_lang=='id' else 'Welcome to' }} <em>SKBLAST</em></h1><p>Smart Sender Management · Connect • Send • Earn</p></div><div class="welcome-orb" aria-hidden="true"><img src="/static/waflux-icon.svg" alt=""></div></div><div class="page-kicker">✦ SKBLAST · SECURE MANAGEMENT PORTAL</div>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{content|safe}}</main>
{% if session.uid and session.role=='worker' %}<nav class="worker-bottom-nav" aria-label="Navigasi utama" style="grid-template-columns:repeat(5,minmax(0,1fr))">{{worker_link('dashboard','Dashboard','⌂')}}{{worker_link('sender',ui_text['Perangkat'],'▤',['blast_simulator','auto_blast','auto_blast_status'])}}{{worker_link('withdraw_worker',ui_text['Penarikan'],'↗')}}{{worker_link('member_referral',ui_text['Afiliasi'],'◇')}}{{worker_link('change_password',ui_text['Akun'],'⚙')}}</nav>{% endif %}

<footer class="footer"><span>✦ SKBLAST</span> · Smart Sender Management <span class="footer-dot">◆</span> Secure Workspace</footer></div>
{% if session.uid and session.role=='admin' %}<div id="wd-toast" class="wd-toast" hidden role="status"><strong>🔔 Permintaan Withdraw Baru</strong><div id="wd-toast-text"></div><a href="{{url_for('withdraw_admin')}}">Lihat permintaan →</a><button type="button" onclick="document.getElementById('wd-toast').hidden=true">Tutup</button></div><script>
(function(){let initialized=false,last=0;async function checkWithdraw(){try{const r=await fetch('/api/admin/withdraw-pending',{cache:'no-store'});if(!r.ok)return;const d=await r.json();const badge=document.getElementById('wd-nav-count');badge.hidden=!d.count;badge.textContent=d.count;if(initialized && d.latest_id>last){const t=document.getElementById('wd-toast');document.getElementById('wd-toast-text').textContent=d.count+' permintaan menunggu diproses';t.hidden=false;try{const AC=window.AudioContext||window.webkitAudioContext;if(AC){const c=new AC();const o=c.createOscillator(),g=c.createGain();o.connect(g);g.connect(c.destination);o.frequency.value=880;g.gain.value=.04;o.start();o.stop(c.currentTime+.16);o.onended=()=>c.close()}}catch(e){}}last=Math.max(last,d.latest_id);initialized=true;}catch(e){}}checkWithdraw();setInterval(checkWithdraw,12000)})();</script>{% endif %}
{% if cs_telegram or cs_whatsapp %}<div class="cs-floating"><button type="button" class="cs-launch" id="cs-toggle" onclick="document.getElementById('cs-pop').hidden=!document.getElementById('cs-pop').hidden" aria-label="Customer Service">🎧</button><div id="cs-pop" class="cs-pop" hidden><h3>🎧 SKBLAST Customer Service</h3><p>Butuh bantuan? Hubungi kami.</p>{% if cs_telegram %}<a target="_blank" rel="noopener noreferrer" href="https://t.me/{{cs_telegram}}">✈️ Telegram</a>{% endif %}{% if cs_whatsapp %}<a target="_blank" rel="noopener noreferrer" href="https://wa.me/{{cs_whatsapp}}">💬 WhatsApp</a>{% endif %}</div></div>{% endif %}
{% if session.uid and session.role=='admin' %}<script>(function(){let last=0;async function poll(){try{let r=await fetch('/api/admin/telegram-unread');if(!r.ok)return;let d=await r.json();let b=document.getElementById('tg-nav-count');if(b){b.hidden=!d.unread;b.textContent=d.unread}if(last&&d.latest_id>last){let n=document.createElement('div');n.className='tg-alert';n.textContent='🔔 Pesan Telegram baru masuk';n.onclick=()=>location.href='/admin/telegram';document.body.appendChild(n);setTimeout(()=>n.remove(),7000)}last=d.latest_id}catch(e){}}poll();setInterval(poll,10000)})();</script>{% endif %}
<script>
/* SKBLAST bilingual interface: translate rendered labels, not user-entered content. */
(function(){
 const lang={{ ui_lang|tojson }};
 const terms={{ translation_terms|tojson }};
 if(lang!=='en')return;
 const skip='script,style,textarea,code,pre,option,[contenteditable],.user-content,.message-body';
 function convert(s){const t=s.trim();if(!t)return s;
   let value=terms[t];
   if(value===undefined){value=t;
     const pieces=Object.keys(terms).filter(k=>k.length>=9).sort((a,b)=>b.length-a.length);
     for(const k of pieces){if(value.includes(k))value=value.split(k).join(terms[k]);}
   }
   return s.replace(t,value);
 }
 function apply(root){const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
   const nodes=[];while(walker.nextNode())nodes.push(walker.currentNode);
   for(const n of nodes){const p=n.parentElement;if(!p||p.closest(skip))continue;
     if(p.closest('table td, .flash, .user-generated, .contact-name'))continue;
     const next=convert(n.nodeValue);if(next!==n.nodeValue)n.nodeValue=next;
   }
   root.querySelectorAll('[placeholder],[title],[aria-label]').forEach(el=>{
     if(el.closest(skip))return;
     for(const attr of ['placeholder','title','aria-label'])if(el.hasAttribute(attr))el.setAttribute(attr,convert(el.getAttribute(attr)));
   });
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>apply(document.body));else apply(document.body);
})();
</script></body></html>'''
def setting_value(key, default=''):
    r=query('SELECT value FROM settings WHERE key=?',(key,),True)
    return r['value'] if r else default

UI_EN={'Dashboard':'Dashboard','Perangkat':'Devices','Penarikan':'Withdrawals','Afiliasi':'Affiliates','Akun':'Account','Kampanye':'Campaigns','Pengiriman':'Deliveries','Tarif Pesan':'Message Rates','Database Pusat':'Import Contact','Audit':'Audit','Telegram Inbox':'Telegram Inbox','Setting Inbox':'Inbox Settings','Member':'Members','Withdraw':'Withdraw','Sender Saya':'My Senders','Keluar':'Log Out','Masuk':'Log In','Daftar':'Register'}
UI_ID={'Dashboard':'Dasbor','Perangkat':'Perangkat','Penarikan':'Penarikan','Afiliasi':'Afiliasi','Akun':'Akun','Kampanye':'Kampanye','Pengiriman':'Pengiriman','Tarif Pesan':'Tarif Pesan','Database Pusat':'Impor Kontak','Audit':'Audit','Telegram Inbox':'Kotak Masuk Telegram','Setting Inbox':'Pengaturan Kotak Masuk','Member':'Anggota','Withdraw':'Penarikan','Sender Saya':'WhatsApp Saya','Keluar':'Keluar','Masuk':'Masuk','Daftar':'Daftar'}

@app.route('/set-language',methods=['POST'])
@login_required
def set_language():
    verify_csrf()
    value=request.form.get('language','id')
    if value not in ('id','en'):abort(400)
    session['ui_lang']=value
    from urllib.parse import urlsplit
    ref=request.headers.get('Referer','')
    target=urlsplit(ref)
    return redirect(target.path + (('?' + target.query) if target.query else '') if target.path.startswith('/') and not target.path.startswith('//') else url_for('dashboard'))

TRANSLATION_TERMS={'Selamat Datang di': 'Welcome to', 'SMART SENDER MANAGEMENT': 'SMART SENDER MANAGEMENT', 'Smart Sender Management · Connect • Send • Earn': 'Smart Sender Management · Connect • Send • Earn', 'Butuh bantuan? Hubungi kami.': 'Need help? Contact us.', '🔔 Permintaan Withdraw Baru': '🔔 New Withdrawal Request', 'Lihat permintaan →': 'View requests →', 'Tutup': 'Close', '🔔 Pesan Telegram baru masuk': '🔔 New Telegram message', 'Permintaan Withdraw': 'Withdrawal Requests', 'menunggu': 'pending', 'Pekerja': 'Worker', 'Nominal': 'Amount', 'Waktu': 'Time', 'Belum ada permintaan withdraw yang menunggu.': 'No pending withdrawal requests.', 'Proses Withdraw →': 'Process Withdrawals →', 'Command Center': 'Command Center', 'Ringkasan operasional dan sender yang terhubung.': 'Operational overview and connected senders.', 'Daftar Sender': 'Sender List', 'Status koneksi aktual tersedia pada halaman Sender setelah pekerja memberi izin.': 'Actual connection status is available on the Sender page after worker consent.', 'Nomor': 'Number', 'Izin': 'Permission', 'Koneksi': 'Connection', 'Aktif': 'Active', 'Tidak aktif': 'Inactive', 'Belum diperiksa': 'Not checked', 'Tambah Sesi WhatsApp': 'Add WhatsApp Session', 'Nama Sesi': 'Session Name', 'Nomor (opsional untuk Scan QR)': 'Number (optional for QR scan)', '+ Tambah Sesi': '+ Add Session', 'Hubungkan / Scan QR': 'Connect / Scan QR', 'Hapus WhatsApp': 'Delete WhatsApp', 'Cabut Izin Semua Sesi': 'Revoke Permission for All Sessions', 'Setujui / Perbarui Izin': 'Grant / Update Permission', 'Paket Tersedia': 'Available Plans', 'Pilih Paket': 'Choose Plan', 'Harga': 'Price', 'Harga per pesan': 'Price per message', 'Kontak Aktif': 'Active Contacts', 'Kontak aktif': 'Active contacts', 'Simulasi Auto Blast': 'Auto Blast Simulation', 'Mulai Simulasi': 'Start Simulation', 'Status': 'Status', 'Perangkat terdaftar': 'Registered devices', 'Saldo tersedia': 'Available balance', 'Saldo siap ditarik': 'Available for withdrawal', 'Pesan terkonfirmasi': 'Confirmed messages', 'Konfirmasi dari server': 'Server confirmation', 'Pengiriman terbaru': 'Recent deliveries', 'Aktivitas pesan akan muncul di sini.': 'Message activity will appear here.', 'Belum ada pengiriman': 'No recent deliveries', 'Akses cepat': 'Quick access', 'Kelola akun': 'Manage account', 'Kelola perangkat': 'Manage devices', 'Hubungkan atau atur WhatsApp': 'Connect or manage WhatsApp', 'Tarif pesan': 'Message rates', 'Lihat paket dan pengaturan': 'View plans and settings', 'Lihat saldo dan riwayat': 'View balance and history', 'Afiliasi': 'Affiliates', 'Kelola tautan referral': 'Manage referral link', 'Izin pengirim': 'Sender consent', 'Tautkan perangkat': 'Link device', 'Siap digunakan': 'Ready to use', 'Aktifkan izin pengirim': 'Enable sender permission', 'Perbarui nomor': 'Update number', 'Tambah Perangkat': 'Add device', 'Tambahkan perangkat': 'Add device', 'Daftar perangkat': 'Device list', 'Belum ada perangkat': 'No devices yet', 'perangkat terdaftar': 'registered devices', 'Program afiliasi belum aktif': 'Affiliate program is not active', 'Akun ini belum memiliki kode referral. Hubungi admin jika kamu seharusnya menjadi partner.': 'This account has no referral code yet. Contact an admin if you should be a partner.', 'Kelola tautan referral dan lihat pendaftar yang bergabung.': 'Manage your referral link and see who signed up.', 'Bagikan tautan referral dan pantau pendaftar yang bergabung.': 'Share your referral link and track sign-ups.', 'Pengguna terdaftar': 'Registered users', 'Link referral': 'Referral link', 'Gunakan tautan ini untuk mengundang pengguna.': 'Use this link to invite people.', 'Salin link': 'Copy link', 'Kode:': 'Code:', 'Link berhasil disalin.': 'Link copied.', 'Link disalin.': 'Link copied.', 'Hubungkan nomor milikmu, scan QR, lalu kelola status koneksinya.': 'Link your number, scan the QR code, then manage its connection status.', 'Kelola nomor WhatsApp yang terdaftar pada akun Anda.': 'Manage the WhatsApp numbers registered to your account.', 'Izin pengirim:': 'Sender permission:', 'AKTIF': 'ACTIVE', 'NONAKTIF': 'INACTIVE', 'Nomor WhatsApp Utama': 'Primary WhatsApp number', 'Tambah perangkat, lalu scan QR dari WhatsApp untuk menghubungkannya.': 'Add a device, then scan the WhatsApp QR code to connect it.', 'Nama Perangkat': 'Device name', 'Atur tarif pesan': 'Set message rate', 'Pilih tarif pesan sebelum membuka pengiriman.': 'Choose a message rate before opening sending.', 'Nama': 'Name', 'Aksi': 'Actions', 'Simpan': 'Save', 'Hapus': 'Delete', 'Batal': 'Cancel', 'Tambah': 'Add', 'Kembali': 'Back', 'Kirim': 'Send', 'Cari': 'Search', 'Pilih': 'Select', 'Semua': 'All', 'Tanggal': 'Date', 'Total': 'Total', 'Detail': 'Details', 'Keterangan': 'Description', 'Catatan': 'Notes', 'Pesan': 'Message', 'Balas': 'Reply', 'Kirim Pesan': 'Send Message', 'Berhasil': 'Successful', 'Gagal': 'Failed', 'Menunggu': 'Pending', 'Selesai': 'Completed', 'Impor Kontak': 'Import Contacts', 'Import Contact': 'Import Contacts', 'Database Pusat': 'Central Database', 'Alokasi per Paket': 'Allocation by Plan', 'Jumlah kontak dari stok pusat': 'Contacts to allocate from central stock', 'Alokasikan Kontak': 'Allocate Contacts', 'kontak aktif': 'active contacts', 'Download Template Excel': 'Download Excel Template', 'Unggah File': 'Upload File', 'Import Kontak': 'Import Contacts', 'Impor': 'Import', 'Stok Kontak': 'Contact Stock', 'Stok pusat': 'Central stock', 'Kontak': 'Contacts', 'Kontak tersedia': 'Available contacts', 'Nama Kontak': 'Contact Name', 'Nomor WhatsApp': 'WhatsApp Number', 'Sumber': 'Source', 'Persetujuan': 'Consent', 'Terdaftar': 'Registered', 'Belum ada data.': 'No data available.', 'Belum ada data': 'No data available', 'Daftar Paket': 'Plan List', 'Tambah Paket': 'Add Plan', 'Nama Paket': 'Plan Name', 'Tarif': 'Rate', 'Tarif Pesan': 'Message Rates', 'Simpan Tarif': 'Save Rates', 'Kampanye': 'Campaigns', 'Buat Kampanye': 'Create Campaign', 'Judul': 'Title', 'Isi Pesan': 'Message Content', 'Daftar Kampanye': 'Campaign List', 'Pengiriman': 'Deliveries', 'Riwayat Pengiriman': 'Delivery History', 'Audit': 'Audit', 'Log Audit': 'Audit Log', 'Aktivitas': 'Activity', 'Kotak Masuk Telegram': 'Telegram Inbox', 'Pengaturan Kotak Masuk': 'Inbox Settings', 'Anggota': 'Members', 'Tambah Member': 'Add Member', 'Daftar Member': 'Member List', 'Username': 'Username', 'Password': 'Password', 'Ganti Password': 'Change Password', 'Password baru': 'New Password', 'Ulangi password': 'Confirm Password', 'Simpan Password': 'Save Password', 'Gunakan password baru minimal 10 karakter.': 'Use a new password of at least 10 characters.', 'Reset Password': 'Reset Password', 'Penarikan': 'Withdrawals', 'Ajukan Withdraw': 'Request Withdrawal', 'Saldo': 'Balance', 'Saldo Tersedia': 'Available Balance', 'Jumlah Penarikan': 'Withdrawal Amount', 'Riwayat Withdraw': 'Withdrawal History', 'Disetujui': 'Approved', 'Ditolak': 'Rejected', 'Setujui': 'Approve', 'Tolak': 'Reject', 'Masuk ke SKBLAST': 'Log in to SKBLAST', 'Kelola sender dan penghasilan dalam satu tempat.': 'Manage senders and earnings in one place.', 'Masuk': 'Log In', 'Daftar': 'Register', 'Keluar': 'Log Out', 'Lupa Password?': 'Forgot Password?', 'Dashboard': 'Dashboard', 'Dasbor': 'Dashboard', 'WhatsApp Saya': 'My WhatsApp Accounts', 'Sender Saya': 'My Senders', 'Pengaturan': 'Settings', 'Pembaruan': 'Updates', 'Buat': 'Create', 'Simpan Perubahan': 'Save Changes', 'Pilih file Excel (.xlsx), CSV, atau TSV.': 'Choose an Excel (.xlsx), CSV, or TSV file.'}

def page(body,**ctx):
    if session.get('role')=='admin' and request.endpoint=='dashboard':
        try:
            ctx['waxum_last']=query('SELECT gateway_status,checked_at FROM waxum_pilot_status WHERE pilot_id=?',('qr-pilot',),True)
        except Exception:
            app.logger.exception('Waxum pilot status could not be read')
            ctx['waxum_last']=None
        body += '''<div class="card"><h3>Waxum Gateway · Pilot QR</h3><p>Status gateway uji: <strong>{{waxum_last.gateway_status if waxum_last else 'Belum diperiksa'}}</strong>{% if waxum_last %} · {{waxum_last.checked_at}}{% endif %}</p><p class="muted">Gateway produksi tetap digunakan. Pilot terpisah untuk pengujian satu perangkat.</p><a class="wd-action" href="{{url_for('waxum_pilot_admin')}}">Lihat status / buka QR pilot →</a></div>'''
    tg=setting_value('cs_telegram',os.environ.get('TELEGRAM_BOT_USERNAME','')).lstrip('@')
    wa=re.sub(r'\D','',setting_value('cs_whatsapp',''))
    return render_template_string(BASE,content=render_template_string(body,**ctx),cs_telegram=tg,cs_whatsapp=wa,ui_lang=session.get('ui_lang','id'),ui_text=UI_EN if session.get('ui_lang')=='en' else UI_ID,translation_terms=TRANSLATION_TERMS)

def csrf_token():
    if 'csrf_token' not in session:session['csrf_token']=secrets.token_urlsafe(32)
    return session['csrf_token']
app.jinja_env.globals['csrf_token']=csrf_token

def verify_csrf():
    if not hmac.compare_digest(str(session.get('csrf_token','')),str(request.form.get('csrf_token',''))) or not session.get('csrf_token'):abort(400)


@app.route('/health')
def health():return {'ok':True}
@app.route('/')
def home():return redirect(url_for('dashboard') if session.get('uid') else url_for('login'))
@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        username=request.form.get('username','').strip().lower()
        tg=request.form.get('telegram_username','').strip().lstrip('@').lower()
        phone=request.form.get('phone','').strip()
        referral=request.form.get('referral_code','').strip().upper()
        pwd=request.form.get('password','')
        confirm=request.form.get('confirm_password','')
        if not re.fullmatch(r'[a-z0-9_]{3,32}',username):flash('Username SKBLAST tidak valid.')
        elif not re.fullmatch(r'[a-zA-Z0-9_]{5,32}',tg):flash('Username Telegram wajib diisi (5-32 karakter).')
        elif phone and not re.fullmatch(r'\+?\d{8,16}',phone):flash('Nomor WhatsApp tidak valid. Boleh dikosongkan.')
        elif len(pwd)<10 or pwd!=confirm:flash('Password minimal 10 karakter dan konfirmasi harus sama.')
        elif query('SELECT id FROM users WHERE username=?',(username,),True):flash('Username sudah digunakan.')
        elif referral and not query('SELECT id FROM users WHERE own_referral_code=?',(referral,),True):flash('Kode referral tidak valid.')
        else:
            partner=query('SELECT id FROM users WHERE own_referral_code=?',(referral,),True) if referral else None
            query('INSERT INTO users (username,password_hash,role,created_at,referral_code,referred_by_user_id,telegram_username) VALUES (?,?,?,?,?,?,?)',(username,generate_password_hash(pwd),'worker',now(),referral or None,partner['id'] if partner else None,tg))
            u=query('SELECT id FROM users WHERE username=?',(username,),True)
            query('INSERT INTO senders (user_id,display_name,phone) VALUES (?,?,?)',(u['id'],username,phone or None))
            flash('Pendaftaran berhasil. Silakan login.');return redirect(url_for('login'))
    return page('''<div class="card"><div class="login-emblem"><img src="/static/waflux-icon.svg" width="100" height="100"><div class="login-wordmark">SKBLAST</div></div><h2>Daftar Pekerja SKBLAST</h2><form method="post"><label>Username SKBLAST *<input name="username" required maxlength="32"></label><label>Username Telegram *<input name="telegram_username" placeholder="@username" required maxlength="33"></label><label>Nomor WhatsApp (opsional)<input name="phone" placeholder="+62812..."></label><label>Password *<input name="password" type="password" minlength="10" required></label><label>Konfirmasi Password *<input name="confirm_password" type="password" minlength="10" required></label><label>Kode Referral (opsional)<input name="referral_code" value="{{ref_code}}" placeholder="Masukkan kode referral jika ada" maxlength="32"></label><button>Daftar SKBLAST</button></form></div>''',ref_code=request.args.get('ref','').strip().upper())
@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        u=query('SELECT * FROM users WHERE username=?',(request.form.get('username','').strip().lower(),),True)
        if u and check_password_hash(u['password_hash'],request.form.get('password','')):
            session.clear();session.update(uid=u['id'],role=u['role'],username=u['username']);audit('login');return redirect(url_for('change_password') if u.get('must_change_password') else url_for('dashboard'))
        flash('Login gagal.')
    return page('''<div class="card"><div class="login-emblem"><img src="/static/waflux-icon.svg" alt="SKBLAST" width="100" height="100"><div class="login-wordmark">SKBLAST</div><small>SMART SENDER MANAGEMENT</small></div><div class="login-eyebrow">WELCOME TO SKBLAST</div><h2>Masuk ke SKBLAST</h2><p class="muted login-subtitle">Kelola sender dan penghasilan dalam satu tempat.</p><form method="post"><label>Username<input name="username" required></label><label>Password<input name="password" type="password" required></label><button>Masuk</button></form><a href="{{url_for('register')}}" class="login-register-link" style="display:flex;align-items:center;justify-content:center;box-sizing:border-box;width:100%;min-height:48px;margin-top:10px;padding:12px;border:1px solid #c3994a;border-radius:10px;color:#ffdf86;background:#211c12;text-decoration:none;font-weight:800;">Daftar</a><p><a href="{{url_for('forgot_password')}}">🔐 Lupa Password?</a></p></div>''')
@app.route('/logout')
def logout():session.clear();return redirect(url_for('login'))
@app.route('/dashboard')
@login_required
def dashboard():
    if session['role']!='admin':
        uid=int(session['uid'])
        earned,reserved=wallet_totals(uid)
        balance=max(0,earned-reserved)
        sender_count=len(registered_worker_sessions(uid))
        active_sender=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
        delivered=query("SELECT COUNT(*) AS n FROM deliveries WHERE sender_id=? AND status='server_ack'",(uid,),True)['n']
        recent=query('SELECT status,created_at,fee FROM deliveries WHERE sender_id=? ORDER BY id DESC LIMIT 5',(uid,))
        username=(query('SELECT username FROM users WHERE id=?',(uid,),True) or {}).get('username') or 'Mitra'

        return page('''<section class="page-heading dashboard-heading"><span class="eyebrow">SKBLAST · DASHBOARD</span><h2>Halo, {{username}}</h2><p class="section-lead">Ringkasan saldo, perangkat, dan aktivitas pesan kamu.</p></section><div class="grid dashboard-kpis"><div class="card metric-card"><span class="muted">Saldo tersedia</span><strong>Rp {{'{:,}'.format(balance).replace(',','.')}}</strong><small>Saldo siap ditarik</small></div><div class="card metric-card"><span class="muted">Perangkat terdaftar</span><strong>{{sender_count}}</strong><small>{{'Izin sender aktif' if consent else 'Izin sender belum aktif'}}</small></div><div class="card metric-card"><span class="muted">Pesan terkonfirmasi</span><strong>{{delivered}}</strong><small>Konfirmasi dari server</small></div></div><div class="dashboard-content-grid"><section class="card recent-activity"><div class="section-card-heading"><div><span class="eyebrow">AKTIVITAS</span><h3>Pengiriman terbaru</h3></div><a href="{{url_for('sender')}}">Lihat perangkat →</a></div>{% if recent %}<div class="table-wrap"><table><thead><tr><th>Waktu</th><th>Status</th><th>Tarif</th></tr></thead><tbody>{% for d in recent %}<tr><td>{{d.created_at[:16].replace('T',' ')}}</td><td><span class="status-pill status-{{d.status}}">{{d.status|replace('_',' ')|title}}</span></td><td>Rp {{'{:,}'.format(d.fee).replace(',','.')}}</td></tr>{% endfor %}</tbody></table></div>{% else %}<div class="empty-state"><span class="empty-state-icon">▤</span><strong>Belum ada pengiriman</strong><p class="muted">Aktivitas pesan akan muncul di sini.</p></div>{% endif %}</section><section class="card quick-actions"><span class="eyebrow">AKSES CEPAT</span><h3>Kelola akun</h3><a class="quick-action" href="{{url_for('sender')}}"><span class="quick-action-icon">▤</span><span><strong>Kelola perangkat</strong><small>Hubungkan atau atur WhatsApp</small></span><span class="quick-arrow">→</span></a><a class="quick-action" href="{{url_for('member_tariff')}}"><span class="quick-action-icon">◇</span><span><strong>Tarif pesan</strong><small>Lihat paket dan pengaturan</small></span><span class="quick-arrow">→</span></a><a class="quick-action" href="{{url_for('withdraw_worker')}}"><span class="quick-action-icon">↗</span><span><strong>Penarikan</strong><small>Lihat saldo dan riwayat</small></span><span class="quick-arrow">→</span></a><a class="quick-action" href="{{url_for('member_referral')}}"><span class="quick-action-icon">◎</span><span><strong>Afiliasi</strong><small>Kelola tautan referral</small></span><span class="quick-arrow">→</span></a></section></div>''',balance=balance,sender_count=sender_count,consent=bool(active_sender and active_sender['consent']),delivered=delivered,recent=recent,username=username)
    workers=query('SELECT u.username,s.* FROM users u LEFT JOIN senders s ON s.user_id=u.id WHERE u.role=? ORDER BY u.id',('worker',))
    pending=query("SELECT w.id,w.amount,w.requested_at,u.username FROM withdrawals w JOIN users u ON u.id=w.user_id WHERE w.status='pending' ORDER BY w.id DESC LIMIT 8")
    counts={'workers':len(workers),'consented':sum(bool(x['consent']) for x in workers),'contacts':query('SELECT COUNT(*) AS n FROM contacts',one=True)['n'],'campaigns':query('SELECT COUNT(*) AS n FROM campaigns',one=True)['n']}
    return page('''<div class="card wd-priority"><h2>🔔 Permintaan Withdraw <span class="wd-nav-count">{{pending|length}} menunggu</span></h2>{% if pending %}<table><tr><th>Pekerja</th><th>Nominal</th><th>Waktu</th></tr>{% for w in pending %}<tr><td>{{w.username}}</td><td>Rp {{'{:,}'.format(w.amount).replace(',','.')}}</td><td>{{w.requested_at}}</td></tr>{% endfor %}</table>{% else %}<p>Belum ada permintaan withdraw yang menunggu.</p>{% endif %}<a class="wd-action" href="{{url_for('withdraw_admin')}}">Proses Withdraw →</a></div><h2>SKBLAST <span class="gold-text">Command Center</span></h2><p class="section-lead">Ringkasan operasional dan sender yang terhubung.</p><div class="grid">{% for key,val in counts.items() %}<div class="card"><span class="muted">{{key}}</span><h1>{{val}}</h1></div>{% endfor %}</div><div class="card"><h3>Daftar Sender</h3><p class="muted">Status koneksi aktual tersedia pada halaman Sender setelah pekerja memberi izin.</p><table><tr><th>Pekerja</th><th>Referral</th><th>Nomor</th><th>Izin</th><th>Koneksi</th></tr>{% for w in workers %}<tr><td>{{w.username}}</td><td>{{w.referral_code or '-'}}</td><td>{{w.phone or '-'}}</td><td>{{'Aktif' if w.consent else 'Tidak aktif'}}</td><td>{{w.connection_status}}</td></tr>{% endfor %}</table></div>''',workers=workers,counts=counts,pending=pending)
# Multi-session IDs use independent persistent database records. Legacy sender keeps its
# original gateway client ID (= user ID), preserving an already-linked account.
def worker_sessions(uid):
    rows=query('SELECT id,label,phone FROM wa_sessions WHERE user_id=? ORDER BY id',(uid,))
    original=query('SELECT phone,display_name,deleted_at,consent FROM senders WHERE user_id=?',(uid,),True)
    # The sender row remains for account ownership and billing, but an explicitly
    # deleted WhatsApp link must no longer be listed as an active session.
    if original and not original.get('deleted_at') and (original.get('phone') or original.get('consent')):
        return [{'id':uid,'label':'WhatsApp Utama','phone':original['phone'] or '', 'legacy':True}] + [dict(x,legacy=False) for x in rows]
    return [dict(x,legacy=False) for x in rows]

# Display only: account-level permission alone is not a registered device.
def registered_worker_sessions(uid):
    items=worker_sessions(uid)
    visible=[]
    for item in items:
        if not item.get('legacy') or item.get('phone'):
            visible.append(item)
            continue
        # Retain a genuinely connected legacy device even if its number is blank.
        # A plain status request does not start a connection or a QR scan.
        live=gateway('GET',f"/session/{item['id']}",allow_error=True,timeout=2)
        if isinstance(live,dict) and live.get('status') in ('ready','authenticated'):
            visible.append(item)
    return visible

def owned_wa_session(uid,sid):
    if sid==uid and query('SELECT id FROM senders WHERE user_id=?',(uid,),True):return True
    return bool(query('SELECT id FROM wa_sessions WHERE id=? AND user_id=?',(sid,uid),True))

@app.route('/sender',methods=['GET','POST'])
@login_required
def sender():
    if session['role']!='worker':abort(403)
    uid=int(session['uid'])
    # Display preference only: never used for message routing, billing or permission.
    tariffs=query('SELECT id,name,fee FROM tariffs WHERE active=1 ORDER BY fee,id')
    selected_id=request.args.get('tariff_id',type=int)
    selected_tariff=next((t for t in tariffs if t['id']==selected_id),None)
    manage_only=request.args.get('manage')=='1'
    view_args={'tariff_id':selected_tariff['id']} if selected_tariff else ({'manage':1} if manage_only else {})
    sender_url=url_for('sender',**view_args)
    if request.method=='POST':
        app.logger.info('sender_post_received user_id=%s content_type=%s',uid,request.content_type)
        verify_csrf()
        action=request.form.get('action','')
        phone=request.form.get('phone','').strip()
        if action=='consent':
            if not re.fullmatch(r'\+?[0-9]{8,16}',phone):
                flash('Nomor internasional tidak valid.')
            else:
                query('UPDATE senders SET phone=?,consent=1,consent_at=?,revoked_at=NULL,deleted_at=NULL WHERE user_id=?',(phone,now(),uid))
                audit('sender_consent','permission enabled')
                flash('Izin sender diaktifkan.')
        elif action=='revoke':
            # Revoke permission in the database first, then attempt to disconnect
            # every WhatsApp session. A gateway outage must not produce HTTP 500.
            query('UPDATE senders SET consent=0,revoked_at=?,connection_status=? WHERE user_id=?',(now(),'not_connected',uid))
            failures=[]
            for item in worker_sessions(uid):
                try:
                    result=gateway('POST',f'/disconnect/{item["id"]}',{},allow_error=True)
                    if not isinstance(result,dict) or result.get('error') or result.get('status') not in ('disconnected','ok'):
                        failures.append(str(item['id']))
                except Exception as exc:
                    app.logger.exception('Failed to revoke WhatsApp session %s',item.get('id'))
                    failures.append(str(item['id']))
            try:audit('sender_revoke',f'failed_sessions={len(failures)}')
            except Exception:app.logger.exception('Could not write sender revoke audit log')
            if failures:
                flash('Izin sudah dicabut. Sebagian sesi belum berhasil diputus; periksa Gateway lalu coba hapus sesi tersebut lagi.')
            else:
                flash('Izin dicabut dan seluruh sesi WhatsApp berhasil diputus.')
        elif action=='add':
            owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
            label=request.form.get('label','').strip()[:60]
            if not owner or not owner['consent']:
                flash('Aktifkan izin sender terlebih dahulu.')
            elif not label:
                flash('Nama sesi wajib diisi.')
            elif phone and not re.fullmatch(r'\+?[0-9]{8,16}',phone):
                flash('Nomor internasional tidak valid.')
            else:
                # Globally unique across legacy user IDs and all session IDs.
                for _ in range(12):
                    sid=secrets.randbelow(1_000_000_000)+1_000_000_000
                    if not query('SELECT id FROM wa_sessions WHERE id=?',(sid,),True) and not query('SELECT id FROM users WHERE id=?',(sid,),True):break
                else:abort(503)
                query('INSERT INTO wa_sessions (id,user_id,label,phone,created_at) VALUES (?,?,?,?,?)',(sid,uid,label,phone or None,now()))
                audit('wa_session_add',str(sid))
                flash('Sesi baru ditambahkan. Klik Hubungkan untuk menampilkan QR.')
        elif action=='delete':
            try:sid=int(request.form.get('session_id','0'))
            except ValueError:abort(400)
            if not owned_wa_session(uid,sid):abort(404)
            app.logger.info('sender_delete_requested user_id=%s session_id=%s',uid,sid)
            try:
                result=gateway('POST',f'/disconnect/{sid}',{},allow_error=True)
            except Exception:
                app.logger.exception('Gateway disconnect failed for session %s',sid)
                result={'error':'gateway_unavailable'}
            if not isinstance(result,dict) or result.get('error') or result.get('status') not in ('disconnected','ok'):
                flash('Gateway belum berhasil menghapus sesi. Sesi tetap tercatat agar bisa dicoba lagi.')
                return redirect(sender_url)
            if sid==uid:
                # Keep the sender account row, but clear the primary WhatsApp link.
                query('UPDATE senders SET phone=NULL,consent=0,revoked_at=?,connection_status=?,deleted_at=? WHERE user_id=?',(now(),'not_connected',now(),uid))
            else:
                query('DELETE FROM wa_sessions WHERE id=? AND user_id=?',(sid,uid))
            try:audit('wa_session_delete',str(sid))
            except Exception:app.logger.exception('Could not write sender delete audit log')
            flash('Sesi WhatsApp berhasil dihapus. Akun SKBLAST tetap aman.')
        return redirect(sender_url)
    owner=query('SELECT * FROM senders WHERE user_id=?',(uid,),True)
    blast_sessions,blast_tariffs=auto_blast_display_options(uid)
    blast_selected_session=request.args.get('session_id',type=int)
    return page('''<section class="page-heading device-page-heading"><div><span class="eyebrow">SKBLAST · WHATSAPP</span><h2>Perangkat</h2><p class="section-lead">Tambah perangkat, pilih QR atau kode pairing, lalu pilih tarif dan jalankan blast.</p></div><div class="device-header-actions"><div class="device-count-card"><span>Perangkat terdaftar</span><strong>{{items|length}}</strong></div><button type="button" class="wd-action" id="wa-add-device">Tautkan Perangkat</button></div></section>
    <div class="device-flow-steps" aria-label="Alur perangkat"><span class="{{'is-complete' if owner.consent else 'is-current'}}"><b>1</b><span>Izin pengirim</span></span><i aria-hidden="true"></i><span class="{{'is-current' if owner.consent else ''}}"><b>2</b><span>Tautkan perangkat</span></span><i aria-hidden="true"></i><span><b>3</b><span>Siap digunakan</span></span></div>




<h3 style="margin-top:20px">Daftar perangkat</h3>
<p class="muted">{{items|length}} perangkat terdaftar</p>
<div class="device-slot-grid">
{% for item in items %}
<div class="card device-slot" id="wa-{{item.id}}">
<small class="device-slot-label">Perangkat {{loop.index}}</small>
<h3>{{'Blast Sekarang' if (item.label or '')|trim|lower=='tester' else item.label}}</h3><p>Nomor: {{item.phone or 'Belum diisi'}}</p>
<p>Status: <strong id="wa-status-{{item.id}}" role="status" aria-live="polite">{{'Belum diperiksa' if owner.consent else 'Izin nonaktif'}}</strong></p>
{% if owner.consent %}
<div class="wa-link-methods" role="group" aria-label="Metode tautan">
  <button type="button" class="wa-method-btn is-active" data-wa-method="qr" data-session-id="{{item.id}}" aria-pressed="true">Scan QR</button>
  <button type="button" class="wa-method-btn" data-wa-method="code" data-session-id="{{item.id}}" aria-pressed="false">Kode Pairing</button>
</div>
<p class="wa-method-note">Pilih cara menghubungkan. Scan QR memakai kamera WhatsApp; Kode Pairing memakai nomor HP yang aktif di WhatsApp/WhatsApp Business. Setelah tertaut, perangkat belum mengirim apa pun; blast baru berjalan setelah menekan Jalankan Blast. Nama/foto profil bisa diganti dan dikembalikan saat diputus. Berhenti kapan saja dengan Stop Blast.</p>
<div id="wa-qr-block-{{item.id}}">
<div id="wa-qr-{{item.id}}"></div>
<p id="wa-hint-{{item.id}}" class="muted" aria-live="polite" style="font-size:12px;margin:8px 0">Tekan Hubungkan satu kali, lalu tunggu hasil dari gateway. Jangan hapus sesi jika koneksi lambat.</p>
<button type="button" class="wa-connect-btn" data-session-id="{{item.id}}">Hubungkan / Scan QR</button>
</div>
<div id="wa-pair-{{item.id}}" hidden>
  <form id="wa-pair-form-{{item.id}}" class="wa-pair-form" data-session-id="{{item.id}}">
    <input type="hidden" name="csrf_token" value="{{csrf_token()}}">
    <label>Nomor WhatsApp<input name="phone" value="{{item.phone or ''}}" required placeholder="+628xxxxxxxxxx"></label>
    <button type="submit">Minta Kode Pairing</button>
  </form>
  <div id="wa-pair-code-{{item.id}}" class="wa-pair-code-box" hidden></div>
  <p id="wa-pair-hint-{{item.id}}" class="muted">Masukkan kode pairing di WhatsApp → Perangkat tertaut → Lanjutkan, lalu tunggu status terhubung.</p>
</div>
<div id="wa-tools-{{item.id}}" hidden style="margin-top:16px">
  <h4>Pengaturan pengiriman</h4>
  <p class="muted">WhatsApp sudah terhubung. Setiap sesi memiliki pengaturan tersendiri.</p>
  <a class="wd-action" data-manual-blast="{{url_for('blast_simulator',session_id=item.id)}}" href="{{url_for('blast_simulator',session_id=item.id,tariff_id=selected_tariff.id) if selected_tariff else '#auto-blast-settings'}}">Blast Sekarang</a><a class="wd-action" href="#auto-blast-settings">Blast Otomatis</a>
  <p class="muted">Pengiriman manual, satu penerima per konfirmasi.</p>
</div>
{% endif %}
<form method="post" action="{{sender_url}}" class="wa-delete-form" data-delete-label="{{item.label}}" style="margin-top:10px">
<input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="session_id" value="{{item.id}}">
<input type="hidden" name="action" value="delete">
<button class="danger-button" type="submit">🗑 Hapus WhatsApp</button></form>
</div>
{% endfor %}
{% if not items %}<div class="empty-state device-empty"><span class="empty-state-icon">▤</span><strong>Belum ada perangkat</strong><p class="muted">Klik Tautkan Perangkat, pilih QR atau kode pairing, lalu sambungkan.</p></div>{% endif %}
</div>



<div id="wa-modal" class="wa-modal" hidden>
  <div class="wa-modal-card" role="dialog" aria-modal="true" aria-labelledby="wa-modal-title">
    <div class="wa-modal-head">
      <div><span class="eyebrow">SKBLAST · WHATSAPP</span><h3 id="wa-modal-title">Tautkan Perangkat</h3></div>
      <button type="button" class="wa-modal-close" id="wa-modal-close" aria-label="Tutup">×</button>
    </div>
    <ol class="wa-modal-steps">
      <li id="wa-step-1"><span>1</span>Buat perangkat</li>
      <li id="wa-step-2"><span>2</span>Siapkan koneksi</li>
      <li id="wa-step-3"><span>3</span>Terhubung</li>
    </ol>
    <div id="wa-modal-step-method">
      <h4>Pilih Metode Tautan</h4>
      <div class="wa-link-methods" role="group" aria-label="Metode tautan">
        <label class="wa-method-option"><input type="radio" name="wa-modal-method" value="qr" checked><span><strong>Scan QR</strong><small>Gunakan kamera WhatsApp</small></span></label>
        <label class="wa-method-option"><input type="radio" name="wa-modal-method" value="code"><span><strong>Kode Pairing</strong><small>Gunakan nomor HP</small></span></label>
      </div>
      <p class="wa-method-note">Pilih cara menghubungkan. Scan QR memakai kamera WhatsApp; Kode Pairing memakai nomor HP yang aktif di WhatsApp/WhatsApp Business. Setelah tertaut, perangkat belum mengirim apa pun; blast baru berjalan setelah menekan Jalankan Blast. Nama/foto profil bisa diganti dan dikembalikan saat diputus. Berhenti kapan saja dengan Stop Blast.</p>
      <form id="wa-modal-create-form">
        <input type="hidden" name="csrf_token" value="{{csrf_token()}}">
        <input type="hidden" name="method" id="wa-modal-method" value="qr">
        <label>Nama Perangkat<input name="label" maxlength="60" placeholder="Contoh: WA Marketing" required></label>
        <label>Nomor WhatsApp<input name="phone" placeholder="+628xxxxxxxxxx"><small>Wajib untuk Kode Pairing, opsional untuk Scan QR</small></label>
                <label class="wa-consent"><input type="checkbox" name="consent" value="1" checked> Saya setuju menghubungkan perangkat ini ke akun ini.</label>
                <button type="submit">Buat perangkat</button>
      </form>
      <p id="wa-modal-error" class="wa-modal-error" hidden></p>
    </div>
    <div id="wa-modal-step-connect" hidden>
      <h4 id="wa-modal-connect-title">Siapkan koneksi</h4>
      <p id="wa-modal-method-note" class="wa-method-note"></p>
      <div id="wa-modal-qr-block">
        <div id="wa-modal-qr"></div>
        <p id="wa-modal-hint" class="muted" aria-live="polite">Menyiapkan koneksi...</p>
        <button type="button" id="wa-modal-connect-btn">Hubungkan / Scan QR</button>
      </div>
      <form id="wa-modal-pair-form" hidden>
        <input type="hidden" name="csrf_token" value="{{csrf_token()}}">
        <label>Nomor WhatsApp<input name="phone" id="wa-modal-pair-phone" required placeholder="+628xxxxxxxxxx"></label>
        <button type="submit">Minta Kode Pairing</button>
      </form>
      <div id="wa-modal-pair-code" class="wa-pair-code-box" hidden></div>
      <p id="wa-modal-pair-hint" class="muted">Masukkan kode pairing di WhatsApp → Perangkat tertaut → Lanjutkan, lalu tunggu status terhubung.</p>
      <button type="button" class="wd-action" id="wa-modal-close2">Tutup</button>
    </div>
    <div id="wa-modal-step-ready" hidden>
      <h4>Perangkat terhubung</h4>
      <p class="muted">Perangkat siap dipakai. Lanjut pilih tarif di bawah, lalu jalankan blast.</p>
      <button type="button" class="wd-action" id="wa-modal-done">Selesai</button>
    </div>
  </div>
</div>

<script>
// One active QR poller at a time, with no overlapping requests.
let activeWA=null;
let waTimer=null;
let waBusy=false;
let waDelay=10000;
async function connectWA(id){
  if(waBusy)return;
  const statusNow=document.getElementById('wa-status-'+id);
  const qrNow=document.getElementById('wa-qr-'+id);
  if(statusNow)statusNow.textContent='Menghubungkan ke Gateway...';
  if(qrNow)qrNow.textContent='Meminta QR WhatsApp...';
  const hintNow=document.getElementById('wa-hint-'+id);
  if(hintNow)hintNow.textContent='Gateway sedang memulai koneksi. Tunggu hasilnya; jangan tekan tombol berulang.';
  if(activeWA!==id){
    clearTimeout(waTimer);waTimer=null;activeWA=id;waDelay=10000;
  }
  await pollWA(id,true);
}
async function pollWA(id,start=false){
  if(activeWA!==id||waBusy)return;
  waBusy=true;
  const status=document.getElementById('wa-status-'+id);
  const box=document.getElementById('wa-qr-'+id);
  const hint=document.getElementById('wa-hint-'+id);
  const button=document.querySelector('.wa-connect-btn[data-session-id="'+id+'"]');
  if(button){button.disabled=true;button.setAttribute('aria-busy','true');}
  try{
    const url='/sender/live/'+id+(start?'?start=1':'');
    const r=await fetch(url,{cache:'no-store',credentials:'same-origin',headers:{'Accept':'application/json'}});
    const raw=await r.text();
    let d={};
    try{d=raw?JSON.parse(raw):{}}catch(parseError){throw new Error('Respons server bukan JSON (HTTP '+r.status+')')}
    if(!r.ok && !d.status)d.status='http_error_'+r.status;
    if(status){
      const labels={initializing:'Memuat WhatsApp Web...',starting:'Memulai koneksi...',connecting:'Menghubungkan...',scan_required:'QR siap dipindai',ready:'ready · Terhubung',error:'Inisialisasi gagal',initialization_failed:'Inisialisasi gagal',auth_failed:'Autentikasi gagal',unavailable:'Gateway tidak tersedia',gateway_unconfigured:'Gateway belum dikonfigurasi',rate_limited:'Permintaan dibatasi'};
      status.textContent=labels[d.status]||d.status||'Belum diketahui';
    }
    if(hint){
      const err=String(d.error||'');
      if(/timeout|30000ms|waiting failed/i.test(err))hint.textContent='WhatsApp Web belum siap dalam batas waktu. Jangan hapus sesi; hubungi admin jika terus berulang.';
      else if(/ENOENT|RemoteAuth/i.test(err))hint.textContent='Ada masalah backup atau pemulihan sesi. Jangan hapus sesi; hubungi admin.';
      else if(d.status==='ready')hint.textContent='Perangkat sudah terhubung.';
      else if(d.qr)hint.textContent='QR tersedia. Pindai melalui menu Perangkat tertaut di WhatsApp milikmu.';
      else if(r.status===429||d.status==='rate_limited')hint.textContent='Permintaan sedang dibatasi. Tunggu sebelum mencoba lagi.';
      else if(d.status==='error'||d.status==='auth_failed'||d.status==='initialization_failed')hint.textContent='Koneksi belum berhasil. Periksa status gateway atau hubungi admin.';
      else if(!r.ok||d.status==='unavailable'||d.status==='gateway_unconfigured')hint.textContent='Gateway belum dapat merespons. Tidak perlu menghapus sesi.';
      else hint.textContent='QR belum tersedia. Tunggu proses inisialisasi gateway.';
    }
    const tools=document.getElementById('wa-tools-'+id);
    if(tools)tools.hidden=d.status!=='ready';
    box.replaceChildren();
        if(d.qr){const img=document.createElement('img');img.src=d.qr;img.alt='QR WhatsApp';img.style.maxWidth='280px';box.appendChild(img)}
        if(d.error){const p=document.createElement('p');p.textContent='Info: '+d.error;box.appendChild(p)}
    if(r.status===429||d.status==='rate_limited'){
      waDelay=Math.min(120000,Math.max(30000,waDelay*2));
      if(status)status.textContent='Terlalu banyak permintaan, mencoba lagi nanti';
    }else if(d.status==='ready'||d.status==='error'||d.status==='auth_failed'){
      activeWA=null;return;
    }else{waDelay=10000;}
  }catch(e){
    const tools=document.getElementById('wa-tools-'+id);if(tools)tools.hidden=true;
    if(status)status.textContent='Gateway sementara tidak tersedia';
    if(box)box.textContent='Koneksi gagal: '+(e&&e.message?e.message:'periksa URL Gateway dan secret');
    if(hint)hint.textContent='Gateway belum dapat merespons. Jangan hapus sesi; hubungi admin jika berulang.';
    waDelay=Math.min(120000,Math.max(30000,waDelay*2));
  }finally{
    if(button){button.disabled=false;button.removeAttribute('aria-busy');}
    waBusy=false;
    if(activeWA===id){clearTimeout(waTimer);waTimer=setTimeout(()=>pollWA(id,false),waDelay)}
  }
}
window.connectWA=connectWA;
document.querySelectorAll('.wa-connect-btn').forEach(button=>{
  button.addEventListener('click',()=>{
    const id=Number(button.dataset.sessionId);
    if(Number.isSafeInteger(id)&&id>0)connectWA(id);
  });
});
const pairStarted={};
function setWAMethod(id, method){
  const qrBlock=document.getElementById('wa-qr-block-'+id);
  const pairBlock=document.getElementById('wa-pair-'+id);
  const qrBtn=document.querySelector('.wa-method-btn[data-wa-method="qr"][data-session-id="'+id+'"]');
  const codeBtn=document.querySelector('.wa-method-btn[data-wa-method="code"][data-session-id="'+id+'"]');
  if(method==='qr'){
    if(qrBlock)qrBlock.hidden=false;
    if(pairBlock)pairBlock.hidden=true;
    if(qrBtn){qrBtn.classList.add('is-active');qrBtn.setAttribute('aria-pressed','true')}
    if(codeBtn){codeBtn.classList.remove('is-active');codeBtn.setAttribute('aria-pressed','false')}
    if(activeWA===null && !waBusy) connectWA(id);
  } else {
    activeWA=null;
    if(waTimer){clearTimeout(waTimer);waTimer=null}
    if(qrBlock)qrBlock.hidden=true;
    if(pairBlock)pairBlock.hidden=false;
    if(qrBtn){qrBtn.classList.remove('is-active');qrBtn.setAttribute('aria-pressed','false')}
    if(codeBtn){codeBtn.classList.add('is-active');codeBtn.setAttribute('aria-pressed','true')}
  }
}
document.querySelectorAll('.wa-method-btn').forEach(btn=>btn.addEventListener('click',()=>setWAMethod(Number(btn.dataset.sessionId),btn.dataset.waMethod)));

async function requestPairCode(id, form){
  const status=document.getElementById('wa-status-'+id);
  const codeBox=document.getElementById('wa-pair-code-'+id);
  const hint=document.getElementById('wa-pair-hint-'+id);
  const btn=form.querySelector('button[type=submit]');
  if(btn){btn.disabled=true;btn.textContent='Meminta kode...'}
  if(status)status.textContent='Meminta kode pairing...';
  if(hint)hint.textContent='Gateway sedang meminta kode. Jangan tutup halaman.';
  const fd=new FormData(form);
  try{
    const r=await fetch('/wa/pair/'+id,{method:'POST',body:fd,credentials:'same-origin',headers:{'Accept':'application/json'}});
    const d=await r.json().catch(()=>({}));
    if(!r.ok || !d.code){
      if(status)status.textContent='Gagal membuat kode: '+((d.error||d.status)||'unknown');
      if(hint)hint.textContent='Gagal meminta kode. Coba lagi; jangan hapus sesi.';
      return;
    }
    if(codeBox){
      codeBox.hidden=false;
      const label=document.createElement('div');label.className='wa-pair-code-label';label.textContent='Kode pairing';
      const big=document.createElement('div');big.className='wa-pair-code';big.textContent=d.code;
      const p=document.createElement('p');p.className='muted';p.textContent='Masukkan kode ini di WhatsApp → Perangkat tertaut → Lanjutkan. Kode berlaku sekitar '+(d.timeout_seconds||60)+' detik.';
      codeBox.replaceChildren(label,big,p);
    }
    if(hint)hint.textContent='Masukkan kode di WhatsApp ponsel, lalu tunggu status terhubung. Kalau kode kedaluwarsa, tekan Minta Kode Pairing lagi.';
    pairStarted[id]=true;
    pollPair(id);
  }catch(e){
    if(status)status.textContent='Gateway tidak tersedia';
    if(hint)hint.textContent='Gagal terhubung ke gateway. Coba lagi; jangan hapus sesi.';
  }finally{
    if(btn){btn.disabled=false;btn.textContent='Minta Kode Pairing'}
  }
}

async function pollPair(id){
  if(!pairStarted[id])return;
  const status=document.getElementById('wa-status-'+id);
  const hint=document.getElementById('wa-pair-hint-'+id);
  try{
    const r=await fetch('/sender/live/'+id,{cache:'no-store',credentials:'same-origin',headers:{'Accept':'application/json'}});
    const d=await r.json().catch(()=>({}));
    if(d.status==='ready'){
      if(status)status.textContent='ready · Terhubung';
      if(hint)hint.textContent='Perangkat sudah terhubung.';
      const box=document.getElementById('wa-pair-code-'+id);if(box)box.hidden=true;
      pairStarted[id]=false;
      return;
    }
    if(d.status==='initializing'||d.status==='scan_required'||d.status==='connecting'){
      if(status)status.textContent='Menunggu kode di WhatsApp...';
      if(hint)hint.textContent='Buka WhatsApp → Perangkat tertaut → Lanjutkan, masukkan kode. Tunggu sampai status terhubung.';
      setTimeout(()=>pollPair(id),5000);return;
    }
    if(d.status==='error'||d.status==='auth_failed'||d.status==='unavailable'||d.status==='gateway_unconfigured'){
      if(status)status.textContent=d.status||'Gagal';
      if(hint)hint.textContent='Koneksi gagal. Coba minta kode lagi; jangan hapus sesi.';
      pairStarted[id]=false;
      return;
    }
    if(status)status.textContent=d.status||'Menunggu...';
    setTimeout(()=>pollPair(id),5000);
  }catch(e){
    if(status)status.textContent='Gateway sementara tidak tersedia';
    if(hint)hint.textContent='Gateway belum merespons. Coba lagi; jangan hapus sesi.';
    pairStarted[id]=false;
  }
}
document.querySelectorAll('.wa-pair-form').forEach(form=>{
  form.addEventListener('submit',event=>{event.preventDefault();requestPairCode(Number(form.dataset.sessionId),form);});
});
(function(){
  const modal=document.getElementById('wa-modal');
  if(!modal) return;
  const $=(id)=>document.getElementById(id);
  let modalId=null, modalMethod='qr', modalTimer=null, modalPairStarted=false;

  function setStep(n){
    ['1','2','3'].forEach((k,i)=>{
      const el=$('wa-step-'+k); if(!el) return;
      el.classList.toggle('is-active', n===i+1);
      el.classList.toggle('is-done', n>i+1);
    });
  }
  function showStep(n){
    $('wa-modal-step-method').hidden = n!==1;
    $('wa-modal-step-connect').hidden = n!==2;
    $('wa-modal-step-ready').hidden = n!==3;
    setStep(n);
  }
  function resetModal(){
    modalId=null; modalMethod='qr'; modalPairStarted=false;
    clearTimeout(modalTimer); modalTimer=null;
    $('wa-modal-error').hidden=true;
    $('wa-modal-error').textContent='';
    $('wa-modal-qr').replaceChildren();
    $('wa-modal-pair-code').hidden=true;
    $('wa-modal-pair-code').replaceChildren();
    $('wa-modal-qr-block').hidden=false;
    $('wa-modal-pair-form').hidden=true;
    $('wa-modal-connect-btn').hidden=false;
    $('wa-modal-step-method').hidden=false;
    $('wa-modal-step-connect').hidden=true;
    $('wa-modal-step-ready').hidden=true;
    const qr=document.querySelector('input[name="wa-modal-method"][value="qr"]');
    if(qr) qr.checked=true;
    $('wa-modal-method').value='qr'; modalMethod='qr';
    const createForm=$('wa-modal-create-form'); if(createForm) createForm.reset();
    showStep(1);
  }
  function openModal(){ modal.hidden=false; document.body.style.overflow='hidden'; resetModal(); }
  function closeModal(){ modal.hidden=true; document.body.style.overflow=''; clearTimeout(modalTimer); modalTimer=null; modalId=null; modalPairStarted=false; }
  const addBtn=$('wa-add-device'); if(addBtn) addBtn.addEventListener('click',openModal);
  $('wa-modal-close').addEventListener('click',closeModal);
  $('wa-modal-close2').addEventListener('click',closeModal);
  $('wa-modal-done').addEventListener('click',()=>{closeModal();location.reload();});
  modal.addEventListener('click',e=>{if(e.target===modal)closeModal();});
  document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!modal.hidden)closeModal();});
  document.querySelectorAll('input[name="wa-modal-method"]').forEach(r=>r.addEventListener('change',()=>{
    modalMethod=r.value; $('wa-modal-method').value=r.value;
    const phone=$('wa-modal-create-form').querySelector('input[name=phone]');
    if(phone){ phone.required=(r.value==='code'); phone.placeholder='+628xxxxxxxxxx'; }
  }));
  $('wa-modal-create-form').addEventListener('submit', async e=>{
    e.preventDefault();
    const form=e.target;
    const fd=new FormData(form);
    fd.set('method', modalMethod);
    if(modalMethod==='code' && !String(fd.get('phone')||'').trim()){
      const err=$('wa-modal-error'); err.textContent='Isi nomor WhatsApp untuk Kode Pairing.'; err.hidden=false; return;
    }
    const btn=form.querySelector('button[type=submit]');
    if(btn){btn.disabled=true;btn.textContent='Membuat perangkat...'}
    $('wa-modal-error').hidden=true;
    try{
      const r=await fetch('/wa/sessions',{method:'POST',body:fd,credentials:'same-origin',headers:{'Accept':'application/json'}});
      const d=await r.json().catch(()=>({}));
      if(!r.ok || !d.ok){
        const err=$('wa-modal-error'); err.textContent=d.error||'Gagal membuat perangkat.'; err.hidden=false; return;
      }
      modalId=d.id;
      $('wa-modal-step-method').hidden=true;
      $('wa-modal-step-ready').hidden=true;
      $('wa-modal-step-connect').hidden=false;
      showStep(2);
      if(modalMethod==='code'){
        $('wa-modal-qr-block').hidden=true;
        $('wa-modal-pair-form').hidden=false;
        $('wa-modal-pair-phone').value=fd.get('phone')||'';
        $('wa-modal-connect-title').textContent='Siapkan koneksi';
        $('wa-modal-method-note').textContent='Kode Pairing memakai nomor HP yang aktif di WhatsApp/WhatsApp Business. Masukkan kode di ponsel, lalu tunggu status terhubung.';
      } else {
        $('wa-modal-pair-form').hidden=true;
        $('wa-modal-qr-block').hidden=false;
        $('wa-modal-connect-title').textContent='Siapkan koneksi';
        $('wa-modal-method-note').textContent='Scan QR memakai kamera WhatsApp. Buka WhatsApp → Perangkat tertaut → Layar baru/Scan QR, lalu arahkan kamera ke layar ini.';
        modalStartQr(true);
      }
    }catch(err){
      const errEl=$('wa-modal-error'); errEl.textContent='Gateway tidak tersedia. Coba lagi.'; errEl.hidden=false;
    }finally{
      if(btn){btn.disabled=false;btn.textContent='Buat perangkat'}
    }
  });
  let qrStartedAt=0;
  async function modalStartQr(start){
    if(!modalId) return;
    const hint=$('wa-modal-hint');
    const box=$('wa-modal-qr');
    if(start){ qrStartedAt=Date.now(); if(hint)hint.textContent='Menghubungkan ke WhatsApp...'; if(box)box.textContent='Meminta QR WhatsApp...'; }
    try{
      const r=await fetch('/sender/live/'+modalId+(start?'?start=1':''),{cache:'no-store',credentials:'same-origin',headers:{'Accept':'application/json'}});
      const d=await r.json().catch(()=>({}));
      if(d.status==='ready'){
        if(box)box.replaceChildren();
        $('wa-modal-step-connect').hidden=true;
        $('wa-modal-step-ready').hidden=false;
        showStep(3);
        return;
      }
      if(d.qr){
        if(box){
          box.replaceChildren();
          const img=document.createElement('img');img.src=d.qr;img.alt='QR WhatsApp';img.style.maxWidth='240px';
          box.appendChild(img);
        }
        if(hint)hint.textContent='QR siap dipindai. Arahkan kamera WhatsApp ke layar ini.';
      } else if(hint){
        const s=Math.round((Date.now()-qrStartedAt)/1000);
        hint.textContent=d.status==='initializing'?'Menyiapkan koneksi... ('+s+'s)':(d.error||'Menunggu gateway... ('+s+'s)');
      }
      modalTimer=setTimeout(()=>modalStartQr(false),2000);
    }catch(e){
      if(hint)hint.textContent='Gateway sementara tidak tersedia. Coba lagi.';
      modalTimer=setTimeout(()=>modalStartQr(false),5000);
    }
  }
  $('wa-modal-connect-btn').addEventListener('click',()=>modalStartQr(true));
  $('wa-modal-pair-form').addEventListener('submit', async e=>{
    e.preventDefault();
    if(!modalId) return;
    const form=e.target;
    const fd=new FormData(form);
    const btn=form.querySelector('button[type=submit]');
    if(btn){btn.disabled=true;btn.textContent='Meminta kode...'}
    try{
      const r=await fetch('/wa/pair/'+modalId,{method:'POST',body:fd,credentials:'same-origin',headers:{'Accept':'application/json'}});
      const d=await r.json().catch(()=>({}));
      if(!r.ok || !d.code){
        const hint=$('wa-modal-pair-hint'); hint.textContent=d.error||'Gagal meminta kode pairing.'; return;
      }
      const box=$('wa-modal-pair-code');
      box.hidden=false;
      const label=document.createElement('div');label.className='wa-pair-code-label';label.textContent='Kode pairing';
      const big=document.createElement('div');big.className='wa-pair-code';big.textContent=d.code;
      const p=document.createElement('p');p.className='muted';p.textContent='Masukkan kode ini di WhatsApp → Perangkat tertaut → Lanjutkan. Kode berlaku sekitar '+(d.timeout_seconds||60)+' detik.';
      box.replaceChildren(label,big,p);
      modalPairStarted=true;
      modalPollPair();
    }catch(err){
      const hint=$('wa-modal-pair-hint'); hint.textContent='Gateway tidak tersedia. Coba lagi.';
    }finally{
      if(btn){btn.disabled=false;btn.textContent='Minta Kode Pairing'}
    }
  });
  async function modalPollPair(){
    if(!modalId||!modalPairStarted) return;
    try{
      const r=await fetch('/sender/live/'+modalId,{cache:'no-store',credentials:'same-origin',headers:{'Accept':'application/json'}});
      const d=await r.json().catch(()=>({}));
      if(d.status==='ready'){
        $('wa-modal-step-connect').hidden=true;
        $('wa-modal-step-ready').hidden=false;
        showStep(3);
        modalPairStarted=false;
        return;
      }
      if(d.status==='initializing'||d.status==='scan_required'||d.status==='connecting'){
        $('wa-modal-pair-hint').textContent='Menunggu kode di WhatsApp... buka WhatsApp → Perangkat tertaut → Lanjutkan, masukkan kode.';
        modalTimer=setTimeout(modalPollPair,4000); return;
      }
      if(d.status==='error'||d.status==='auth_failed'||d.status==='unavailable'||d.status==='gateway_unconfigured'){
        $('wa-modal-pair-hint').textContent='Koneksi gagal. Coba minta kode lagi; jangan hapus perangkat.';
        modalPairStarted=false; return;
      }
      $('wa-modal-pair-hint').textContent='Menunggu status...';
      modalTimer=setTimeout(modalPollPair,4000);
    }catch(e){
      $('wa-modal-pair-hint').textContent='Gateway belum merespons. Coba lagi.';
      modalPairStarted=false;
    }
  }
})();
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){clearTimeout(waTimer);waTimer=null}
  else if(activeWA!==null&&!waBusy){clearTimeout(waTimer);waTimer=setTimeout(()=>pollWA(activeWA,false),10000)}
});
document.querySelectorAll('.wa-delete-form').forEach(form=>{
  form.addEventListener('submit',event=>{
    const label=form.dataset.deleteLabel||'WhatsApp';
    if(!window.confirm('Hapus sesi '+label+'? Koneksi dan backup sesi akan dihapus. Akun SKBLAST tetap ada.')){event.preventDefault();return;}
    const button=form.querySelector('button[type=submit]');
    if(button){button.disabled=true;button.textContent='Menghapus sesi...';}
    console.info('[SKBLAST] delete session submitted');
  });
});
</script>
<form method="post" style="margin-top:12px"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button name="action" value="revoke">Cabut Izin Semua Sesi</button></form>
'''+AUTO_BLAST_PANEL,owner=owner,items=registered_worker_sessions(uid),tariffs=tariffs,selected_tariff=selected_tariff,manage_only=manage_only,sender_url=sender_url,blast_sessions=blast_sessions,blast_tariffs=blast_tariffs,blast_selected_session=blast_selected_session)

@app.route('/contacts')
@admin_only
def contacts():
    return redirect(url_for('tariff'))

@app.route('/campaigns',methods=['GET','POST'])
@admin_only
def campaigns():
    if request.method=='POST':
        verify_csrf()
        action=request.form.get('action','save')
        title=request.form.get('title','').strip()[:120];msg=request.form.get('message','').strip()[:2000]
        if action=='save':
            if not title or not msg:flash('Nama dan isi kampanye wajib diisi.')
            else:
                query('INSERT INTO campaigns (title,message,created_by,created_at,status) VALUES (?,?,?,?,?)',(title,msg,session['uid'],now(),'draft'))
                audit('campaign_draft',title);flash('Kampanye disimpan sebagai draft.')
        elif action in ('publish','pause'):
            try:cid=int(request.form.get('campaign_id','0'))
            except ValueError:abort(400)
            item=query('SELECT id,title FROM campaigns WHERE id=?',(cid,),True)
            if not item:abort(404)
            status='active' if action=='publish' else 'paused'
            query('UPDATE campaigns SET status=? WHERE id=?',(status,cid))
            audit('campaign_'+action,item['title']);flash('Kampanye diaktifkan.' if action=='publish' else 'Kampanye dijeda.')
        return redirect(url_for('campaigns'))
    items=query('SELECT c.*,(SELECT COUNT(*) FROM tariffs t WHERE t.campaign_id=c.id AND t.active=1) AS tariff_count FROM campaigns c ORDER BY c.id DESC LIMIT 100')
    active_count=query("SELECT COUNT(*) AS n FROM campaigns WHERE status='active'",one=True)['n']
    return page('''<h2>Campaign Center</h2><p class="section-lead">Hanya Superadmin yang mengelola kampanye. Aktifkan beberapa kampanye secara independen dan pilih satu kampanye per tarif.</p><div class="card"><h3>Uji kirim kampanye · Waxum Pilot</h3><p>1 penerima: akun WhatsApp uji milik sendiri. Pesan uji tetap: SKBLAST Waxum Pilot - tes koneksi akun sendiri.</p><p>Konfirmasi pengiriman secara manual di pilot. Kontak, isi kampanye asli, tarif, komisi, dan SEND produksi tidak digunakan untuk pengujian ini.</p><a class="wd-action" href="{{pilot_url}}/#send-test" target="_blank" rel="noopener noreferrer">SEND UJI KAMPANYE</a></div><div class="card"><h3>Buat Kampanye</h3><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label>Nama Kampanye<input name="title" required maxlength="120"></label><label>Isi Pesan<textarea name="message" rows="5" maxlength="2000" required></textarea></label><button name="action" value="save">Simpan Draft</button></form></div><div class="card"><h3>Kampanye Aktif: {{active_count}}</h3><p>Atur kampanye untuk setiap tarif melalui <a href="{{url_for('tariff')}}">Tarif Pesan & Kontak</a>.</p><table><tr><th>Kampanye</th><th>Status</th><th>Tarif terkait</th><th>Aksi</th></tr>{% for c in items %}<tr><td><strong>{{c.title}}</strong><details><summary>Lihat isi pesan</summary><p style="white-space:pre-wrap;overflow-wrap:anywhere">{{c.message}}</p></details></td><td>{{'Aktif' if c.status=='active' else ('Dijeda' if c.status=='paused' else 'Draft')}}</td><td>{{c.tariff_count}}</td><td><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="campaign_id" value="{{c.id}}">{% if c.status=='active' %}<button name="action" value="pause">Jeda</button>{% else %}<button name="action" value="publish">Aktifkan</button>{% endif %}</form></td></tr>{% else %}<tr><td colspan="4">Belum ada kampanye.</td></tr>{% endfor %}</table></div>''',items=items,active_count=active_count,pilot_url=WAXUM_PILOT_URL)
@app.route('/audit')
@admin_only
def audit_view():
    items=query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100')
    return page('''<h2>Audit Log</h2><div class="card"><table><tr><th>Waktu UTC</th><th>Actor</th><th>Aksi</th><th>Detail</th></tr>{% for x in items %}<tr><td>{{x.created_at}}</td><td>{{x.actor}}</td><td>{{x.action}}</td><td>{{x.details}}</td></tr>{% endfor %}</table></div>''',items=items)


GATEWAY=os.environ.get('WA_GATEWAY_URL','http://127.0.0.1:3001').rstrip('/')
GATEWAY_SECRET=os.environ.get('WA_GATEWAY_SECRET','')
def gateway(method,path,payload=None,allow_error=False,timeout=15):
    if not GATEWAY_SECRET:
        if allow_error:return {'status':'gateway_unconfigured'}
        raise RuntimeError('WA_GATEWAY_SECRET belum diatur')
    data=json.dumps(payload).encode() if payload is not None else None
    req=urllib.request.Request(GATEWAY+path,data=data,method=method,headers={'X-Gateway-Key':GATEWAY_SECRET,'Content-Type':'application/json'})
    try:
        with urllib.request.urlopen(req,timeout=timeout) as resp:return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        if allow_error:
            if exc.code==429:return {'status':'rate_limited','error':'Gateway membatasi permintaan; coba lagi nanti.'}
            return {'status':'unavailable','error':f'Gateway HTTP {exc.code}'}
        raise
    except Exception as exc:
        if allow_error:return {'status':'unavailable','error':type(exc).__name__}
        raise

@app.route('/sender/live')
@login_required
def sender_live():
    return sender_session_live(session['uid'])

@app.route('/sender/live/<int:sid>')
@login_required
def sender_session_live(sid):
    if session['role']!='worker':abort(403)
    uid=int(session['uid'])
    if not owned_wa_session(uid,sid):abort(404)
    owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
    if not owner or not owner['consent']:return jsonify({'status':'no_consent'}),403
    return jsonify(gateway('GET',f'/session/{sid}' + ('?start=1' if request.args.get('start')=='1' else ''),allow_error=True))

@app.route('/wa/pair/<int:sid>', methods=['POST'])
@login_required
def wa_pair_code(sid):
    if session.get('role')!='worker': abort(403)
    uid=int(session['uid'])
    if not owned_wa_session(uid,sid): abort(404)
    verify_csrf()
    data=request.form
    phone=(data.get('phone') or '').strip()
    if not phone:
        sess=query('SELECT phone FROM wa_sessions WHERE id=? AND user_id=?',(sid,uid),True)
        phone=(sess or {}).get('phone') or ''
    if not re.fullmatch(r'\+?[0-9]{8,16}',phone):
        return jsonify({'status':'invalid_phone','error':'Nomor WhatsApp tidak valid.'}),400
    live=gateway('GET',f'/session/{sid}',allow_error=True)
    if isinstance(live,dict) and live.get('status')=='ready':
        return jsonify({'status':'ready'})
    result=gateway('POST',f'/pair/{sid}',{'phone_number':phone},allow_error=True)
    if not isinstance(result,dict) or result.get('error'):
        status=result.get('status') if isinstance(result,dict) else 'unavailable'
        return jsonify({'status':status,'error':result.get('error') if isinstance(result,dict) else 'Gateway tidak tersedia.'}),502
    if result.get('status')=='pair_code_ready':
        return jsonify({'status':'pair_code_ready','code':result.get('code'),'timeout_seconds':result.get('timeout_seconds',60)})
    return jsonify({'status':result.get('status','pair_failed'),'error':result.get('error') or 'Gateway menolak kode pairing.'}),502

@app.route('/wa/sessions', methods=['POST'])
@login_required
def wa_create_session():
    if session.get('role')!='worker': abort(403)
    uid=int(session['uid'])
    verify_csrf()
    data=request.form
    label=(data.get('label') or '').strip()[:60]
    phone=(data.get('phone') or '').strip()
    method=(data.get('method') or 'qr')
    owner=query('SELECT consent,phone FROM senders WHERE user_id=?',(uid,),True)
    if not owner or not owner['consent']:
        if (data.get('consent') or '') != '1':
            return jsonify({'ok':False,'error':'Aktifkan izin pengirim dahulu.'}),403
        query('INSERT INTO senders (user_id,display_name,phone,consent,consent_at,connection_status) VALUES (?,?,NULL,1,?,?) ON CONFLICT(user_id) DO UPDATE SET consent=1,consent_at=excluded.consent_at,revoked_at=NULL,deleted_at=NULL,phone=NULL',(uid,'AKUN',now(),'not_connected'))
        owner={'consent':1,'phone':None}
    if not label:
        return jsonify({'ok':False,'error':'Nama perangkat wajib.'}),400
    if method not in ('qr','code'):
        return jsonify({'ok':False,'error':'Metode tidak valid.'}),400
    if method=='code' and not re.fullmatch(r'\+?[0-9]{8,16}',phone):
        return jsonify({'ok':False,'error':'Nomor WhatsApp tidak valid untuk pairing.'}),400
    if phone and not re.fullmatch(r'\+?[0-9]{8,16}',phone):
        return jsonify({'ok':False,'error':'Nomor WhatsApp tidak valid.'}),400
    for _ in range(12):
        sid=secrets.randbelow(1_000_000_000)+1_000_000_000
        if not query('SELECT id FROM wa_sessions WHERE id=?',(sid,),True) and not query('SELECT id FROM users WHERE id=?',(sid,),True):
            break
    else:
        return jsonify({'ok':False,'error':'Terjadi kesalahan, coba lagi.'}),503
    query('INSERT INTO wa_sessions (id,user_id,label,phone,created_at) VALUES (?,?,?,?,?)',(sid,uid,label,phone or None,now()))
    query('UPDATE senders SET phone=NULL WHERE user_id=?',(uid,))
    try: audit('wa_session_add',str(sid))
    except Exception: app.logger.exception('Could not write session add audit log')
    return jsonify({'ok':True,'id':sid})

# Acknowledgement receipts may arrive before the send HTTP response.
# Store them durably, then reconcile against a recorded delivery.
def retire_confirmed_auto_contact(provider_id):
    """Retire raw data only after a confirmed NEW device-delivery receipt."""
    with connect() as c:
        if DB_URL:
            c.execute('SELECT pg_advisory_xact_lock(719301)')
        else:
            c.execute('BEGIN IMMEDIATE')
        cutoff=c.execute(sql('SELECT value FROM settings WHERE key=?'),('contact_retirement_start_at',)).fetchone()
        if not cutoff:
            return False
        row=c.execute(sql("""SELECT d.contact_id,d.created_at,c.phone
            FROM deliveries d JOIN contacts c ON c.id=d.contact_id
            JOIN message_acks a ON a.provider_id=d.provider_id
            WHERE d.provider_id=? AND a.ack>=2 AND d.status='server_ack'
            AND EXISTS (SELECT 1 FROM auto_blast_recipients r WHERE r.provider_id=d.provider_id
                        AND r.contact_id=d.contact_id AND r.status='submitted')
            LIMIT 1"""),(provider_id,)).fetchone()
        if not row:
            return False
        try:
            created=datetime.fromisoformat(row['created_at'])
            started=datetime.fromisoformat(cutoff['value'])
            if created.tzinfo is None or started.tzinfo is None or created<=started:
                return False
        except (TypeError,ValueError):
            return False
        if not re.fullmatch(r'\+?[0-9]{8,16}',row['phone']):
            return False
        # A separate in-flight reservation is not silently disrupted.
        outstanding=c.execute(sql("""SELECT COUNT(*) AS n FROM auto_blast_recipients r
            WHERE r.contact_id=? AND COALESCE(r.provider_id,'')<>?
              AND r.status NOT IN ('submitted','failed','cancelled','skipped')"""),
            (row['contact_id'],provider_id)).fetchone()['n']
        if outstanding:
            return False
        fingerprint=contact_fingerprint(row['phone'],contact_fingerprint_key(c,required=True))
        c.execute(sql('INSERT INTO retired_contact_fingerprints (fingerprint,retired_at) VALUES (?,?) ON CONFLICT(fingerprint) DO NOTHING'),
                  (fingerprint,now()))
        deleted=c.execute(sql('DELETE FROM contacts WHERE id=? AND phone=?'),(row['contact_id'],row['phone']))
        if deleted.rowcount!=1:
            raise ValueError('Kontak berubah ketika diproses; penghapusan ditahan.')
        c.execute(sql('INSERT INTO audit_logs (actor,action,details,created_at) VALUES (?,?,?,?)'),
                  (None,'contact_retired',f"contact_id={row['contact_id']}",now()))
        c.commit()
        return True

# An independent referral earning is credited only after the existing ACK credit commits.
def current_referral_rate():
    row=query('SELECT amount,effective_at FROM referral_commission_rates ORDER BY effective_at DESC,id DESC LIMIT 1',one=True)
    return int(row['amount']) if row else 0

def credit_referral_commission(provider_id):
    if not provider_id or len(provider_id)>255:return False
    with connect() as c:
        row=c.execute(sql("""SELECT cm.sender_id AS referred_user_id, p.id AS partner_id, d.created_at AS delivery_at
            FROM credited_messages cm JOIN deliveries d ON d.provider_id=cm.provider_id AND d.sender_id=cm.sender_id
            JOIN message_acks a ON a.provider_id=cm.provider_id AND a.ack>=1
            JOIN users u ON u.id=cm.sender_id JOIN users p ON p.id=u.referred_by_user_id
            WHERE cm.provider_id=? AND d.status='server_ack' AND u.role='worker' AND p.role='worker'
              AND COALESCE(p.own_referral_code,'')<>'' AND p.id<>u.id
            ORDER BY d.id LIMIT 1"""),(provider_id,)).fetchone()
        if not row:return False
        # Use the rate applicable to the original delivery; later changes never reprice it.
        rate=c.execute(sql('SELECT id,amount FROM referral_commission_rates WHERE effective_at<=? ORDER BY effective_at DESC,id DESC LIMIT 1'),(row['delivery_at'],)).fetchone()
        if not rate or int(rate['amount'])<=0:return False
        amount=int(rate['amount']); credited_at=now()
        inserted=c.execute(sql('INSERT INTO referral_commissions (provider_id,partner_id,referred_user_id,rate_id,amount,credited_at) VALUES (?,?,?,?,?,?) ON CONFLICT(provider_id) DO NOTHING'),(provider_id,row['partner_id'],row['referred_user_id'],rate['id'],amount,credited_at))
        if inserted.rowcount!=1:return False
        # Keep referral entries distinct while using the existing withdrawable balance.
        c.execute(sql('INSERT INTO worker_earnings (user_id,amount,note,created_at) VALUES (?,?,?,?)'),(row['partner_id'],amount,'Komisi referral ACK_SERVER '+provider_id[:100],credited_at))
        c.commit()
        return True

def reconcile_ack(provider_id):
    if not provider_id or len(provider_id)>255:
        return False
    with connect() as c:
        # Atomic claim: UNIQUE provider_id prevents double credit even on retries.
        row=c.execute(sql("SELECT d.sender_id,d.fee FROM deliveries d JOIN message_acks a ON a.provider_id=d.provider_id WHERE d.provider_id=? AND a.ack>=1 AND d.status IN ('submitted','server_ack') LIMIT 1"),(provider_id,)).fetchone()
        if not row:
            return False
        sender_id=int(row['sender_id']); amount=int(row['fee'])
        cur=c.execute(sql('INSERT INTO credited_messages (provider_id,sender_id,amount,credited_at) VALUES (?,?,?,?) ON CONFLICT (provider_id) DO NOTHING'),(provider_id,sender_id,amount,now()))
        if cur.rowcount==1:
            c.execute(sql('INSERT INTO worker_earnings (user_id,amount,note,created_at) VALUES (?,?,?,?)'),(sender_id,amount,'ACK_SERVER pesan '+provider_id[:100],now()))
        c.execute(sql("UPDATE deliveries SET status='server_ack' WHERE provider_id=? AND status='submitted'"),(provider_id,))
        c.commit()
        credited_now=cur.rowcount==1
    # Referral and sender credits have independent transactions. Repeat receipts
    # safely retry any uncredited referral without duplicating the original earning.
    try:
        credit_referral_commission(provider_id)
    except Exception:
        app.logger.exception('Referral credit held; sender earning and receipt retained')
    # A retirement error must never roll back earnings or the delivery receipt.
    try:
        retire_confirmed_auto_contact(provider_id)
    except Exception:
        app.logger.exception('Contact retirement held; receipt and earning retained')
    return credited_now

@app.route('/gateway/ack',methods=['POST'])
def gateway_ack():
    key=os.environ.get('WA_GATEWAY_SECRET','')
    provided=request.headers.get('X-Gateway-Key','')
    if not key or not secrets.compare_digest(key,provided):
        abort(401)
    data=request.get_json(silent=True) or {}
    pid=data.get('message_id'); ack=data.get('ack')
    if not isinstance(pid,str) or not (1<=len(pid)<=255) or type(ack) is not int or ack<1 or ack>4:
        return {'error':'invalid_ack'},400
    with connect() as c:
        c.execute(sql('INSERT INTO message_acks (provider_id,ack,received_at) VALUES (?,?,?) ON CONFLICT (provider_id) DO UPDATE SET ack=CASE WHEN excluded.ack>message_acks.ack THEN excluded.ack ELSE message_acks.ack END'),(pid,ack,now()))
        c.commit()
    credited=reconcile_ack(pid)
    return {'ok':True,'credited_now':credited}

@app.route('/tariff/template.tsv')
@app.route('/tariff/template.xlsx')
@admin_only
def download_contact_template():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.worksheet.datavalidation import DataValidation
    wb=Workbook()
    ws=wb.active
    ws.title='Import Contacts'
    ws.append(['name','phone','opted_in','source'])
    ws.append(['Andi','628123456789','yes','Formulir pendaftaran'])
    ws.append(['Budi','628987654321','yes','Persetujuan pelanggan'])
    ws.freeze_panes='A2'
    ws.auto_filter.ref='A1:D3'
    for cell in ws[1]:
        cell.font=Font(bold=True,color='FFFFFF')
        cell.fill=PatternFill('solid',fgColor='146C54')
        cell.alignment=Alignment(horizontal='center')
    for column,width in {'A':25,'B':24,'C':18,'D':42}.items():ws.column_dimensions[column].width=width
    for row in range(2,10002):
        ws.cell(row,2).number_format='@'
    dv=DataValidation(type='list',formula1='"yes,no"',allow_blank=True)
    ws.add_data_validation(dv)
    dv.add('C2:C10001')
    out=io.BytesIO()
    wb.save(out)
    out.seek(0)
    return Response(out.getvalue(),content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':'attachment; filename="SKBLAST_TEMPLATE_KONTAK.xlsx"','Cache-Control':'no-store'})

@app.route('/database-pusat',methods=['GET','POST'])
@admin_only
def database_pusat():
    if request.method=='POST':
        action=request.form.get('action','')
        try:
            if action=='import':
                f=request.files.get('file')
                if not f or not f.filename or not f.filename.lower().endswith(('.csv','.tsv','.txt','.xlsx')):
                    raise ValueError('Pilih file Excel (.xlsx), CSV, atau TSV.')
                raw=f.read(2*1024*1024+1)
                if len(raw)>2*1024*1024:raise ValueError('File maksimal 2 MB.')
                if f.filename.lower().endswith('.xlsx'):
                    from openpyxl import load_workbook
                    from openpyxl.utils.exceptions import InvalidFileException
                    try:
                        wb=load_workbook(io.BytesIO(raw),read_only=True,data_only=True)
                        ws=wb.active
                        rows=ws.iter_rows(values_only=True)
                        header=next(rows,None)
                        if not header:raise ValueError('Header file tidak ditemukan.')
                        fields=[str(x or '').strip().lower() for x in header]
                        if not {'name','phone','opted_in','source'}.issubset(fields):
                            raise ValueError('Kolom wajib: name, phone, opted_in, source.')
                        # Materialize at most 10,001 rows before closing workbook.
                        reader=[]
                        for i,values in enumerate(rows):
                            if i>=10000:raise ValueError('Maksimal 10.000 baris per impor.')
                            if not any(v is not None and str(v).strip() for v in values):continue
                            reader.append({key:str(values[j]).strip() if j<len(values) and values[j] is not None else '' for j,key in enumerate(fields)})
                    except (InvalidFileException,KeyError,IndexError) as exc:
                        raise ValueError('File Excel tidak valid.') from exc
                    finally:
                        if 'wb' in locals():wb.close()
                else:
                    content=raw.decode('utf-8-sig')
                    first=next((line for line in content.splitlines() if line.strip()),'')
                    delimiter='\t' if '\t' in first else (';' if first.count(';')>first.count(',') else ',')
                    reader=csv.DictReader(io.StringIO(content,newline=''),delimiter=delimiter)
                    if not reader.fieldnames:raise ValueError('Header file tidak ditemukan.')
                    reader.fieldnames=[(x or '').strip().lower() for x in reader.fieldnames]
                    if not {'name','phone','opted_in','source'}.issubset(set(reader.fieldnames)):
                        raise ValueError('Kolom wajib: name, phone, opted_in, source.')
                added=duplicate=invalid=0
                # Serialize imports with allocation and archive operations.
                with connect() as c:
                    if DB_URL:
                        c.execute('SELECT pg_advisory_xact_lock(719301)')
                    else:
                        c.execute('BEGIN IMMEDIATE')
                    fingerprint_key=contact_fingerprint_key(c)
                    for i,row in enumerate(reader):
                        if i>=10000:raise ValueError('Maksimal 10.000 baris per impor.')
                        phone=(row.get('phone') or '').strip()
                        name=(row.get('name') or '').strip()[:100]
                        source=(row.get('source') or '').strip()[:250]
                        if not re.fullmatch(r'\+?[0-9]{8,16}',phone) or not source or (row.get('opted_in') or '').strip().lower() not in ('yes','true','1'):
                            invalid+=1;continue
                        if import_contact_if_new(c,phone,name,source,fingerprint_key=fingerprint_key):
                            added+=1
                        else:
                            duplicate+=1
                    c.commit()
                audit('central_import',f'{added}:{duplicate}:{invalid}')
                flash(f'Upload selesai: {added} baru, {duplicate} duplikat, {invalid} tidak valid.')
            elif action=='allocate':
                tid=int(request.form.get('tariff_id','0'))
                count=int(request.form.get('count','0'))
                if not 1<=count<=100000:raise ValueError('Jumlah harus 1 sampai 100.000.')
                # Shared atomic allocation for EVERY tariff, including future tariffs.
                # PostgreSQL uses a single UPDATE ... RETURNING statement under a
                # transaction-scoped advisory lock; SQLite uses BEGIN IMMEDIATE.
                with connect() as c:
                    if DB_URL:
                        c.execute('SELECT pg_advisory_xact_lock(719301)')
                    else:
                        c.execute('BEGIN IMMEDIATE')
                    tariff=c.execute(sql('SELECT id,name FROM tariffs WHERE id=? AND active=1'),(tid,)).fetchone()
                    if not tariff:
                        raise ValueError('Paket tidak tersedia atau sudah nonaktif.')
                    if DB_URL:
                        updated=c.execute('''WITH picked AS (
                            SELECT id FROM contacts
                            WHERE tariff_id IS NULL AND opted_in=1 AND opted_out=0
                            ORDER BY id LIMIT %s FOR UPDATE
                        )
                        UPDATE contacts AS ct SET tariff_id=%s
                        FROM picked WHERE ct.id=picked.id AND ct.tariff_id IS NULL
                        RETURNING ct.id''',(count,tid)).fetchall()
                        assigned=len(updated)
                    else:
                        ids=[row['id'] for row in c.execute(
                            'SELECT id FROM contacts WHERE tariff_id IS NULL AND opted_in=1 AND opted_out=0 ORDER BY id LIMIT ?',
                            (count,)).fetchall()]
                        assigned=0
                        for cid in ids:
                            result=c.execute('UPDATE contacts SET tariff_id=? WHERE id=? AND tariff_id IS NULL',
                                             (tid,cid))
                            assigned+=result.rowcount
                    if assigned != count:
                        raise ValueError(f'Stok tersedia hanya {assigned} kontak. Kurangi jumlah alokasi.')
                    c.commit()
                audit('central_allocate',f'{tid}:{count}')
                flash(f'{count} kontak berhasil dialokasikan ke paket.')
            else:raise ValueError('Aksi tidak dikenal.')
        except (ValueError,TypeError,UnicodeDecodeError,csv.Error) as e:flash('Gagal: '+str(e))
        except Exception:
            app.logger.exception('Import Contacts / alokasi paket gagal')
            flash('Gagal memproses database. Cek Render Logs untuk detail kesalahan.')
        return redirect(url_for('database_pusat'))
    stats=query('SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN tariff_id IS NULL AND opted_in=1 AND opted_out=0 THEN 1 ELSE 0 END),0) AS available FROM contacts',one=True)
    tariffs=query('SELECT t.id,t.name,t.fee,COUNT(c.id) AS n FROM tariffs t LEFT JOIN contacts c ON c.tariff_id=t.id AND c.opted_out=0 WHERE t.active=1 GROUP BY t.id,t.name,t.fee ORDER BY t.id')
    return page('''<h2>🗃️ Import Contacts</h2><p class="section-lead">Superadmin mengunggah kontak berizin satu kali, lalu membagi stok ke paket Keong, Asap, dan Premium. Member tidak bisa membuka halaman ini.</p>
    <div class="grid"><div class="card"><h3>Total kontak</h3><h1>{{stats.total}}</h1></div><div class="card"><h3>Stok belum dialokasikan</h3><h1>{{stats.available}}</h1></div></div>
    <div class="card"><h3>⬆ Upload Import Contacts</h3><p><a href="{{url_for('download_contact_template')}}">⬇ Download Template Excel (.xlsx)</a></p><form method="post" enctype="multipart/form-data"><input type="hidden" name="action" value="import"><label>File Excel / CSV / TSV<input type="file" name="file" accept=".xlsx,.csv,.tsv,.txt" required></label><p>Kolom: name, phone, opted_in, source. Kontak harus mempunyai persetujuan yang dapat diverifikasi; nomor duplikat dilewati.</p><button>Upload ke Stok Pusat</button></form></div>
    <h3>📦 Alokasi per Paket</h3><div class="grid">{% for t in tariffs %}<div class="card tariff-card"><h3>✦ {{t.name}}</h3><h2 class="gold-text">Rp {{'{:,}'.format(t.fee).replace(',','.')}}</h2><p>{{t.n}} kontak aktif</p><form method="post"><input type="hidden" name="action" value="allocate"><input type="hidden" name="tariff_id" value="{{t.id}}"><label>Jumlah kontak dari stok pusat<input type="number" name="count" min="1" max="{{stats.available}}" required></label><button {% if not stats.available %}disabled{% endif %}>Alokasikan Kontak</button></form></div>{% endfor %}</div><p class="section-lead">Alokasi mengambil kontak yang belum ditugaskan. Kontak tidak dipakai di dua paket sekaligus. Data tidak dihapus permanen agar audit dan opt-out tetap berlaku.</p>''',stats=stats,tariffs=tariffs)

def archive_tariff(tid, actor):
    """Retire a tariff without destroying its contacts or historical records."""
    with connect() as c:
        if DB_URL:
            c.execute('SELECT pg_advisory_xact_lock(719301)')
        else:
            c.execute('BEGIN IMMEDIATE')
        tariff_row=c.execute(sql('SELECT id FROM tariffs WHERE id=? AND active=1'),(tid,)).fetchone()
        if not tariff_row:
            raise ValueError('Tarif tidak ditemukan atau sudah dihapus.')
        pending=c.execute(sql("SELECT COUNT(*) AS n FROM auto_blast_runs WHERE tariff_id=? AND status IN ('queued','running','paused')"),(tid,)).fetchone()['n']
        if pending:
            raise ValueError('Tarif masih digunakan oleh antrean aktif atau dijeda. Selesaikan atau hentikan antrean terlebih dahulu.')
        released=c.execute(sql('UPDATE contacts SET tariff_id=NULL WHERE tariff_id=?'),(tid,)).rowcount
        c.execute(sql('UPDATE tariffs SET active=0 WHERE id=? AND active=1'),(tid,))
        c.execute(sql('INSERT INTO audit_logs (actor,action,details,created_at) VALUES (?,?,?,?)'),
                  (actor,'tariff_archived',f'tariff={tid},released={released}',now()))
        c.commit()
        return released

@app.route('/tariff',methods=['GET','POST'])
@admin_only
def tariff():
    if request.method=='POST':
        action=request.form.get('action','')
        try:
            if action in ('add_tariff','edit_tariff'):
                name=request.form.get('name','').strip()[:70]
                fee=int(request.form.get('fee','-1'))
                if not name or not 0<=fee<=1000000:raise ValueError('Nama dan nominal tarif tidak valid.')
                if action=='add_tariff':
                    query('INSERT INTO tariffs (name,fee,active) VALUES (?,?,1)',(name,fee))
                else:
                    tid=int(request.form.get('tariff_id','0'))
                    if not query('SELECT id FROM tariffs WHERE id=? AND active=1',(tid,),True):raise ValueError('Tarif tidak tersedia.')
                    query('UPDATE tariffs SET name=?,fee=? WHERE id=? AND active=1',(name,fee,tid))
                audit('tariff_saved',name);flash('Tarif berhasil disimpan.')
            elif action=='assign_campaign':
                verify_csrf()
                tid=int(request.form.get('tariff_id','0'))
                if 'campaign_id' not in request.form:raise ValueError('Pilih kampanye aktif atau opsi Tidak ada.')
                raw_id=request.form.get('campaign_id','').strip()
                if not query('SELECT id FROM tariffs WHERE id=? AND active=1',(tid,),True):raise ValueError('Tarif tidak ditemukan.')
                cid=int(raw_id) if raw_id else None
                if cid is not None and not query("SELECT id FROM campaigns WHERE id=? AND status='active'",(cid,),True):raise ValueError('Pilih kampanye yang aktif.')
                query('UPDATE tariffs SET campaign_id=? WHERE id=? AND active=1',(cid,tid))
                audit('tariff_campaign_assigned',f'tariff={tid},campaign={cid}');flash('Pilihan kampanye tarif disimpan.')
            elif action=='delete_tariff':
                verify_csrf()
                tid=int(request.form.get('tariff_id','0'))
                released=archive_tariff(tid,session.get('uid'))
                flash(f'Tarif dihapus dari daftar aktif. {released} kontak dikembalikan ke data belum dialokasikan; status persetujuan dan riwayat tetap disimpan.')
            elif action=='add_contact':
                tid=int(request.form.get('tariff_id','0'))
                if not query('SELECT id FROM tariffs WHERE id=? AND active=1',(tid,),True):raise ValueError('Tarif tidak ditemukan.')
                phone=request.form.get('phone','').strip();name=request.form.get('name','').strip()[:100]
                source=request.form.get('source','').strip()[:250]
                if not re.fullmatch(r'\+?[0-9]{8,16}',phone) or not source or request.form.get('opted_in')!='yes':raise ValueError('Nomor valid dan bukti persetujuan kontak wajib diisi.')
                with connect() as c:
                    if DB_URL:
                        c.execute('SELECT pg_advisory_xact_lock(719301)')
                    else:
                        c.execute('BEGIN IMMEDIATE')
                    if not c.execute(sql('SELECT id FROM tariffs WHERE id=? AND active=1'),(tid,)).fetchone():
                        raise ValueError('Tarif tidak tersedia.')
                    fingerprint_key=contact_fingerprint_key(c)
                    if previously_retired(c,phone,fingerprint_key):
                        raise ValueError('Kontak sudah tercatat sebagai terkirim dan tidak dimasukkan kembali.')
                    digits=phone.lstrip('+')
                    matches=c.execute(sql('SELECT id,opted_out FROM contacts WHERE phone IN (?,?)'),(digits,'+'+digits)).fetchall()
                    if any(item['opted_out'] for item in matches):
                        raise ValueError('Kontak sudah opt-out, tidak boleh ditambahkan kembali tanpa persetujuan baru yang diverifikasi.')
                    if len(matches)>1:
                        raise ValueError('Nomor duplikat sudah ada dalam database.')
                    if matches:
                        c.execute(sql('UPDATE contacts SET tariff_id=? WHERE id=?'),(tid,matches[0]['id']))
                    else:
                        import_contact_if_new(c,phone,name,source,tid,fingerprint_key=fingerprint_key)
                    c.commit()
                audit('tariff_contact_added',str(tid));flash('Kontak berhasil disimpan ke tarif.')
            elif action=='import_contacts':
                tid=int(request.form.get('tariff_id','0'))
                if not query('SELECT id FROM tariffs WHERE id=? AND active=1',(tid,),True):raise ValueError('Tarif tidak ditemukan.')
                f=request.files.get('file')
                if not f or not f.filename:raise ValueError('Pilih file CSV atau TSV terlebih dahulu.')
                if not f.filename.lower().endswith(('.csv','.tsv','.txt')):raise ValueError('Format file harus .csv, .tsv, atau .txt.')
                raw=f.read(2*1024*1024+1)
                if len(raw)>2*1024*1024:raise ValueError('File maksimal 2 MB.')
                content=raw.decode('utf-8-sig')
                if not content.strip():raise ValueError('File kosong.')
                first=next((line for line in content.splitlines() if line.strip()),'')
                # Tab-delimited Excel exports and ordinary CSV (comma/semicolon) supported.
                delimiter='\t' if '\t' in first else (';' if first.count(';')>first.count(',') else ',')
                reader=csv.DictReader(io.StringIO(content,newline=''),delimiter=delimiter)
                if not reader.fieldnames:raise ValueError('Header tidak ditemukan.')
                reader.fieldnames=[(h or '').strip().lower() for h in reader.fieldnames]
                required={'name','phone','opted_in','source'}
                if not required.issubset(set(reader.fieldnames)):
                    raise ValueError('Kolom wajib: name, phone, opted_in, source. Pisahkan dengan TAB, koma, atau titik koma.')
                added=0;duplicate=0;invalid=0;total=0
                with connect() as c:
                    if DB_URL:
                        c.execute('SELECT pg_advisory_xact_lock(719301)')
                    else:
                        c.execute('BEGIN IMMEDIATE')
                    if not c.execute(sql('SELECT id FROM tariffs WHERE id=? AND active=1'),(tid,)).fetchone():
                        raise ValueError('Tarif tidak tersedia.')
                    fingerprint_key=contact_fingerprint_key(c)
                    for row in reader:
                        if not any(v for v in row.values()):continue
                        total+=1
                        if total>10000:raise ValueError('Maksimal 10.000 baris per impor.')
                        phone=(row.get('phone') or '').strip();name=(row.get('name') or '').strip()[:100];source=(row.get('source') or '').strip()[:250]
                        if not re.fullmatch(r'\+?[0-9]{8,16}',phone) or not source or (row.get('opted_in') or '').strip().lower() not in ('yes','true','1'):
                            invalid+=1;continue
                        if import_contact_if_new(c,phone,name,source,tid,fingerprint_key=fingerprint_key):
                            added+=1
                        else:
                            duplicate+=1
                    c.commit()
                audit('tariff_csv_import',f'{tid}:{added}:{duplicate}:{invalid}')
                flash(f'Import selesai: {added} ditambahkan, {duplicate} duplikat, {invalid} tidak valid (total {total} baris).')
            elif action=='optout':
                cid=int(request.form.get('contact_id','0'))
                query('UPDATE contacts SET opted_out=1 WHERE id=?',(cid,));audit('contact_optout',str(cid));flash('Kontak di-opt-out.')
        except (ValueError,TypeError,UnicodeDecodeError) as e:flash('Gagal: '+str(e))
        return redirect(url_for('tariff'))
    tariffs=query('SELECT t.*,cmp.title AS campaign_title,cmp.status AS campaign_status,COUNT(c.id) AS contact_count FROM tariffs t LEFT JOIN contacts c ON c.tariff_id=t.id AND c.opted_out=0 LEFT JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.active=1 GROUP BY t.id,t.name,t.fee,t.active,t.campaign_id,cmp.title,cmp.status ORDER BY t.id')
    campaign_choices=query("SELECT id,title FROM campaigns WHERE status='active' ORDER BY id DESC")
    contacts=query('SELECT c.*,t.name AS tariff_name FROM contacts c LEFT JOIN tariffs t ON t.id=c.tariff_id ORDER BY c.id DESC LIMIT 300')
    return page('''<h2>💎 Tarif Pesan & Kontak</h2><p class="section-lead">Setiap kontak berada di satu kategori tarif. Penghasilan mengikuti tarif yang dipilih dan baru dikreditkan setelah ACK_SERVER.</p>
    <div class="card"><h3>➕ Tambah Tarif Baru</h3><form method="post"><input type="hidden" name="action" value="add_tariff"><label>Nama Tarif<input name="name" placeholder="Contoh: Tarif Rp700" required></label><label>Upah per pesan (Rp)<input name="fee" type="number" min="0" max="1000000" value="700" required></label><button>Tambah Tarif</button></form></div>
    <div class="grid">{% for t in tariffs %}<div class="card tariff-card"><h3>✦ {{t.name}}</h3><h1 class="gold-text">Rp {{'{:,}'.format(t.fee).replace(',','.')}}</h1><p>{{t.contact_count}} kontak aktif</p><div class="campaign-assignment"><p><strong>Kampanye:</strong> {{t.campaign_title or 'Belum ditentukan'}}{% if t.campaign_status and t.campaign_status!='active' %} <span class="warn">(tidak aktif)</span>{% endif %}</p><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="action" value="assign_campaign"><input type="hidden" name="tariff_id" value="{{t.id}}"><label>Pilih 1 kampanye aktif<select name="campaign_id"><option value="">— Tidak ada —</option>{% for cm in campaign_choices %}<option value="{{cm.id}}" {% if t.campaign_id==cm.id %}selected{% endif %}>{{cm.title}}</option>{% endfor %}{% if t.campaign_id and t.campaign_status!='active' %}<option value="{{t.campaign_id}}" selected disabled>{{t.campaign_title}} (tidak aktif)</option>{% endif %}</select></label><button>Simpan Kampanye</button></form></div><details><summary>✏️ Edit Tarif</summary><form method="post"><input type="hidden" name="action" value="edit_tariff"><input type="hidden" name="tariff_id" value="{{t.id}}"><label>Nama<input name="name" value="{{t.name}}" required></label><label>Tarif (Rp)<input name="fee" type="number" min="0" max="1000000" value="{{t.fee}}" required></label><button>Simpan</button></form></details><details><summary>📦 Alokasi Database</summary><form method="post" action="{{url_for('database_pusat')}}"><input type="hidden" name="action" value="allocate"><input type="hidden" name="tariff_id" value="{{t.id}}"><label>Ambil jumlah kontak dari stok pusat<input name="count" type="number" min="1" step="1" required></label><button>Alokasikan</button></form><p><a href="{{url_for('database_pusat')}}">Buka Import Contact →</a></p></details><form method="post" onsubmit="return confirm('Hapus tarif dari daftar aktif dan kembalikan seluruh kontak ke data belum dialokasikan? Riwayat dan status opt-out tetap disimpan.')"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="action" value="delete_tariff"><input type="hidden" name="tariff_id" value="{{t.id}}"><button class="danger-button">Hapus Tarif</button></form></div>{% endfor %}</div>
    <div class="card"><h3>Daftar Kontak per Tarif</h3><table><tr><th>Nama</th><th>Nomor</th><th>Tarif</th><th>Persetujuan</th><th>Aksi</th></tr>{% for c in contacts %}<tr><td>{{c.name}}</td><td>{{c.phone}}</td><td>{{c.tariff_name or 'Belum dikategorikan'}}</td><td>{{'Opt-out' if c.opted_out else 'Opt-in'}}</td><td>{% if c.opted_in and not c.opted_out and c.source and c.tariff_id %}<p><a href="{{url_for('admin_contact_review',contact_id=c.id)}}">Pilih untuk review</a></p>{% endif %}{% if not c.opted_out %}<form method="post"><input type="hidden" name="action" value="optout"><input type="hidden" name="contact_id" value="{{c.id}}"><button>Opt-out</button></form>{% endif %}</td></tr>{% endfor %}</table></div>''',tariffs=tariffs,contacts=contacts,campaign_choices=campaign_choices)

@app.route('/admin/contact-review/<int:contact_id>',methods=['GET','POST'])
@admin_only
def admin_contact_review(contact_id):
    contact=query("""SELECT c.id,c.name,c.phone,c.source,c.tariff_id,t.name AS tariff_name,t.campaign_id
        FROM contacts c JOIN tariffs t ON t.id=c.tariff_id JOIN campaigns cm ON cm.id=t.campaign_id
        WHERE c.id=? AND c.opted_in=1 AND c.opted_out=0 AND t.active=1 AND cm.status='active'""",(contact_id,),True)
    if not contact or not str(contact.get('source') or '').strip():
        flash('Kontak belum memenuhi syarat opt-in dan kampanye aktif.');return redirect(url_for('tariff'))
    if request.method=='POST':
        verify_csrf()
        try:worker_id=int(request.form.get('worker_id','0'))
        except (TypeError,ValueError):worker_id=0
        worker=query("SELECT u.id FROM users u JOIN senders s ON s.user_id=u.id WHERE u.id=? AND u.role='worker' AND s.consent=1",(worker_id,),True)
        if not worker or request.form.get('confirm_review')!='yes':
            flash('Pilih satu mitra dengan izin aktif dan konfirmasi kontak.');return redirect(url_for('admin_contact_review',contact_id=contact_id))
        if query("SELECT request_key FROM reviewed_send_requests WHERE campaign_id=? AND contact_id=? AND status<>'rejected'",(contact['campaign_id'],contact_id),True):
            flash('Kontak ini sudah memiliki pengajuan pada kampanye tersebut.');return redirect(url_for('tariff'))
        query("""INSERT INTO single_contact_review (selection_id,user_id,contact_id,tariff_id,campaign_id,review_id,selected_at)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT (selection_id) DO UPDATE SET user_id=excluded.user_id,contact_id=excluded.contact_id,
            tariff_id=excluded.tariff_id,campaign_id=excluded.campaign_id,review_id=excluded.review_id,selected_at=excluded.selected_at""",('manual-single',worker_id,contact_id,contact['tariff_id'],contact['campaign_id'],secrets.token_urlsafe(24),now()))
        audit('single_contact_review_selected',f'contact={contact_id},worker={worker_id}')
        flash('Satu kontak tersedia untuk ditinjau mitra. Belum ada pesan dikirim.');return redirect(url_for('tariff'))
    workers=query("SELECT u.id,u.username FROM users u JOIN senders s ON s.user_id=u.id WHERE u.role='worker' AND s.consent=1 ORDER BY u.username")
    return page('''<p><a href="{{url_for('tariff')}}">← Tarif Pesan & Kontak</a></p><h2>Konfirmasi satu kontak impor</h2><div class="card"><p><strong>{{contact.name}}</strong> · {{contact.phone}}</p><p>Tarif: {{contact.tariff_name}} · Bukti izin: {{contact.source}}</p><p>Hanya satu pilihan tersedia pada satu waktu. Pilihan baru mengganti pilihan yang menunggu, tanpa menghapus kontak atau riwayat. Tidak ada pengiriman otomatis.</p><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label>Pilih satu mitra<select name="worker_id" required><option value="">Pilih mitra</option>{% for worker in workers %}<option value="{{worker.id}}">{{worker.username}}</option>{% endfor %}</select></label><label><input type="checkbox" name="confirm_review" value="yes" required> Saya telah memeriksa izin penerima dan menyetujui review untuk satu kontak ini.</label><button {% if not workers %}disabled{% endif %}>Pilih untuk review</button></form></div>''',contact=contact,workers=workers)

@app.route('/deliveries',methods=['GET','POST'])
@admin_only
def deliveries_view():
    if request.method=='POST':
        try:
            cid=int(request.form.get('contact_id','0'));sid=int(request.form.get('sender_id','0'))
            message=request.form.get('message','').strip()
            contact=query('SELECT * FROM contacts WHERE id=? AND opted_in=1 AND opted_out=0',(cid,),True)
            sender_row=query('SELECT * FROM senders WHERE user_id=? AND consent=1',(sid,),True)
            if not contact or not sender_row or not message or len(message)>2000:raise ValueError('Kontak/sender tidak valid, izin tidak aktif, atau pesan kosong/terlalu panjang.')
            status=gateway('GET',f'/session/{sid}',allow_error=True)
            if status.get('status')!='ready':raise ValueError('Sender belum terhubung atau gateway belum aktif.')
            result=gateway('POST','/send',{'user_id':sid,'phone':contact['phone'],'message':message})
            fee_row=query('SELECT t.fee FROM tariffs t JOIN contacts c ON c.tariff_id=t.id WHERE c.id=?',(cid,),True)
            if not fee_row:raise ValueError('Kontak belum memiliki tarif. Atur di menu Tarif Pesan.')
            fee=int(fee_row['fee'])
            # 'accepted' is not the same as confirmed delivered; fee only charged on a confirmed delivery.
            query('INSERT INTO deliveries (contact_id,sender_id,message,status,fee,created_at,provider_id) VALUES (?,?,?,?,?,?,?)',(cid,sid,message,'submitted',fee,now(),result.get('message_id','')))
            if result.get('message_id'):
                reconcile_ack(result['message_id'])
            audit('message_submitted',f'contact={cid},sender={sid}')
            flash('Pesan dikirim ke gateway. Saldo bertambah otomatis setelah ACK_SERVER terkonfirmasi.')
        except Exception as exc:flash('Gagal mengirim: '+str(exc))
    contacts=query('SELECT c.id,c.name,c.phone,t.name AS tariff_name,t.fee FROM contacts c JOIN tariffs t ON t.id=c.tariff_id WHERE c.opted_in=1 AND c.opted_out=0 ORDER BY c.id DESC LIMIT 200')
    senders=query('SELECT s.user_id,u.username FROM senders s JOIN users u ON u.id=s.user_id WHERE s.consent=1 ORDER BY s.user_id')
    items=query("SELECT d.*,COALESCE(c.name,'Kontak dihapus') AS contact_name,u.username AS sender_name FROM deliveries d LEFT JOIN contacts c ON c.id=d.contact_id JOIN users u ON u.id=d.sender_id ORDER BY d.id DESC LIMIT 100")
    return page('''<h2>Pengiriman Manual</h2><div class="card"><p>Pengiriman satu kontak per tindakan admin. Hanya untuk kontak yang telah opt-in. Status submitted bukan bukti pesan diterima.</p><form method="post"><label>Kontak<select name="contact_id" required>{% for c in contacts %}<option value="{{c.id}}">{{c.name}} ({{c.phone}}) — {{c.tariff_name}} Rp{{c.fee}}</option>{% endfor %}</select></label><label>Sender berizin<select name="sender_id" required>{% for s in senders %}<option value="{{s.user_id}}">{{s.username}}</option>{% endfor %}</select></label><label>Pesan<textarea name="message" rows="5" maxlength="2000" required></textarea></label><button>Kirim Satu Pesan</button></form></div><div class="card"><h3>Riwayat</h3><table><tr><th>Waktu</th><th>Kontak</th><th>Sender</th><th>Status</th><th>Tarif referensi</th></tr>{% for x in items %}<tr><td>{{x.created_at}}</td><td>{{x.contact_name}}</td><td>{{x.sender_name}}</td><td>{{x.status}}</td><td>Rp {{x.fee}}</td></tr>{% endfor %}</table><p>Penghasilan pekerja dihitung otomatis setelah ACK_SERVER terkonfirmasi.</p></div>''',contacts=contacts,senders=senders,items=items)


# Withdraw requests are manual payout records; they never initiate a bank transfer.
BANKS = ('BCA','BRI','BNI','Mandiri','CIMB Niaga','BSI','Permata','Bank Lain')
EWALLETS = ('DANA','OVO','GoPay','ShopeePay','LinkAja')
def min_withdraw():
    row=query('SELECT value FROM settings WHERE key=?',('min_withdraw',),True)
    try:return max(1,int(row['value'])) if row else 10000
    except (ValueError,TypeError):return 10000

def withdraw_schedule():
    def setting(key,default):
        row=query('SELECT value FROM settings WHERE key=?',(key,),True)
        return row['value'] if row else default
    return setting('withdraw_start','09:00'),setting('withdraw_end','21:00'),setting('withdraw_enabled','1')=='1'

def withdraw_open():
    start,end,enabled=withdraw_schedule()
    current=datetime.now(ZoneInfo('Asia/Jakarta')).time()
    begin=clock_time.fromisoformat(start)
    finish=clock_time.fromisoformat(end)
    within=begin<=current<=finish if begin<=finish else (current>=begin or current<=finish)
    return enabled and within

def set_setting(key,value):
    if query('SELECT key FROM settings WHERE key=?',(key,),True):
        query('UPDATE settings SET value=? WHERE key=?',(value,key))
    else:
        query('INSERT INTO settings (key,value) VALUES (?,?)',(key,value))

def set_auto_run(run_id, **fields):
    if not fields:return
    assignments=', '.join(f'{k}=?' for k in fields)
    with connect() as c:
        c.execute(sql(f'UPDATE auto_blast_runs SET {assignments} WHERE id=?'), list(fields.values())+[run_id])
        c.commit()

def wallet_totals(uid):
    row=query('SELECT COALESCE(SUM(amount),0) AS total FROM worker_earnings WHERE user_id=?',(uid,),True)
    paid=query("SELECT COALESCE(SUM(amount),0) AS total FROM withdrawals WHERE user_id=? AND status IN ('pending','approved','paid')",(uid,),True)
    return int(row['total']), int(paid['total'])

@app.route('/withdraw',methods=['GET','POST'])
@login_required
def withdraw_worker():
    if session.get('role')!='worker':return redirect(url_for('withdraw_admin'))
    uid=session['uid']
    if request.method=='POST':
        action=request.form.get('action')
        if action=='account':
            method=request.form.get('method','');provider=request.form.get('provider','').strip();number=request.form.get('number','').strip();holder=request.form.get('holder','').strip()
            allowed=BANKS if method=='Bank' else EWALLETS if method=='E-Wallet' else ()
            if provider not in allowed or not re.fullmatch(r'[0-9]{8,24}',number) or not (3<=len(holder)<=100):flash('Data rekening tidak valid. Gunakan nomor 8-24 digit dan nama pemilik rekening.')
            else:
                query('INSERT INTO payout_accounts (user_id,method,provider,account_number,account_name,created_at) VALUES (?,?,?,?,?,?)',(uid,method,provider,number,holder,now()))
                audit('payout_account_added',method+' '+provider);flash('Rekening penarikan disimpan.')
        elif action=='request':
            try:
                if not withdraw_open():raise ValueError('Pengajuan withdraw sedang ditutup. Periksa jadwal WIB yang ditentukan admin.')
                aid=int(request.form.get('account_id','0'));amount=int(request.form.get('amount','0'))
                account=query('SELECT id FROM payout_accounts WHERE id=? AND user_id=?',(aid,uid),True)
                total,reserved=wallet_totals(uid)
                if not account or amount<min_withdraw() or amount>total-reserved:raise ValueError('Rekening tidak sesuai, nominal di bawah minimal withdraw, atau saldo tersedia tidak mencukupi.')
                query('INSERT INTO withdrawals (user_id,payout_account_id,amount,status,requested_at) VALUES (?,?,?,?,?)',(uid,aid,amount,'pending',now()))
                audit('withdraw_requested',str(amount));flash('Permintaan withdraw dikirim untuk ditinjau admin.')
            except (ValueError,TypeError) as e:flash('Withdraw gagal: '+str(e))
    accounts=query('SELECT * FROM payout_accounts WHERE user_id=? ORDER BY id DESC',(uid,))
    requests=query('SELECT w.*,p.provider,p.account_number FROM withdrawals w JOIN payout_accounts p ON p.id=w.payout_account_id WHERE w.user_id=? ORDER BY w.id DESC',(uid,))
    earned,reserved=wallet_totals(uid)
    start,end,enabled=withdraw_schedule()
    is_open=withdraw_open()
    return page('''<h2>Withdraw Pekerja</h2><div class="grid"><div class="card"><span class="muted">Total penghasilan tercatat</span><h2>Rp {{'{:,}'.format(earned).replace(',','.')}}</h2></div><div class="card"><span class="muted">Saldo tersedia</span><h2>Rp {{'{:,}'.format(earned-reserved).replace(',','.')}}</h2></div></div><div class="card"><h3>Tambah Bank / E-Wallet</h3><form method="post"><input type="hidden" name="action" value="account"><label>Jenis<select name="method" id="paymethod" onchange="switchProviders()"><option>Bank</option><option>E-Wallet</option></select></label><label>Bank / E-Wallet<select name="provider" id="payprovider"></select></label><label>Nomor rekening / akun<input name="number" inputmode="numeric" required></label><label>Nama pemilik<input name="holder" required></label><button>Simpan Rekening</button></form></div><div class="card"><h3>Ajukan Withdraw</h3><p><strong>Jadwal: {{start}}–{{end}} WIB</strong> (Asia/Jakarta) • {% if is_open %}BUKA{% else %}TUTUP{% endif %}</p><p>Minimal Rp {{'{:,}'.format(minimum).replace(',','.')}}. Pencairan dilakukan manual oleh admin setelah diverifikasi.</p><form method="post"><input type="hidden" name="action" value="request"><label>Rekening Tujuan<select name="account_id" required>{% for a in accounts %}<option value="{{a.id}}">{{a.provider}} ••••{{a.account_number[-4:]}} ({{a.account_name}})</option>{% endfor %}</select></label><label>Nominal (Rp)<input type="number" min="{{minimum}}" name="amount" required></label><button {% if not accounts or not is_open %}disabled{% endif %}>Ajukan Withdraw</button></form></div><div class="card"><h3>Riwayat Withdraw</h3><table><tr><th>Tanggal</th><th>Tujuan</th><th>Nominal</th><th>Status</th><th>Catatan</th></tr>{% for w in requests %}<tr><td>{{w.requested_at}}</td><td>{{w.provider}} ••••{{w.account_number[-4:]}}</td><td>Rp {{w.amount}}</td><td>{{w.status}}</td><td>{{w.admin_note or '-'}}</td></tr>{% endfor %}</table></div><script>const providers={Bank:{{banks|tojson}},'E-Wallet':{{ewallets|tojson}}};function switchProviders(){const m=document.getElementById('paymethod').value,p=document.getElementById('payprovider');p.replaceChildren();(providers[m]||[]).forEach(x=>{let o=document.createElement('option');o.value=x;o.textContent=x;p.appendChild(o)})}switchProviders()</script>''',accounts=accounts,requests=requests,earned=earned,reserved=reserved,banks=BANKS,ewallets=EWALLETS,minimum=min_withdraw(),start=start,end=end,is_open=is_open)

@app.route('/api/admin/withdraw-pending')
@admin_only
def withdraw_pending_api():
    row=query("SELECT COUNT(*) AS n,COALESCE(MAX(id),0) AS latest FROM withdrawals WHERE status='pending'",one=True)
    return {'count':row['n'],'latest_id':row['latest']},200,{'Cache-Control':'no-store'}

@app.route('/admin/withdraw',methods=['GET','POST'])
@admin_only
def withdraw_admin():
    if request.method=='POST' and request.form.get('action')=='withdraw_schedule':
        start=request.form.get('start','');end=request.form.get('end','')
        enabled='1' if request.form.get('enabled')=='1' else '0'
        try:
            if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',start) or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',end) or start==end:
                raise ValueError('Jam tidak valid atau sama.')
            set_setting('withdraw_start',start);set_setting('withdraw_end',end);set_setting('withdraw_enabled',enabled)
            audit('withdraw_schedule_updated',f'{start}-{end} WIB, enabled={enabled}')
            flash('Jadwal withdraw berhasil disimpan (WIB).')
        except ValueError as e:flash(str(e))
        return redirect(url_for('withdraw_admin'))
    if request.method=='POST' and request.form.get('action')=='min_withdraw':
        try:
            amount=int(request.form.get('minimum','0'))
            if not 1<=amount<=1000000000:raise ValueError()
            if query('SELECT key FROM settings WHERE key=?',('min_withdraw',),True):query('UPDATE settings SET value=? WHERE key=?',(str(amount),'min_withdraw'))
            else:query('INSERT INTO settings (key,value) VALUES (?,?)',('min_withdraw',str(amount)))
            audit('min_withdraw_updated',str(amount));flash('Minimal withdraw berhasil diperbarui.')
        except (ValueError,TypeError):flash('Minimal withdraw harus antara Rp1 sampai Rp1.000.000.000.')
        return redirect(url_for('withdraw_admin'))
    if request.method=='POST':
        action=request.form.get('action','')
        if action=='earning':
            try:
                uid=int(request.form.get('user_id','0'));amount=int(request.form.get('amount','0'));note=request.form.get('note','').strip()
                user=query('SELECT id FROM users WHERE id=? AND role=?',(uid,'worker'),True)
                if not user or not (0<amount<=100000000) or not note:raise ValueError('Pekerja, nominal atau keterangan tidak valid.')
                query('INSERT INTO worker_earnings (user_id,amount,note,created_at) VALUES (?,?,?,?)',(uid,amount,note,now()))
                audit('earning_added',f'worker={uid},amount={amount}');flash('Penghasilan pekerja berhasil dicatat.')
            except (ValueError,TypeError) as e:flash('Gagal: '+str(e))
        elif action in ('approved','rejected','paid'):
            try:
                wid=int(request.form.get('withdraw_id','0'));note=request.form.get('note','').strip()[:300]
                row=query('SELECT status FROM withdrawals WHERE id=?',(wid,),True)
                allowed={'pending':('approved','rejected'),'approved':('paid','rejected')}
                if not row or action not in allowed.get(row['status'],()):raise ValueError('Perubahan status tidak diperbolehkan.')
                if action=='paid' and not note:raise ValueError('Masukkan referensi transfer pada catatan untuk menandai sudah dibayar.')
                query('UPDATE withdrawals SET status=?,processed_at=?,processed_by=?,admin_note=? WHERE id=?',(action,now(),session['uid'],note,wid))
                audit('withdraw_'+action,str(wid));flash('Status withdraw diperbarui. Sistem tidak melakukan transfer otomatis.')
            except (ValueError,TypeError) as e:flash('Gagal: '+str(e))
    workers=query("SELECT id,username FROM users WHERE role='worker' ORDER BY username")
    items=query('SELECT w.*,u.username,p.provider,p.method,p.account_number,p.account_name FROM withdrawals w JOIN users u ON u.id=w.user_id JOIN payout_accounts p ON p.id=w.payout_account_id ORDER BY w.id DESC LIMIT 200')
    start,end,enabled=withdraw_schedule()
    pending_count=sum(1 for item in items if item['status']=='pending')
    return page('''<h2>Manajemen Withdraw</h2><div class="card"><h3>Permintaan Withdraw ({{pending_count}} menunggu)</h3><p>Periksa identitas dan rekening sebelum transfer manual. Tombol Dibayar hanya untuk pencatatan transfer yang sudah dilakukan di luar aplikasi.</p><table><tr><th>Pekerja</th><th>Tujuan</th><th>Nominal</th><th>Status</th><th>Tindakan</th></tr>{% for w in items %}<tr><td>{{w.username}}</td><td>{{w.method}} {{w.provider}}<br>{{w.account_name}}<br>{{w.account_number}}</td><td>Rp {{w.amount}}</td><td>{{w.status}}</td><td>{% if w.status in ['pending','approved'] %}<form method="post"><input type="hidden" name="withdraw_id" value="{{w.id}}"><input name="note" placeholder="Catatan / referensi transfer">{% if w.status=='pending' %}<button name="action" value="approved">Setujui</button>{% else %}<button name="action" value="paid">Tandai Dibayar</button>{% endif %}<button name="action" value="rejected">Tolak</button></form>{% else %}{{w.admin_note or '-'}}{% endif %}</td></tr>{% endfor %}</table></div><div class="card"><h3>Jadwal Pengajuan Withdraw</h3><p>Zona waktu Asia/Jakarta (WIB). Mendukung jadwal melewati tengah malam, misalnya 20:00–02:00.</p><form method="post"><input type="hidden" name="action" value="withdraw_schedule"><label>Mulai (WIB)<input type="time" name="start" value="{{start}}" required></label><label>Selesai (WIB)<input type="time" name="end" value="{{end}}" required></label><label>Pengajuan diaktifkan<select name="enabled"><option value="1" {% if enabled %}selected{% endif %}>Ya</option><option value="0" {% if not enabled %}selected{% endif %}>Tidak, tutup sementara</option></select></label><button>Simpan Jadwal Withdraw</button></form></div><div class="card"><h3>Pengaturan Minimal Withdraw</h3><p>Minimal withdraw saat ini: <strong>Rp {{'{:,}'.format(minimum).replace(',','.')}}</strong></p><form method="post"><input type="hidden" name="action" value="min_withdraw"><label>Minimal Withdraw (Rp)<input type="number" name="minimum" min="1" max="1000000000" value="{{minimum}}" required></label><button>Simpan Minimal Withdraw</button></form></div><div class="card"><h3>Catat Penghasilan Pekerja</h3><p class="muted">Tambahan manual untuk bonus atau koreksi terverifikasi. Penghasilan pesan ACK_SERVER tercatat otomatis sesuai tarif kontak.</p><form method="post"><input type="hidden" name="action" value="earning"><label>Pekerja<select name="user_id">{% for w in workers %}<option value="{{w.id}}">{{w.username}}</option>{% endfor %}</select></label><label>Nominal (Rp)<input type="number" name="amount" min="1" required></label><label>Keterangan<input name="note" placeholder="Contoh: Insentif Oktober" required></label><button>Tambahkan Penghasilan</button></form></div>''',workers=workers,items=items,minimum=min_withdraw(),start=start,end=end,enabled=enabled,pending_count=pending_count)


# Telegram Bot API. Configure token and webhook secret in Render Environment only.
def telegram_api(method,payload):
    token=os.environ.get('TELEGRAM_BOT_TOKEN','').strip()
    if not token:raise RuntimeError('TELEGRAM_BOT_TOKEN belum diatur')
    data=json.dumps(payload).encode('utf-8')
    req=urllib.request.Request('https://api.telegram.org/bot'+token+'/'+method,data=data,headers={'Content-Type':'application/json'},method='POST')
    with urllib.request.urlopen(req,timeout=12) as response:
        result=json.load(response)
    if not result.get('ok'):raise RuntimeError('Telegram API error')
    return result

def tg_send(chat_id,text):
    return telegram_api('sendMessage',{'chat_id':chat_id,'text':text[:4000]})

def tg_log(chat_id,direction,text,update_id=None):
    query('INSERT INTO telegram_messages (chat_id,direction,text,created_at,update_id) VALUES (?,?,?,?,?)',(str(chat_id),direction,text[:4000],now(),str(update_id) if update_id is not None else None))

@app.errorhandler(500)
def internal_error(exc):
    app.logger.error('Unhandled 500 on %s %s', request.method, request.path, exc_info=exc)
    if request.path.startswith(('/wa/', '/api/')):
        return jsonify({'ok': False, 'error': 'Internal error, coba lagi.'}), 500
    return page('<div class="card"><h2>Terjadi kesalahan</h2><p>Coba lagi beberapa saat.</p></div>'), 500

@app.route('/telegram/webhook',methods=['POST'])
def telegram_webhook():
    secret=os.environ.get('TELEGRAM_WEBHOOK_SECRET','')
    if not secret or not hmac.compare_digest(request.headers.get('X-Telegram-Bot-Api-Secret-Token',''),secret):abort(403)
    data=request.get_json(silent=True)
    if not isinstance(data,dict):abort(400)
    msg=data.get('message') or {}
    chat=msg.get('chat') or {}
    if chat.get('type')!='private' or not isinstance(msg.get('text'),str):return jsonify(ok=True)
    chat_id=str(chat.get('id',''))
    update_id=str(data.get('update_id',''))
    if not chat_id or not update_id:return jsonify(ok=True)
    if query('SELECT id FROM telegram_messages WHERE update_id=?',(update_id,),True):return jsonify(ok=True)
    sender=msg.get('from') or {}
    username=sender.get('username','')[:80]
    full_name=(' '.join(filter(None,[sender.get('first_name',''),sender.get('last_name','')]))).strip()[:120]
    text=msg['text'][:4000]
    existing=query('SELECT id FROM telegram_chats WHERE chat_id=?',(chat_id,),True)
    if existing:
        query('UPDATE telegram_chats SET username=?,full_name=?,last_message=?,last_at=?,unread=unread+1,status=? WHERE chat_id=?',(username,full_name,text[:160],now(),'open',chat_id))
    else:
        query('INSERT INTO telegram_chats (chat_id,username,full_name,last_message,last_at,unread,status) VALUES (?,?,?,?,?,?,?)',(chat_id,username,full_name,text[:160],now(),1,'open'))
    tg_log(chat_id,'in',text,update_id)
    response=None
    if text.startswith('/start'):
        if 'forgot_password' in text:
            response=setting_value('bot_forgot','🔐 LUPA PASSWORD — SKBLAST\nKirim username SKBLAST Anda. Admin akan membantu verifikasi akun. Jangan kirim password atau OTP.')
        else:response=setting_value('bot_welcome','👋 Selamat datang di SKBLAST Customer Service. Tulis pertanyaan Anda atau ketik LUPA PASSWORD.')
    else:
        replies=query('SELECT trigger_text,message FROM inbox_replies WHERE enabled=1 AND kind=?',('auto',))
        for r in replies:
            if r['trigger_text'] and r['trigger_text'].strip().lower() in text.lower():response=r['message'];break
        if not response and 'lupa password' in text.lower():response=setting_value('bot_forgot','🔐 LUPA PASSWORD — SKBLAST\nKirim username SKBLAST Anda. Admin akan membantu verifikasi akun. Jangan kirim password atau OTP.')
    if response:
        try:tg_send(chat_id,response);tg_log(chat_id,'out',response)
        except Exception:app.logger.exception('Telegram auto reply failed')
    return jsonify(ok=True)

@app.route('/forgot-password')
def forgot_password():
    bot=os.environ.get('TELEGRAM_BOT_USERNAME','').strip().lstrip('@')
    if not re.fullmatch(r'[a-zA-Z0-9_]{5,32}',bot):
        return page('<div class="card"><h2>Lupa Password</h2><p>Bot bantuan belum diaktifkan. Hubungi Customer Service.</p></div>')
    return redirect('https://t.me/'+bot+'?start=forgot_password')

@app.route('/afiliasi',methods=['GET','POST'])
@login_required
def member_referral():
    if session.get('role')!='worker':abort(403)
    label=UI_EN['Afiliasi'] if session.get('ui_lang')=='en' else UI_ID['Afiliasi']
    if request.method=='POST':
        verify_csrf()
        uid=int(session['uid'])
        suffix=request.form.get('referral_suffix','').strip().upper()
        if suffix and not re.fullmatch(r'[A-Z0-9]{3,16}',suffix):
            flash('Kode harus terdiri dari 3–16 huruf atau angka.');return redirect(url_for('member_referral'))
        with connect() as c:
            # Serialize new self-service codes without migrating or overwriting legacy codes.
            if DB_URL:c.execute('SELECT pg_advisory_xact_lock(719303)')
            else:c.execute('BEGIN IMMEDIATE')
            current=c.execute(sql("SELECT own_referral_code FROM users WHERE id=? AND role='worker'"),(uid,)).fetchone()
            if not current:abort(403)
            if current['own_referral_code']:
                flash('Kode referral akun ini sudah aktif.');return redirect(url_for('member_referral'))
            for _ in range(12):
                new_code='SKBLAST'+(suffix or secrets.token_hex(4).upper())
                exists=c.execute(sql('SELECT id FROM users WHERE UPPER(own_referral_code)=? LIMIT 1'),(new_code,)).fetchone()
                if not exists:break
                if suffix:
                    flash('Kode referral sudah digunakan. Pilih kode lain.');return redirect(url_for('member_referral'))
            else:
                flash('Kode belum tersedia. Coba lagi.');return redirect(url_for('member_referral'))
            result=c.execute(sql("UPDATE users SET own_referral_code=? WHERE id=? AND role='worker' AND COALESCE(own_referral_code,'')=''"),(new_code,uid))
            if result.rowcount!=1:
                flash('Kode referral akun ini sudah aktif.');return redirect(url_for('member_referral'))
            c.commit()
        try:audit('referral_code_created','self-service')
        except Exception:app.logger.exception('Could not write referral code audit log')
        flash('Kode referral berhasil dibuat.');return redirect(url_for('member_referral'))
    user=query('SELECT own_referral_code FROM users WHERE id=?',(session['uid'],),True)
    code=(user or {}).get('own_referral_code')
    if not code:
        return page('''<section class="page-heading"><span class="eyebrow">SKBLAST · PARTNER</span><h2>{{label}}</h2><p class="section-lead">Buat kode referral dan undang pengguna untuk bergabung.</p></section><div class="card affiliate-link-card"><h3>Buat kode referral</h3><form method="post" action="{{url_for('member_referral')}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label for="referral-suffix">Kode referral</label><div style="display:flex;align-items:center;gap:10px;margin:7px 0 12px"><strong style="flex:none;color:var(--text,#fff)">SKBLAST</strong><input id="referral-suffix" name="referral_suffix" maxlength="16" pattern="[A-Za-z0-9]{3,16}" placeholder="ASEP01" autocomplete="off" autocapitalize="characters" style="flex:1;min-width:0;margin:0" aria-describedby="referral-help"></div><p class="muted" id="referral-help">Gunakan 3–16 huruf atau angka, atau kosongkan untuk kode otomatis. Kode yang dibuat berlaku tetap.</p><button type="submit">Buat kode referral</button></form></div>''',label=label)
    referred=query('SELECT COUNT(*) AS n FROM users WHERE referred_by_user_id=?',(session['uid'],),True)['n']
    referral_stats=query('SELECT COUNT(*) AS n,COALESCE(SUM(amount),0) AS total FROM referral_commissions WHERE partner_id=?',(session['uid'],),True)
    referral_rate=current_referral_rate()
    link=PUBLIC_BASE_URL+url_for('register',ref=code)
    return page('''<section class="page-heading"><span class="eyebrow">SKBLAST · PARTNER</span><h2>{{label}}</h2><p class="section-lead">Bagikan tautan referral dan pantau pendaftar yang bergabung.</p></section><div class="affiliate-overview"><div class="card metric-card"><span class="muted">Pengguna terdaftar</span><strong>{{referred}}</strong></div><div class="card affiliate-link-card"><h3>Link referral</h3><p class="muted">Gunakan tautan ini untuk mengundang pengguna.</p><div class="copy-row"><input id="referral-link" value="{{link}}" readonly aria-label="Link referral"><button type="button" id="copy-referral">Salin link</button></div><label for="referral-code">Kode referral</label><div class="copy-row"><input id="referral-code" value="{{code}}" readonly aria-label="Kode referral"><button type="button" id="copy-referral-code">Salin kode</button></div><span id="copy-status" role="status" aria-live="polite"></span></div></div><div class="card"><h3>Komisi referral</h3><div class="grid"><div><span class="muted">Total komisi</span><h2>Rp {{'{:,}'.format(referral_stats.total).replace(',','.')}}</h2></div><div><span class="muted">Pesan terkonfirmasi</span><h2>{{referral_stats.n}}</h2></div><div><span class="muted">Tarif saat ini / pesan</span><h2>Rp {{'{:,}'.format(referral_rate).replace(',','.')}}</h2></div></div><p class="muted">Komisi dari mitra undangan yang telah terkonfirmasi masuk ke saldo penarikan sebagai tambahan, tanpa mengurangi penghasilan mitra. Total komisi adalah akumulasi historis.</p></div><script>function bindReferralCopy(button,field,label){document.getElementById(button).addEventListener('click',async()=>{const input=document.getElementById(field),status=document.getElementById('copy-status');try{await navigator.clipboard.writeText(input.value);status.textContent=label+' berhasil disalin.'}catch(e){input.select();status.textContent=document.execCommand('copy')?label+' disalin.':'Salin secara manual.'}})}bindReferralCopy('copy-referral','referral-link','Link');bindReferralCopy('copy-referral-code','referral-code','Kode');</script>''',referred=referred,link=link,code=code,label=label,referral_stats=referral_stats,referral_rate=referral_rate)

@app.route('/change-password',methods=['GET','POST'])
@login_required
def change_password():
    u=query('SELECT must_change_password FROM users WHERE id=?',(session['uid'],),True)
    if request.method=='POST':
        verify_csrf()
        new=request.form.get('password','')
        if len(new)<10 or new!=request.form.get('confirm',''):flash('Password minimal 10 karakter dan konfirmasi harus sama.')
        else:
            query('UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?',(generate_password_hash(new),session['uid']))
            audit('password_changed');flash('Password berhasil diperbarui.');return redirect(url_for('dashboard'))
    return page('''<div class="card"><h2>Ganti Password</h2><p>Gunakan password baru minimal 10 karakter.</p><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label>Password baru<input type="password" name="password" minlength="10" required></label><label>Ulangi password<input type="password" name="confirm" minlength="10" required></label><button>Simpan Password</button></form></div>''')

@app.before_request
def enforce_password_change():
    if session.get('uid') and request.endpoint not in ('change_password','logout','static'):
        user=query('SELECT must_change_password FROM users WHERE id=?',(session['uid'],),True)
        if user and user.get('must_change_password'):return redirect(url_for('change_password'))

@app.route('/admin/referrals',methods=['GET','POST'])
@admin_only
def referral_admin():
    created=None
    if request.method=='POST':
        verify_csrf()
        if request.form.get('action')=='set_referral_rate':
            raw=request.form.get('referral_rate','').strip()
            if not re.fullmatch(r'[0-9]{1,7}',raw) or int(raw)>1000000:
                flash('Komisi harus berupa rupiah bulat, Rp 0 sampai Rp 1.000.000 per pesan.')
                return redirect(url_for('referral_admin'))
            amount=int(raw)
            query('INSERT INTO referral_commission_rates (amount,effective_at,admin_id) VALUES (?,?,?)',(amount,now(),int(session['uid'])))
            try:audit('referral_commission_rate_updated',f'amount={amount}')
            except Exception:app.logger.exception('Could not write referral commission rate audit log')
            flash('Tarif komisi referral disimpan dan berlaku untuk pesan baru.')
            return redirect(url_for('referral_admin'))
        username=request.form.get('username','').strip().lower()
        password=request.form.get('password','')
        if not re.fullmatch(r'[a-z0-9_]{3,32}',username): flash('Username referral tidak valid.')
        elif len(password)<10: flash('Password minimal 10 karakter.')
        elif query('SELECT id FROM users WHERE username=?',(username,),True): flash('Username sudah digunakan.')
        else:
            code='WF'+secrets.token_hex(4).upper()
            while query('SELECT id FROM users WHERE own_referral_code=?',(code,),True): code='WF'+secrets.token_hex(4).upper()
            query('INSERT INTO users (username,password_hash,role,created_at,own_referral_code) VALUES (?,?,?,?,?)',(username,generate_password_hash(password),'worker',now(),code))
            u=query('SELECT id FROM users WHERE username=?',(username,),True)
            query('INSERT INTO senders (user_id,display_name) VALUES (?,?)',(u['id'],username))
            audit('referral_partner_created',f'user_id={u["id"]},code={code}')
            created={'username':username,'code':code,'link':request.url_root.rstrip('/')+'/register?ref='+code}
            flash('Akun Referral Partner berhasil dibuat.')
    partners=query("SELECT u.id,u.username,u.own_referral_code,u.created_at,(SELECT COUNT(*) FROM users r WHERE r.referred_by_user_id=u.id) AS referred_count,(SELECT COALESCE(SUM(c.amount),0) FROM referral_commissions c WHERE c.partner_id=u.id) AS commission_total FROM users u WHERE u.own_referral_code IS NOT NULL ORDER BY u.id DESC")
    referral_rate=current_referral_rate()
    return page('''<h2>Referral Partner</h2><p class="section-lead">Hanya Superadmin yang dapat membuat akun Referral Partner. Partner tetap dapat memakai sender SKBLAST seperti member biasa.</p>
    {% if created %}<div class="card"><h3>Referral Partner berhasil dibuat</h3><p>Username: <strong>{{created.username}}</strong></p><p>Kode Referral: <strong>{{created.code}}</strong></p><label>Link pendaftaran<input readonly value="{{created.link}}" onclick="this.select()"></label><button type="button" onclick="navigator.clipboard.writeText({{created.link|tojson}}).then(()=>alert('Link disalin'))">Salin Link Referral</button></div>{% endif %}
    <div class="card"><h3>Buat Referral Partner</h3><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label>Username<input name="username" required maxlength="32"></label><label>Password awal<input name="password" type="password" minlength="10" required></label><button>Buat Akun Referral</button></form></div>
    <div class="card"><h3>Komisi Referral Partner</h3><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="action" value="set_referral_rate"><label>Komisi per pesan terkonfirmasi (Rp)<input type="number" name="referral_rate" min="0" max="1000000" step="1" value="{{referral_rate}}" required></label><p class="muted">Tambahan untuk partner dari pesan mitra undangan yang memperoleh ACK_SERVER. Tidak mengurangi tarif mitra. Rp 0 menonaktifkan komisi untuk pesan baru; perubahan tidak berlaku surut.</p><button type="submit">Simpan komisi referral</button></form></div>
    <div class="card"><h3>Daftar Referral Partner</h3><table><tr><th>Username</th><th>Kode</th><th>Pengguna Terdaftar</th><th>Total komisi</th><th>Dibuat</th><th>Link</th></tr>{% for p in partners %}<tr><td>{{p.username}}</td><td>{{p.own_referral_code}}</td><td>{{p.referred_count}}</td><td>Rp {{'{:,}'.format(p.commission_total).replace(',','.')}}</td><td>{{p.created_at}}</td><td><a href="{{request.url_root}}register?ref={{p.own_referral_code}}">Buka link</a></td></tr>{% else %}<tr><td colspan="6">Belum ada Referral Partner.</td></tr>{% endfor %}</table></div>''',partners=partners,created=created,referral_rate=referral_rate)

@app.route('/admin/members',methods=['GET','POST'])
@admin_only
def member_admin():
    temp=None
    if request.method=='POST':
        verify_csrf()
        uid=request.form.get('user_id','')
        u=query('SELECT id,username FROM users WHERE id=? AND role=?',(uid,'worker'),True)
        if not u:abort(404)
        temp=secrets.token_urlsafe(12)
        query('UPDATE users SET password_hash=?,must_change_password=1 WHERE id=?',(generate_password_hash(temp),uid))
        query('INSERT INTO password_reset_logs (user_id,admin_id,created_at) VALUES (?,?,?)',(uid,session['uid'],now()))
        audit('reset_password','member_id='+str(uid))
        flash('Password sementara hanya ditampilkan sekali. Verifikasi identitas sebelum member diberi akses.')
    users=query('SELECT id,username,telegram_username FROM users WHERE role=? ORDER BY id DESC',('worker',))
    return page('''<h2>Manajemen Member</h2>{% if temp %}<div class="card"><h3>Password Sementara (salin sekarang)</h3><code>{{temp}}</code><p>Member wajib mengganti password saat login.</p></div>{% endif %}<div class="card"><table><tr><th>Username</th><th>Telegram</th><th>Reset Password</th></tr>{% for u in users %}<tr><td>{{u.username}}</td><td>@{{u.telegram_username or '-'}}</td><td><form method="post" onsubmit="return confirm('Reset password member ini? Pastikan identitasnya sudah diverifikasi.')"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="user_id" value="{{u.id}}"><button>Reset Password</button></form></td></tr>{% endfor %}</table></div>''',users=users,temp=temp)

@app.route('/api/admin/telegram-unread')
@admin_only
def telegram_unread():
    r=query('SELECT COALESCE(SUM(unread),0) AS unread FROM telegram_chats',one=True)
    last=query('SELECT COALESCE(MAX(id),0) AS latest_id FROM telegram_messages WHERE direction=?',('in',),True)
    return jsonify(unread=r['unread'],latest_id=last['latest_id'])

@app.route('/admin/telegram',methods=['GET','POST'])
@admin_only
def telegram_inbox():
    selected=request.values.get('chat_id','')
    if request.method=='POST':
        verify_csrf()
        chat=query('SELECT * FROM telegram_chats WHERE chat_id=?',(selected,),True)
        if not chat:abort(404)
        action=request.form.get('action','reply')
        if action=='reply':
            text=request.form.get('message','').strip()
            if not text or len(text)>4000:flash('Pesan harus 1-4000 karakter.')
            else:
                try:tg_send(selected,text);tg_log(selected,'out',text);audit('telegram_reply',selected);flash('Balasan terkirim.')
                except Exception:app.logger.exception('Telegram reply failed');flash('Gagal mengirim pesan. Periksa token dan status bot.')
        elif action=='status':
            status=request.form.get('status','open')
            if status in ('open','handled','closed'):query('UPDATE telegram_chats SET status=? WHERE chat_id=?',(status,selected))
        return redirect(url_for('telegram_inbox',chat_id=selected))
    chats=query('SELECT * FROM telegram_chats ORDER BY last_at DESC LIMIT 150')
    if not selected and chats:selected=chats[0]['chat_id']
    messages=[]
    if selected:
        if not query('SELECT id FROM telegram_chats WHERE chat_id=?',(selected,),True):abort(404)
        query('UPDATE telegram_chats SET unread=0 WHERE chat_id=?',(selected,))
        messages=query('SELECT * FROM telegram_messages WHERE chat_id=? ORDER BY id DESC LIMIT 100',(selected,))[::-1]
    quick=query('SELECT * FROM inbox_replies WHERE enabled=1 AND kind=? ORDER BY id DESC',('quick',))
    return page('''<h2>✈️ Telegram Inbox</h2><p class="muted">Chat masuk dari bot SKBLAST. Refresh otomatis setiap 15 detik.</p><div class="tg-layout"><div class="card"><h3>Daftar Chat</h3>{% for c in chats %}<a class="tg-chat" href="{{url_for('telegram_inbox',chat_id=c.chat_id)}}"><strong>{{c.full_name or c.username or c.chat_id}}</strong>{% if c.unread %}<b> {{c.unread}} baru</b>{% endif %}<small>@{{c.username or '-'}} · {{c.status}}</small><span>{{c.last_message or ''}}</span></a>{% else %}<p>Belum ada chat. Minta member menekan Start di bot Telegram.</p>{% endfor %}</div><div class="card"><h3>Chat {{selected}}</h3><div class="tg-messages">{% for m in messages %}<div class="tg-msg {{'out' if m.direction=='out' else 'in'}}"><small>{{'Admin/Bot' if m.direction=='out' else 'Member'}} · {{m.created_at}}</small><p>{{m.text}}</p></div>{% endfor %}</div>{% if selected %}<form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="chat_id" value="{{selected}}"><label>Quick Reply<select id="quick" onchange="if(this.value)document.getElementById('tg-message').value=this.value"><option value="">Pilih template</option>{% for q in quick %}<option value="{{q.message}}">{{q.title}}</option>{% endfor %}</select></label><label>Balas pesan<textarea id="tg-message" name="message" maxlength="4000" required rows="3"></textarea></label><button name="action" value="reply">Kirim Balasan</button></form><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="chat_id" value="{{selected}}"><select name="status"><option value="open">Baru</option><option value="handled">Ditangani</option><option value="closed">Selesai</option></select><button name="action" value="status">Simpan Status</button></form>{% endif %}</div></div><script>setTimeout(()=>{if(!document.activeElement||!['TEXTAREA','INPUT','SELECT'].includes(document.activeElement.tagName))location.reload()},15000)</script>''',chats=chats,selected=selected,messages=messages,quick=quick)

@app.route('/admin/inbox-settings',methods=['GET','POST'])
@admin_only
def inbox_settings():
    if request.method=='POST':
        app.logger.info('inbox_settings_post user_id=%s content_type=%s',session.get('uid'),request.content_type)
        verify_csrf()
        action=request.form.get('action','')
        if action=='settings':
            tg=request.form.get('cs_telegram','').strip().lstrip('@')
            wa=re.sub(r'\\D','',request.form.get('cs_whatsapp',''))
            if tg and not re.fullmatch(r'[A-Za-z0-9_]{5,32}',tg):flash('Username Telegram tidak valid.')
            elif wa and not re.fullmatch(r'\\d{8,16}',wa):flash('Nomor WhatsApp tidak valid.')
            else:
                for key,value in [('cs_telegram',tg),('cs_whatsapp',wa),('bot_welcome',request.form.get('bot_welcome','')[:4000]),('bot_forgot',request.form.get('bot_forgot','')[:4000])]:
                    query('DELETE FROM settings WHERE key=?',(key,))
                    query('INSERT INTO settings (key,value) VALUES (?,?)',(key,value))
                flash('Setting Inbox berhasil disimpan.')
        elif action=='add_reply':
            title=request.form.get('title','').strip()[:80]
            trigger=request.form.get('trigger','').strip()[:80]
            message=request.form.get('message','').strip()[:4000]
            kind=request.form.get('kind','quick')
            if title and message and kind in ('quick','auto') and (kind=='quick' or trigger):
                query('INSERT INTO inbox_replies (title,trigger_text,message,enabled,kind) VALUES (?,?,?,?,?)',(title,trigger,message,1,kind));flash('Template ditambahkan.')
            else:flash('Judul dan pesan wajib diisi; auto reply membutuhkan kata kunci.')
        elif action=='delete_reply':
            query('DELETE FROM inbox_replies WHERE id=?',(request.form.get('reply_id',''),));flash('Template dihapus.')
        elif action=='toggle_reply':
            query('UPDATE inbox_replies SET enabled=CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE id=?',(request.form.get('reply_id',''),));flash('Status template diperbarui.')
        audit('inbox_settings',action)
        return redirect(url_for('inbox_settings'))
    replies=query('SELECT * FROM inbox_replies ORDER BY id DESC')
    return page('''<h2>⚙️ Setting Inbox & Customer Service</h2><div class="card"><h3>Kontak CS & Balasan Utama</h3><p class="muted">Token bot disimpan di Render Environment, bukan di formulir ini.</p><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="action" value="settings"><label>Telegram CS (username bot)<input name="cs_telegram" value="{{tg}}" placeholder="skblast_support_bot"></label><label>WhatsApp CS (opsional)<input name="cs_whatsapp" value="{{wa}}" placeholder="62812..."></label><label>Pesan sambutan /start<textarea name="bot_welcome" rows="4">{{welcome}}</textarea></label><label>Balasan Lupa Password<textarea name="bot_forgot" rows="4">{{forgot}}</textarea></label><button>Simpan Pengaturan</button></form></div><div class="card"><h3>Tambah Quick Reply / Auto Reply</h3><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="action" value="add_reply"><label>Judul<input name="title" required maxlength="80"></label><label>Jenis<select name="kind"><option value="quick">Quick Reply (dipilih admin)</option><option value="auto">Auto Reply (kata kunci member)</option></select></label><label>Kata kunci (wajib untuk Auto Reply)<input name="trigger" maxlength="80"></label><label>Isi pesan<textarea name="message" required maxlength="4000" rows="4"></textarea></label><button>Tambah Balasan</button></form></div><div class="card"><h3>Daftar Balasan</h3><table><tr><th>Judul</th><th>Jenis</th><th>Kata Kunci</th><th>Status</th><th>Aksi</th></tr>{% for r in replies %}<tr><td>{{r.title}}</td><td>{{r.kind}}</td><td>{{r.trigger_text or '-'}}</td><td>{{'Aktif' if r.enabled else 'Nonaktif'}}</td><td><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="reply_id" value="{{r.id}}"><button name="action" value="toggle_reply">Aktif/Nonaktif</button><button name="action" value="delete_reply" onclick="return confirm('Hapus template?')">Hapus</button></form></td></tr>{% endfor %}</table></div>''',replies=replies,tg=setting_value('cs_telegram'),wa=setting_value('cs_whatsapp'),welcome=setting_value('bot_welcome','👋 Selamat datang di SKBLAST Customer Service. Tulis pertanyaan Anda atau ketik LUPA PASSWORD.'),forgot=setting_value('bot_forgot','🔐 LUPA PASSWORD — SKBLAST. Kirim username SKBLAST Anda. Admin akan memverifikasi akun. Jangan kirim password atau OTP.'))


@app.route('/tarif-pesan',methods=['GET','POST'])
@login_required
def member_tariff():
    if session.get('role')!='worker':abort(403)
    uid=int(session['uid'])
    sessions=worker_sessions(uid)
    owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
    allowed=bool(owner and owner['consent'])
    ready_sessions=[]
    if allowed:
        for item in sessions:
            st=gateway('GET',f"/session/{item['id']}",allow_error=True)
            if isinstance(st,dict) and st.get('status')=='ready':
                ready_sessions.append({'id':item['id'],'label':item['label'],'phone':item.get('phone','')})
    tariffs=query('''SELECT t.id,t.name,t.fee,COUNT(c.id) AS available
        FROM tariffs t LEFT JOIN contacts c ON c.tariff_id=t.id AND c.opted_in=1 AND c.opted_out=0
        WHERE t.active=1 GROUP BY t.id,t.name,t.fee ORDER BY t.fee,t.id''')
    active=None
    selected_sender=0;selected_tariff=0;quantity=0;delay=30;estimate=0;duration=0;available=0;error=''
    if request.method=='POST':
        verify_csrf()
        try:
            selected_sender=int(request.form.get('sender_id','0'))
            selected_tariff=int(request.form.get('tariff_id','0'))
            quantity=int(request.form.get('quantity','0'))
            delay=int(request.form.get('delay','30'))
            sender_item=next((x for x in ready_sessions if int(x['id'])==selected_sender),None)
            tariff_item=next((x for x in tariffs if int(x['id'])==selected_tariff),None)
            if not sender_item:raise ValueError('Pilih sender milik akun lu yang statusnya sudah ready.')
            if not tariff_item:raise ValueError('Tarif tidak ditemukan atau sedang nonaktif.')
            active=query("SELECT cmp.message FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.id=? AND t.active=1 AND cmp.status='active'",(selected_tariff,),True)
            if not active:raise ValueError('Tarif ini belum siap. Hubungi Superadmin.')
            available=int(tariff_item['available'])
            if quantity<1 or quantity>available:raise ValueError(f'Jumlah harus 1 sampai {available} kontak opt-in yang tersedia pada tarif ini.')
            if delay<10 or delay>3600:raise ValueError('Jeda harus antara 10 sampai 3.600 detik.')
            estimate=quantity*int(tariff_item['fee'])
            duration=max(0,quantity-1)*delay
            flash('Estimasi berhasil dihitung. Ini belum memulai pengiriman atau memotong saldo.')
        except (ValueError,TypeError) as exc:error=str(exc)
    return page('''<h2>Tarif Pesan</h2><p class="section-lead">Pilih sender yang sudah terhubung, kategori kontak, jumlah penerima, dan jeda untuk menghitung estimasi biaya.</p>
    <div class="card"><p>Pilih tarif untuk meninjau estimasi dan isi pesan yang akan digunakan. Pengaturan kampanye hanya tersedia untuk Superadmin.</p></div>
    <div class="card"><form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><label>Sender WhatsApp<select name="sender_id" required><option value="">Pilih sender siap pakai</option>{% for x in ready_sessions %}<option value="{{x.id}}" {% if selected_sender==x.id %}selected{% endif %}>{{x.label}} · {{x.phone or 'Nomor terhubung'}}</option>{% endfor %}</select></label>{% if not ready_sessions %}<p class="warn">Belum ada sender berstatus ready. Hubungkan WhatsApp terlebih dahulu di menu Sender Saya.</p>{% endif %}
    <label>Tarif / Database Kontak<select name="tariff_id" required><option value="">Pilih tarif kontak</option>{% for t in tariffs %}<option value="{{t.id}}" {% if selected_tariff==t.id %}selected{% endif %}>{{t.name}} · Rp {{'{:,}'.format(t.fee).replace(',','.')}} / pesan · {{t.available}} kontak opt-in tersedia</option>{% endfor %}</select></label>
    <label>Jumlah kontak<input name="quantity" type="number" min="1" max="10000" value="{{quantity or ''}}" placeholder="Contoh: 100" required></label>
    <label>Jeda antar pesan (detik)<input name="delay" type="number" min="10" max="3600" value="{{delay}}" required></label>
    <button {% if not ready_sessions or not tariffs %}disabled{% endif %}>Hitung Estimasi Harga</button></form></div>
    {% if error %}<div class="flash">{{error}}</div>{% endif %}
    {% if estimate and active %}<div class="card"><h3>Tinjau isi pesan sebelum persetujuan</h3><div class="message-preview" style="white-space:pre-wrap;padding:14px;border:1px solid var(--line,#444);border-radius:10px">{{active.message}}</div><p class="muted">Ini hanya preview. Tidak ada pengiriman otomatis atau pemotongan saldo.</p></div><div class="card"><h3>Estimasi Pengiriman</h3><div class="grid"><div><span class="muted">Jumlah kontak</span><h2>{{quantity}}</h2></div><div><span class="muted">Biaya per pesan</span><h2>Rp {{'{:,}'.format((estimate//quantity)).replace(',','.')}}</h2></div><div><span class="muted">Estimasi total</span><h2 class="gold-text">Rp {{'{:,}'.format(estimate).replace(',','.')}}</h2></div><div><span class="muted">Estimasi durasi</span><h2>{{duration//60}} menit {{duration%60}} detik</h2></div></div><p class="muted">Perkiraan waktu dihitung dari jeda antar pesan. Estimasi biaya bukan pemotongan saldo dan belum membuat campaign.</p></div>{% endif %}
    <div class="card"><p class="muted">Kontak yang diproses harus sudah opt-in, belum opt-out, dan tersedia pada tarif yang dipilih. Pengiriman otomatis belum dimulai dari halaman estimasi ini.</p></div>''',ready_sessions=ready_sessions,tariffs=tariffs,active=active,selected_sender=selected_sender,selected_tariff=selected_tariff,quantity=quantity,delay=delay,estimate=estimate,duration=duration,error=error)

@app.route('/sender/auto-blast-demo', methods=['GET','POST'])
@login_required
def blast_simulator():
    if session.get('role')!='worker':abort(403)
    uid=int(session['uid'])
    try:sid=int(request.args.get('session_id','0'));tid=int(request.args.get('tariff_id','0'))
    except ValueError:abort(400)
    if not owned_wa_session(uid,sid):return redirect(url_for('sender'))
    owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
    if not owner or not owner['consent']:
        return page('<h2>Pengiriman WA</h2><div class="card"><p>Izin sender belum aktif. Hubungi admin.</p></div>')
    active=query("SELECT cmp.id AS campaign_id,cmp.message,t.fee FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.id=? AND t.active=1 AND cmp.status='active'",(tid,),True)
    from datetime import timedelta
    def back():return redirect(url_for('blast_simulator',session_id=sid,tariff_id=tid))
    def until(seconds):return (datetime.now(timezone.utc)+timedelta(seconds=seconds)).isoformat(timespec='seconds')
    def selected_contact():
        if not active:return None
        return query("""SELECT r.review_id,c.id,c.name,c.phone FROM single_contact_review r JOIN contacts c ON c.id=r.contact_id
            WHERE r.selection_id=? AND r.user_id=? AND r.tariff_id=? AND r.campaign_id=? AND c.tariff_id=r.tariff_id
            AND c.opted_in=1 AND c.opted_out=0 AND TRIM(COALESCE(c.source,''))<>''
            AND NOT EXISTS (SELECT 1 FROM reviewed_send_requests sr WHERE sr.contact_id=c.id AND sr.campaign_id=r.campaign_id AND sr.status<>'rejected')""",('manual-single',uid,tid,active['campaign_id']),True)
    goal=query('SELECT target_count FROM manual_review_goals WHERE user_id=? AND campaign_id=?',(uid,active['campaign_id']),True) if active else None
    progress=query("""SELECT COUNT(CASE WHEN status='submitted' THEN 1 END) AS submitted,
        COUNT(CASE WHEN status IN ('submitting','uncertain') THEN 1 END) AS pending,
        COUNT(CASE WHEN status IN ('submitted','submitting','uncertain') THEN 1 END) AS reserved
        FROM reviewed_send_requests WHERE user_id=? AND campaign_id=?""",(uid,active['campaign_id']),True) if active else {'submitted':0,'pending':0,'reserved':0}
    # Controls affect only the current manual review session; no queue or automatic sends.
    control_scope=[uid,sid,tid,int(active['campaign_id'])] if active else None
    saved_control=session.get('manual_review_control') or {}
    review_state=saved_control.get('state','ready') if saved_control.get('scope')==control_scope else 'ready'
    if review_state not in ('ready','paused','stopped'):review_state='ready'
    review_action=request.form.get('review_action','') if request.method=='POST' else ''
    if review_action in ('pause','stop','resume'):
        verify_csrf()
        if not active:return back()
        review_state={'pause':'paused','stop':'stopped','resume':'ready'}[review_action]
        session['manual_review_control']={'scope':control_scope,'state':review_state}
        session.pop('reviewed_send',None);session.pop('manual_pick_options',None)
        flash({'paused':'Review dijeda.','stopped':'Review dihentikan. Riwayat tetap tersimpan.','ready':'Review dilanjutkan. Pilih dan konfirmasi satu kontak.'}[review_state]);return back()
    if review_action=='set_goal':
        verify_csrf()
        try:
            target=int(request.form.get('target_count','0'))
            setting_delay=int(request.form.get('send_delay',session.get('reviewed_send_delay',60)))
        except (TypeError,ValueError):target=0;setting_delay=0
        if not 60<=setting_delay<=3600:
            flash('Jeda harus 60–3600 detik.');return back()
        if not active or not 1<=target<=1000 or target<progress['reserved']:
            flash('Target harus 1–1.000 dan tidak kurang dari pengajuan yang sudah tercatat.');return back()
        query("""INSERT INTO manual_review_goals (user_id,campaign_id,target_count,updated_at) VALUES (?,?,?,?)
            ON CONFLICT (user_id,campaign_id) DO UPDATE SET target_count=excluded.target_count,updated_at=excluded.updated_at""",(uid,active['campaign_id'],target,now()))
        session.pop('reviewed_send',None);session.pop('manual_pick_options',None)
        session['reviewed_send_delay']=setting_delay
        flash('Pengaturan tersimpan. Pilih penerima sebelum SEND.');return back()
    available=query("""SELECT COUNT(*) AS n FROM contacts c WHERE c.tariff_id=? AND c.opted_in=1 AND c.opted_out=0
        AND TRIM(COALESCE(c.source,''))<>'' AND NOT EXISTS (SELECT 1 FROM reviewed_send_requests r
        WHERE r.contact_id=c.id AND r.campaign_id=? AND r.status<>'rejected')""",(tid,active['campaign_id']),True)['n'] if active else 0
    goal_complete=bool(goal and progress['reserved']>=goal['target_count'])
    picker_scope=[uid,sid,tid,int(active['campaign_id'])] if active else None
    pick_token=request.args.get('pick','').strip()
    selection=selected_contact()
    selection_origin='admin' if selection else ''
    if pick_token:
        options=session.get('manual_pick_options') or {}
        picked=next((item[1] for item in options.get('items',[]) if item[0]==pick_token),None) if options.get('scope')==picker_scope else None
        if not active or not goal or goal_complete or not picked or review_state!='ready':
            flash('Pilihan kontak tidak berlaku. Buka kembali daftar kontak.');return back()
        selection=query("""SELECT c.id,c.name,c.phone FROM contacts c WHERE c.id=? AND c.tariff_id=?
            AND c.opted_in=1 AND c.opted_out=0 AND TRIM(COALESCE(c.source,''))<>''
            AND NOT EXISTS (SELECT 1 FROM reviewed_send_requests r WHERE r.contact_id=c.id AND r.campaign_id=? AND r.status<>'rejected')""",(picked,tid,active['campaign_id']),True)
        if not selection:
            flash('Kontak tidak lagi memenuhi syarat review.');return back()
        selection['review_id']=pick_token
        selection_origin='picker'
    contact_options=[]
    browse=request.method=='GET' and request.args.get('browse')=='1' and not pick_token
    if browse and active and goal and not goal_complete and review_state=='ready':
        # Read-only, limited and masked. No recipient is chosen automatically.
        candidates=query("""SELECT c.id,c.name,c.phone FROM contacts c WHERE c.tariff_id=? AND c.opted_in=1 AND c.opted_out=0
            AND TRIM(COALESCE(c.source,''))<>'' AND NOT EXISTS (SELECT 1 FROM reviewed_send_requests r
            WHERE r.contact_id=c.id AND r.campaign_id=? AND r.status<>'rejected') ORDER BY c.id DESC LIMIT 10""",(tid,active['campaign_id']))
        items=[]
        for candidate in candidates:
            choice=secrets.token_urlsafe(12)
            items.append([choice,candidate['id']])
            contact_options.append({'choice':choice,'label':str(candidate.get('name') or 'Kontak')[:1]+'… · •••'+str(candidate['phone'])[-4:]})
        session['manual_pick_options']={'scope':picker_scope,'items':items}
    def review_key(token):
        if not active or not isinstance(active.get('message'),str):return None
        fingerprint=hmac.new(token.encode(),active['message'].encode(),'sha256').hexdigest()
        return [token,sid,tid,int(active['campaign_id']),int(active['fee']),fingerprint,selection['review_id'] if selection else None,selection['id'] if selection else None,selection_origin]
    if request.method=='POST':
        verify_csrf()
        if review_state!='ready':
            flash('Review sedang dijeda atau dihentikan. Klik LANJUT sebelum mengirim.');return back()
        token=request.form.get('review_token','')
        reviewed=session.pop('reviewed_send',None)
        if not token or not reviewed or reviewed!=review_key(token):
            flash('Pratinjau tidak valid atau kampanye telah berubah. Tinjau lagi sebelum mengirim.');return back()
        if not selection or selection_origin not in ('admin','picker'):
            flash('Tinjau satu kontak impor terlebih dahulu.');return back()
        if request.form.get('confirm_recipient')!='yes':
            flash('Konfirmasi izin penerima dan isi pesan terlebih dahulu.');return back()
        if goal_complete:
            flash('Jumlah target yang ditetapkan sudah tercapai.');return back()
        try:delay=int(request.form.get('send_delay','60'))
        except (ValueError,TypeError):delay=0
        if not 60<=delay<=3600:
            flash('Jeda harus 60–3600 detik.');return back()
        session['reviewed_send_delay']=delay
        message=active['message']
        if not message.strip() or len(message)>2000:
            flash('Isi pesan kosong atau terlalu panjang. Hubungi Superadmin.');return back()
        phone=selection['phone']
        if not re.fullmatch(r'\+?[0-9]{8,16}',phone):
            flash('Masukkan satu nomor internasional yang valid.');return back()
        digits=phone.lstrip('+')
        matches=query('SELECT id,phone,opted_in,opted_out,source,tariff_id FROM contacts WHERE phone IN (?,?)',(digits,'+'+digits))
        if len(matches)!=1 or matches[0]['opted_in']!=1 or matches[0]['opted_out'] or not str(matches[0].get('source') or '').strip() or matches[0]['tariff_id']!=tid:
            flash('Nomor tujuan belum memenuhi persyaratan izin dan tarif ini.');return back()
        contact=matches[0]
        if selection and contact['id']!=selection['id']:
            flash('Kontak review telah berubah. Tinjau kembali.');return back()
        state=gateway('GET',f'/session/{sid}',allow_error=True)
        if not isinstance(state,dict) or state.get('status')!='ready':
            flash('WhatsApp belum berstatus ready. Hubungkan kembali sebelum mengirim.');return back()
        # A durable reservation prevents accidental replays, including concurrent form posts.
        # One submission per campaign and contact; a definite pre-send rejection can be reviewed again.
        try:
            with connect() as c:
                rate=c.execute(sql('''INSERT INTO reviewed_send_limits (user_id,next_allowed_at,request_key) VALUES (?,?,?)
                    ON CONFLICT (user_id) DO UPDATE SET next_allowed_at=excluded.next_allowed_at,request_key=excluded.request_key
                    WHERE reviewed_send_limits.next_allowed_at<=?'''),(uid,until(delay+90),token,now()))
                if rate.rowcount!=1:
                    c.rollback();flash('Jeda pengiriman belum selesai. Tunggu sebelum mengirim kontak selanjutnya.');return back()
                # The target is only a ceiling for independently confirmed sends, not a queue.
                current_goal=c.execute(sql('SELECT target_count FROM manual_review_goals WHERE user_id=? AND campaign_id=?'),(uid,active['campaign_id'])).fetchone()
                if current_goal:
                    reserved=c.execute(sql("SELECT COUNT(*) AS n FROM reviewed_send_requests WHERE user_id=? AND campaign_id=? AND status IN ('submitted','submitting','uncertain')"),(uid,active['campaign_id'])).fetchone()['n']
                    if reserved>=current_goal['target_count']:
                        c.rollback();flash('Jumlah target yang ditetapkan sudah tercapai.');return back()
                claim=c.execute(sql("""INSERT INTO reviewed_send_requests (request_key,user_id,session_id,contact_id,campaign_id,status,created_at) VALUES (?,?,?,?,?,'submitting',?)
                    ON CONFLICT (campaign_id,contact_id) DO UPDATE SET request_key=excluded.request_key,user_id=excluded.user_id,session_id=excluded.session_id,status='submitting',created_at=excluded.created_at
                    WHERE reviewed_send_requests.status='rejected' AND reviewed_send_requests.request_key<>excluded.request_key"""),(token,uid,sid,contact['id'],active['campaign_id'],now()))
                if claim.rowcount!=1:
                    c.rollback();flash('Pengiriman kontak ini pada kampanye tersebut sudah tercatat. Periksa riwayat sebelum mengirim lagi.');return back()
                c.commit()
        except Exception:
            app.logger.exception('Could not reserve reviewed send')
            flash('Permintaan pengiriman tidak dapat dicatat. Tidak ada pesan yang dikirim.');return back()
        # Recheck current consent, ownership, campaign and recipient before the external call.
        def settle(status):
            try:
                with connect() as c:
                    c.execute(sql('UPDATE reviewed_send_requests SET status=? WHERE request_key=?'),(status,token))
                    c.execute(sql('UPDATE reviewed_send_limits SET next_allowed_at=?,request_key=NULL WHERE user_id=? AND request_key=?'),(until(delay),uid,token))
                    c.commit()
            except Exception:app.logger.exception('Could not update reviewed send state')
        try:
            current_owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
            current_contact=query('SELECT opted_in,opted_out,source,tariff_id FROM contacts WHERE id=? AND phone=?',(contact['id'],contact['phone']),True)
            current_campaign=query("SELECT cmp.id AS campaign_id,cmp.message,t.fee FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.id=? AND t.active=1 AND cmp.status='active'",(tid,),True)
            current_selection=query('SELECT review_id,user_id,contact_id,tariff_id,campaign_id FROM single_contact_review WHERE selection_id=?',('manual-single',),True) if selection_origin=='admin' else None
            if selection_origin=='admin' and (not current_selection or current_selection['review_id']!=selection['review_id'] or current_selection['user_id']!=uid or current_selection['contact_id']!=contact['id'] or current_selection['tariff_id']!=tid or current_selection['campaign_id']!=active['campaign_id']):
                settle('rejected');flash('Pilihan admin berubah. Tinjau kembali.');return back()
            if not current_owner or not current_owner['consent'] or not owned_wa_session(uid,sid) or current_campaign!=active or not current_contact or current_contact['opted_in']!=1 or current_contact['opted_out'] or not str(current_contact.get('source') or '').strip() or current_contact['tariff_id']!=tid:
                settle('rejected');flash('Izin, tujuan, atau kampanye berubah. Tinjau kembali.');return back()
        except Exception:
            settle('rejected');app.logger.exception('Reviewed send preflight failed')
            flash('Pengecekan izin gagal. Tidak ada pesan yang dikirim.');return back()
        try:
            result=gateway('POST','/send',{'user_id':sid,'phone':contact['phone'],'message':message})
        except urllib.error.HTTPError as exc:
            if exc.code in (400,401,409):
                settle('rejected');flash('Gateway menolak pengiriman. Pastikan nomor dan koneksi valid sebelum mencoba lagi.')
            else:
                settle('uncertain');flash('Hasil pengiriman belum diketahui. Jangan kirim ulang sebelum memeriksa riwayat.')
            return back()
        except Exception:
            settle('uncertain');app.logger.exception('Reviewed send gateway response uncertain')
            flash('Hasil pengiriman belum diketahui. Jangan kirim ulang sebelum memeriksa riwayat.');return back()
        provider_id=result.get('message_id') if isinstance(result,dict) and result.get('status')=='submitted' else None
        if not isinstance(provider_id,str) or not 1<=len(provider_id)<=255:
            settle('uncertain');flash('Gateway tidak memberikan bukti pengajuan yang valid. Jangan kirim ulang sebelum memeriksa riwayat.');return back()
        try:
            with connect() as c:
                c.execute(sql('INSERT INTO deliveries (contact_id,sender_id,message,status,fee,created_at,provider_id) VALUES (?,?,?,?,?,?,?)'),(contact['id'],uid,message,'submitted',int(active['fee']),now(),provider_id))
                c.execute(sql("UPDATE reviewed_send_requests SET status='submitted' WHERE request_key=?"),(token,))
                c.execute(sql('UPDATE reviewed_send_limits SET next_allowed_at=?,request_key=NULL WHERE user_id=? AND request_key=?'),(until(delay),uid,token))
                c.commit()
        except Exception:
            settle('uncertain');app.logger.exception('Reviewed send accepted but recording failed')
            flash('Gateway menerima pesan tetapi pencatatan belum berhasil. Jangan kirim ulang. Hubungi Superadmin.');return back()
        try:reconcile_ack(provider_id)
        except Exception:app.logger.exception('Reviewed send ACK reconciliation failed')
        try:audit('message_submitted',f'contact={contact["id"]},sender={sid}')
        except Exception:app.logger.exception('Reviewed send audit failed')
        flash('Satu pesan diajukan ke WhatsApp. Saldo hanya dikreditkan setelah ACK_SERVER terkonfirmasi.')
        return back()
    token=secrets.token_urlsafe(32)
    session['reviewed_send']=review_key(token)
    delay=session.get('reviewed_send_delay',60)
    limit=query('SELECT next_allowed_at FROM reviewed_send_limits WHERE user_id=?',(uid,),True)
    remaining=max(0,int((datetime.fromisoformat(limit['next_allowed_at'])-datetime.now(timezone.utc)).total_seconds())+1) if limit else 0
    return page('''<p><a href="{{url_for('sender')}}">← Kembali ke Sender Saya</a></p><h2>Pengiriman WA</h2>
    <div class="card"><h3>Sender aktif</h3><p>WhatsApp Session: <strong>{{sid}}</strong> · <span class="ok">Izin aktif</span></p></div>
    <div class="card"><h3>Tinjau isi pesan</h3>{% if active %}<div class="message-preview" style="white-space:pre-wrap;padding:14px;border:1px solid var(--line,#444);border-radius:10px">{{active.message}}</div>{% else %}<p class="warn">Tarif belum siap. Pilih tarif yang sesuai atau hubungi Superadmin.</p>{% endif %}</div>
    <div class="card"><h3>Pengaturan pengiriman</h3>
      <form method="post" id="review-settings" action="{{url_for('blast_simulator',session_id=sid,tariff_id=tid)}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="review_action" value="set_goal">
        <label>Jumlah kontak<input type="number" name="target_count" min="{{[1,progress.reserved]|max}}" max="1000" value="{{goal.target_count if goal else ([50,progress.reserved]|max)}}" required {% if not active %}disabled{% endif %}></label>
        <label>Jeda antar pesan (detik)<input type="number" name="send_delay" min="60" max="3600" value="{{delay}}" required {% if not active %}disabled{% endif %}></label>
        <button type="submit" {% if not active %}disabled{% endif %}>Simpan pengaturan</button>
      </form>
      <p class="muted">Hanya kontak yang sudah memberikan persetujuan. Batas 1.000 kontak per kampanye. Jeda minimum 60 detik.</p>
      {% if active and not goal_complete and review_state=='ready' %}
        {% if selection %}<form method="post" id="review-send"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><input type="hidden" name="review_token" value="{{token}}"><input type="hidden" name="send_delay" value="{{delay}}">
          <p><strong>{{'Kontak dipilih mitra' if selection_origin=='picker' else 'Kontak ditetapkan Superadmin'}}</strong></p><p>{{selection.name or 'Kontak'}} · ••••••{{selection.phone[-4:]}}</p><p class="muted">Nomor disamarkan. Tinjau satu penerima sebelum mengirim.</p>
          <details id="recipient-review" style="margin:12px 0"><summary>Periksa detail penerima untuk konfirmasi</summary><p>{{selection.phone}}</p><label><input type="checkbox" name="confirm_recipient" value="yes" required> Saya sudah meninjau pesan dan penerima ini serta memiliki persetujuan untuk mengirim.</label></details>
        </form>{% else %}<p class="muted">{% if goal and available == 0 %}Belum ada kontak yang memenuhi syarat. Hubungi Superadmin untuk memeriksa status kontak dan kampanye.{% elif goal %}Pilih satu kontak impor dari daftar tersamar sebelum SEND.{% else %}Simpan pengaturan untuk membuka pilihan kontak impor.{% endif %} SEND belum tersedia sebelum penerima dipilih.</p>{% endif %}
      {% elif goal_complete %}<p class="ok">Target pengajuan sudah tercapai.</p>{% elif review_state!='ready' %}<p class="warn">{{'Review dijeda.' if review_state=='paused' else 'Review dihentikan.'}} Klik LANJUT untuk kembali meninjau satu kontak.</p>{% endif %}
      <div id="send-cooldown" data-seconds="{{remaining}}" style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border:1px solid var(--line,#66542c);border-radius:10px;padding:10px 14px;margin:12px 0"><span class="muted">Sisa jeda SEND</span><strong id="send-cooldown-clock" aria-hidden="true" style="font-size:22px;font-variant-numeric:tabular-nums;color:#f1ce7d">{{'%02d:%02d'|format(remaining//60,remaining%60)}}</strong></div>
      <p id="send-cooldown-status" class="muted" role="status" aria-live="polite">{% if remaining %}Jeda pengiriman sedang berlangsung.{% else %}Jeda selesai. SEND tetap memerlukan konfirmasi penerima.{% endif %}</p>
      {% if active and goal and not goal_complete and review_state=='ready' %}<section id="import-review-panel" {% if remaining %}hidden{% endif %} aria-label="Pilihan kontak impor" style="margin:12px 0">
        <h4 style="margin:0 0 8px;color:#f1ce7d">Tinjau kontak impor</h4>
      {% if active and goal and not goal_complete and review_state=='ready' %}<p>{{available}} kontak opt-in tersedia pada tarif ini. {% if available %}<a class="wd-action" href="{{url_for('blast_simulator',session_id=sid,tariff_id=tid,browse=1)}}">Pilih kontak impor</a>{% else %}<strong>Tidak ada kontak yang memenuhi syarat pada tarif/kampanye ini.</strong>{% endif %}</p>{% endif %}
      {% if browse and active and goal and not goal_complete and review_state=='ready' %}
        {% if contact_options %}<form method="get" action="{{url_for('blast_simulator')}}"><input type="hidden" name="session_id" value="{{sid}}"><input type="hidden" name="tariff_id" value="{{tid}}"><label>Kontak opt-in sesuai tarif<select name="pick" required><option value="" selected>Pilih satu kontak</option>{% for opt in contact_options %}<option value="{{opt.choice}}">{{opt.label}}</option>{% endfor %}</select></label><button type="submit">Tinjau kontak</button></form><p class="muted">Maksimal 10 pilihan tersamar. Pilih sendiri satu penerima sebelum meninjau.</p>{% else %}<p class="muted">Tidak ada kontak opt-in yang tersedia untuk kampanye ini.</p>{% endif %}
      {% endif %}
      </section>{% endif %}
      <form method="post" id="review-control" action="{{url_for('blast_simulator',session_id=sid,tariff_id=tid)}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"></form>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px"><button id="blast-send" type="submit" form="review-send" {% if not active or not selection or remaining or goal_complete or review_state!='ready' %}disabled{% endif %}>SEND</button><button type="submit" form="review-control" name="review_action" value="{{'pause' if review_state=='ready' else 'resume'}}" {% if not active %}disabled{% endif %}>{{'PAUSE' if review_state=='ready' else 'LANJUT'}}</button><button type="submit" form="review-control" name="review_action" value="stop" {% if not active or review_state=='stopped' %}disabled{% endif %}>STOP</button></div>
    </div>
    <div class="card"><h3>Progres campaign</h3><p>{{'Dijeda' if review_state=='paused' else ('Dihentikan' if review_state=='stopped' else ('Target tercapai' if goal_complete else 'Siap'))}} · {{'Belum ada pengiriman.' if not progress.reserved else 'Pengajuan tercatat.'}}</p><progress value="{{progress.submitted}}" max="{{goal.target_count if goal else ([1,progress.reserved]|max)}}" style="width:100%;height:8px;accent-color:#e5ae43"></progress><p>{{progress.submitted}} / {{goal.target_count if goal else 0}} diajukan{% if progress.pending %} · {{progress.pending}} sedang dicek/belum pasti{% endif %}</p><p class="muted">SEND hanya satu penerima per konfirmasi. PAUSE dan STOP berlaku pada review di sesi browser ini; pesan yang sudah diajukan tidak dibatalkan. Riwayat tetap tersimpan dan saldo mengikuti ACK_SERVER.</p></div>
    <script>(()=>{const form=document.getElementById('review-send'),send=document.getElementById('blast-send'),panel=document.getElementById('send-cooldown'),clock=document.getElementById('send-cooldown-clock'),notice=document.getElementById('send-cooldown-status');if(!panel||!clock||!notice)return;const review=form?document.getElementById('recipient-review'):null,confirm=form?form.querySelector('[name=confirm_recipient]'):null;let remaining=Math.max(0,Number(panel.dataset.seconds)||0),submitting=false;const format=n=>String(Math.floor(n/60)).padStart(2,'0')+':'+String(n%60).padStart(2,'0');const picker=document.getElementById('import-review-panel');const draw=()=>{clock.textContent=format(remaining);if(picker)picker.hidden=remaining>0;if(form&&send&&review&&confirm)send.disabled=submitting||remaining>0||!review.open||!confirm.checked;};if(review&&confirm){review.addEventListener('toggle',()=>{if(!review.open)confirm.checked=false;draw()});confirm.addEventListener('change',draw);}draw();if(remaining>0){const end=Date.now()+remaining*1000;const tick=setInterval(()=>{remaining=Math.max(0,Math.ceil((end-Date.now())/1000));draw();if(!remaining){clearInterval(tick);if(!submitting)notice.textContent='Jeda selesai. SEND tetap memerlukan konfirmasi penerima.';}},250);}if(form&&send&&review&&confirm)form.addEventListener('submit',e=>{if(submitting||remaining>0||!review.open||!confirm.checked){e.preventDefault();return}submitting=true;send.disabled=true;send.textContent='Mengirim...';notice.textContent='Menunggu konfirmasi server. Jangan kirim ulang.';setTimeout(()=>{if(submitting){send.textContent='Status belum dikonfirmasi';notice.textContent='Respons server lebih lama dari biasanya. Jangan kirim ulang sebelum status terkonfirmasi.';}},15000);});})();</script>''',sid=sid,tid=tid,active=active,token=token,delay=delay,remaining=remaining,selection=selection,selection_origin=selection_origin,goal=goal,progress=progress,goal_complete=goal_complete,browse=browse,contact_options=contact_options,available=available,review_state=review_state)


AUTO_BLAST_PANEL = '''<style>
#auto-blast-settings{box-sizing:border-box;width:100%;max-width:100%;min-width:0;margin:24px 0 0;scroll-margin-top:90px;}
#auto-blast-settings>h2{margin:0 0 6px;font-size:22px;line-height:1.3;}
#auto-blast-settings>.section-lead{margin:0 0 14px;font-size:13px;line-height:1.5;}
#auto-blast-settings>.card{box-sizing:border-box;margin:12px 0;padding:18px;min-width:0;}
#auto-blast-settings .card h3{margin:0 0 14px;}
#auto-blast-form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 16px;align-items:start;}
#auto-blast-form label{min-width:0;margin:0;}
#auto-blast-form select,#auto-blast-form input[type=number]{box-sizing:border-box;width:100%;min-width:0;max-width:100%;margin:6px 0 0;padding:10px 12px;min-height:42px;}
#auto-blast-form button{grid-column:1/-1;justify-self:start;margin:2px 0 0;padding:10px 18px;}
#auto-blast-settings .muted{font-size:13px;line-height:1.5;}
#auto-blast-settings .auto-blast-notes summary{cursor:pointer;font-weight:700;}
#auto-blast-settings .auto-blast-notes ul{margin:12px 0 0;padding-left:20px;}
@media(max-width:620px){ #auto-blast-settings>.card{padding:14px;}#auto-blast-form{grid-template-columns:minmax(0,1fr);gap:12px;}#auto-blast-form button{justify-self:stretch;width:100%;}}
</style>
<section id="auto-blast-settings"><h2>Blast Otomatis</h2>
    <p class="section-lead">Alur: 1 tautkan perangkat → 2 pilih tarif → 3 isi jumlah kontak → 4 Start. Kirim tetap lewat gateway yang ada; worker otomatis mengatur jeda dan berhenti di target.</p>
    <div class="card"><h3>Atur blast</h3>
      <form method="post" action="{{url_for('auto_blast')}}" id="auto-blast-form"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">
        <label>Langkah 1 — Perangkat<select name="session_id" required>{% for s in blast_sessions %}<option value="{{s.id}}" {% if blast_selected_session==s.id %}selected{% endif %}>{{s.label or 'Sesi '+str(s.id)}} · •••{{s.phone[-4:] if s.phone else ''}}</option>{% else %}<option value="">Belum ada perangkat terhubung</option>{% endfor %}</select></label>
        <label>Langkah 2 — Tarif / Kampanye<select name="tariff_id" required>{% for t in blast_tariffs %}<option value="{{t.id}}" {% if selected_tariff and selected_tariff.id==t.id %}selected{% endif %}>{{t.name}} · Rp {{'{:,}'.format(t.fee).replace(',','.')}} · {{t.campaign_title}} ({{t.eligible}} kontak)</option>{% else %}<option value="">Belum ada tarif+kampanye aktif</option>{% endfor %}</select></label>
        <label>Langkah 3 — Jumlah kontak<input type="number" name="target_count" min="1" max="1000" value="50" required></label>
        <label>Jeda antar pesan (detik)<input type="number" name="send_delay" min="60" max="3600" value="60" required></label>
        <button {% if not blast_sessions or not blast_tariffs %}disabled{% endif %}>Start Blast</button>
      </form>
      <p class="muted">Default: 50 kontak, jeda 60 detik, semua kontak yang memenuhi syarat (opt-in, belum opt-out, ada sumber izin), lanjut ke kontak berikutnya jika ada yang gagal. Target dihitung dari pesan yang diterima gateway (submitted), bukan ACK_SERVER.</p>
    </div>
    <details class="card auto-blast-notes"><summary>Catatan</summary>
<p class="muted">Kalau status setelah Start masih menunggu/queued, worker auto blast belum berjalan. Pastikan salah satu: (a) Background Worker dengan start command <code>python worker_auto_blast.py</code>, atau (b) web service memakai <code>bash start-web.sh</code> yang menjalankan worker di dalamnya (satu instance saja).</p>
<ul class="muted"><li>Kirim satu per satu lewat <code>/send</code> pada gateway yang sudah ada.</li><li>Jika gateway memberi hasil tidak pasti (timeout/5xx), run akan dijeda untuk mencegah kirim ganda; pesan yang jelas ditolak dilaporkan dan dilanjutkan.</li><li>PAUSE/LANJUT/STOP bisa dikendalikan di halaman run.</li><li>Saldo/penghasilan dihitung setelah ACK_SERVER, seperti pesan manual.</li></ul></details>

</section>
<script>
(()=>{const form=document.getElementById("auto-blast-form");if(!form)return;const tariff=form.elements.tariff_id;const update=()=>{document.querySelectorAll("[data-manual-blast]").forEach(link=>{if(!tariff.value){link.setAttribute("href","#auto-blast-settings");return;}const url=new URL(link.dataset.manualBlast,location.origin);url.searchParams.set("tariff_id",tariff.value);link.setAttribute("href",url.pathname+url.search);});};tariff.addEventListener("change",update);update();})();
</script>
'''

def auto_blast_display_options(uid):
    sessions=query("SELECT s.id,s.label,s.phone FROM wa_sessions s JOIN senders se ON se.user_id=s.user_id WHERE s.user_id=? AND se.consent=1 ORDER BY s.id",(uid,))
    tariffs=query("""SELECT t.id,t.name,t.fee,cmp.id AS campaign_id,cmp.title AS campaign_title,
        (SELECT COUNT(*) FROM contacts c WHERE c.tariff_id=t.id AND c.opted_in=1 AND c.opted_out=0 AND TRIM(COALESCE(c.source,''))<>'') AS eligible
        FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.active=1 AND cmp.status='active' ORDER BY t.id""")
    return sessions,tariffs

@app.route('/auto-blast', methods=['GET','POST'])
@login_required
def auto_blast():
    if session.get('role')!='worker':abort(403)
    uid=int(session['uid'])
    if request.method=='POST':
        verify_csrf()
        try:
            sid=int(request.form.get('session_id','0'));tid=int(request.form.get('tariff_id','0'))
            target=int(request.form.get('target_count','50'));delay=int(request.form.get('send_delay','60'))
        except (TypeError,ValueError):
            flash('Data pengiriman tidak valid.');return redirect(url_for('auto_blast'))
        if not owned_wa_session(uid,sid):flash('Perangkat tidak valid.');return redirect(url_for('auto_blast'))
        owner=query('SELECT consent FROM senders WHERE user_id=?',(uid,),True)
        if not owner or not owner['consent']:flash('Izin sender belum aktif. Hubungi admin.');return redirect(url_for('auto_blast'))
        active=query("SELECT cmp.id AS campaign_id,cmp.message,t.fee FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id WHERE t.id=? AND t.active=1 AND cmp.status='active'",(tid,),True)
        if not active:flash('Tarif/kampanye belum aktif.');return redirect(url_for('auto_blast'))
        if not 1<=target<=1000 or not 60<=delay<=3600:flash('Target 1–1000 dan jeda 60–3600 detik.');return redirect(url_for('auto_blast'))
        existing=query("SELECT id FROM auto_blast_runs WHERE user_id=? AND session_id=? AND tariff_id=? AND campaign_id=? AND status IN ('queued','running') ORDER BY id DESC LIMIT 1",(uid,sid,tid,active['campaign_id']),True)
        if existing:flash('Masih ada run aktif untuk kombinasi ini.');return redirect(url_for('auto_blast'))
        with connect() as c:
            cur=c.execute(sql("INSERT INTO auto_blast_runs (user_id,session_id,tariff_id,campaign_id,message,fee,target_count,delay_seconds,status,created_at) VALUES (?,?,?,?,?,?,?,?,'queued',?) RETURNING id"),(uid,sid,tid,active['campaign_id'],active['message'],int(active['fee']),target,delay,now()))
            row=cur.fetchone();run_id=row['id'] if row else cur.lastrowid;c.commit()
        flash('Run dibuat. Pastikan worker auto blast aktif di Render agar kirim berjalan.')
        return redirect(url_for('auto_blast_status',run_id=run_id))
    return redirect(url_for('sender', session_id=request.args.get('session_id',type=int), tariff_id=request.args.get('tariff_id',type=int), _anchor='auto-blast-settings'))

@app.route('/auto-blast/<int:run_id>')
@login_required
def auto_blast_status(run_id):
    if session.get('role')!='worker':abort(403)
    uid=int(session['uid'])
    run=query("SELECT * FROM auto_blast_runs WHERE id=? AND user_id=?",(run_id,uid),True)
    if not run:abort(404)
    recipients=query("""SELECT r.id,r.status,r.attempts,r.provider_id,r.error,r.created_at,c.name,c.phone
        FROM auto_blast_recipients r LEFT JOIN contacts c ON c.id=r.contact_id WHERE r.run_id=? ORDER BY r.id""",(run_id,))
    worker=query('SELECT last_seen FROM auto_blast_worker WHERE id=1', (), True)
    worker_ok=False
    if worker and worker['last_seen']:
        try:worker_ok=(datetime.now(timezone.utc)-datetime.fromisoformat(worker['last_seen'])).total_seconds()<300
        except ValueError:pass
    return page('''<h2>Blast Otomatis #{{run.id}}</h2>
    <div class="card"><h3>Status run</h3>
      <p><strong>{{run.status|upper}}</strong> · target {{run.target_count}} · terkirim {{run.sent_count}} · gagal {{run.failed_count}} · tidak pasti {{run.uncertain_count}}</p>
      <p>Jeda {{run.delay_seconds}} detik · Tarif Rp {{'{:,}'.format(run.fee).replace(',','.')}} · Dibuat {{run.created_at}}</p>
      {% if run.paused_reason %}<p class="warn">Alasan jeda: {{run.paused_reason}}{% if run.last_error %} — {{run.last_error}}{% endif %}</p>{% elif run.last_error %}<p class="muted">{{run.last_error}}</p>{% endif %}
      <p>Worker: {% if worker_ok %}<span class="ok">AKTIF</span> (heartbeat terakhir {{worker.last_seen}}){% else %}<span class="warn">BELUM AKTIF / MENUNGGU</span> — pastikan background worker berjalan di Render{% endif %}</p>
      <progress value="{{run.sent_count}}" max="{{run.target_count}}" style="width:100%;height:10px;accent-color:#e5ae43"></progress>
      <form method="post" action="{{url_for('auto_blast_control',run_id=run.id)}}" style="margin-top:12px"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">
        <button name="action" value="pause" {% if run.status not in ('queued','running') %}disabled{% endif %}>PAUSE</button>
        <button name="action" value="resume" {% if run.status!='paused' %}disabled{% endif %}>LANJUT</button>
        <button name="action" value="stop" {% if run.status in ('completed','stopped') %}disabled{% endif %}>STOP</button>
      </form>
      <p class="muted">PAUSE menghentikan pengiriman berikutnya; pesan yang sudah terkirim tidak dibatalkan. STOP menandai run selesai lebih awal.</p>
    </div>
    <div class="card"><h3>Penerima</h3><table><tr><th>#</th><th>Nama</th><th>Nomor</th><th>Status</th><th>Coba</th><th>Provider ID</th><th>Error / catatan</th></tr>
      {% for r in recipients %}<tr><td>{{r.id}}</td><td>{{r.name or '-'}}</td><td>••••{{r.phone[-4:] if r.phone else '-'}}</td><td>{{r.status}}</td><td>{{r.attempts}}</td><td>{{r.provider_id[:18] if r.provider_id else '-'}}</td><td class="muted">{{r.error or ''}}</td></tr>{% else %}<tr><td colspan="7">Belum ada penerima diproses.</td></tr>{% endfor %}
    </table></div>
    <p><a href="{{url_for('auto_blast')}}">← Buat run lain</a> · <a href="{{url_for('sender')}}">Sender Saya</a></p>''',run=run,recipients=recipients,worker_ok=worker_ok,worker=worker)

@app.route('/auto-blast/<int:run_id>/control',methods=['POST'])
@login_required
def auto_blast_control(run_id):
    if session.get('role')!='worker':abort(403)
    uid=int(session['uid']);verify_csrf()
    run=query("SELECT * FROM auto_blast_runs WHERE id=? AND user_id=?",(run_id,uid),True)
    if not run:abort(404)
    action=request.form.get('action','')
    if action=='pause' and run['status'] in ('queued','running'):
        set_auto_run(run_id,status='paused',paused_at=now(),paused_reason='manual',next_attempt_at=None)
        flash('Run dijeda.')
    elif action=='resume' and run['status']=='paused':
        set_auto_run(run_id,status='running',next_attempt_at=now(),paused_at=None,paused_reason=None)
        flash('Run dilanjutkan.')
    elif action=='stop' and run['status'] in ('queued','running','paused'):
        set_auto_run(run_id,status='stopped',finished_at=now(),next_attempt_at=None)
        flash('Run dihentikan.')
    else:
        flash('Aksi tidak berlaku untuk status run ini.')
    return redirect(url_for('auto_blast_status',run_id=run_id))

# Separate, admin-only connectivity pilot. No production sessions or credentials are transferred.
WAXUM_PILOT_URL='https://saktiblast-waxum-pilot.onrender.com'
@app.route('/admin/waxum-pilot',methods=['GET','POST'])
@admin_only
def waxum_pilot_admin():
    if request.method=='POST':
        verify_csrf()
        state='unavailable'
        try:
            req=urllib.request.Request(WAXUM_PILOT_URL+'/health',headers={'Accept':'application/json'},method='GET')
            with urllib.request.urlopen(req,timeout=10) as response:
                data=json.loads(response.read(4096))
                if response.status==200 and isinstance(data,dict) and data.get('ok') is True and data.get('mode')=='isolated-qr-pilot':
                    state='online'
        except (OSError,ValueError,urllib.error.URLError):
            app.logger.info('Waxum pilot health check unavailable')
        try:
            query('INSERT INTO waxum_pilot_status (pilot_id,gateway_status,checked_at) VALUES (?,?,?) ON CONFLICT (pilot_id) DO UPDATE SET gateway_status=excluded.gateway_status,checked_at=excluded.checked_at',('qr-pilot',state,now()))
            flash('Status gateway pilot disimpan.' if state=='online' else 'Gateway uji belum merespons. Render Free dapat perlu waktu untuk bangun; coba kembali.')
        except Exception:
            app.logger.exception('Waxum pilot status write failed')
            flash('Pengecekan selesai, tetapi pencatatan status belum berhasil.')
        return redirect(url_for('waxum_pilot_admin'))
    last=query('SELECT gateway_status,checked_at FROM waxum_pilot_status WHERE pilot_id=?',('qr-pilot',),True)
    return page('''<p><a href="{{url_for('dashboard')}}">← Kembali ke Dasbor</a></p><h2>Waxum Gateway</h2><div class="card"><h3>Pengujian QR</h3><p>Gateway uji berjalan terpisah dari gateway produksi. Status: <strong>{{last.gateway_status if last else 'Belum diperiksa'}}</strong></p>{% if last %}<p class="muted">Terakhir diperiksa: {{last.checked_at}}</p>{% endif %}<form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button type="submit">Periksa koneksi</button></form><p><a class="wd-action" href="{{pilot_url}}" target="_blank" rel="noopener noreferrer">Buka QR pilot →</a> <a class="wd-action" href="{{pilot_url}}/#send-test" target="_blank" rel="noopener noreferrer">SEND UJI →</a></p><p class="muted">Akses QR pilot memerlukan kata sandi operator. Coba hanya dengan perangkat uji milik sendiri. SEND UJI membuka konfirmasi satu pesan ke chat sendiri, bukan kampanye. Status pemeriksaan tersimpan di database. Cadangan terenkripsi tersedia untuk satu akun uji melalui halaman pilot jika sinkronisasi storage telah dikonfigurasi.</p></div>''',last=last,pilot_url=WAXUM_PILOT_URL)


# One encrypted backup for the isolated owner-authorized QR pilot only.
@app.route('/internal/waxum-pilot-backup',methods=['GET','HEAD','PUT'])
def waxum_pilot_backup():
    import base64
    token=os.environ.get('WAXUM_PILOT_BACKUP_TOKEN','')
    auth=request.headers.get('Authorization','')
    if not DB_URL or len(token)<32 or not hmac.compare_digest(auth.encode(),('Bearer '+token).encode()):
        abort(403)
    headers={'Cache-Control':'no-store','X-Waxum-Pilot-Storage':'ready','X-Content-Type-Options':'nosniff'}
    limit=1572864
    if request.method=='PUT':
        if request.mimetype!='application/octet-stream' or request.content_length is None or not 32<=request.content_length<=limit:
            abort(400)
        blob=request.get_data(cache=False)
        if not blob.startswith(b'WXP1') or len(blob)!=request.content_length:
            abort(400)
        value=base64.b64encode(blob).decode('ascii')
        query('INSERT INTO waxum_pilot_backup (backup_id,encrypted_blob,updated_at) VALUES (?,?,?) ON CONFLICT (backup_id) DO UPDATE SET encrypted_blob=excluded.encrypted_blob,updated_at=excluded.updated_at',('qr-pilot',value,now()))
        return Response(status=204,headers=headers)
    if request.method=='HEAD':
        row=query('SELECT updated_at FROM waxum_pilot_backup WHERE backup_id=?',('qr-pilot',),True)
        return Response(status=200 if row else 404,headers=headers)
    row=query('SELECT encrypted_blob FROM waxum_pilot_backup WHERE backup_id=?',('qr-pilot',),True)
    if row is None: return Response(status=404,headers=headers)
    blob=base64.b64decode(row['encrypted_blob'],validate=True)
    if not blob.startswith(b'WXP1') or len(blob)>limit: abort(500)
    return Response(blob,mimetype='application/octet-stream',headers=headers)

init()
if __name__=='__main__':app.run(debug=False,port=int(os.environ.get('PORT',5000)))
