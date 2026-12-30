"""Run locally with env vars, never commit your token. Python stdlib only."""
import os, json, urllib.request
bot_token=os.environ.get('TELEGRAM_BOT_TOKEN','').strip()
secret=os.environ.get('TELEGRAM_WEBHOOK_SECRET','').strip()
base=os.environ.get('WAFLUX_DASHBOARD_URL','').strip().rstrip('/')
if not bot_token or not secret or not base.startswith('https://'):
    raise SystemExit('Set TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET and WAFLUX_DASHBOARD_URL=https://your-python-dashboard.onrender.com')
url='https://api.telegram.org/bot'+bot_token+'/setWebhook'
payload={'url':base+'/telegram/webhook','secret_token':secret,'allowed_updates':['message','callback_query'],'drop_pending_updates':False}
req=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
with urllib.request.urlopen(req,timeout=20) as resp:
    result=json.load(resp)
print('Webhook configured:',result.get('ok'),result.get('description',''))
