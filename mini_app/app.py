#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""مرحلة 3: Telegram Mini App + تحقق initData + ربط مركزي موقّع."""
import os, json, time, hmac, hashlib, uuid, urllib.request, urllib.error, sqlite3
import logging, sys, traceback
from urllib.parse import parse_qsl, urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] %(message)s',
    stream=sys.stdout,
    force=True,
)
logger = logging.getLogger('device-verification')

BOT_TOKEN = os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
FINGERPRINT_SECRET = os.environ.get('DEVICE_FINGERPRINT_SECRET', '').strip()
CENTRAL_BRIDGE_SECRET = os.environ.get('CENTRAL_DEVICE_BRIDGE_SECRET', '').strip()
MAX_AUTH_AGE = int(os.environ.get('MAX_AUTH_AGE_SECONDS', '86400'))
MAX_BODY = 16384
TEST_REPORT_SECRET = os.environ.get('RENDER_TEST_REPORT_SECRET', '').strip()
QUEUE_DB = os.environ.get('DEVICE_QUEUE_DB', '/tmp/device_fingerprint_queue.sqlite3').strip() or '/tmp/device_fingerprint_queue.sqlite3'
API_QUEUE_DB = os.environ.get('PROMAX_API_QUEUE_DB', '/tmp/promax_api_queue.sqlite3').strip() or '/tmp/promax_api_queue.sqlite3'
API_REQUEST_WAIT = max(5, min(55, int(os.environ.get('PROMAX_API_REQUEST_WAIT_SECONDS', '45'))))

HTML = r'''<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#111827"><title>التحقق من الجهاز</title><script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>*{box-sizing:border-box}body{margin:0;background:#0f172a;color:#f8fafc;font-family:system-ui,Arial,sans-serif;min-height:100vh;display:grid;place-items:center;padding:20px}main{width:min(100%,440px);background:#1e293b;border:1px solid #334155;border-radius:20px;padding:24px;box-shadow:0 18px 50px #0005}h2{margin:0 0 12px;font-size:23px}p{color:#cbd5e1;line-height:1.8}button{width:100%;border:0;border-radius:12px;padding:15px;background:#16a34a;color:#fff;font-weight:800;font-size:16px;margin-top:12px}button:disabled{opacity:.7} .ok{color:#86efac;font-weight:800}#status{margin-top:16px;padding:12px;border-radius:10px;background:#0f172a;line-height:1.8;white-space:pre-wrap}.small{font-size:12px;color:#94a3b8}</style></head>
<body><main><h2>التحقق من الجهاز</h2><p>يبدأ التحقق تلقائياً عند فتح هذه الصفحة. لا تحتاج إلى الضغط على أي زر.</p><button id="check" disabled>جارٍ التحقق تلقائياً…</button><div id="status">جارٍ تجهيز بيانات الجهاز…</div><p class="small">بصمة المتصفح تقريبية وليست معرفاً عتادياً مضموناً للجهاز.</p></main>
<script>
const tg=window.Telegram&&window.Telegram.WebApp;
if(tg){tg.ready();tg.expand();}
const box=document.getElementById('status');
const btn=document.getElementById('check');
let started=false;
async function runVerification(){
 if(started)return; started=true;
 try{
  if(!tg||!tg.initData)throw new Error('لم تصل بيانات Telegram الآمنة. أغلق الصفحة وافتح زر التحقق من داخل محادثة البوت.');
  box.textContent='جارٍ التحقق من حساب Telegram وحساب بصمة الجهاز…';
  const d={init_data:tg.initData,browser:{
   language:navigator.language||'',platform:navigator.platform||'',
   screen_width:screen.width||0,screen_height:screen.height||0,
   color_depth:screen.colorDepth||0,
   timezone:Intl.DateTimeFormat().resolvedOptions().timeZone||'',
   hardware_concurrency:navigator.hardwareConcurrency||0,
   device_memory:navigator.deviceMemory||0,max_touch_points:navigator.maxTouchPoints||0
  }};
  const r=await fetch('/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d),cache:'no-store'});
  const j=await r.json();
  if(!r.ok||!j.ok)throw new Error(j.error||'تعذر التحقق');
  box.innerHTML='<span class="ok">✓ تم التحقق من بصمة الجهاز بنجاح.</span><br>تم إرسال النتيجة إلى النظام المركزي، وسيكمل البوت فحص الإحالة تلقائياً.';
  btn.textContent='✓ تم التحقق بنجاح';btn.disabled=true;
  if(tg&&typeof tg.close==='function'){setTimeout(()=>tg.close(),1800);}
 }catch(e){
  box.textContent='تعذر إكمال التحقق: '+e.message;
  btn.textContent='إعادة المحاولة';btn.disabled=false;started=false;
 }
}
window.addEventListener('load',()=>setTimeout(runVerification,250));
btn.addEventListener('click',runVerification);
</script></body></html>'''

def validate_telegram_init_data(init_data, bot_token, now=None):
    if not bot_token: raise ValueError('توكن البوت غير مضبوط على الخادم')
    if not isinstance(init_data, str) or not init_data or len(init_data) > 10000: raise ValueError('بيانات Telegram غير صالحة')
    pairs = parse_qsl(init_data, keep_blank_values=True, strict_parsing=True)
    data = {}
    for k, v in pairs:
        if k in data: raise ValueError('بيانات Telegram تحتوي حقلاً مكرراً')
        data[k] = v
    received = data.pop('hash', '')
    if len(received) != 64: raise ValueError('توقيع Telegram غير موجود أو غير صالح')
    check = '\n'.join(f'{k}={v}' for k, v in sorted(data.items()))
    secret = hmac.new(b'WebAppData', bot_token.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received): raise ValueError('فشل التحقق من توقيع Telegram')
    try:
        auth_date = int(data.get('auth_date', '0'))
        user_id = int(json.loads(data.get('user', '{}'))['id'])
    except Exception: raise ValueError('بيانات الحساب أو وقت التحقق غير مكتمل')
    current = int(time.time() if now is None else now)
    if auth_date <= 0 or auth_date > current + 60 or current - auth_date > MAX_AUTH_AGE: raise ValueError('بيانات التحقق منتهية الصلاحية؛ أعد فتح الصفحة من Telegram')
    if user_id <= 0: raise ValueError('معرّف حساب Telegram غير صالح')
    return {'user_id': user_id, 'auth_date': auth_date}

def make_fingerprint(browser, user_agent, secret):
    if len(secret) < 32: raise ValueError('DEVICE_FINGERPRINT_SECRET يجب أن يكون 32 حرفاً على الأقل')
    fields = {
        'user_agent': str(user_agent or '')[:500], 'language': str(browser.get('language', ''))[:40],
        'platform': str(browser.get('platform', ''))[:80], 'screen_width': int(browser.get('screen_width', 0) or 0),
        'screen_height': int(browser.get('screen_height', 0) or 0), 'color_depth': int(browser.get('color_depth', 0) or 0),
        'timezone': str(browser.get('timezone', ''))[:80], 'hardware_concurrency': int(browser.get('hardware_concurrency', 0) or 0),
        'device_memory': int(browser.get('device_memory', 0) or 0), 'max_touch_points': int(browser.get('max_touch_points', 0) or 0)
    }
    raw = json.dumps(fields, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()

def init_device_queue():
    """قائمة انتظار مؤقتة لنتائج التحقق حتى يسحبها المركزي باتصال HTTPS صادر منه."""
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS pending_device_fingerprints (
            event_id TEXT PRIMARY KEY,
            telegram_user_id TEXT NOT NULL,
            fingerprint_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            claimed_at INTEGER
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_device_user ON pending_device_fingerprints(telegram_user_id, claimed_at, created_at)")


def queue_fingerprint_for_central(user_id, fingerprint_hash):
    if len(CENTRAL_BRIDGE_SECRET) < 32:
        raise ValueError('CENTRAL_DEVICE_BRIDGE_SECRET يجب أن يكون 32 حرفاً على الأقل')
    event_id = uuid.uuid4().hex
    now = int(time.time())
    init_device_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute("INSERT INTO pending_device_fingerprints(event_id,telegram_user_id,fingerprint_hash,created_at,claimed_at) VALUES(?,?,?,?,NULL)",
                     (event_id, str(int(user_id)), str(fingerprint_hash), now))
    return {"ok": True, "queued": True, "event_id": event_id}


def claim_fingerprint_for_central(user_id):
    """يسلّم أحدث نتيجة غير مستهلكة للحساب مرة واحدة، مع انتهاء صلاحية الطلبات القديمة."""
    uid = str(int(user_id))
    now = int(time.time())
    init_device_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM pending_device_fingerprints WHERE created_at < ?", (now - 1800,))
        row = conn.execute(
            "SELECT event_id,telegram_user_id,fingerprint_hash,created_at FROM pending_device_fingerprints "
            "WHERE telegram_user_id=? AND claimed_at IS NULL ORDER BY created_at DESC LIMIT 1", (uid,)
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE pending_device_fingerprints SET claimed_at=? WHERE telegram_user_id=? AND claimed_at IS NULL", (now, uid))
        return dict(row)



def claim_next_fingerprint_for_central():
    """يسلّم أقدم نتيجة معلقة للمركزي مع مهلة استرداد إذا تعطل المركزي بعد الاستلام."""
    now = int(time.time())
    init_device_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM pending_device_fingerprints WHERE created_at < ?", (now - 86400,))
        row = conn.execute(
            "SELECT event_id,telegram_user_id,fingerprint_hash,created_at FROM pending_device_fingerprints "
            "WHERE claimed_at IS NULL OR claimed_at < ? ORDER BY created_at ASC LIMIT 1",
            (now - 120,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE pending_device_fingerprints SET claimed_at=? WHERE event_id=?",
            (now, row["event_id"]),
        )
        return dict(row)


def init_api_queue():
    with sqlite3.connect(API_QUEUE_DB, timeout=30) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS promax_api_requests (
            request_id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE, payload_json TEXT NOT NULL,
            created_at REAL NOT NULL, claimed_at REAL, status TEXT NOT NULL DEFAULT 'pending',
            response_json TEXT, response_status INTEGER)""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_promax_api_pending ON promax_api_requests(status, created_at)")


def enqueue_api_request(payload, idempotency_key=''):
    init_api_queue()
    now=time.time(); rid=uuid.uuid4().hex
    idem=str(idempotency_key or '').strip()[:200] or None
    with sqlite3.connect(API_QUEUE_DB, timeout=30) as conn:
        conn.execute('BEGIN IMMEDIATE')
        if idem:
            row=conn.execute('SELECT request_id FROM promax_api_requests WHERE idempotency_key=?',(idem,)).fetchone()
            if row: return row[0]
        conn.execute('INSERT INTO promax_api_requests(request_id,idempotency_key,payload_json,created_at,status) VALUES(?,?,?,?,?)',
                     (rid,idem,json.dumps(payload,ensure_ascii=False),now,'pending'))
    return rid


def claim_api_request():
    init_api_queue(); now=time.time()
    with sqlite3.connect(API_QUEUE_DB, timeout=30) as conn:
        conn.row_factory=sqlite3.Row; conn.execute('BEGIN IMMEDIATE')
        row=conn.execute("SELECT * FROM promax_api_requests WHERE status='pending' OR (status='processing' AND claimed_at<?) ORDER BY created_at LIMIT 1",(now-150,)).fetchone()
        if not row: return None
        conn.execute("UPDATE promax_api_requests SET status='processing',claimed_at=? WHERE request_id=?",(now,row['request_id']))
        return {'request_id':row['request_id'],'payload':json.loads(row['payload_json'])}


def complete_api_request(data):
    rid=str(data.get('request_id') or '')
    if not rid: raise ValueError('request_id is required')
    response=data.get('response')
    if not isinstance(response,(dict,list)): raise ValueError('response must be a JSON object or array')
    status=int(data.get('http_status',200))
    if status<100 or status>599: raise ValueError('invalid HTTP status')
    with sqlite3.connect(API_QUEUE_DB, timeout=30) as conn:
        cur=conn.execute("UPDATE promax_api_requests SET status='done',response_json=?,response_status=? WHERE request_id=?",
                         (json.dumps(response,ensure_ascii=False),status,rid))
        return cur.rowcount>0


def wait_api_response(request_id):
    deadline=time.time()+API_REQUEST_WAIT
    while time.time()<deadline:
        with sqlite3.connect(API_QUEUE_DB, timeout=10) as conn:
            row=conn.execute('SELECT status,response_json,response_status FROM promax_api_requests WHERE request_id=?',(request_id,)).fetchone()
        if row and row[0]=='done':
            try: return int(row[2] or 200), json.loads(row[1] or '{}')
            except Exception: return 502, {'error':'Invalid response from API processor'}
        time.sleep(0.25)
    return 504, {'error':'API processing timed out; retry with the same Idempotency-Key'}


def parse_public_api_params(handler):
    parsed=urlparse(handler.path)
    values={k:v[-1] for k,v in parse_qs(parsed.query,keep_blank_values=True).items()}
    if handler.command=='POST':
        length=int(handler.headers.get('Content-Length','0'))
        if length<=0 or length>MAX_BODY: raise ValueError('Invalid request size')
        raw=handler.rfile.read(length)
        ctype=handler.headers.get('Content-Type','').lower()
        if 'application/json' in ctype:
            body=json.loads(raw.decode('utf-8'))
            if not isinstance(body,dict): raise ValueError('JSON body must be an object')
            values.update(body)
        else:
            from urllib.parse import parse_qs as _parse_qs
            form=_parse_qs(raw.decode('utf-8'),keep_blank_values=True)
            values.update({k:v[-1] for k,v in form.items()})
    if handler.headers.get('X-API-Key') and not values.get('key'):
        values['key']=handler.headers.get('X-API-Key')
    return parsed.path,values


def signed_internal_post(handler, path, raw):
    verify_bridge_request(raw,handler.headers)
    return json.loads(raw.decode('utf-8'))


def verify_bridge_request(raw, headers):
    if len(CENTRAL_BRIDGE_SECRET) < 32:
        raise ValueError('جسر المركزي غير مفعّل على Render')
    timestamp = headers.get('X-Promax-Timestamp', '')
    supplied = headers.get('X-Promax-Signature', '')
    if not timestamp.isdigit() or abs(int(time.time()) - int(timestamp)) > 300:
        raise PermissionError('توقيت الطلب غير صالح')
    expected = hmac.new(CENTRAL_BRIDGE_SECRET.encode('utf-8'), timestamp.encode('ascii') + b'\n' + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        raise PermissionError('توقيع الطلب غير صحيح')


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body))); self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Referrer-Policy', 'no-referrer'); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        logger.info('HTTP GET %s', self.path)
        if self.path == '/healthz':
            return self.send_json(200, {'ok': True, 'service': 'device-verification-api-gateway'})
        if urlparse(self.path).path in ('/api/v1','/api/v1/','/api/v2','/api/v2/'):
            return self.handle_public_api()
        if self.path not in ('/', '/index.html'):
            return self.send_json(404, {'ok': False, 'error': 'Not found'})
        body = HTML.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)
    def send_api_response(self,status,obj):
        body=json.dumps(obj,ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Access-Control-Allow-Origin','*')
        self.send_header('Access-Control-Allow-Headers','Content-Type, X-API-Key, Authorization, Idempotency-Key')
        self.send_header('Access-Control-Allow-Methods','GET, POST, OPTIONS')
        self.end_headers(); self.wfile.write(body)

    def handle_public_api(self):
        try:
            path,params=parse_public_api_params(self)
            if path in ('/api/v1','/api/v1/','/api/v2','/api/v2/'):
                idem=self.headers.get('Idempotency-Key','')
                rid=enqueue_api_request({'path':path,'params':params,'method':self.command},idem)
                status,result=wait_api_response(rid)
                return self.send_api_response(status,result)
            return self.send_api_response(404,{'error':'Not found'})
        except ValueError as exc:
            return self.send_api_response(400,{'error':str(exc)})
        except Exception:
            logger.exception('Public API gateway error')
            return self.send_api_response(500,{'error':'API gateway internal error'})

    def do_OPTIONS(self):
        return self.send_api_response(200,{'ok':True})

    def do_POST(self):
        logger.info('HTTP POST %s', self.path)
        if self.path in ('/internal/api/claim-next','/internal/api/complete'):
            try:
                size=int(self.headers.get('Content-Length','0'))
                if size<=0 or size>65536: raise ValueError('Invalid internal API request size')
                raw=self.rfile.read(size)
                data=signed_internal_post(self,self.path,raw)
                if self.path=='/internal/api/claim-next':
                    if data: raise ValueError('Claim request must be empty')
                    record=claim_api_request()
                    return self.send_json(200,{'ok':True,'record':record})
                if not isinstance(data,dict): raise ValueError('Invalid completion payload')
                found=complete_api_request(data)
                return self.send_json(200,{'ok':found})
            except PermissionError as e:
                return self.send_json(401,{'ok':False,'error':str(e)})
            except ValueError as e:
                return self.send_json(400,{'ok':False,'error':str(e)})
            except Exception:
                logger.exception('Internal API bridge error')
                return self.send_json(500,{'ok':False,'error':'Internal API bridge error'})
        if self.path == '/internal/device-fingerprint/claim-next':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب استلام البصمة غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                if not isinstance(data, dict) or data:
                    raise ValueError('طلب استلام النتائج يجب أن يكون كائناً فارغاً')
                record = claim_next_fingerprint_for_central()
                if record is None:
                    return self.send_json(200, {'ok': True, 'record': None})
                return self.send_json(200, {'ok': True, 'record': record})
            except PermissionError as e:
                return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر تسليم نتيجة بصمة الجهاز التالية إلى المركزي')
                return self.send_json(500, {'ok': False, 'error': 'تعذر تسليم نتيجة التحقق'})
        if self.path == '/internal/device-fingerprint/claim':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب استلام البصمة غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                uid = int(data.get('telegram_user_id', 0))
                if uid <= 0:
                    raise ValueError('معرف حساب Telegram غير صالح')
                record = claim_fingerprint_for_central(uid)
                if record is None:
                    return self.send_json(404, {'ok': False, 'error': 'لا توجد نتيجة تحقق معلقة لهذا الحساب'})
                return self.send_json(200, {'ok': True, 'record': record})
            except PermissionError as e:
                return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر تسليم نتيجة بصمة الجهاز إلى المركزي')
                return self.send_json(500, {'ok': False, 'error': 'تعذر تسليم نتيجة التحقق'})
        if self.path == '/internal/test-report':
            try:
                if len(TEST_REPORT_SECRET) < 32:
                    return self.send_json(503, {'ok': False, 'error': 'اختبار التقارير غير مفعّل على Render'})
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم تقرير الاختبار غير صالح')
                raw = self.rfile.read(size)
                timestamp = self.headers.get('X-Test-Timestamp', '')
                supplied = self.headers.get('X-Test-Signature', '')
                if not timestamp.isdigit() or abs(int(time.time()) - int(timestamp)) > 300:
                    return self.send_json(401, {'ok': False, 'error': 'توقيت التقرير غير صالح'})
                expected = hmac.new(TEST_REPORT_SECRET.encode(), timestamp.encode() + b'\n' + raw, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, supplied):
                    return self.send_json(401, {'ok': False, 'error': 'توقيع التقرير غير صحيح'})
                report = json.loads(raw.decode('utf-8'))
                if not isinstance(report, dict) or report.get('type') != 'outbound_connectivity_test':
                    raise ValueError('نوع التقرير غير صالح')
                # لا نسجل أي أسرار أو توكنات أو محتوى طلبات.
                logger.info('نتيجة اختبار اتصال الاستضافة: result=%s status=%s python=%s platform=%s tls=%s error=%s',
                    str(report.get('result', 'unknown'))[:20], str(report.get('http_status', ''))[:10],
                    str(report.get('python', ''))[:30], str(report.get('platform', ''))[:80],
                    str(report.get('tls', ''))[:30], str(report.get('error', ''))[:160])
                return self.send_json(200, {'ok': True, 'message': 'تم استلام تقرير الاختبار وكتابته في سجلات Render'})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر معالجة تقرير اختبار الاتصال')
                return self.send_json(500, {'ok': False, 'error': 'تعذر معالجة تقرير الاختبار'})
        if urlparse(self.path).path in ('/api/v1','/api/v1/','/api/v2','/api/v2/'):
            return self.handle_public_api()
        if self.path != '/api/verify': return self.send_json(404, {'ok': False, 'error': 'Not found'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if size <= 0 or size > MAX_BODY: raise ValueError('حجم الطلب غير صالح')
            body = json.loads(self.rfile.read(size).decode())
            verified = validate_telegram_init_data(body.get('init_data', ''), BOT_TOKEN)
            browser = body.get('browser') or {}
            if not isinstance(browser, dict): raise ValueError('بيانات المتصفح غير صالحة')
            fp = make_fingerprint(browser, self.headers.get('User-Agent', ''), FINGERPRINT_SECRET)
            central_result = queue_fingerprint_for_central(verified['user_id'], fp)
            # لا نرسل IP للمركزي ولا نستخدمه كمعرف جهاز أو سبب رفض.
            self.send_json(200, {'ok': True, 'telegram_user_id': verified['user_id'], 'central_bridge': central_result})
        except ValueError as e:
            logger.warning('رفض طلب التحقق: %s', e)
            self.send_json(400, {'ok': False, 'error': str(e)})
        except Exception:
            logger.exception('استثناء غير متوقع أثناء معالجة طلب التحقق')
            self.send_json(500, {'ok': False, 'error': 'حدث خطأ داخلي أثناء التحقق؛ راجع سجلات الخادم'})
    def log_message(self, format, *args):
        logger.info('HTTP ' + format, *args)

def main():
    logger.info('بدء تشغيل خدمة التحقق من الجهاز')
    logger.info('فحص الإعدادات: TELEGRAM_BOT_TOKEN=%s', 'موجود' if BOT_TOKEN else 'مفقود')
    logger.info('فحص الإعدادات: DEVICE_FINGERPRINT_SECRET=%s', 'موجود' if FINGERPRINT_SECRET else 'مفقود')
    logger.info('فحص الإعدادات: طول DEVICE_FINGERPRINT_SECRET مناسب=%s', len(FINGERPRINT_SECRET) >= 32)
    logger.info('فحص الإعدادات: قائمة انتظار نتائج التحقق=%s', QUEUE_DB)
    logger.info('فحص الإعدادات: CENTRAL_DEVICE_BRIDGE_SECRET=%s', 'موجود' if CENTRAL_BRIDGE_SECRET else 'غير مضبوط (يلزم عند التحقق المركزي)')

    if not BOT_TOKEN:
        raise RuntimeError('TELEGRAM_BOT_TOKEN غير مضبوط في متغيرات البيئة')
    if len(FINGERPRINT_SECRET) < 32:
        raise RuntimeError('DEVICE_FINGERPRINT_SECRET يجب أن يكون بطول 32 حرفاً على الأقل')

    raw_port = os.environ.get('PORT', '8080').strip()
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise RuntimeError('قيمة PORT ليست رقماً صحيحاً') from exc
    if not 1 <= port <= 65535:
        raise RuntimeError('قيمة PORT خارج النطاق المسموح')

    init_device_queue()
    init_api_queue()
    logger.info('تم تجهيز قائمة انتظار نتائج التحقق وطلبات API المنفصلة')
    logger.info('محاولة فتح خادم الويب على 0.0.0.0:%s', port)
    server = ThreadingHTTPServer(('0.0.0.0', port), Handler)
    logger.info('نجح فتح خادم الويب؛ العنوان=%s والمنفذ=%s', server.server_address[0], server.server_address[1])
    logger.info('الخادم جاهز لاستقبال الطلبات')
    try:
        server.serve_forever()
    finally:
        logger.warning('توقف خادم الويب؛ جارٍ إغلاقه')
        server.server_close()

if __name__ == '__main__':
    try:
        main()
    except BaseException:
        logger.critical('توقف التطبيق بسبب خطأ أثناء بدء التشغيل أو التشغيل')
        traceback.print_exc(file=sys.stdout)
        sys.stdout.flush()
        sys.stderr.flush()
        raise
