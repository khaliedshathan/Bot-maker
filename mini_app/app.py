#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""مرحلة 3: Telegram Mini App + تحقق initData + ربط مركزي موقّع."""
import os, json, time, hmac, hashlib, uuid, urllib.request, urllib.error, sqlite3
import logging, sys, traceback
from urllib.parse import parse_qsl, urlencode, urlsplit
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
# يستخدم تقرير التشخيص نفس سر الجسر الموجود أصلاً في Render؛ لا يحتاج متغيراً رابعاً.
TEST_REPORT_SECRET = CENTRAL_BRIDGE_SECRET
QUEUE_DB = os.environ.get('DEVICE_QUEUE_DB', '/tmp/device_fingerprint_queue.sqlite3').strip() or '/tmp/device_fingerprint_queue.sqlite3'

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
  if(!r.ok||!j.ok)throw new Error(j.error||'تعذر إرسال نتيجة التحقق');
  const eventId=j.central_bridge&&j.central_bridge.event_id;
  if(!eventId)throw new Error('لم يُنشأ رقم عملية التحقق');
  box.textContent='تم إرسال البصمة. ننتظر الآن تأكيد حفظها واعتمادها من البوت المركزي…';
  btn.textContent='بانتظار تأكيد المركزي…';btn.disabled=true;
  const startedAt=Date.now();
  while(Date.now()-startedAt<300000){
   await new Promise(resolve=>setTimeout(resolve,2000));
   const sr=await fetch('/api/status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({init_data:tg.initData,event_id:eventId}),cache:'no-store'});
   const sj=await sr.json();
   if(!sr.ok||!sj.ok)throw new Error(sj.error||'تعذر التأكد من اعتماد المركزي');
   if(sj.status==='completed'){
    if(sj.result==='duplicate')box.innerHTML='<span class="ok">✓ وصل تأكيد المركزي واكتمل فحص الجهاز.</span><br>لكن البصمة مرتبطة بحساب آخر، لذلك لن تُحتسب الإحالة. يمكنك استخدام البوت بصورة طبيعية.';
    else box.innerHTML='<span class="ok">✓ تم التحقق واعتماد البصمة من البوت المركزي بنجاح.</span><br>يمكنك العودة إلى المحادثة وإكمال استخدام البوت.';
    btn.textContent='✓ اعتمد المركزي التحقق';
    if(tg&&typeof tg.close==='function'){setTimeout(()=>tg.close(),2500);}
    return;
   }
   box.textContent='وصلت البصمة إلى Render، لكن المركزي لم يؤكد حفظها بعد. ننتظر التأكيد…';
  }
  throw new Error('وصلت البصمة، لكن لم يصل تأكيد المركزي خلال خمس دقائق. لم نعتبر التحقق مكتملاً. اترك الصفحة مفتوحة وحاول مرة أخرى بعد قليل.');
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
            claimed_at INTEGER,
            central_processed_at INTEGER,
            central_result TEXT
        )""")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(pending_device_fingerprints)").fetchall()}
        if "central_processed_at" not in columns:
            conn.execute("ALTER TABLE pending_device_fingerprints ADD COLUMN central_processed_at INTEGER")
        if "central_result" not in columns:
            conn.execute("ALTER TABLE pending_device_fingerprints ADD COLUMN central_result TEXT")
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
            "WHERE telegram_user_id=? AND claimed_at IS NULL AND central_processed_at IS NULL ORDER BY created_at DESC LIMIT 1", (uid,)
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
            "WHERE central_processed_at IS NULL AND (claimed_at IS NULL OR claimed_at < ?) ORDER BY created_at ASC LIMIT 1",
            (now - 120,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE pending_device_fingerprints SET claimed_at=? WHERE event_id=?",
            (now, row["event_id"]),
        )
        return dict(row)

def acknowledge_central_fingerprint(event_id, user_id, result):
    """لا تعتمد النتيجة للواجهة إلا بعد تأكيد المركزي حفظها."""
    eid = str(event_id or "").strip()
    uid = str(int(user_id))
    outcome = str(result or "").strip()
    if not eid or len(eid) > 128 or outcome not in ("unique", "duplicate"):
        raise ValueError("بيانات تأكيد المركزي غير صالحة")
    init_device_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE pending_device_fingerprints SET central_processed_at=?, central_result=? WHERE event_id=? AND telegram_user_id=?",
            (int(time.time()), outcome, eid, uid),
        )
        if cur.rowcount != 1:
            row = conn.execute("SELECT central_result FROM pending_device_fingerprints WHERE event_id=? AND telegram_user_id=?", (eid, uid)).fetchone()
            if not row:
                raise ValueError("حدث التحقق غير موجود")
            if row[0] != outcome:
                raise ValueError("نتيجة تأكيد المركزي لا تطابق النتيجة المسجلة")
    return {"ok": True, "processed": True, "result": outcome}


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


# ============================================================================
# YouTube OAuth — مسار /oauth2callback لفحص اشتراك المستخدم في قناة معيّنة.
# لا يُطبع ولا يُسجَّل ولا يُحفظ أي توكن وصول أو كود تفويض، ولا يُرسل أي سر
# إلى المتصفح. النتيجة تُسلَّم للبوت المركزي عبر جسر HMAC القائم نفسه.
#
# مهم للمراجعة: النتيجة إعلامية فقط.
#   * لا تُستخدم لحرمان المستخدم من أي شيء: لا نقاط، ولا تمويل، ولا فتح أو
#     إغلاق أي ميزة، ولا إيقاف أي خدمة. هي معلومة تُعرض وتُسجَّل وخلاص.
#   * لا يوجد في هذه الخدمة أي مسار يمنع أو يسمح بناءً على هذه النتيجة.
#   * النتيجة السلبية تبقى مجهولة (None) ولا تُحوَّل أبداً إلى نفي مؤكد.
# ============================================================================

GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '').strip()
GOOGLE_CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '').strip()
GOOGLE_REDIRECT_URI = os.environ.get('GOOGLE_REDIRECT_URI', '').strip() or 'https://bot-almoslem.onrender.com/oauth2callback'
# قناة احتياطية إن لم يُرسلها البوت داخل state؛ اتركها فارغة لتُقرأ من state فقط.
YOUTUBE_TARGET_CHANNEL_ID = os.environ.get('YOUTUBE_TARGET_CHANNEL_ID', '').strip()
GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
YOUTUBE_SUBSCRIPTIONS_ENDPOINT = 'https://www.googleapis.com/youtube/v3/subscriptions'
OAUTH_HTTP_TIMEOUT = 20
YOUTUBE_PAGE_LIMIT = 20  # 20 صفحة × 50 = 1000 اشتراك كحد أقصى

OAUTH_PAGE_STYLE = (
    '*{box-sizing:border-box}'
    'body{margin:0;background:#0f172a;color:#f8fafc;font-family:system-ui,Arial,sans-serif;'
    'min-height:100vh;display:grid;place-items:center;padding:20px}'
    'main{width:min(100%,460px);background:#1e293b;border:1px solid #334155;border-radius:20px;padding:24px}'
    'h2{margin:0 0 14px;font-size:21px;line-height:1.6}'
    'p{color:#cbd5e1;line-height:1.9;margin:0 0 10px}'
    '.small{font-size:12px;color:#94a3b8;word-break:break-all}'
)
OAUTH_PAGE_COLORS = {'ok': '#4ade80', 'bad': '#f87171', 'warn': '#fbbf24', 'info': '#60a5fa'}


class OAuthFlowError(Exception):
    """خطأ في تدفق OAuth مع رمز مختصر آمن للعرض والتسجيل (بلا أي سر)."""

    def __init__(self, code, detail=''):
        super().__init__(code)
        self.code = str(code)[:60]
        self.detail = str(detail)[:120]


def html_escape(value):
    text = str(value)
    for raw, safe in (('&', '&amp;'), ('<', '&lt;'), ('>', '&gt;'), ('"', '&quot;'), ("'", '&#39;')):
        text = text.replace(raw, safe)
    return text


def oauth_page(title, paragraphs, tone='info', code_note=''):
    """صفحة HTML بسيطة تعرض نتيجة التحقق، بلا أي توكن أو سر."""
    color = OAUTH_PAGE_COLORS.get(tone, OAUTH_PAGE_COLORS['info'])
    body = ''.join('<p>%s</p>' % html_escape(item) for item in paragraphs if str(item).strip())
    note = '<p class="small">%s</p>' % html_escape(code_note) if code_note else ''
    return (
        '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
        '<title>%s</title><style>%s</style></head>'
        '<body><main><h2 style="color:%s">%s</h2>%s%s</main></body></html>'
    ) % (html_escape(title), OAUTH_PAGE_STYLE, color, html_escape(title), body, note)


def youtube_oauth_configured():
    return bool(GOOGLE_CLIENT_ID) and bool(GOOGLE_CLIENT_SECRET)


def is_valid_channel_id(value):
    text = str(value or '')
    return bool(text) and len(text) <= 64 and all(ch.isalnum() or ch in '-_' for ch in text)


def parse_oauth_state(raw_state):
    """يستخرج معرّف حساب Telegram والقناة المطلوب فحصها من قيمة state.

    الصيغة المتوقعة من البوت المركزي: uid=<telegram_user_id>&ch=<channel_id>
    والتوقيع اختياري: يُضاف في النهاية كـ &sig=<hmac> حيث HMAC-SHA256 بسر
    الجسر CENTRAL_DEVICE_BRIDGE_SECRET على النص الذي يسبق &sig= حرفياً.
    """
    info = {'telegram_user_id': '', 'channel_id': '', 'sig_present': False, 'sig_valid': False}
    raw = str(raw_state or '')
    if not raw or len(raw) > 512:
        return info
    payload, separator, signature = raw.rpartition('&sig=')
    if separator:
        info['sig_present'] = True
        if len(CENTRAL_BRIDGE_SECRET) >= 32:
            expected = hmac.new(CENTRAL_BRIDGE_SECRET.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()
            info['sig_valid'] = hmac.compare_digest(expected, signature.strip())
        params = dict(parse_qsl(payload, keep_blank_values=True))
    else:
        params = dict(parse_qsl(raw, keep_blank_values=True))
    user_id = str(params.get('uid') or params.get('telegram_user_id') or params.get('user_id') or '').strip()
    if user_id.isdigit() and 0 < len(user_id) <= 20:
        info['telegram_user_id'] = str(int(user_id))
    channel_id = str(params.get('ch') or params.get('channel_id') or params.get('channel') or '').strip()
    if is_valid_channel_id(channel_id):
        info['channel_id'] = channel_id
    return info


def build_state_value(params):
    """يجمع قيمة state من الطلب، ويتسامح مع بوت يبني رابط التفويض دون ترميز،
    فيصل uid/ch/sig كمعاملات مستقلة في سلسلة الاستعلام بدل أن يكونوا داخل state.
    """
    raw_state = str(params.get('state') or '').strip()
    present = {key for key, _ in parse_qsl(raw_state, keep_blank_values=True)} if raw_state else set()
    extras = []
    for key in ('uid', 'telegram_user_id', 'user_id', 'ch', 'channel_id', 'channel', 'sig'):
        if key in params and key not in present:
            extras.append('%s=%s' % (key, str(params[key])[:200]))
    parts = ([raw_state] if raw_state else []) + extras
    return '&'.join(parts)


def _google_error_code(body):
    """يستخرج رمز خطأ جوجل القصير من جسم الرد، دون تسجيل الجسم نفسه."""
    try:
        parsed = json.loads(body)
    except Exception:
        return ''
    if not isinstance(parsed, dict):
        return ''
    code = str(parsed.get('error') or '')
    return ''.join(ch for ch in code if ch.isalnum() or ch in '_-')[:60]


def exchange_google_code(code):
    """يستبدل كود التفويض بتوكن وصول ويعيده. التوكن لا يُسجَّل ولا يُحفظ."""
    if not youtube_oauth_configured():
        raise OAuthFlowError('oauth_not_configured')
    fields = {
        'code': code,
        'client_id': GOOGLE_CLIENT_ID,
        'client_secret': GOOGLE_CLIENT_SECRET,
        'redirect_uri': GOOGLE_REDIRECT_URI,
        'grant_type': 'authorization_code',
    }
    request = urllib.request.Request(
        GOOGLE_TOKEN_ENDPOINT,
        data=urlencode(fields).encode('utf-8'),
        method='POST',
        headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'},
    )
    try:
        with urllib.request.urlopen(request, timeout=OAUTH_HTTP_TIMEOUT) as response:
            body = response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        body = ''
        try:
            body = exc.read().decode('utf-8', 'replace')
        except Exception:
            body = ''
        raise OAuthFlowError('token_rejected', _google_error_code(body) or ('HTTP %s' % exc.code))
    except Exception as exc:
        logger.warning('تعذر الوصول إلى نقطة توكن جوجل: %s', type(exc).__name__)
        raise OAuthFlowError('token_unreachable')
    try:
        parsed = json.loads(body)
    except Exception:
        raise OAuthFlowError('token_unreadable')
    if not isinstance(parsed, dict):
        raise OAuthFlowError('token_unreadable')
    token = str(parsed.get('access_token') or '').strip()
    if not token:
        raise OAuthFlowError('token_missing')
    return token


def fetch_youtube_subscriptions(access_token):
    """يقرأ اشتراكات صاحب التوكن بالصفحات ويعيد قائمة [{channel_id, title}]."""
    channels = []
    page_token = ''
    for _ in range(YOUTUBE_PAGE_LIMIT):
        params = {'part': 'snippet', 'mine': 'true', 'maxResults': '50'}
        if page_token:
            params['pageToken'] = page_token
        request = urllib.request.Request(
            YOUTUBE_SUBSCRIPTIONS_ENDPOINT + '?' + urlencode(params),
            headers={'Authorization': 'Bearer ' + access_token, 'Accept': 'application/json'},
        )
        try:
            with urllib.request.urlopen(request, timeout=OAUTH_HTTP_TIMEOUT) as response:
                body = response.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as exc:
            raise OAuthFlowError('youtube_http_error', 'HTTP %s' % exc.code)
        except Exception as exc:
            logger.warning('تعذر قراءة اشتراكات يوتيوب: %s', type(exc).__name__)
            raise OAuthFlowError('youtube_unreachable')
        try:
            parsed = json.loads(body)
        except Exception:
            raise OAuthFlowError('youtube_unreadable')
        if not isinstance(parsed, dict):
            raise OAuthFlowError('youtube_unreadable')
        for item in parsed.get('items') or []:
            if not isinstance(item, dict):
                continue
            snippet = item.get('snippet') or {}
            resource = snippet.get('resourceId') or {}
            channel_id = str(resource.get('channelId') or '').strip()
            if channel_id:
                channels.append({'channel_id': channel_id[:64], 'title': str(snippet.get('title') or '')[:200]})
        page_token = str(parsed.get('nextPageToken') or '').strip()
        if not page_token:
            break
    return channels


def init_youtube_queue():
    """طابور منفصل لنتائج فحص اشتراك يوتيوب حتى لا يختلط بطابور بصمة الجهاز."""
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        # نخزّن نتيجة الفحص وعدد الاشتراكات فقط — بلا قائمة اشتراكات وبلا نص طويل،
        # حتى لا تتعرض أي بيانات للتقطيع أو التشويه.
        conn.execute("""CREATE TABLE IF NOT EXISTS pending_youtube_checks (
            event_id TEXT PRIMARY KEY,
            telegram_user_id TEXT NOT NULL DEFAULT '',
            target_channel_id TEXT NOT NULL DEFAULT '',
            subscribed INTEGER,
            channel_count INTEGER NOT NULL DEFAULT 0,
            matched_channel_id TEXT,
            state_signed INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            claimed_at INTEGER,
            central_processed_at INTEGER,
            central_result TEXT
        )""")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(pending_youtube_checks)").fetchall()}
        if "matched_channel_id" not in columns:
            conn.execute("ALTER TABLE pending_youtube_checks ADD COLUMN matched_channel_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_youtube_created ON pending_youtube_checks(created_at)")


def queue_youtube_check(telegram_user_id, target_channel_id, subscribed, matched_channel_id, channel_count, state_signed):
    """يضع نتيجة الفحص للمركزي. يعيد event_id، أو None إن كان الجسر غير مفعّل.

    تُحفظ نتيجة الفحص وعدد الاشتراكات المقروءة ومعرّف القناة عند المطابقة فقط.
    قائمة الاشتراكات لا تُحفظ ولا تُرسل، حتى لا يُخزَّن نص طويل قد يُقطع.
    """
    if len(CENTRAL_BRIDGE_SECRET) < 32:
        logger.warning('لم تُحفظ نتيجة يوتيوب: CENTRAL_DEVICE_BRIDGE_SECRET غير مضبوط')
        return None
    event_id = uuid.uuid4().hex
    try:
        count = max(0, int(channel_count))
    except (TypeError, ValueError):
        count = 0
    init_youtube_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute(
            "INSERT INTO pending_youtube_checks(event_id,telegram_user_id,target_channel_id,subscribed,"
            "channel_count,matched_channel_id,state_signed,created_at,claimed_at) VALUES(?,?,?,?,?,?,?,?,NULL)",
            (event_id, str(telegram_user_id or ''), str(target_channel_id or ''),
             None if subscribed is None else (1 if subscribed else 0),
             count, (str(matched_channel_id)[:64] if matched_channel_id else None),
             1 if state_signed else 0, int(time.time())),
        )
    return event_id


def claim_next_youtube_check():
    """يسلّم أقدم نتيجة يوتيوب معلقة للمركزي مع مهلة استرداد إن تعطل بعد الاستلام."""
    now = int(time.time())
    init_youtube_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM pending_youtube_checks WHERE created_at < ?", (now - 86400,))
        row = conn.execute(
            "SELECT event_id,telegram_user_id,target_channel_id,subscribed,channel_count,"
            "matched_channel_id,state_signed,created_at FROM pending_youtube_checks "
            "WHERE central_processed_at IS NULL AND (claimed_at IS NULL OR claimed_at < ?) "
            "ORDER BY created_at ASC LIMIT 1",
            (now - 120,),
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE pending_youtube_checks SET claimed_at=? WHERE event_id=?", (now, row["event_id"]))
        record = dict(row)
    record['subscribed'] = None if record['subscribed'] is None else bool(record['subscribed'])
    record['state_signed'] = bool(record['state_signed'])
    # علم صريح للبوت المركزي: النتيجة معلومة فقط ولا يجوز أن تمنع المستخدم من أي شيء.
    record['informational_only'] = True
    return record


def acknowledge_youtube_check(event_id, telegram_user_id, result):
    """يثبت أن المركزي استلم النتيجة، فلا تُسلَّم له مرة أخرى."""
    eid = str(event_id or '').strip()
    outcome = str(result or '').strip()
    if not eid or len(eid) > 128:
        raise ValueError('معرف نتيجة يوتيوب غير صالح')
    if outcome not in ('accepted', 'rejected', 'ignored', 'subscribed', 'not_subscribed'):
        raise ValueError('نتيجة تأكيد يوتيوب غير صالحة')
    init_youtube_queue()
    with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE pending_youtube_checks SET central_processed_at=?, central_result=? WHERE event_id=?",
            (int(time.time()), outcome, eid),
        )
        if cur.rowcount != 1:
            raise ValueError('نتيجة يوتيوب غير موجودة')
    return {'ok': True, 'processed': True, 'result': outcome}


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body))); self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Referrer-Policy', 'no-referrer'); self.end_headers(); self.wfile.write(body)
    def send_html(self, status, html_text):
        body = html_text.encode('utf-8')
        self.send_response(status); self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body))); self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'")
        self.end_headers(); self.wfile.write(body)

    def handle_oauth2callback(self, query):
        """GET /oauth2callback: يكمل تدفق OAuth ليوتيوب ويعرض صفحة نتيجة بسيطة.

        لا يُسجَّل كود التفويض ولا توكن الوصول، ولا يُعاد أي منهما إلى المتصفح.
        النتيجة إعلامية فقط: لا تُستخدم هنا ولا في البوت المركزي لمنع أي شيء
        (لا نقاط، ولا تمويل، ولا فتح ميزة)، ولا تُصدر نفي اشتراك مؤكداً.
        """
        params = dict(parse_qsl(query, keep_blank_values=True))
        if params.get('error'):
            reason = ''.join(ch for ch in str(params.get('error')) if ch.isalnum() or ch in '_-')[:40]
            return self.send_html(400, oauth_page(
                'لم يكتمل تسجيل الدخول',
                ['رفضت جوجل منح الصلاحية أو أُلغيت العملية قبل إتمامها.',
                 'لم نقرأ أي بيانات من حسابك. يمكنك المحاولة مرة أخرى من داخل البوت.'],
                tone='bad', code_note=('رمز السبب: ' + reason) if reason else ''))
        if not youtube_oauth_configured():
            logger.warning('طلب /oauth2callback بينما إعدادات جوجل ناقصة على الخدمة')
            return self.send_html(503, oauth_page(
                'الخدمة غير مهيأة بعد',
                ['مسار تسجيل الدخول بيوتيوب غير مفعّل لأن GOOGLE_CLIENT_ID أو GOOGLE_CLIENT_SECRET غير مضبوطين على الخدمة.',
                 'هذه مشكلة إعداد على الخادم وليست مشكلة في حسابك.'],
                tone='warn'))
        code = str(params.get('code') or '').strip()
        if not code or len(code) > 4096:
            return self.send_html(400, oauth_page(
                'رابط غير مكتمل',
                ['هذا الرابط يُستخدم فقط للعودة من جوجل بعد الموافقة على الصلاحية.',
                 'افتح زر تسجيل الدخول من داخل البوت مرة أخرى.'],
                tone='warn'))
        state = parse_oauth_state(build_state_value(params))
        if state['sig_present'] and not state['sig_valid']:
            logger.warning('رفض /oauth2callback: توقيع الحالة غير صحيح')
            return self.send_html(400, oauth_page(
                'رابط غير صالح',
                ['انتهت صلاحية هذا الرابط أو أنه غير صادر عن البوت.',
                 'افتح زر تسجيل الدخول من داخل البوت من جديد.'],
                tone='bad'))
        target_channel = state['channel_id'] or YOUTUBE_TARGET_CHANNEL_ID
        try:
            access_token = exchange_google_code(code)
        except OAuthFlowError as exc:
            logger.warning('فشل تبادل كود جوجل: %s %s', exc.code, exc.detail)
            return self.send_html(502, oauth_page(
                'تعذر إكمال تسجيل الدخول',
                ['جوجل لم تقبل تبادل كود التفويض. غالباً انتهت صلاحية الرابط (صالح لدقائق قليلة فقط) أو أُستخدم من قبل.',
                 'افتح زر تسجيل الدخول من البوت مرة أخرى وحاول فوراً.'],
                tone='bad', code_note='رمز الخطأ: ' + exc.code))
        try:
            channels = fetch_youtube_subscriptions(access_token)
        except OAuthFlowError as exc:
            logger.warning('فشل قراءة اشتراكات يوتيوب: %s %s', exc.code, exc.detail)
            return self.send_html(502, oauth_page(
                'تعذر قراءة اشتراكات القناة',
                ['تم تسجيل الدخول بنجاح، لكن قراءة قائمة الاشتراكات من يوتيوب لم تكتمل.',
                 'حاول مرة أخرى بعد قليل، وإن تكرر الخطأ راجع إعدادات الصلاحية على الخدمة.'],
                tone='bad', code_note='رمز الخطأ: ' + exc.code))
        # لا نحتفظ بالتوكن ولا نمرره إلى أي مكان بعد هذه النقطة.
        # subscribed = True فقط لما القناة تكون موجودة فعلاً في البيانات اللي قرأناها.
        # غير كده تبقى None (مجهولة) ولا تتحول أبداً إلى False، لأن الاشتراكات
        # المخفية وحدود الصفحات تمنع أي نفي مؤكد — والنتيجة إعلامية أصلاً.
        # المقارنة حرفية تماماً وبلا أي توحيد لحالة الحروف: حالة الحرف جزء من معرّف
        # قناة يوتيوب، فالتوحيد كان ممكن يجعل قناتين مختلفتين تتطابقان.
        subscribed = None
        matched_channel_id = None
        if target_channel:
            wanted = str(target_channel)
            for item in channels:
                if str(item['channel_id']) == wanted:
                    subscribed = True
                    matched_channel_id = str(item['channel_id'])
                    break
        event_id = ''
        try:
            # لا نمرر قائمة الاشتراكات نفسها: السجل يحمل النتيجة والعدد فقط.
            event_id = queue_youtube_check(state['telegram_user_id'], target_channel, subscribed,
                                           matched_channel_id, len(channels), state['sig_valid']) or ''
        except Exception:
            logger.exception('تعذر تجهيز نتيجة اشتراك يوتيوب للبوت المركزي')
        logger.info('نتيجة /oauth2callback: subscribed=%s channels=%d queued=%s signed=%s',
                    subscribed, len(channels), bool(event_id), state['sig_valid'])
        info_note = 'هذه معلومة فقط: لا نقاط ولا تمويل ولا صلاحية في البوت مرتبطة بهذه النتيجة.'
        if subscribed is True:
            title, tone = 'أنت مشترك في القناة', 'ok'
            paragraphs = ['تم تسجيل الدخول بحساب جوجل الخاص بك وقرأنا قائمة اشتراكاتك.',
                          'القناة المطلوبة موجودة ضمن اشتراكاتك الظاهرة.',
                          info_note]
        elif target_channel:
            title, tone = 'تعذر العثور على الاشتراك ضمن البيانات المتاحة', 'warn'
            paragraphs = ['تم تسجيل الدخول بنجاح، لكن القناة المطلوبة لم تظهر في قائمة الاشتراكات التي قرأناها.',
                          'هذا ليس رفضاً ولا نفياً لاشتراكك: قد تكون الاشتراكات مخفية (Private)، أو الاشتراك لم يُسجَّل بعد، أو أن القناة بعد أول 1000 اشتراك.',
                          info_note]
        else:
            title, tone = 'تم تسجيل الدخول بنجاح', 'info'
            paragraphs = ['قرأنا %d قناة من قائمة اشتراكاتك.' % len(channels),
                          'لم تُحدَّد قناة مطلوب فحصها، فحُفظت النتيجة للمراجعة فقط.',
                          info_note]
        return self.send_html(200, oauth_page(title, paragraphs, tone=tone,
                                              code_note=('رقم العملية: ' + event_id) if event_id else ''))
    def do_GET(self):
        # لا نسجل سلسلة الاستعلام: مسار العودة من جوجل يحمل code لا يجب أن يظهر في السجلات.
        split = urlsplit(self.path)
        logger.info('HTTP GET %s', split.path)
        if split.path == '/oauth2callback':
            return self.handle_oauth2callback(split.query)
        if self.path == '/healthz':
            return self.send_json(200, {'ok': True, 'service': 'device-verification'})
        if self.path not in ('/', '/index.html'):
            return self.send_json(404, {'ok': False, 'error': 'Not found'})
        body = HTML.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        logger.info('HTTP POST %s', self.path)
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
                # لا نسجل أي أسرار أو توكنات أو بيانات مستخدمين. نسجل كل مرحلة على حدة.
                diagnostic_id = str(report.get('diagnostic_id', 'unknown'))[:48]
                logger.info('=== CENTRAL DIAGNOSTIC RECEIVED id=%s ===', diagnostic_id)
                logger.info('RENDER CONFIG id=%s telegram_bot_token=%s fingerprint_secret=%s bridge_secret=%s report_auth=%s',
                    diagnostic_id, bool(BOT_TOKEN), len(FINGERPRINT_SECRET) >= 32,
                    len(CENTRAL_BRIDGE_SECRET) >= 32, len(TEST_REPORT_SECRET) >= 32)
                logger.info('نتيجة الاتصال الصادر من المركزي: %s', str(report.get('result', 'unknown'))[:20])
                for step in report.get('steps', [])[:12] if isinstance(report.get('steps'), list) else []:
                    if isinstance(step, dict):
                        logger.info('DIAGNOSTIC id=%s stage=%s status=%s detail=%s',
                            diagnostic_id, str(step.get('stage', 'unknown'))[:48],
                            str(step.get('status', 'unknown'))[:20], str(step.get('detail', ''))[:180])
                config = report.get('central_config', {})
                if isinstance(config, dict):
                    logger.info('CENTRAL CONFIG id=%s bridge_secret=%s fingerprint_secret=%s mini_app_https=%s fingerprint_db=%s',
                        diagnostic_id, bool(config.get('bridge_secret')), bool(config.get('fingerprint_secret')),
                        bool(config.get('mini_app_https')), str(config.get('fingerprint_db', 'unknown'))[:20])
                logger.info('=== CENTRAL DIAGNOSTIC END id=%s ===', diagnostic_id)
                return self.send_json(200, {'ok': True, 'diagnostic_id': diagnostic_id, 'message': 'تم استلام تقرير التشخيص وكتابته في سجلات Render'})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر معالجة تقرير اختبار الاتصال')
                return self.send_json(500, {'ok': False, 'error': 'تعذر معالجة تقرير الاختبار'})
        if self.path == '/internal/device-fingerprint/ack':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096: raise ValueError('حجم طلب تأكيد المركزي غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                if not isinstance(data, dict): raise ValueError('بيانات تأكيد المركزي غير صالحة')
                result = acknowledge_central_fingerprint(data.get('event_id'), data.get('telegram_user_id'), data.get('result'))
                return self.send_json(200, result)
            except PermissionError as e: return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e: return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر حفظ تأكيد المركزي لنتيجة بصمة الجهاز')
                return self.send_json(500, {'ok': False, 'error': 'تعذر حفظ تأكيد المركزي'})
        if self.path == '/api/status':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > MAX_BODY: raise ValueError('حجم طلب حالة التحقق غير صالح')
                data = json.loads(self.rfile.read(size).decode('utf-8'))
                verified = validate_telegram_init_data(data.get('init_data', ''), BOT_TOKEN)
                event_id = str(data.get('event_id') or '').strip()
                if not event_id or len(event_id) > 128: raise ValueError('معرف عملية التحقق غير صالح')
                init_device_queue()
                with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
                    row = conn.execute("SELECT central_processed_at, central_result FROM pending_device_fingerprints WHERE event_id=? AND telegram_user_id=?", (event_id, str(verified['user_id']))).fetchone()
                if not row: return self.send_json(404, {'ok': False, 'error': 'لم يتم العثور على عملية التحقق'})
                if row[0] is None: return self.send_json(200, {'ok': True, 'status': 'pending'})
                return self.send_json(200, {'ok': True, 'status': 'completed', 'result': row[1]})
            except ValueError as e: return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر قراءة حالة تأكيد التحقق')
                return self.send_json(500, {'ok': False, 'error': 'تعذر قراءة حالة التحقق'})
        if self.path == '/internal/youtube/claim-next':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب استلام نتيجة يوتيوب غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                if not isinstance(data, dict) or data:
                    raise ValueError('طلب استلام نتائج يوتيوب يجب أن يكون كائناً فارغاً')
                record = claim_next_youtube_check()
                return self.send_json(200, {'ok': True, 'record': record})
            except PermissionError as e:
                return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر تسليم نتيجة اشتراك يوتيوب التالية إلى المركزي')
                return self.send_json(500, {'ok': False, 'error': 'تعذر تسليم نتيجة يوتيوب'})
        if self.path == '/internal/youtube/ack':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب تأكيد نتيجة يوتيوب غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                if not isinstance(data, dict):
                    raise ValueError('بيانات تأكيد يوتيوب غير صالحة')
                return self.send_json(200, acknowledge_youtube_check(
                    data.get('event_id'), data.get('telegram_user_id'), data.get('result')))
            except PermissionError as e:
                return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر حفظ تأكيد المركزي لنتيجة اشتراك يوتيوب')
                return self.send_json(500, {'ok': False, 'error': 'تعذر حفظ تأكيد يوتيوب'})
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
        # نزيل سلسلة الاستعلام من سطر الطلب قبل تسجيله: مسار العودة من جوجل يحمل code.
        if args and isinstance(args[0], str) and '?' in args[0]:
            head, _, rest = args[0].partition('?')
            tail = rest.rsplit(' ', 1)[-1] if ' ' in rest else ''
            args = ((head + (' ' + tail if tail else '')),) + tuple(args[1:])
        logger.info('HTTP ' + format, *args)

def main():
    logger.info('بدء تشغيل خدمة التحقق من الجهاز')
    logger.info('فحص الإعدادات: TELEGRAM_BOT_TOKEN=%s', 'موجود' if BOT_TOKEN else 'مفقود')
    logger.info('فحص الإعدادات: DEVICE_FINGERPRINT_SECRET=%s', 'موجود' if FINGERPRINT_SECRET else 'مفقود')
    logger.info('فحص الإعدادات: طول DEVICE_FINGERPRINT_SECRET مناسب=%s', len(FINGERPRINT_SECRET) >= 32)
    logger.info('فحص الإعدادات: قائمة انتظار نتائج التحقق=%s', QUEUE_DB)
    logger.info('فحص الإعدادات: CENTRAL_DEVICE_BRIDGE_SECRET=%s', 'موجود' if CENTRAL_BRIDGE_SECRET else 'غير مضبوط (يلزم عند التحقق المركزي)')
    logger.info('فحص الإعدادات: مصادقة تقارير التشخيص عبر سر الجسر=%s', 'جاهزة' if len(TEST_REPORT_SECRET) >= 32 else 'غير جاهزة')
    logger.info('فحص الإعدادات: GOOGLE_CLIENT_ID=%s', 'موجود' if GOOGLE_CLIENT_ID else 'مفقود')
    logger.info('فحص الإعدادات: GOOGLE_CLIENT_SECRET=%s', 'موجود' if GOOGLE_CLIENT_SECRET else 'مفقود')
    logger.info('فحص الإعدادات: مسار عودة جوجل=%s', GOOGLE_REDIRECT_URI)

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
    logger.info('تم تجهيز قائمة انتظار نتائج التحقق')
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
