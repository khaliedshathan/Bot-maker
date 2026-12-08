#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""مرحلة 3: Telegram Mini App + تحقق initData + ربط مركزي موقّع."""
import os, json, time, hmac, hashlib, uuid, urllib.request, urllib.error, sqlite3
import logging, sys, traceback
from urllib.parse import parse_qsl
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

HTML = r'''<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#111827"><title>التحقق من الجهاز</title><script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>*{box-sizing:border-box}body{margin:0;background:#0f172a;color:#f8fafc;font-family:system-ui,Arial,sans-serif;min-height:100vh;display:grid;place-items:center;padding:20px}main{width:min(100%,440px);background:#1e293b;border:1px solid #334155;border-radius:20px;padding:24px;box-shadow:0 18px 50px #0005}h2{margin:0 0 12px;font-size:23px}p{color:#cbd5e1;line-height:1.8}button{width:100%;border:0;border-radius:12px;padding:15px;background:#d4a72c;color:#111827;font-weight:800;font-size:16px;margin-top:12px}#status{margin-top:16px;padding:12px;border-radius:10px;background:#0f172a;line-height:1.8;white-space:pre-wrap}.small{font-size:12px;color:#94a3b8}</style></head>
<body><main><h2>التحقق من الجهاز</h2><p>اضغط الزر لإرسال بيانات التحقق التقنية. بعد نجاح التحقق سيعيد Telegram رسالة تأكيد إلى المحادثة؛ اضغط زر إكمال التحقق الموجود فيها ليعالج البوت النتيجة.</p><button id="check">بدء التحقق</button><div id="status">بانتظار بدء التحقق…</div><p class="small">بصمة المتصفح تقريبية وليست معرفاً عتادياً مضموناً للجهاز.</p></main>
<script>
const tg=window.Telegram&&window.Telegram.WebApp;if(tg){tg.ready();tg.expand();}
const box=document.getElementById('status');
document.getElementById('check').addEventListener('click',async()=>{try{if(!tg||!tg.initData)throw new Error('افتح الصفحة من زر التحقق داخل Telegram.');box.textContent='جارٍ التحقق من هوية Telegram…';const d={init_data:tg.initData,browser:{language:navigator.language||'',platform:navigator.platform||'',screen_width:screen.width||0,screen_height:screen.height||0,color_depth:screen.colorDepth||0,timezone:Intl.DateTimeFormat().resolvedOptions().timeZone||'',hardware_concurrency:navigator.hardwareConcurrency||0,device_memory:navigator.deviceMemory||0,max_touch_points:navigator.maxTouchPoints||0}};const r=await fetch('/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.error||'تعذر التحقق');if(!j.central_bridge||!j.central_bridge.ok)throw new Error((j.central_bridge&&j.central_bridge.error)||'تم التحقق من Telegram لكن تعذر تسجيل البصمة في المركزي');box.textContent='تم التحقق من هويتك وحفظ بصمة الجهاز.\nجارٍ إعادة النتيجة إلى محادثة البوت…';if(j.telegram_handoff&&j.telegram_handoff.ok){box.textContent='✅ تم التحقق بنجاح. ارجع إلى محادثة البوت واضغط زر «إكمال التحقق» الذي ظهر أسفل رسالة التأكيد.';if(typeof tg.close==='function'){setTimeout(()=>tg.close(),900);}}else{throw new Error((j.telegram_handoff&&j.telegram_handoff.error)||'تعذر إعادة النتيجة إلى محادثة البوت');}}catch(e){box.textContent='لم يكتمل التحقق: '+e.message;}});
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
    query_id = str(data.get('query_id', '')).strip()
    if not query_id or len(query_id) > 256: raise ValueError('جلسة Mini App لا تحتوي query_id صالحاً؛ افتحها من الزر أسفل رسالة البوت')
    return {'user_id': user_id, 'auth_date': auth_date, 'query_id': query_id}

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


def claim_fingerprint_for_central(user_id, event_id):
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
            "WHERE telegram_user_id=? AND event_id=? AND claimed_at IS NULL LIMIT 1", (uid, str(event_id))
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE pending_device_fingerprints SET claimed_at=? WHERE telegram_user_id=? AND event_id=? AND claimed_at IS NULL", (now, uid, str(event_id)))
        return dict(row)



def answer_telegram_web_app_query(query_id, event_id):
    """يعيد رسالة Inline إلى محادثة البوت مع callback خاص بحدث التحقق."""
    if not BOT_TOKEN:
        raise ValueError('توكن Telegram غير مضبوط على Render')
    callback_data = 'devicefp_' + str(event_id)
    payload = {
        'web_app_query_id': str(query_id),
        'result': {
            'type': 'article',
            'id': str(event_id),
            'title': 'تم التحقق من الجهاز',
            'input_message_content': {'message_text': '✅ تم التحقق من الجهاز بنجاح. اضغط الزر أدناه لإكمال فحص الإحالة.'},
            'reply_markup': {'inline_keyboard': [[{'text': 'إكمال التحقق', 'callback_data': callback_data}]]}
        }
    }
    raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(
        'https://api.telegram.org/bot' + BOT_TOKEN + '/answerWebAppQuery',
        data=raw, method='POST', headers={'Content-Type': 'application/json'}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            result = json.loads(response.read(12000).decode('utf-8'))
    except urllib.error.HTTPError as exc:
        try: detail = json.loads(exc.read(4000).decode('utf-8')).get('description', '')
        except Exception: detail = ''
        raise ValueError(detail or f'فشل Telegram HTTP {exc.code}') from exc
    except urllib.error.URLError as exc:
        raise ValueError('تعذر الاتصال بواجهة Telegram لإعادة نتيجة التحقق') from exc
    if not result.get('ok'):
        raise ValueError(str(result.get('description') or 'رفض Telegram إعادة نتيجة التحقق'))
    return {'ok': True}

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
        if self.path == '/internal/device-fingerprint/claim':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب استلام البصمة غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                uid = int(data.get('telegram_user_id', 0))
                event_id = str(data.get('event_id', '')).strip()
                if uid <= 0 or not re.fullmatch(r'[0-9a-f]{32}', event_id):
                    raise ValueError('معرف الحساب أو حدث التحقق غير صالح')
                record = claim_fingerprint_for_central(uid, event_id)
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
            handoff = answer_telegram_web_app_query(verified['query_id'], central_result['event_id'])
            # لا نرسل IP للمركزي ولا نستخدمه كمعرف جهاز أو سبب رفض.
            self.send_json(200, {'ok': True, 'telegram_user_id': verified['user_id'], 'central_bridge': central_result, 'telegram_handoff': handoff})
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
