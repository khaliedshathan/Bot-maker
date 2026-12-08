#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""مرحلة 3: Telegram Mini App + تحقق initData + ربط مركزي موقّع."""
import os, json, time, hmac, hashlib, uuid, urllib.request, urllib.error, sqlite3
import logging, sys, traceback, re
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

HTML = '<!doctype html>\n<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#111827"><title>التحقق من الجهاز</title><script src="https://telegram.org/js/telegram-web-app.js"></script>\n<style>*{box-sizing:border-box}body{margin:0;background:#0f172a;color:#f8fafc;font-family:system-ui,Arial,sans-serif;min-height:100vh;display:grid;place-items:center;padding:20px}main{width:min(100%,440px);background:#1e293b;border:1px solid #334155;border-radius:20px;padding:24px;box-shadow:0 18px 50px #0005;text-align:center}h2{margin:0 0 12px;font-size:23px;text-align:right}p{color:#cbd5e1;line-height:1.8;text-align:right}#mark{width:72px;height:72px;margin:16px auto;border-radius:50%;display:grid;place-items:center;background:#334155;color:#cbd5e1;font-size:42px;font-weight:900}#mark.ok{background:#14532d;color:#4ade80}#mark.fail{background:#7f1d1d;color:#fecaca}#status{margin-top:16px;padding:14px;border-radius:10px;background:#0f172a;line-height:1.8;white-space:pre-wrap}.small{font-size:12px;color:#94a3b8}#retry{display:none;width:100%;border:0;border-radius:12px;padding:14px;background:#d4a72c;color:#111827;font-weight:800;font-size:16px;margin-top:14px}</style></head>\n<body><main><h2>التحقق من بصمة الجهاز</h2><div id="mark">…</div><div id="status">جارٍ بدء التحقق تلقائياً…</div><button id="retry" type="button">إعادة المحاولة</button><p class="small">تعتمد البصمة على خصائص المتصفح المتاحة، وليست رقماً عتادياً مضموناً للجهاز.</p></main>\n<script>\nconst tg=window.Telegram&&window.Telegram.WebApp;\nif(tg){tg.ready();tg.expand();}\nconst box=document.getElementById(\'status\'),mark=document.getElementById(\'mark\'),retry=document.getElementById(\'retry\');\nlet running=false,done=false;\nfunction state(kind,msg){mark.className=kind;mark.textContent=kind===\'ok\'?\'✓\':kind===\'fail\'?\'!\':\'…\';box.textContent=msg;}\nasync function browserData(){let canvasHash=\'\',webglVendor=\'\',webglRenderer=\'\';try{const canvas=document.createElement(\'canvas\');canvas.width=240;canvas.height=60;const ctx=canvas.getContext(\'2d\');ctx.textBaseline=\'top\';ctx.font=\'16px Arial\';ctx.fillStyle=\'#f60\';ctx.fillRect(8,8,90,28);ctx.fillStyle=\'#069\';ctx.fillText(\'device-check-2026\',12,12);const bytes=new TextEncoder().encode(canvas.toDataURL());const digest=await crypto.subtle.digest(\'SHA-256\',bytes);canvasHash=Array.from(new Uint8Array(digest)).map(x=>x.toString(16).padStart(2,\'0\')).join(\'\');}catch(e){}try{const canvas2=document.createElement(\'canvas\');const gl=canvas2.getContext(\'webgl\')||canvas2.getContext(\'experimental-webgl\');if(gl){const ext=gl.getExtension(\'WEBGL_debug_renderer_info\');if(ext){webglVendor=String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL)||\'\');webglRenderer=String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)||\'\');}}}catch(e){}return {language:navigator.language||\'\',platform:navigator.platform||\'\',screen_width:screen.width||0,screen_height:screen.height||0,color_depth:screen.colorDepth||0,timezone:Intl.DateTimeFormat().resolvedOptions().timeZone||\'\',hardware_concurrency:navigator.hardwareConcurrency||0,device_memory:navigator.deviceMemory||0,max_touch_points:navigator.maxTouchPoints||0,canvas_hash:canvasHash,webgl_vendor:webglVendor,webgl_renderer:webglRenderer};}\nasync function verify(){if(running||done)return;running=true;retry.style.display=\'none\';state(\'\', \'جارٍ التحقق تلقائياً من هوية Telegram وحفظ بصمة الجهاز…\');try{if(!tg||!tg.initData)throw new Error(\'لم تصل بيانات Telegram الآمنة. أغلق الصفحة وافتحها من زر التحقق أسفل رسالة البوت.\');let lastError;for(let attempt=1;attempt<=3;attempt++){try{const response=await fetch(\'/api/verify\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},cache:\'no-store\',body:JSON.stringify({init_data:tg.initData,browser:await browserData()})});const result=await response.json();if(!response.ok||!result.ok)throw new Error(result.error||\'تعذر إتمام التحقق\');if(!result.queued||!result.event_id)throw new Error(\'لم يؤكد الخادم حفظ نتيجة التحقق\');done=true;state(\'ok\',\'✓ تم التحقق من بصمة الجهاز وإرسال النتيجة للمركزي تلقائياً.\\n\\nارجع إلى محادثة البوت؛ سيكمل فحص الإحالة دون الضغط على زر آخر.\');if(typeof tg.HapticFeedback!==\'undefined\')tg.HapticFeedback.notificationOccurred(\'success\');setTimeout(()=>{if(typeof tg.close===\'function\')tg.close();},1800);return;}catch(error){lastError=error;if(attempt<3)await new Promise(resolve=>setTimeout(resolve,700*attempt));}}throw lastError||new Error(\'تعذر إتمام التحقق\');}catch(error){state(\'fail\',\'لم يكتمل التحقق: \'+(error&&error.message?error.message:\'خطأ غير معروف\'));retry.style.display=\'block\';}finally{running=false;}}\nretry.addEventListener(\'click\',verify);\nif(document.readyState===\'loading\')document.addEventListener(\'DOMContentLoaded\',verify,{once:true});else verify();\n</script></body></html>'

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
        'device_memory': int(browser.get('device_memory', 0) or 0), 'max_touch_points': int(browser.get('max_touch_points', 0) or 0),
        'canvas_hash': str(browser.get('canvas_hash', ''))[:128],
        'webgl_vendor': str(browser.get('webgl_vendor', ''))[:120],
        'webgl_renderer': str(browser.get('webgl_renderer', ''))[:200]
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
        if self.path == '/internal/device-fingerprint/pending':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if size <= 0 or size > 4096:
                    raise ValueError('حجم طلب قائمة التحقق غير صالح')
                raw = self.rfile.read(size)
                verify_bridge_request(raw, self.headers)
                data = json.loads(raw.decode('utf-8'))
                limit = max(1, min(int(data.get('limit', 50)), 50))
                init_device_queue()
                with sqlite3.connect(QUEUE_DB, timeout=20) as conn:
                    conn.row_factory = sqlite3.Row
                    now = int(time.time())
                    conn.execute('DELETE FROM pending_device_fingerprints WHERE created_at < ?', (now - 1800,))
                    rows = conn.execute(
                        'SELECT event_id, telegram_user_id FROM pending_device_fingerprints '
                        'WHERE claimed_at IS NULL ORDER BY created_at LIMIT ?', (limit,)
                    ).fetchall()
                return self.send_json(200, {'ok': True, 'events': [dict(row) for row in rows]})
            except PermissionError as e:
                return self.send_json(401, {'ok': False, 'error': str(e)})
            except ValueError as e:
                return self.send_json(400, {'ok': False, 'error': str(e)})
            except Exception:
                logger.exception('تعذر جلب أحداث التحقق المعلقة')
                return self.send_json(500, {'ok': False, 'error': 'تعذر جلب أحداث التحقق'})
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
            queued = queue_fingerprint_for_central(verified['user_id'], fp)
            # يتولى عامل المركزي سحب النتيجة ومعالجتها تلقائياً؛ لا توجد ضغطة تأكيد ثانية.
            self.send_json(200, {'ok': True, 'telegram_user_id': verified['user_id'], 'queued': True, 'event_id': queued['event_id']})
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
