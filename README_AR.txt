ملفات Mini App الخاصة بمستودع GitHub: bot-maker

محتويات الحزمة:
- mini_app/app.py : صفحة التحقق وخادم Mini App.
- render.yaml : إعداد مرجعي لخدمة Render.

طريقة الرفع إلى GitHub:
1) فك ضغط هذا الملف على الهاتف.
2) افتح مستودع bot-maker في GitHub.
3) ارفع المجلد mini_app كاملاً إلى جذر المستودع، بحيث يصبح المسار:
   bot-maker/mini_app/app.py
4) ارفع ملف render.yaml إلى جذر المستودع أيضاً:
   bot-maker/render.yaml

تنبيه مهم:
- لا ترفع ملفات Kamatera أو main.py أو central.py أو device_config.json إلى هذا المستودع.
- لا تضع أي توكن أو سر داخل GitHub.
- لا تنشئ خدمة Render جديدة من Blueprint لمجرد وجود render.yaml؛ سنربط خدمة Render الحالية بالمستودع ونضبط إعداداتها يدوياً حتى لا ننشئ خدمة مكررة.

إعدادات خدمة Render الحالية:
- Repository: مستودع bot-maker
- Root Directory: mini_app
- Build Command: python -m py_compile app.py
- Start Command: python app.py
- Health Check Path: /healthz

متغيرات البيئة المطلوبة في Render (لا ترسل قيمها في المحادثة):
1) TELEGRAM_BOT_TOKEN
   توكن بوت الصانع المركزي نفسه.
2) DEVICE_FINGERPRINT_SECRET
   يجب أن يطابق حرفياً device_fingerprint_secret داخل device_config.json الذي جهزناه لحزمة Kamatera.
3) CENTRAL_API_URL
   عنوان API العام لخادم Kamatera، دون إضافة /internal/device-fingerprint.
   سنضعه بعد التأكد من عنوان الخادم والمنفذ وإتاحته من الإنترنت.
4) CENTRAL_DEVICE_BRIDGE_SECRET
   يجب أن يطابق حرفياً device_bridge_secret داخل device_config.json.

لا نعتبر الخدمة جاهزة بمجرد ظهور الرابط؛ يجب اختبار /healthz ثم اختبار الربط الفعلي مع Kamatera وفتح Mini App من داخل Telegram.
