# ProofLayer Phase 31 — استئناف جاهزية النشر المرحلي (تجريبي فقط)

**نقطة البداية:** المرحلة 30 اجتازت الاختبارات العملية التي قدمها المستخدم: المصادقة والجلسات وعزل A/B وHTTPS وتعطل/تعافي PostgreSQL؛ صورة Backend أعطت صفر نتائج Trivy بتاريخ 2026-11-10.

## ما أضيف في هذه النسخة

- `phase31/compose.phase31.yml`: نسخة معزولة من إعداد المرحلة 30، بصور مرحلة 31، ومنفذ HTTPS محلي فقط، وقاعدة PostgreSQL مؤقتة داخل tmpfs بلا منفذ خارجي.
- `phase31/Dockerfile.backend`: نفس بناء المرحلة 30 متعدد المراحل المعتمد في الاختبارات السابقة (لا يتم اعتماد الصورة الجديدة دون اختبار Docker جديد).
- `scripts/run-phase31-staging-rehearsal.py`: يعيد اختبار مصادقة المستأجرين، العقود، الجلسات، HTTPS، جاهزية الخدمة والتعافي من انقطاع PostgreSQL، ويضيف **pg_dump → pg_restore إلى قاعدة بيانات تجريبية ثانية** مع فحص عدد المستأجرين والعقود وRLS والسياسات والجلسات الملغاة والمنتهية.
- `scripts/phase31_image_audit.py`: يفحص الصور الثلاث منفصلة باستخدام Trivy ويحفظ التقارير محليًا في `phase31/local-reports/`. يوضح أن ثغرات صورة PostgreSQL/Caddy لا تغطيها نتيجة Backend.
- `tests/test_phase31_staging_rehearsal.py`: اختبارات ثبات إعدادات الحماية وعدم الوصول إلى قواعد الإنتاج.

## ما تم اختباره هنا

`PYTHONPATH=src python -m unittest discover -s tests -q`: **362 tests — OK** على Linux، بدون Docker. هذه اختبارات برمجية، وليست إثباتًا لنجاح تشغيل صورة Docker الجديدة.

## المطلوب على Windows — PowerShell داخل مجلد ProofLayer_Phase31

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase31-staging-rehearsal.py --ack-disposable
python scripts/phase31_image_audit.py
```

توقع علامات النجاح:

```
PASS PHASE31_DISPOSABLE_TENANT_AUTH_HTTPS
PASS PHASE31_DISPOSABLE_PGDUMP
PASS PHASE31_DISPOSABLE_BACKUP_RESTORE_RLS
PASS PHASE31_ALPINE_CADDY_MONITORING_SMOKE
```

التشغيل يفترض أن المنفذ 18443 متاح وألا تشغل المرحلتين 30 و31 بالتزامن. يتطلب الفحص الأخير Trivy، وقد ينزّل بيانات فحص أو صورًا من الشبكة. لا تُرسل ملفات تقارير الأمان دون مراجعة محتواها. اختبارات التأهيل لا تتصل بأي قاعدة أصلية.

## شروط غير مكتملة قبل Staging حقيقي أو الإنتاج

1. تثبيت صور Caddy/PostgreSQL/Python بصيغ `@sha256` **بعد التحقق من Digest الحقيقي حسب المنصة**، وإعادة اختبارات النشر. لم نخترع قيم Digest أو ندرجها دون تحقق.
2. قراءة تقارير الثغرات الفعلية للصور الثلاث وتقييم نتائج الثنائيات المضمنة مثل `gosu`، والمعالجة أو قبول المخاطر موثقًا.
3. بناء صورة التطبيق نفسها دون bind mounts من بيئة المطور مع سياسة أسرار مستقلة وTLS موثوق؛ حزمة المرحلة 31 الحالية لا تزال للتجارب.
4. استعادة نسخة احتياطية **مستمرة** خارج حاوية الاختبار وسياسة احتفاظ وتشفير واستعادة في بيئة Staging منفصلة؛ تمرين tmpfs ليس بديلاً.
5. إعداد خطة rollback والتحقق من صلاحيات البيانات والمراقبة والموافقة البشرية على أي ترحيل قاعدة بيانات.
6. ملف `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql` غير معتمد ولم يتم تشغيله.

**لا تنفذ `docker compose down -v` ولا توجّه الاختبارات إلى PostgreSQL إنتاجي.**
