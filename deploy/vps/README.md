# ProofLayer على خادم VPS (Ubuntu 24.04) — المرحلة 224

حزمة تركيب تحلّ محل حزمة المرحلة 218 المفقودة. تشغّل ProofLayer (`pilot-github`) كخدمة systemd معزولة،
على `127.0.0.1` فقط، مع SQLite وشاهد C03 في مجلد منفصل، ونسخ احتياطي يومي، وHTTPS عبر Caddy.

> ⚠️ الحالة الرسمية: **ليس جاهزاً للإنتاج**. اعرضه على العميل كنسخة **تجريبية**، ولا تضع بيانات حساسة حقيقية.

## ما الذي يُفتح للإنترنت؟

| المنفذ | ماذا | مفتوح؟ |
|---|---|---|
| 22 | دخولك أنت بـ SSH (مفتاح فقط، بدون كلمة سر) | ✅ |
| 80 / 443 | Caddy: يحوّل إلى HTTPS، ويوصل فقط إلى واجهة العقود ولوحة التحكم (8080) | ✅ |
| 8080 / 8081 / 8082 | ProofLayer الداخلي | ❌ مغلق (loopback فقط + جدار الحماية) |

## الملفات

| الملف | عمله |
|---|---|
| `make-release.py` | يصنع ملف الإصدار على جهازك (`dist/prooflayer-release-<v>.tar.gz`) |
| `harden.sh` | الخطوة 1: تحديثات، تحديثات أمنية تلقائية، SSH بالمفتاح فقط، جدار حماية، fail2ban |
| `install.sh` | الخطوة 2: مستخدم خدمة، مفاتيح، أسرار عشوائية، خدمة systemd، نسخ احتياطي يومي |
| `https-caddy.sh` | الخطوة 3: HTTPS بشهادة مجانية (يحتاج نطاقاً) |
| `verify.sh` | الخطوة 4: يتحقق من كل شيء ويكتب تقريراً |
| `container-test.sh` | تجربة مجانية في حاوية Docker قبل استئجار الخادم |
| `backup.py` + `prooflayer-backup.*` | نسخة يومية مُتحقَّق منها + نسخة من سجل الشاهد، يحتفظ بآخر 14 |

لا يُكتب فوق المفاتيح أو الأسرار أو القاعدة أو سجل الشاهد أبداً عند إعادة التشغيل.

## أ. على جهازك (Windows) — قبل الاستئجار

```
set PYTHONPATH=src
python deploy\vps\make-release.py
docker run --rm -v "%cd%\dist:/dist:ro" ubuntu:24.04 bash -c "tar -xzf /dist/prooflayer-release-0.7.0.tar.gz -C /root && bash /root/prooflayer-release-0.7.0/deploy/vps/container-test.sh"
```
المتوقع في الآخر: `RESULT: PASS` (بعض الفحوص `SKIP` طبيعي داخل الحاوية).

## ب. على الخادم

1. انسخ الإصدار إلى الخادم (من جهازك):
   ```
   scp dist\prooflayer-release-0.7.0.tar.gz root@SERVER_IP:/root/
   ssh root@SERVER_IP
   ```
2. على الخادم:
   ```
   cd /root && tar -xzf prooflayer-release-0.7.0.tar.gz && cd prooflayer-release-0.7.0
   bash deploy/vps/harden.sh
   ```
   ⚠️ **لا تغلق نافذة SSH الحالية.** افتح نافذة جديدة وجرّب `ssh root@SERVER_IP`. إذا دخلت، أكمل.
3. التركيب:
   ```
   bash deploy/vps/install.sh
   nano /etc/prooflayer/prooflayer.env      # ضع بيانات GitHub (App مفضّل، أو GITHUB_TOKEN محدود)
   systemctl restart prooflayer
   bash deploy/vps/verify.sh
   ```
4. بعد شراء النطاق وإضافة سجل DNS من نوع A يشير إلى IP الخادم:
   ```
   bash deploy/vps/https-caddy.sh proof.example.com you@example.com
   bash deploy/vps/verify.sh proof.example.com
   ```

## أوامر مفيدة

| الهدف | الأمر |
|---|---|
| حالة الخدمة | `systemctl status prooflayer` |
| آخر السجلات | `journalctl -u prooflayer -n 50` |
| رمز المشرف (لا تشاركه) | `grep ADMIN_TOKEN /etc/prooflayer/prooflayer.env` |
| نسخة احتياطية الآن | `systemctl start prooflayer-backup` |
| تنزيل النسخ إلى جهازك | `scp -r root@SERVER_IP:/var/lib/prooflayer/backups .` |
| ترقية لإصدار جديد | انسخ الإصدار الجديد، ثم `bash deploy/vps/install.sh` و`verify.sh` |

## حدود معروفة (صادقة)
- **C03:** الشاهد في مجلد منفصل على **نفس الخادم** → `IMPLEMENTED_LOCAL`. يكتمل بشاهد على خادم ثانٍ، ومع رفع
  `PROOFLAYER_WITNESS_MIN_EVENTS` دورياً إلى العدد الذي يطبعه `verify.sh` (احفظه **خارج** الخادم).
- استرجاع نسخة احتياطية أقدم من سجل الشاهد **يُرفض عند التشغيل** (`ledger_rollback`)، وهذا مقصود. إجراء استرجاع
  رسمي يعرف الشاهد لم يُبنَ بعد.
- المنفذ 8081 (MCP للوكلاء) غير منشور. ربط وكيل من خارج الخادم يحتاج قراراً وتصميماً (C04/C05 mTLS).
- النسخ الاحتياطية على نفس الخادم؛ نزّلها إلى جهازك بانتظام.
- Caddy من المستودع الرسمي؛ افحصه بـ Trivy على الخادم قبل العرض على العميل.
