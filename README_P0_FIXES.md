# Local Media Agent Studio — نواة P0 المؤمّنة (R02 Implementation)

## 🖥️ الواجهة المرئية (جديدة)
شغّل الجسر ثم افتح في المتصفح:
```
http://127.0.0.1:8787
```
- أول مرة: تظهر بوابة الاقتران — الصق التوكن من الكونسول أو `bridge_token.json` (يُحفظ في المتصفح فقط).
- من اللوحة: إنتاج فيديو/صورة/صوت عربي، مراقبة التقدم والسجلات حيًا، معرض المخرجات، رفع صورة/صوت مرجعي.
- الملف: `web/index.html` — ملف ثابت تخدمه الخدمة نفسها، لا يحتاج أي خادم إضافي.

## بنود التدقيق المغلقة في هذا الإصدار

| البند | الحالة | التنفيذ |
|---|---|---|
| SEC-001 | ✅ | Pairing Token إلزامي (`X-Studio-Token`) + Origin Allowlist صارم + لا `CORS: *` على أي endpoint |
| SEC-002 | ✅ | كل مسارات الحارس الإدارية تتطلب Token وتُسجَّل في `outputs/audit_log.jsonl` مع timestamp/origin/action |
| SEC-003 | ✅ | الحارس يحذّر ويعمل بلا صلاحية Administrator (بدون `-Verb RunAs`) |
| SEC-004 | ✅ | `MAX_BODY_BYTES` → 413، Rate Limiting → 429، سقف وظائف متزامنة = 8 |
| SEC-005 | ✅ | فحص `relative_to` صارم ضد Path Traversal + بث متدفق 64KB + دعم HTTP 206 Range فعلي |
| SEC-006 | ✅ | عزل كامل: `jobs/<job_id>/` يحوي config.json وscenes_plan.json وinputs/ وvoices/ خاصّة بالمهمة |
| DATA-002 | ✅ | ربط حتمي job_id → المخرج عبر `outputs/manifests/<job_id>.json` مع SHA-256 لكل ملف (ورفض ملف تُخترق بصمته) |
| PIPE-001 | ✅ | `lip_sync` يُقرأ من `pipeline.enable_lip_sync` مع سقوط آمن إلى `models.lip_sync` |
| PIPE-002 | ✅ | المفاتيح بلا تنفيذ (`music_bed` وغيرها) عطّلت في config حتى وجود مسار تنفيذ حقيقي — لا ميزات صورية |
| PIPE-004 | ✅ | لا `COQUI_TOS_AGREED=1` آلي: الاستنساخ يتطلب `voices/consent_registry.json` بصيغة أدناه؛ الوضع `offline_strict` يمنع أي مكالمة شبكة صامتة |
| PIPE-005 | ✅ | `-map 0:v:0 -map 1:a:0` صريح في كل عمليات الـ mux |
| PIPE-006 | ✅ | Timeout لكل أوامر FFmpeg (900ث)، طباعة كاملة لرسائل خطأ ComfyUI (`status.messages`)، كود خروج 1 عند الفشل، مسارات POSIX في concat |
| PIPE-007 | ✅ | قراءة `inputs/ref_image.png` و`ref_video.mp4` من مجلد المهمة، تمرير `outputType` (صورة/صوت/فيديو فقط)، حقن `width/height` في كل عقد Latent، والتحقق من أسماء النماذج عبر `GET /object_info` قبل أي إرسال |
| OPS-003 | ✅ | المراقب: سجل JSONL دوّار (10MB)، مراقبة الخدمات الأربع بما فيها Guardian:8788، قاطع دائرة بعد 3 أعطال مع أمري إعادة تشغيل اختياريين من config |

## بنود P0 المتبقية (خارج نطاق هذه النواة)
- `WEB-001..004`: مسارات `server.ts` السحابية وملفات الواجهة (TSX) غير موجودة في هذه الحزمة.
- `OPS-001/002`, `DEV-002/003`: سكربتات `.bat/.ps1` للجهاز — تُحدَّث في مستودع الجهاز مباشرة.

## التركيب على جهازك (F:\LocalMediaAgent)
1. انسخ الملفات الخمسة: `agent_orchestrator.py`, `local_studio_server.py`, `pc_guardian_agent.py`, `supervisor_watchdog.py`, `lma_security.py` + `config.json` المحدّث + مجلد `templates_comfy/`.
2. شغّل `local_studio_server.py` — سيُنشأ Token اقتران تلقائي في `bridge_token.json` ويُطبع في الكونسول مرة واحدة. الصقه مرة واحدة في إعدادات الاستوديو (`X-Studio-Token`).
3. لكل خدمة Token مشترك من نفس الملف (الجسر والحارس يقرأان نفس `config.json`).

## تفعيل استنساخ الصوت (اختياري، بموافقة صريحة)
أنشئ `voices/consent_registry.json`:
```json
{ "consent": true, "subject": "اسمك", "date": "2026-01-01", "source_file": "reference_ar.wav" }
```
بدونه يُرفض الاستنساخ تلقائيًا ويعمل الصوت عبر Piper المحلي فقط.

## الاختبارات
```bash
python -m pytest tests/ -q
```
27 اختبارًا تغطي: رفض 401/403/413/429، عزل المهام، مطابقة SHA-256 ورفض التلاعب،
Path Traversal، Range 206، سجل التدقيق، بوابة الموافقة، حقن الأبعاد، وفحص `/object_info`.

## القواعد الثابتة (لم تُمس)
- لم تُلمس نسخة PyTorch داخل `F:\ComfyUI-0.47.0\...` إطلاقًا.
- خيار تشغيل ComfyUI الصحيح: `--enable-dynamic-vram --reserve-vram 1.0`.
- لا `_comment` داخل ملفات ComfyUI API JSON، والقراءة بـ `encoding="utf-8-sig"`.
