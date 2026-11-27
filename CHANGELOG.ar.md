<div dir="rtl">

[النسخة الإنجليزية](CHANGELOG.md) | [العربية](CHANGELOG.ar.md) · [الرئيسية](README.ar.md) · [دليل المبتدئين والمرجع الكامل](USAGE.ar.md) · [السياسة الأمنية](SECURITY.ar.md)

# سجل التغييرات

### التغييرات الرئيسية وتاريخ الإصدارات لمشروع `Win-wrap` وفق معيار Keep a Changelog والإصدار الدلالي.

---

## `[0.1.0]` - 2026-11-23

أول إصدار تجريبي عام (Beta) من **`Win-wrap`** (`wwrap`) مع توافق خلفي كامل لواجهات `win_sandbox`.

### المزايا المضافة

- **محرك عزل أصلي على ويندوز بدون اعتماديات خارجية**: يجمع بين حاويات التطبيقات خالية الصلاحيات، وكائنات المهام، وأذونات NTFS الدنيا مع إزالة التكرار الأبوي للـ ACLs وقفل تسلسلي موحّد (`_AclPathLock` + Win32 Named Mutex باسم `Local\WinWrapAclGlobal` آمن مع `WAIT_ABANDONED`) يغلق سباقات فقدان تحديث DACL وتوريث `(OI)(CI)` بين الأب والابن تحت التزامن، وحصر المقابض الثلاثة، والمراقبة عبر `WaitForSingleObject` و `TerminateJobObject` وإلغاء `CancelIoEx` في `finally`، وحظر أولي قبل التطبيع (`rc=125`) لبادئات `\??\` و`\\.\` و`\\?\UNC\` و`\\?\Volume` والمسارات النسبية على قرص (`C:foo`) وتدفقات NTFS البديلة (`ADS`، `:stream`)، ورفض `--cwd` الصريح غير الموجود (`rc=125`)، واكتشاف نقاط وصل مجلدات NTFS (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`) باستدعاءات `ctypes` مباشرة (`kernel32` و `advapi32` و `userenv`، 38 دالة مربوطة).
- **واجهة مزدوجة للحزمة، وتحسينات CLI، والتغليف المستقل**: حزمة `win_wrap` (`win-wrap` و `wwrap`) باستيراد لا يعدّل `sys.path` دون حاجة، وتوافق خلفي كامل لـ `win_sandbox` (`import win_sandbox` و `python -m win_sandbox` و `win-sandbox`)، واستيراد كسول للمكتبة القياسية لتسريع إقلاع CLI، ودعم تمرير `stdin` بالأنابيب دون تعليق (`GetFileType` + `PeekNamedPipe`)، ومخرجات UTF-8 تلقائية على الأنابيب في CLI دون اشتراط `PYTHONUTF8`/`PYTHONIOENCODING`، وتلميحات سياقية لرمزي `0xC0000135` و`0xC0000142` (تفرّق بين نقص `--ro-bind` وبين برامج `USER32.dll`/`WinSta0` غير المدعومة كضيف مثل `node.exe`)، ومزامنة تصنيفات بايثون `3.10–3.15` وويندوز `10–11`، وتأكيد التجميد إلى `wwrap.exe` عبر PyInstaller `--onedir` (`17.17 MiB`، `53` ملفا، زمن دافئ `~140 ms` من مضيف `.NET 10` بلا بايثون) أو Nuitka `--standalone`.
- **خادم أدوات JSON-RPC 2.0 مدمج عبر stdio (`--mcp`)**: يوفر `run_sandboxed_python` و `run_sandboxed_process` (مخطط `oneOf` يقبل مصفوفة أو نصا لـ `command`) وأداة الاستكشاف للقراءة فقط `get_sandbox_policy` (تُظهر `python_available` والجذور والافتراضيات والسقوف دون كشف `env`)، مع حقلي `duration_ms` و `sandbox_error` بجانب `isError`، وخيار `--python <path>` لتشغيل `run_sandboxed_python` داخل `wwrap.exe --mcp` المجمّد (مع إخفائها والرفض الوقائي `rc=125` + `sandbox_error: true` عند غيابه)، وفشل مغلق عند غياب `--ro-bind` / `--bind`، وتطبيع موحد لمسارات DOS 8.3 وحظر `\??\` و`ADS` و`C:foo` ونقاط الوصل، وفرض السقوف العليا (`--mem` و `--timeout` و `--max-procs`)، وتوصية `--isolate-session` للعزل الصارم بين النداءات (مع تعافٍ تلقائي لمرة واحدة لـ `_PROFILE` عند `Win32 error 2` بعد `--cleanup` خارجي، وتلميح تشخيصي لخطأ `venv` `rc=101` مع `max_processes=1`).
- **اكتشاف جذور المفسّر، ومرآة `py_mirror` الخفيفة، وتجمع الجلسات المؤقتة ومسارات التسريع**: يدعم `%LOCALAPPDATA%` (`pymanager`) و `C:\` المخصصة عبر مرآة `%LOCALAPPDATA%\win_wrap\py_mirror` الخفيفة (تستبعد `Lib\site-packages` افتراضيا، وتضمها عند `WIN_WRAP_MIRROR_SITE_PACKAGES=1`، مع حفظ `Lib\__pycache__` وتواريخ الملفات) والبيئات الوهمية `venv` (عبر تثبيت عدّاد المراجع مسبقا، وتنسيق `os.replace` مع `_AclPathLock`، ونسخ احتياطية متينة لـ `pyvenv.cfg` تحت قفل عبر العمليات في `STATE_DIR\venv_cfg_backups` واستردادها بعد التعطل)، وتجمع خلفي لهويات `isolate_session` لمرة واحدة (`WIN_WRAP_DISABLE_SESSION_POOL=1` لتعطيله، وتوحيد قفل `_RECORDS_IO_LOCK`، وسحب فوري للأذونات وتفريغ عند `cleanup_sandbox`/`atexit`)، ومسارات `_ENV_DIRS_CACHE` / `_GRANTED` / `_EXE_RESOLVE_CACHE` وكتابة stdin الصغير فوريا، وتنقية `_base_env` (مع حصر متغيرات الحزم العلمية داخل `run_python_core`) وتنقية تحذيرات بدء التشغيل في بايثون 3.14/3.15.
- **سجلات حالة متينة وأدوات تحقق محمولة**: حفظ السجلات في `%LOCALAPPDATA%\win_wrap` (`%TEMP%` بديلا) وتنظيف `cleanup_sandbox`، مع [run_win_sandbox_check.py](run_win_sandbox_check.py) (188 فحصا) و [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (17 سيناريو) و [RUN_ME.bat](RUN_ME.bat) (`--all-pythons` و `--no-pause`).
- **حوكمة المشروع والتوثيق الثنائي المطابق**: ترخيص MIT، وسير عمل CI، وقوالب البلاغات، و `14` ملف توثيق ثنائي اللغة (إنجليزي وعربي RTL متقن، يشمل أمثلة Node.js و C# و Go و Rust و C++ عبر `CreateProcessW`).

### الحدود المعروفة ومصفوفة التحقق

| البيئة المختبرة (حساب عادي بدون صلاحيات مسؤول) | النتيجة المؤكدة | الملاحظات الرئيسية |
| ---: | :--- | :--- |
| **ويندوز 11 (`x64`، `Python 3.13.15`، `%LOCALAPPDATA%`)** | **`188/188`** + **`17/17`** (`13.4s`) | نجاح `30/30` في ضغط `venv` و`12/12` في مسار عربي مع `.venv` متداخل عبر 4 خيوط بصفر SIDs يتيمة؛ `4` عمال متوازين `79.5ms`؛ `24.79 calls/s` (`--mcp`، `11.79 MB` خاص)؛ `wwrap.exe --onedir` `17.17 MiB` / `~140 ms` دافئ من `.NET 10`؛ تحقق Node.js v24 كمضيف `--mcp` خارجي (`node.exe` كضيف يفشل بـ `0xC0000142` عبر `USER32.dll`) |
| **ويندوز 10 (`x64`، 7 تثبيتات `3.10.11–3.15.2`، تشغيل سابق)** | **`165/165`** (`26–32s`) + **`17/17`** (`21.0–23.6s`) | عملت جميع مسارات `C:\` المخصصة و `pymanager` (`3.15.2`) بكفاءة بعد `py_mirror` ومسارات التسريع الدافئة |

- تتطلب بيئات `venv` على ويندوز القيمة `max_processes >= 2` (`max_processes=1` يعيد الرمز `101`).
- يغطي العزل عمليات وضع المستخدم فقط؛ وتخضع ثغرات النواة أو القنوات الجانبية لسياسة [SECURITY.ar.md](SECURITY.ar.md).

</div>
