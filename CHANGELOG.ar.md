<div dir="rtl">

[النسخة الإنجليزية](CHANGELOG.md) | [العربية](CHANGELOG.ar.md) · [الرئيسية](README.ar.md) · [دليل المبتدئين والمرجع الكامل](USAGE.ar.md) · [السياسة الأمنية](SECURITY.ar.md)

# سجل التغييرات

### التغييرات الرئيسية وتاريخ الإصدارات لمشروع `Win-wrap` وفق معيار Keep a Changelog والإصدار الدلالي.

---

## `[0.1.2]` - 2026-12-07

إصدار تصحيحي أمني وصيانة لـ **`Win-wrap`** (`wwrap`) متوافق عكسيا بالكامل مع الحفاظ على صفر اعتماديات خارجية و39 دالة Win32 مربوطة.

### الأمان وبروتوكول MCP

- **إصلاح حراسة `command[0]` بقاعدة أعمق جذر مطابق (`longest-prefix`) وحسم التساوي بالفشل المغلق (`_mcp_validate_command`)**: عند تداخل جذور `--ro-bind` ومجلدات الكتابة (`--bind` / `write_dirs` / `cwd`)، يعود القرار إلى أعمق جذر مطابق بعد التطبيع؛ فإذا كان أعمق جذر مطابق قابلا للكتابة — أو تساوى عمق جذر الكتابة وجذر القراءة (`max_writable_depth >= max_ro_depth`) — يُرفض التنفيذ فورا قبل أي تعديل ACL. يغلق هذا الثغرة في إعدادات Cursor و VS Code (`--ro-bind ${workspaceFolder}` مع `--bind ${workspaceFolder}\.sandbox_scratch`) مع السماح بمجلد قراءة فقط متداخل صراحة داخل مجلد كتابة.
- **تحذير بدء التشغيل للوضع المشترك في `--mcp` على `stderr`**: عند تشغيل `--mcp` بدون `--isolate-session`، يطبع الخادم تحذيرا مرة واحدة عند الإقلاع على `stderr` فقط (دون مس `stdout`) ينبّه إلى بقاء أذونات القراءة حتى `wwrap --cleanup` ويوصي بـ `--isolate-session` (الذي سيصبح الافتراضي لـ `--mcp` في `v0.2.0`).
- **رفض مصفوفات JSON-RPC Batch لمواصفة MCP `2025-06-18`**: يتعقّب `_mcp_serve` نسخة البروتوكول المتفاوض عليها ويرفض مصفوفات الـ batch (`isinstance(msg, list)`) برمز `-32600` (`Invalid Request`) عند التفاوض على `2025-06-18` فأحدث، مع الإبقاء على دعم الـ batch للنسخ الأقدم (`2025-03-26` و `2024-11-05`).

### الاختبارات والـ CI والإصدارات الآلية والتغليف

- **6 اختبارات regression جديدة (`202` فحص في [tests/test_win_sandbox.py](tests/test_win_sandbox.py))**: 3 اختبارات `longest-prefix` لـ `command[0]` (كتابة داخل قراءة -> مرفوض؛ قراءة داخل كتابة -> مسموح؛ تساوٍ في نفس المجلد -> مرفوض)، واختبار تحذير `stderr` ونقاء `stdout`، واختبار رفض batch في `2025-06-18`، واختبار حي `4g)` في الجزء B يؤكد أن إنشاء `junction` داخل `--bind` يشير إلى `%USERPROFILE%` لا يمرّر وراثة `SetNamedSecurityInfoW` إلى `%USERPROFILE%` في استدعاء لاحق.
- **مرونة الجزء B و B-MCP**: تغليف خطوات التهيئة (بما فيها إنشاء canary في `%USERPROFILE%`) وكل سيناريو حي داخل `try/except` بحيث تتحول أي أخطاء بيئية غير متوقعة إلى `FAIL` واضح ويستمر التشغيل حتى طباعة سطر الملخص `Result: PASS=... FAIL=... SKIP=...` دائما دون انهيار بـ traceback.
- **تقوية CI وإضافة Release Workflow آلي**: توسيع [.github/workflows/ci.yml](.github/workflows/ci.yml) ليشمل `windows-2022` بجانب `windows-latest` وتشغيل [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (`17` سيناريو) آليا؛ وإضافة [.github/workflows/release.yml](.github/workflows/release.yml) عند وسم `v*` لتجميد `wwrap.exe` (`--onedir`) وضغطه في ZIP مع `SHA256SUMS.txt` وإصدار شهادة إثبات مصدر البناء عبر `actions/attest@v4` ونشر GitHub Release تلقائيا.
- **تنظيف التغليف وفق PEP 639**: تحديث [pyproject.toml](pyproject.toml) إلى `setuptools>=77.0.0` و `license = "MIT"` و `license-files = ["LICENSE"]` (مع إزالة تصنيف `License ::` المهمل)، واختصار [setup.py](setup.py) إلى `setup()` فارغ لمنع تكرار البيانات الوصفية.
- **توحيد وتنقيح التوثيق (EN و AR)**: توحيد العدد الدقيق لـ 39 دالة Win32 في جميع الملفات، والتوضيح الصريح لدور [tests/test_win_sandbox.py](tests/test_win_sandbox.py) (`202` فحص) مقابل المشغّل التشخيصي [run_win_sandbox_check.py](run_win_sandbox_check.py)، وتوضيح معاملات `keyword-only` (`*`) في `USAGE`، وجعل [WIN_SANDBOX.ar.md §8](WIN_SANDBOX.ar.md#8-النتائج-المخبرية-بعد-التسريع-على-ويندوز-10-و-11) المصدر الوحيد لأرقام القياس التفصيلية، وتحسين بنية `SECURITY` و`WIN_SANDBOX §5`، وتثبيت خارطة طريق `v0.2.0` و`v0.3.0`.

---

## `[0.1.1]` - 2026-11-27

إصدار تحصين أمني وصيانة لـ **`Win-wrap`** (`wwrap`) مع الحفاظ على صفر اعتماديات خارجية وسرعة المحرك.

### الإصلاحات والتحصينات الأمنية

- **تقييد صارم لـ `command[0]` وفحص ترويسة PE (`MZ`) في وضع `--mcp` (`run_sandboxed_process`)**: يتحقّق الخادم قبل أي منح ACL من أن الملف التنفيذي يبدأ بترويسة `b"MZ"` صالحة، ويرفض أي ملف داخل مجلدات الكتابة (`rw_roots` / `write_dirs` / `cwd`) ما لم يكن مصرحاً له صراحةً بالقراءة عبر `--ro-bind`، ويحصر `command[0]` وكافة مخرجات `_exe_roots()` داخل مجلدات النظام الموثوقة (`SystemRoot\System32` و `SystemRoot\SysWOW64` و `SystemRoot` المباشر) أو مجلدات `--ro-bind` المسموحة أو مسار بايثون المعتمد (`--python` / بايثون المضيف).
- **إغلاق فخ `pyvenv.cfg` المزوّر بدفاع متعدد الطبقات**: ترفض `_python_roots()` أي `pyvenv.cfg` أو `home` رمزي، وتفحص المسارات الخام (`\??\` و`ADS` و`C:foo`)، وتشترط وجود ملف تنفيذي بايثون PE صالح (`b"MZ"`) داخل `home`، كما يفرض وضع `--mcp` سقف `_allowed_exe_roots` على كافة الجذور لرفض أي `pyvenv.cfg` يشير إلى مجلد حساس داخل `%USERPROFILE%` (`rc=125` / `Invalid arguments`) قبل أي تعديل لأذونات NTFS.
- **سحب الصلاحيات الجديدة عند فشل الإطلاق حتى في الوضع المشترك**: يتعقّب `_AclManager` الأذونات الجديدة (`newly_granted`) ويسحبها فوراً عبر `rollback_newly_granted()` عند فشل `CreateProcessW` أو ما قبله لمنع بقاء أي أذونات يتيمة حتى عند `isolate_session=False`.
- **تحويل الجذور المحمية إلى الفشل المغلق الحقيقي (`GetWindowsDirectoryW`)**: تسترجع `_cached_env_dirs()` مسار `SystemRoot` عبر Win32 `GetWindowsDirectoryW` (39 دالة Win32 مربوطة) عند غياب متغيرات البيئة، وترفض فوراً بـ `SandboxError` عند فقدان `USERPROFILE` أو تعذر تحديد `SystemRoot`.
- **اختبارات استغلال أمنية وتحديث GitHub Actions CI**: إضافة 8 فحوصات وحدة واختبارات استغلال حية لـ MCP (**`196/196`** فحصاً في [tests/test_win_sandbox.py](tests/test_win_sandbox.py) عبر المشغّل [run_win_sandbox_check.py](run_win_sandbox_check.py))، مع تليين حدود زمن `7a`/`7b` على خوادم CI المشتركة فقط (مع إبقاء `100ms`/`500ms` محلياً) وتحديث CI إلى `actions/checkout@v6` و`actions/setup-python@v6` و`FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true`.

### مصفوفة التحقق المؤكدة للإصدار `0.1.1` (حسابات مستخدم عادي)

مؤكّد بنتيجة **`196/196`** + **`17/17`** على **ويندوز 11 (`x64`، `Python 3.13.15`)** وعبر **7 تثبيتات لبايثون على ويندوز 10 (`3.10.11`–`3.15.2`)** — راجع **[WIN_SANDBOX.ar.md §8](WIN_SANDBOX.ar.md#8-النتائج-المخبرية-بعد-التسريع-على-ويندوز-10-و-11)** لكامل جداول القياسات.

---

## `[0.1.0]` - 2026-11-23

أول إصدار تجريبي عام (Beta) من **`Win-wrap`** (`wwrap`) مع توافق خلفي كامل لواجهات `win_sandbox`.

### المزايا المضافة

- **محرك عزل أصلي على ويندوز بدون اعتماديات خارجية**: يجمع بين حاويات التطبيقات خالية الصلاحيات، وكائنات المهام، وأذونات NTFS الدنيا مع إزالة التكرار الأبوي للـ ACLs وقفل تسلسلي موحّد (`_AclPathLock` + Win32 Named Mutex باسم `Local\WinWrapAclGlobal` آمن مع `WAIT_ABANDONED`) يغلق سباقات فقدان تحديث DACL وتوريث `(OI)(CI)` بين الأب والابن تحت التزامن، وحصر المقابض الثلاثة، والمراقبة عبر `WaitForSingleObject` و `TerminateJobObject` وإلغاء `CancelIoEx` في `finally`، وحظر أولي قبل التطبيع (`rc=125`) لبادئات `\??\` و`\\.\` و`\\?\UNC\` و`\\?\Volume` والمسارات النسبية على قرص (`C:foo`) وتدفقات NTFS البديلة (`ADS`، `:stream`)، ورفض `--cwd` الصريح غير الموجود (`rc=125`)، واكتشاف نقاط وصل مجلدات NTFS (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`) باستدعاءات `ctypes` مباشرة (`kernel32` و `advapi32` و `userenv`، توسّعت إلى 39 دالة مربوطة بدءا من `0.1.1`).
- **واجهة مزدوجة للحزمة، وتحسينات CLI، والتغليف المستقل**: حزمة `win_wrap` (`win-wrap` و `wwrap`) باستيراد لا يعدّل `sys.path` دون حاجة، وتوافق خلفي كامل لـ `win_sandbox` (`import win_sandbox` و `python -m win_sandbox` و `win-sandbox`)، واستيراد كسول للمكتبة القياسية لتسريع إقلاع CLI، ودعم تمرير `stdin` بالأنابيب دون تعليق (`GetFileType` + `PeekNamedPipe`)، ومخرجات UTF-8 تلقائية على الأنابيب في CLI دون اشتراط `PYTHONUTF8`/`PYTHONIOENCODING`، وتلميحات سياقية لرمزي `0xC0000135` و`0xC0000142` (تفرّق بين نقص `--ro-bind` وبين برامج `USER32.dll`/`WinSta0` غير المدعومة كضيف مثل `node.exe`)، ومزامنة تصنيفات بايثون `3.10–3.15` وويندوز `10–11`، وتأكيد التجميد إلى `wwrap.exe` عبر PyInstaller `--onedir` (`17.17 MiB`، `53` ملفا، زمن دافئ `~140 ms` من مضيف `.NET 10` بلا بايثون) أو Nuitka `--standalone`.
- **خادم أدوات JSON-RPC 2.0 مدمج عبر stdio (`--mcp`)**: يوفر `run_sandboxed_python` و `run_sandboxed_process` (مخطط `oneOf` يقبل مصفوفة أو نصا لـ `command`) وأداة الاستكشاف للقراءة فقط `get_sandbox_policy` (تُظهر `python_available` والجذور والافتراضيات والسقوف دون كشف `env`)، مع حقلي `duration_ms` و `sandbox_error` بجانب `isError`، وخيار `--python <path>` لتشغيل `run_sandboxed_python` داخل `wwrap.exe --mcp` المجمّد (مع إخفائها والرفض الوقائي `rc=125` + `sandbox_error: true` عند غيابه)، وفشل مغلق عند غياب `--ro-bind` / `--bind`، وتطبيع موحد لمسارات DOS 8.3 وحظر `\??\` و`ADS` و`C:foo` ونقاط الوصل، وفرض السقوف العليا (`--mem` و `--timeout` و `--max-procs`)، وتوصية `--isolate-session` للعزل الصارم بين النداءات (مع تعافٍ تلقائي لمرة واحدة لـ `_PROFILE` عند `Win32 error 2` بعد `--cleanup` خارجي، وتلميح تشخيصي لخطأ `venv` `rc=101` مع `max_processes=1`).
- **اكتشاف جذور المفسّر، ومرآة `py_mirror` الخفيفة، وتجمع الجلسات المؤقتة ومسارات التسريع**: يدعم `%LOCALAPPDATA%` (`pymanager`) و `C:\` المخصصة عبر مرآة `%LOCALAPPDATA%\win_wrap\py_mirror` الخفيفة (تستبعد `Lib\site-packages` افتراضيا، وتضمها عند `WIN_WRAP_MIRROR_SITE_PACKAGES=1`، مع حفظ `Lib\__pycache__` وتواريخ الملفات) والبيئات الوهمية `venv` (عبر تثبيت عدّاد المراجع مسبقا، وتنسيق `os.replace` مع `_AclPathLock`، ونسخ احتياطية متينة لـ `pyvenv.cfg` تحت قفل عبر العمليات في `STATE_DIR\venv_cfg_backups` واستردادها بعد التعطل)، وتجمع خلفي لهويات `isolate_session` لمرة واحدة (`WIN_WRAP_DISABLE_SESSION_POOL=1` لتعطيله، وتوحيد قفل `_RECORDS_IO_LOCK`، وسحب فوري للأذونات وتفريغ عند `cleanup_sandbox`/`atexit`)، ومسارات `_ENV_DIRS_CACHE` / `_GRANTED` / `_EXE_RESOLVE_CACHE` وكتابة stdin الصغير فوريا، وتنقية `_base_env` (مع حصر متغيرات الحزم العلمية داخل `run_python_core`) وتنقية تحذيرات بدء التشغيل في بايثون 3.14/3.15.
- **سجلات حالة متينة وأدوات تحقق محمولة**: حفظ السجلات في `%LOCALAPPDATA%\win_wrap` (`%TEMP%` بديلا) وتنظيف `cleanup_sandbox`، مع [run_win_sandbox_check.py](run_win_sandbox_check.py) (188 فحصا) و [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (17 سيناريو) و [RUN_ME.bat](RUN_ME.bat) (يشغّل `run_win_sandbox_check.py --all-pythons` تلقائيا مع خيار `--no-pause`).
- **حوكمة المشروع والتوثيق الثنائي المطابق**: ترخيص MIT، وسير عمل CI، وقوالب البلاغات، و `14` ملف توثيق ثنائي اللغة (إنجليزي وعربي RTL متقن، يشمل أمثلة Node.js و C# و Go و Rust و C++ عبر `CreateProcessW`).

### الحدود المعروفة ومصفوفة التحقق

| البيئة المختبرة (حساب عادي بدون صلاحيات مسؤول) | النتيجة المؤكدة | الملاحظات الرئيسية |
| ---: | :--- | :--- |
| **ويندوز 11 (`x64`، `Python 3.13.15`، `%LOCALAPPDATA%`)** | **`188/188`** + **`17/17`** (`13.4s`) | نجاح `30/30` في ضغط `venv` و`12/12` في مسار عربي مع `.venv` متداخل عبر 4 خيوط بصفر SIDs يتيمة؛ `4` عمال متوازين `79.5ms`؛ `24.79 calls/s` (`--mcp`، `11.79 MB` خاص)؛ `wwrap.exe --onedir` `17.17 MiB` / `~140 ms` دافئ من `.NET 10`؛ تحقق Node.js v24 كمضيف `--mcp` خارجي (`node.exe` كضيف يفشل بـ `0xC0000142` عبر `USER32.dll`) |
| **ويندوز 10 (`x64`، 7 تثبيتات `3.10.11–3.15.2`، تشغيل سابق)** | **`165/165`** (`26–32s`) + **`17/17`** (`21.0–23.6s`) | عملت جميع مسارات `C:\` المخصصة و `pymanager` (`3.15.2`) بكفاءة بعد `py_mirror` ومسارات التسريع الدافئة |

- تتطلب بيئات `venv` على ويندوز القيمة `max_processes >= 2` (`max_processes=1` يعيد الرمز `101`).
- يغطي العزل عمليات وضع المستخدم فقط؛ وتخضع ثغرات النواة أو القنوات الجانبية لسياسة [SECURITY.ar.md](SECURITY.ar.md).

</div>
