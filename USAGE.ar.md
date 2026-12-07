<div dir="rtl">

[النسخة الإنجليزية](USAGE.md) | [العربية](USAGE.ar.md) · [الرئيسية](README.ar.md) · [دليل الدمج والـ MCP](INTEGRATION_HOOKS_WIN.ar.md) · [المعمارية التقنية](WIN_SANDBOX.ar.md) · [السياسة الأمنية](SECURITY.ar.md)

# دليل الاستخدام للمبتدئين والمطورين `Win-wrap` (`wwrap`) — الإصدار `v0.1.2`

### شرح عملي خطوة بخطوة للمستخدم الجديد: التحقق من جهاز ويندوز، والتثبيت أو تحميل `wwrap.exe` بدون بايثون، واستخدام خيارات الطرفية ومكتبة بايثون و `--mcp`، وحل المشكلات الشائعة.

> [!NOTE]
> هل تبحث عن تفاصيل Win32 العميقة، والأقنعة الست عشرية للأذونات (`0xFF` و `0x001200A9` و `0x001301FF`)، وبنية مرآة `py_mirror`، أو كامل جداول القياسات عبر 8 بيئات؟ راجع **[WIN_SANDBOX.ar.md](WIN_SANDBOX.ar.md)** (و**[WIN_SANDBOX.md](WIN_SANDBOX.md)**) و**[SECURITY.ar.md](SECURITY.ar.md)**.

---

## المحتويات

1. [الجزء الأول: البدء خطوة بخطوة للمبتدئين](#الجزء-الأول-البدء-خطوة-بخطوة-للمبتدئين)
2. [الجزء الثاني: واجهة بايثون وأعلام الطرفية الأساسية](#الجزء-الثاني-واجهة-بايثون-وأعلام-الطرفية-الأساسية)
3. [الجزء الثالث: طرق الدمج و 5 أمثلة تطبيقية جاهزة](#الجزء-الثالث-طرق-الدمج-و-5-أمثلة-تطبيقية-جاهزة)
4. [الجزء الرابع: رموز الخروج وحل المشكلات الشائعة](#الجزء-الرابع-رموز-الخروج-وحل-المشكلات-الشائعة)

---

## الجزء الأول: البدء خطوة بخطوة للمبتدئين

### 1.1 المتطلبات

| المتطلب | المدعوم والمؤكّد | ملاحظات |
| ---: | :--- | :--- |
| **نظام التشغيل** | **ويندوز 10** و**ويندوز 11 (`x64`)** | يعمل بحساب مستخدم قياسي عادي بدون صلاحيات مسؤول |
| **لغة بايثون** | **بايثون `3.10` إلى `3.15`** (`>= 3.10`، 64-بت، قياسية فقط) | صفر حزم خارجية؛ يدعم `%LOCALAPPDATA%` و `C:\` المخصصة و `venv` |
| **أجهزة المستخدم النهائي** | **لا تتطلب بايثون إطلاقا** عند استخدام `wwrap.exe` | استخدم النسخة الجاهزة من Releases أو جمّعها مرة واحدة |

---

### 1.2 الخطوة 1: التنزيل والتحقق من جهازك

1. انسخ المستودع (`git clone ...`) أو فك ضغط أرشيف المشروع في مجلد مخصص (مثل `C:\tools\win-wrap`).
2. تأكد من جاهزية جهازك بحساب مستخدم عادي بالضغط مرتين على **[RUN_ME.bat](RUN_ME.bat)** أو تشغيل:

<div dir="ltr">

```powershell
python -B tests/test_win_sandbox.py
```

</div>

- يكتشف **[RUN_ME.bat](RUN_ME.bat)** جميع نسخ بايثون `3.10–3.15` المثبتة على ويندوز (حتى بدون `PATH`) ويكتب تقارير منقّحة مؤقتة (`win_sandbox_report_py<XY>.txt` / `win_sandbox_field_report_py<XY>.txt`)؛ مرّر `--no-pause` في CI والسكربتات.
- النتيجة المتوقعة هي **`Result: PASS=202  FAIL=0  SKIP=0`** من ملف الاختبارات **[tests/test_win_sandbox.py](tests/test_win_sandbox.py)** (الذي ينفّذه أيضا المشغّل التشخيصي **[run_win_sandbox_check.py](run_win_sandbox_check.py)**) و**`PASS=17  FAIL=0  SKIP=0`** من **[run_win_sandbox_field_test.py](run_win_sandbox_field_test.py)**.
- على لينكس أو ماك، يطبع `tests/test_win_sandbox.py` و `run_win_sandbox_check.py` رسالة `SKIP` ويخرجان نظيفا برمز `0`.

---

### 1.3 الخطوة 2: اختر طريقة التثبيت المناسبة

#### الخيار أ: التثبيت القياسي (`pip install .`)

<div dir="ltr">

```powershell
pip install .
```

</div>

يثبت أوامر الطرفية القصيرة (`wwrap` و `win-wrap` و `win-sandbox`) مع حزمة `win_wrap` (واسم التوافق الخلفي `win_sandbox`).

#### الخيار ب: التشغيل المحمول بدون تثبيت (`PYTHONPATH=lib`)

شغّل مباشرة من مجلد المشروع دون تعديل بيئة بايثون على الجهاز:

<div dir="ltr">

```powershell
$env:PYTHONPATH = "lib"
python -m win_wrap --mem 256 --timeout 10 -- cmd.exe /c "echo ok"
```

</div>

#### الخيار ج: ملف تنفيذي مستقل بدون بايثون (`wwrap.exe`)

نزّل حزمة `wwrap.exe` الجاهزة من **GitHub Releases**، أو جمّع [lib/win_sandbox.py](lib/win_sandbox.py) مرة واحدة على جهاز التطوير باستخدام **PyInstaller `--onedir`** (موصى به لأسرع إقلاع) أو **Nuitka `--standalone`**:

<div dir="ltr">

```powershell
# الخيار الموصى به لأسرع تشغيل (ينتج مجلد dist\wwrap\wwrap.exe)
pip install pyinstaller
pyinstaller --onedir --clean --name wwrap lib/win_sandbox.py

# بديل: حزمة مستقلة مترجمة عبر Nuitka
# python -m nuitka --standalone --output-filename=wwrap.exe lib/win_sandbox.py
```

</div>

> [!TIP]
> **نصيحة أداء (`--onedir` مقابل `--onefile` والوضع المستمر)**: يُفضَّل `--onedir` (أو Nuitka `--standalone`) على خيار `--onefile`، لأن `--onefile` يفك ضغط بيئة بايثون داخل `%TEMP%` في كل تشغيل ويضيف تأخيرا واضحا (استخدم `--onefile` فقط إذا كانت أولوية الملف الوحيد تفوق سرعة الإقلاع). وللاستدعاءات المتكررة بكثافة، أبقِ مضيف بايثون أو خادم **`wwrap.exe --mcp`** عاملا باستمرار بدلا من إطلاق عملية CLI جديدة لكل أمر.

1. ضع مجلد `dist\wwrap\` (`wwrap.exe` وملفاته المرافقة؛ راجع [WIN_SANDBOX.ar.md §8](WIN_SANDBOX.ar.md#8-النتائج-المخبرية-بعد-التسريع-على-ويندوز-10-و-11) لقياسات الحجم وسرعة الإقلاع الدافئ) داخل تطبيقك المكتوب بـ **C# أو Rust أو Go أو C++ أو Node.js أو Electron**؛ ولن يحتاج عملاؤك إلى **تثبيت بايثون نهائيا** لعزل البرامج التنفيذية أو خادم `--mcp` (`run_sandboxed_process` و `get_sandbox_policy`). وتُرفق الإصدارات الجاهزة على GitHub Releases بملف `SHA256SUMS.txt` وشهادة إثبات مصدر البناء.
2. *(اختياري لتشغيل سكربتات `.py` أو `run_sandboxed_python` دون بايثون)*: فك ضغط حزمة **Windows Embeddable Python** الرسمية (`python-3.x-embed-amd64.zip`) بجانب `wwrap.exe` (مثلا `bin\py_embed\`) ومرّرها إما عبر CLI أو عبر `--python` في وضع `--mcp`:

<div dir="ltr">

```powershell
wwrap.exe --ro-bind C:\MyApp\bin\py_embed --bind C:\MyApp\job_scratch --cwd C:\MyApp\job_scratch -- C:\MyApp\bin\py_embed\python.exe -s -B -X utf8 C:\MyApp\scripts\task.py
```

</div>

---

### 1.4 الخطوة 3: الخيارات الأساسية مبسطة للمبتدئين

| خيار الطرفية | المعامل في بايثون | الوظيفة باختصار |
| ---: | :--- | :--- |
| `--ro-bind <dir>` | `read_dirs` | السماح للمهمة **بقراءة** هذا المجلد فقط (في الوضع المشترك تبقى أذونات `(OI)(CI)(RX)` الموروثة حتى `--cleanup`؛ استخدم `--isolate-session` للسحب الفوري بين الجلسات) |
| `--bind <dir>` | `write_dirs` | السماح للمهمة **بالقراءة والكتابة** داخل هذا المجلد فقط |
| `--cwd <dir>` | `cwd` | مجلد عمل موجود مسبقا داخل العزل (يرفض برمز `125` إن لم يوجد؛ وعند تركه فارغا يُنشأ مجلد مؤقت ويُحذف تلقائيا عند الخروج) |
| `--mem <MB>` | `memory_limit_mb` | الحد الأقصى لذاكرة RAM بالميجابايت (`64`–`4096`، الافتراضي `512`) |
| `--timeout <sec>` | `timeout` | أقصى مدة تشغيل بالثواني (`1`–`120`، الافتراضي `30`) |
| `--max-procs <N>` | `max_processes` | أقصى عدد عمليات متزامنة (`1`–`64`، الافتراضي `2`؛ **استخدم `2+` مع `venv`**) |
| `--isolate-session` | `isolate_session=True` | إنشاء هوية حاوية مؤقتة لمرة واحدة تُحذف فور انتهاء التشغيل |

> [!IMPORTANT]
> ضع الفاصل `--` دائما قبل الأمر المستهدف (`wwrap --mem 512 -- cmd.exe /c dir`) لفصل خيارات العزل عن وسائط برنامجك.

---

## الجزء الثاني: واجهة بايثون وأعلام الطرفية الأساسية

### 2.1 دوال وثوابت بايثون العامة (`from win_wrap import ...`)

<div dir="ltr">

```python
from win_wrap import (
    __version__,            # "0.1.2"
    run_process_windows,    # تشغيل أي برنامج أو أمر على ويندوز
    run_python_windows,     # تشغيل كود بايثون عبر الإدخال القياسي
    run_python_core,        # محول لمنسقات الكود المبنية على core.run_python
    probe,                  # اختبار جاهزية سريع يعيد (ok, message)
    cleanup_sandbox,        # تنظيف المجلدات والهويات المؤقتة المتبقية
    describe_limits,        # استعراض حدود الموارد الفعلية المطبقة
    is_supported,           # يتحقق من دعم حاويات التطبيقات على الجهاز
    SandboxError,           # خطأ التحقق من المسارات والمدخلات
    EXIT_TIMEOUT,           # 124
    EXIT_SANDBOX,           # 125
    EXIT_UNSUPPORTED,       # 126
)
```

</div>

*(تُصدّر الحزمتان `win_wrap` و `win_sandbox` الأسماء والحدود نفسها `64..4096 MiB` و `1..120 s` و `1..64 processes`؛ راجع [WIN_SANDBOX.ar.md](WIN_SANDBOX.ar.md) و[WIN_SANDBOX.md](WIN_SANDBOX.md) لكامل أسماء الثوابت الداخلية وتفاصيل النواة.)*

#### `run_process_windows(...) -> tuple[str, str, int]`

<div dir="ltr">

```python
stdout, stderr, rc = run_process_windows(
    cmd_args,               # قائمة وسائط ["tool.exe", "--flag"] أو نص سطر أوامر
    cwd=None,               # مجلد العمل القابل للكتابة (يرفض الجذور و %USERPROFILE% و UNC والروابط الرمزية)
    timeout=30,             # 1..120 ثانية
    memory_limit_mb=512,    # 64..4096 ميجابايت
    max_processes=2,        # 1..64 عملية (اجعلها 2+ عند استخدام venv)
    read_dirs=(),           # مجلدات قراءة فقط إضافية (مثل مجلد ملفات DLL المرافقة)
    write_dirs=(),          # مجلدات قراءة وكتابة إضافية
    env=None,               # متغيرات بيئة إضافية فوق البيئة المعقمة
    stdin_data=None,        # نص أو بايتات للإدخال القياسي
    # معاملات بالاسم فقط (keyword-only بعد *):
    profile_name=None,      # اسم ملف تعريف حاوية مخصص
    isolate_session=False,  # هوية حاوية مؤقتة تُحذف فور الخروج
)
```

</div>

#### `run_python_windows(...) -> tuple[str, str, int]`

<div dir="ltr">

```python
# المعاملات التي تلي memory_limit_mb هي keyword-only (*) في التوقيع الفعلي ويجب تمريرها بالاسم.
stdout, stderr, rc = run_python_windows(
    code,                   # نص كود بايثون المرسل عبر stdin
    timeout=30,
    cwd=None,
    memory_limit_mb=512,
    # معاملات بالاسم فقط (keyword-only بعد *):
    python_exe=None,        # مسار مفسّر بايثون مخصص أو venv (تُرفض نسخة متجر ويندوز)
    max_processes=2,
    read_dirs=(),
    write_dirs=(),
    env=None,
    path_map=None,          # قاموس اختياري لاستبدال المسارات مثل {"/agent/data": r"C:\host\data"}
    profile_name=None,
    isolate_session=False,
)
```

</div>

> [!NOTE]
> عند استخدام مفسّر مثبت تحت `C:\Python*` مملوك للمسؤول أو عند تفعيل `isolate_session=True`، يعيد المحرك تلقائيا استخدام مرآة تشغيل مملوكة للمستخدم مخزّنة في `%LOCALAPPDATA%\win_wrap\py_mirror` دون الحاجة لصلاحيات مسؤول. وتُستبعد حزم `Lib\site-packages` العالمية افتراضيا لتسريع البناء الأول للمرآة؛ فعّل `WIN_WRAP_MIRROR_SITE_PACKAGES=1` إذا احتجت عكس الحزم العالمية (أو استخدم `venv`). ولجولات `isolate_session=True` المتكررة داخل مضيف بايثون مستمر أو `--mcp`، يجهّز تجمع خلفي هويات لمرة واحدة ويحذف الهويات المستهلكة بعد سحب أذوناتها فوريا (ويمكن تعطيله عبر `WIN_WRAP_DISABLE_SESSION_POOL=1`؛ راجع [WIN_SANDBOX.ar.md](WIN_SANDBOX.ar.md)).

---

### 2.2 خيارات سطر الأوامر (`CLI`)

يعمل عبر `wwrap` أو `win-wrap` أو `win-sandbox` أو `python -m win_wrap` أو **`wwrap.exe`**:

| الخيار | المقابل البرمجي | الوظيفة |
| ---: | :--- | :--- |
| `--ro-bind <dir>` | `read_dirs` | مجلد قراءة فقط (قابل للتكرار؛ يحدد جذور القراءة في `--mcp`) |
| `--bind <dir>` | `write_dirs` | مجلد قراءة وكتابة (قابل للتكرار؛ يحدد جذور الكتابة في `--mcp`) |
| `--cwd <dir>` | `cwd` | مجلد عمل موجود داخل العزل (يعيد `125` إن لم يوجد؛ ويُنشأ مجلد مؤقت فقط عند تركه فارغا) |
| `--mem <MB>` | `memory_limit_mb` | سقف الذاكرة (`64..4096`، الافتراضي `512`؛ سقف `--mcp`) |
| `--timeout <sec>` | `timeout` | المهلة الزمنية (`1..120`، الافتراضي `30`؛ سقف `--mcp`) |
| `--max-procs <N>` | `max_processes` | سقف العمليات (`1..64`، الافتراضي `2`؛ سقف `--mcp`) |
| `--env KEY=VALUE` | `env` | تمرير متغير بيئة داخل العزل (قابل للتكرار) |
| `--python <path>` | مفسّر `--mcp` | مسار `python.exe` خارجي لأداة `run_sandboxed_python` في `--mcp` (مطلوب عند استخدام `wwrap.exe --mcp` المجمّد) |
| `--isolate-session` | `isolate_session=True` | حاوية مؤقتة لمرة واحدة (آمنة تحت التزامن عبر إزالة التكرار الأبوي وقفل DACL الموحّد) |
| `--mcp` | خادم stdio MCP | توفير `run_sandboxed_python` و `run_sandboxed_process` و `get_sandbox_policy` عبر JSON-RPC 2.0 |
| `--cleanup` | `cleanup_sandbox()` | تنظيف المجلدات والهويات المؤقتة المتبقية |
| `-V`, `--version` | — | طباعة `win-wrap 0.1.2` والخروج برمز `0` |
| `-h`, `--help` | — | عرض تعليمات الاستخدام والخروج برمز `0` |

يعيد تمرير خيارات غير صالحة أو `--python` بدون `--mcp` أو غياب الفاصل `--` رمز الخروج `2`. ويدعم CLI تلقائيا تمرير `stdin` عبر الأنابيب وإعادة التوجيه (حتى `MAX_CAPTURE_BYTES` مثل `echo print(1) | wwrap -- python -` دون أي تعليق مع `DEVNULL` أو الأنابيب المفتوحة الفارغة)، كما يضبط مخرجات `stdout`/`stderr` الموجّهة للأنابيب على UTF-8 تلقائيا حتى عند غياب `PYTHONUTF8`/`PYTHONIOENCODING`. وتتوفر ضابطتا بيئة اختياريتان عند الحاجة: `WIN_WRAP_MIRROR_SITE_PACKAGES=1` (لتضمين `Lib\site-packages` العالمية داخل `py_mirror`) و `WIN_WRAP_DISABLE_SESSION_POOL=1` (لتعطيل التجهيز المسبق لهويات `isolate_session=True`).

---

## الجزء الثالث: طرق الدمج و 5 أمثلة تطبيقية جاهزة

### مسارات الدمج الجاهزة

1. **وكلاء الذكاء الاصطناعي (`--mcp`)**: شغّل `wwrap --mcp --ro-bind ... --bind ... --mem 512 --timeout 30 --max-procs 2` لفرض قوائم المجلدات وسقوف الموارد، مع إعدادات JSON جاهزة لـ **Claude Desktop** و **Cursor** و **VS Code** و **Windsurf** و **Antigravity** في [INTEGRATION_HOOKS_WIN.ar.md](INTEGRATION_HOOKS_WIN.ar.md).
2. **التطبيقات غير المعتمدة على بايثون (`wwrap.exe`)**: استدعِ `wwrap.exe` من **C#/.NET** و **Rust** و **Go** و **C++** و **Node.js/TypeScript** و **VS Code `tasks.json`** دون وجود بايثون على جهاز المستخدم (أمثلة كاملة في [INTEGRATION_HOOKS_WIN.ar.md](INTEGRATION_HOOKS_WIN.ar.md)).
3. **منسقات بايثون (`run_python_core`)**: أضف سطرا شرطيا بسيطا `if os.name == "nt": return run_python_core(self, code, timeout=timeout)` في منسقك الحالي (راجع [INTEGRATION_HOOKS_WIN.ar.md](INTEGRATION_HOOKS_WIN.ar.md)).

### 5 أمثلة تطبيقية خطوة بخطوة

#### المثال 1: القراءة من مجلد إدخال والكتابة في مجلد مخرجات فقط

<div dir="ltr">

```python
from win_wrap import run_python_windows

code = """
import json, pathlib
data = json.loads(pathlib.Path(r'C:\\work\\data\\items.json').read_text())
pathlib.Path('summary.txt').write_text(f'count={len(data)}')
print('done')
"""

out, err, rc = run_python_windows(
    code,
    cwd=r"C:\work\out",
    read_dirs=[r"C:\work\data"],
    write_dirs=[r"C:\work\out"],
    timeout=15,
    memory_limit_mb=256,
)
```

</div>

#### المثال 2: برنامج تنفيذي `.exe` يحتاج مكتبات `.dll` مرافقة بجانبه

افتراضيا لا تقرأ البرامج التنفيذية إلا ملفها التنفيذي نفسه؛ مرّر `--ro-bind` لمجلدها إذا احتاجت مكتبات DLL مرافقة:

<div dir="ltr">

```powershell
wwrap --ro-bind C:\tools\converter --bind C:\work\out --cwd C:\work\out -- C:\tools\converter\convert.exe in.bin out.bin
```

</div>

#### المثال 3: التشغيل داخل بيئة مشروع وهمية (`venv`)

<div dir="ltr">

```python
from win_wrap import run_python_windows

out, err, rc = run_python_windows(
    "import sys; print(sys.prefix)",
    python_exe=r"C:\work\myproj\.venv\Scripts\python.exe",
    max_processes=2,   # إلزامي: لأن مشغل venv يطلق المفسر الأساسي كعملية تابعة
    timeout=20,
)
```

</div>

#### المثال 4: حاوية مؤقتة لمرة واحدة (`--isolate-session`)

<div dir="ltr">

```powershell
wwrap --isolate-session --bind C:\work\job42 --cwd C:\work\job42 --mem 256 --timeout 10 -- cmd.exe /c "dir > listing.txt"
```

</div>

#### المثال 5: تحويل المسارات الافتراضية (`path_map`) لأكواد مكتوبة بأسلوب لينكس

<div dir="ltr">

```python
from win_wrap import run_python_windows

out, err, rc = run_python_windows(
    'print(open("/agent/data/sample.txt").read())',
    read_dirs=[r"C:\work\dataset"],
    path_map={"/agent/data": r"C:\work\dataset"},
)
```

</div>

---

## الجزء الرابع: رموز الخروج وحل المشكلات الشائعة

| الرمز أو العَرَض | السبب المحتمل | الحل |
| ---: | :--- | :--- |
| **`0`** | تم التنفيذ بنجاح داخل العزل | خروج طبيعي سليم |
| **`2`** | خطأ في صياغة خيارات الطرفية (مثل نسيان `--`) | راجع الصياغة عبر `wwrap --help` |
| **`101`** *(مع `venv`)* | منع `max_processes=1` مشغل `venv` من تشغيل المفسّر الأساسي | ارفع القيمة إلى `--max-procs 2` أو `max_processes=2` فأكثر |
| **`124`** (`EXIT_TIMEOUT`) | تجاوز البرنامج مهلة `--timeout` فأنهت النواة الشجرة | حسّن سرعة السكربت أو ارفع `--timeout` (بحد أقصى `120`) |
| **`125`** (`EXIT_SANDBOX`) | رفض وقائي لمسار أو إعداد غير آمن (`--cwd` صريح غير موجود أو أطول من `MAX_PATH` بخطأ `267`، `C:\`، `%USERPROFILE%`، بادئات `\??\` / `\\.\` / `\\?\Volume`، مسار نسبي `C:foo`، تدفق NTFS بديل `ADS`، UNC، رابط رمزي، نسخة متجر ويندوز `WindowsApps`، استدعاء بايثون داخل `wwrap.exe` المجمّد بدون `--python`، أو تشغيل متداخل) | أنشئ `--cwd` أولا ضمن `MAX_PATH` أو اتركه فارغا (تعمل المسارات `> 260` حرفا في `--bind`/`--ro-bind` مع `LongPathsEnabled=1`)، تجنب ADS والبادئات المحظورة والروابط الرمزية، واستخدم بايثون الرسمي (أو `--python` مع `wwrap.exe --mcp`) |
| **`126`** (`EXIT_UNSUPPORTED`) | التشغيل على نظام غير ويندوز | شغّل على ويندوز 10 أو ويندوز 11 (`x64`) |
| **خطأ فقدان مكتبة DLL أو `0xC0000142` لملف `.exe` (`0xC0000135` / `0xC0000142`)** | إما أن البرنامج يحتاج ملفات `.dll` مرافقة في مجلد تثبيته، أو (عند ربط المجلد مسبقا مع `0xC0000142`) أنه يربط `USER32.dll`/`SHELL32.dll` (`WinSta0` مثل `node.exe` كضيف أو البرامج الرسومية) | مرّر `--ro-bind <مجلد_البرنامج>` لفقدان DLL؛ أما البرامج المرتبطة بـ `USER32.dll` مثل `node.exe` فاستخدم Node.js **كمضيف خارجي** يستدعي `wwrap` / `--mcp` وليس كضيف داخل AppContainer |
| **فشل أداة رسومية أو `powershell.exe` أو `platform.system()`** | قيود العزل (`0xFF`) تقيّد سطح المكتب والبروفايل وواجهات WMI (خاصة على ويندوز 10، حتى لو نجحت أوامر غير تفاعلية مثل `powershell.exe -NoProfile` أو `platform.system()` على ويندوز 11 وبايثون 3.13+) | فضّل أدوات الطرفية (`python.exe` و `cmd.exe` و `curl.exe`) وفي بايثون `os.name` و `sys.platform` لضمان الثبات عبر الإصدارات |
| **فشل `tar.exe -czf` (`bsdtar`) بخطأ `GetDiskFreeSpace failed: 5`** | يستدعي `bsdtar` دالة `GetDiskFreeSpaceW` على جذر القرص (`C:\`) عند الأرشفة من داخل `Downloads` أو مسارات `%USERPROFILE%` داخل AppContainer | استخدم مكتبة بايثون القياسية `tarfile` أو `zipfile` لإنشاء الأرشيفات داخل العزل (بينما يعمل فحص الأرشيف `tar.exe -tzf` بثبات) |
| **بطء أول تشغيل `isolate_session` فقط** | أول إنشاء لمرآة التشغيل للمستخدم (تُستبعد `Lib\site-packages` افتراضيا للسرعة، و`WIN_WRAP_MIRROR_SITE_PACKAGES=1` ينسخها عند الطلب) | انتظر اكتمال الكاش مرة واحدة؛ ستعيد كل الجولات التالية استخدامه بسرعة |
| **بقايا مجلدات مؤقتة بعد انقطاع مفاجئ** | أُغلق المضيف قسريا قبل التنظيف | شغّل `wwrap --cleanup` أو `win_wrap.cleanup_sandbox()` |

</div>
