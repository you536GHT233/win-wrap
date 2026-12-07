<div dir="rtl">

[النسخة الإنجليزية](INTEGRATION_HOOKS_WIN.md) | [العربية](INTEGRATION_HOOKS_WIN.ar.md) · [الرئيسية](README.ar.md) · [دليل المبتدئين والمرجع الكامل](USAGE.ar.md) · [المعمارية التقنية](WIN_SANDBOX.ar.md) · [السياسة الأمنية](SECURITY.ar.md)

# دليل الدمج والتكامل الشامل `Win-wrap` (`wwrap`) — الإصدار `v0.1.2`

### أربع طرق جاهزة لربط محرك العزل داخل برامج الذكاء الاصطناعي (`--mcp`)، وتطبيقات بايثون، ومهام محررات الأكواد، والتطبيقات التنفيذية المستقلة بدون بايثون (`wwrap.exe`).

صفر اعتماديات خارجية (**بايثون `3.10` إلى `3.15`** بمكتبته القياسية و `ctypes` فقط، 39 دالة Win32 مربوطة؛ راجع **[WIN_SANDBOX.ar.md §8](WIN_SANDBOX.ar.md#8-النتائج-المخبرية-بعد-التسريع-على-ويندوز-10-و-11)** لمصفوفة التحقق الكاملة وقياسات الأداء على ويندوز 10 و 11).

---

## جدول المحتويات

1. [جدول الاختيار السريع لطرق الدمج](#جدول-الاختيار-السريع-لطرق-الدمج)
2. [القسم 1: خادم أدوات MCP المدمج لوكلاء الذكاء الاصطناعي](#القسم-1-خادم-أدوات-mcp-المدمج-لوكلاء-الذكاء-الاصطناعي)
3. [القسم 2: الدمج المباشر كمكتبة بايثون](#القسم-2-الدمج-المباشر-كمكتبة-بايثون)
4. [القسم 3: محول الربط المباشر لمنسقات الكود](#القسم-3-محول-الربط-المباشر-لمنسقات-الكود)
5. [القسم 4: التغليف المستقل بدون بايثون والدمج مع اللغات الأخرى](#القسم-4-التغليف-المستقل-بدون-بايثون-والدمج-مع-اللغات-الأخرى)
6. [القسم 5: أفضل الممارسات والحدود التشغيلية](#القسم-5-أفضل-الممارسات-والحدود-التشغيلية)

---

## جدول الاختيار السريع لطرق الدمج

| المسار | مناسب لـ | طريقة الاتصال | هل يتطلب بايثون عند العميل؟ |
| ---: | :--- | :--- | :---: |
| **1. خادم MCP (`--mcp`)** | Claude Desktop و Cursor و VS Code و Windsurf و Antigravity | JSON-RPC 2.0 عبر stdio | نعم (أو عبر `wwrap.exe`) |
| **2. مكتبة بايثون** | تطبيقات بايثون، ومنصات التحقق، وأدوات الاختبار | `from win_wrap import ...` | نعم |
| **3. محول `run_python_core`** | منسقات الوكلاء المبنية مسبقا على لينكس | خطاف 3 أسطر مع حماية `resource` | نعم |
| **4. الملف المستقل `wwrap.exe`** | تطبيقات C# و .NET و Rust و Go و C++ و Node.js و Electron | استدعاء عملية فرعية لـ `wwrap.exe` | **لا — صفر بايثون نهائيا** |

---

## القسم 1: خادم أدوات MCP المدمج لوكلاء الذكاء الاصطناعي

لا تحتاج إلى تثبيت أي حزم `mcp` إضافية. يدعم المحرك تشغيل خادم **JSON-RPC 2.0** قياسي عبر stdio (متوافق مع إصدارات البروتوكول `2025-06-18` و `2025-03-26` و `2024-11-05`):

<div dir="ltr">

```powershell
# بعد التثبيت عبر pip install .
wwrap --mcp --ro-bind C:\workspace\readonly --bind C:\workspace\scratch --cwd C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2

# أو في الوضع المحمول بدون تثبيت
set PYTHONPATH=C:\path\to\win-wrap\lib
python -m win_wrap --mcp --bind C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2

# أو عبر الملف التنفيذي المستقل بدون بايثون (أضف --python C:\path\to\python.exe لتفعيل run_sandboxed_python أيضا)
C:\path\to\wwrap.exe --mcp --isolate-session --ro-bind C:\workspace\readonly --bind C:\workspace\scratch --cwd C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2
```

</div>

### اختبار فحص يدوي سريع لخادم `--mcp` عبر PowerShell

تأكد من استجابة الخادم قبل إضافته لأي برنامج ذكاء اصطناعي:

<div dir="ltr">

```powershell
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | wwrap --mcp
```

</div>

يعيد الخادم رسالة JSON تحتوي على `"serverInfo": {"name": "win-wrap", "version": "0.1.2"}` و `"capabilities": {"tools": {"listChanged": false}}`، وتُقص مخرجات الأدوات تلقائيا عند `100,000` حرف لكل مجرى. ملاحظة: عند التفاوض على إصدار البروتوكول `2025-06-18` (أو أحدث)، يرفض الخادم مصفوفات JSON-RPC batch برمز `-32600` وفق مواصفة MCP.

### الأدوات المتاحة للوكيل (`tools/list` / `tools/call`)

| الأداة | المعامل الإلزامي | المعاملات الاختيارية وحدودها |
| ---: | :--- | :--- |
| **`run_sandboxed_python`** | `code` (نص كود بايثون) | `timeout` (`1..120`، الافتراضي `30`)، `memory_limit_mb` (`64..4096`، الافتراضي `512`)، `max_processes` (`1..64`، الافتراضي `2`)، `read_dirs`، `write_dirs`، `cwd`، `isolate_session` |
| **`run_sandboxed_process`** | `command` (قائمة وسائط أو نص أمر) | نفس المعاملات الاختيارية للموارد والمسارات والجلسة المؤقتة |
| **`get_sandbox_policy`** | *(بدون معاملات — قراءة فقط)* | تعيد JSON بالسياسة الحية الفعلية (`version` و `python_available` و `ro_roots` و `rw_roots` و `cwd` و `isolate_session` و `defaults` و `ceilings` دون كشف `env`) |

> [!IMPORTANT]
> **سياسة الأمان والتحكم الصارمة**:
> - **فرض السقوف العليا**: تعمل خيارات `--mem` و `--timeout` و `--max-procs` كحدود عليا لا يملك الوكيل تجاوزها (ويصبح `--timeout` قيمة افتراضية إن أغفله الوكيل).
> - **حماية المجلدات افتراضيا وتقييد `command[0]` (`longest-prefix`) و`pyvenv.cfg`**: بدون تمرير `--ro-bind` أو `--bind` يُرفض أي مسار خارجي يطلبه الوكيل فورا قبل إطلاق العملية، وتُحظر محاولات `..` وبادئات `\??\` و`\\.\` و`\\?\Volume` والمسارات النسبية `C:foo` وتدفقات NTFS البديلة (`ADS`، `:stream`) وتمرير `cwd` صريح غير موجود (`rc=125`) أو مجلد قراءة فقط للكتابة. وفي `run_sandboxed_process` يُشترط أن يكون `command[0]` ملف PE ويندوز صالح (`MZ`) داخل مجلدات النظام الموثوقة (`System32` و`SysWOW64` و`SystemRoot` المباشر) أو مجلدات `--ro-bind` أو بايثون المعتمد وفق قاعدة **أعمق جذر مطابق مع حسم التساوي بالفشل المغلق** (`max_writable_depth >= max_ro_depth` -> رفض فوري) لمنع تشغيل ملفات مكتوبة داخل مجلد scratch متداخل مع جذر قراءة (مثل `.sandbox_scratch` داخل `workspaceFolder`)، مع رفض أي `pyvenv.cfg` مزوّر قبل منح أي ACL.
> - **خادم `wwrap.exe --mcp` المجمّد وخيار `--python`**: عند التشغيل كملف تنفيذي مجمّد (`wwrap.exe`)، تُخفى `run_sandboxed_python` تلقائيا من `tools/list` (مع `"python_available": false` في `get_sandbox_policy`) وتفشل بأمان (`exit_code: 125` و`sandbox_error: true`) عند استدعائها مباشرةً — ما لم يمرّر المشغّل خيار `--python <path>` صالحا غير رمزي (مثل `python.exe` من حزمة Embeddable مجاورة).
> - **العزل الصارم بين النداءات (`--isolate-session`) وتحذير الوضع المشترك**: في الوضع المشترك الافتراضي لـ `--mcp` ضمن `v0.1.x` (`isolate_session=false`) يطبع الخادم تحذيرا مرة واحدة عند الإقلاع على `stderr` فقط (دون مس `stdout`) لأن أذونات `(OI)(CI)(RX)` الموروثة لهوية `win_sandbox.v1` تبقى حتى تشغيل `--cleanup` وتكون مرئية للنداءات اللاحقة. مرّر `--isolate-session` للسحب الفوري بين كل نداء وآخر (وسيصبح `--isolate-session` هو الافتراضي لـ `--mcp` في `v0.2.0`).
> - **عقد النتيجة**: تعيد أداتا التنفيذ JSON بالصيغة `{"exit_code": int, "timed_out": bool, "sandbox_error": bool, "duration_ms": float, "stdout": str, "stderr": str}` مع `isError: true` عند أي خروج غير صفري (`timed_out: true` عند `124`، و`sandbox_error: true` عند `124` أو `125` أو `126` للتمييز بين خطأ العزل وفشل الكود العادي).

---

### إعدادات جاهزة للنسخ في برامج الذكاء الاصطناعي ومحررات الأكواد

*(إذا لم تثبت الحزمة عبر `pip install .`، استبدل `"command": "wwrap"` بـ `"command": "python"` وأضف `"-m", "win_wrap"` في بداية `"args"` ثم أضف `"env": {"PYTHONPATH": "C:\\path\\to\\win-wrap\\lib"}`.)*

#### أ. برنامج Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`)

<div dir="ltr">

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

</div>

#### ب. محرر Cursor (`.cursor/mcp.json`)

<div dir="ltr">

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

</div>

#### ج. محرر VS Code (`.vscode/mcp.json` و `.vscode/tasks.json`)

إعداد خادم أدوات الذكاء الاصطناعي (`.vscode/mcp.json`):

<div dir="ltr">

```json
{
  "servers": {
    "win-wrap": {
      "type": "stdio",
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

</div>

إعداد مهمة تشغيل معزولة للمحرر (`.vscode/tasks.json`):

<div dir="ltr">

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "Run Script in Win-wrap",
      "type": "shell",
      "command": "wwrap",
      "args": [
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--",
        "python", "${file}"
      ],
      "problemMatcher": []
    }
  ]
}
```

</div>

#### د. محرر Windsurf (`%USERPROFILE%\.codeium\windsurf\mcp_config.json`)

<div dir="ltr">

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

</div>

#### هـ. محرر Antigravity (`mcp_config.json`)

<div dir="ltr">

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "python",
      "args": [
        "-m", "win_wrap",
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ],
      "env": {
        "PYTHONPATH": "C:\\path\\to\\win-wrap\\lib"
      }
    }
  }
}
```

</div>

#### و. التشغيل المستقل بدون بايثون عبر `wwrap.exe --mcp` (لأي عميل ذكاء اصطناعي)

بعد بناء `wwrap.exe` (في القسم 4 أدناه)، يمكنك تسجيله مباشرة دون الحاجة لتثبيت بايثون أو ضبط `PYTHONPATH`:

<div dir="ltr">

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "C:\\tools\\win-wrap\\wwrap.exe",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

</div>

---

## القسم 2: الدمج المباشر كمكتبة بايثون

ثبّت الحزمة عبر `pip install .` أو أضف `lib/` إلى مسار الاستيراد، ثم استدعِ دالة تشغيل بايثون أو دالة تشغيل العمليات:

### تشغيل كود بايثون غير موثوق داخل العزل

<div dir="ltr">

```python
from win_wrap import run_python_windows, EXIT_SANDBOX, EXIT_TIMEOUT, EXIT_UNSUPPORTED

# لا ترفع استثناءات أبدا: حالات فشل التهيئة أو الرفض الوقائي تعيد EXIT_SANDBOX (125) أو EXIT_UNSUPPORTED (126)
stdout, stderr, returncode = run_python_windows(
    "print(2 + 2)",
    timeout=15,
    memory_limit_mb=512,
    max_processes=2,
    read_dirs=[],
    write_dirs=[],
)
if returncode == EXIT_TIMEOUT:
    print("انتهت المهلة:", stderr)
elif returncode in (EXIT_SANDBOX, EXIT_UNSUPPORTED):
    print("تعذر تشغيل العزل:", stderr)
```

</div>

### تشغيل أي ملف تنفيذي أو سكربت على ويندوز

<div dir="ltr">

```python
from win_wrap import run_process_windows

stdout, stderr, returncode = run_process_windows(
    ["cmd.exe", "/c", "echo isolated"],
    cwd=r"C:\path\to\workspace",
    timeout=10,
    memory_limit_mb=256,
    max_processes=1,
    read_dirs=[r"C:\path\to\readonly_inputs"],
    write_dirs=[r"C:\path\to\scratch_output"],
    env={"MODE": "sandboxed"},
    isolate_session=False,
)
```

</div>

- عند انتهاء المهلة الزمنية ترجع الدالة الرمز **`124`** (`EXIT_TIMEOUT`) وتنهي النواة شجرة العمليات كاملة.
- عند تفعيل **`isolate_session=True`** تُنشأ هوية حاوية مؤقتة خاصة بهذه العملية فقط وتُسحب أذوناتها وتُحذف فور الانتهاء.

---

## القسم 3: محول الربط المباشر لمنسقات الكود

إذا كان لديك منسق يعتمد على دالة `run_python(self, code, timeout=40)` وتريد تفعيل عزل ويندوز تلقائيا:

### الخطوة 1: توجيه تنفيذ ويندوز إلى `run_python_core`

<div dir="ltr">

```python
if os.name == "nt":
    from win_wrap import run_python_core
    return run_python_core(self, code, timeout=timeout)
```

</div>

تبحث `run_python_core(core, code, timeout=40, memory_limit_mb=1024)` تلقائيا عن بايثون في `core.VENV` وتطبّق `path_map` وتضبط صلاحيات القراءة والكتابة وتفرض `core.TIMEOUT_MAX` وتنسق المخرجات عبر `core._snapshot()` و `core._clip()`.

### الخطوة 2: حماية استيراد وحدة `resource` الخاصة بلينكس

<div dir="ltr">

```python
import os

if os.name != "nt":
    import resource
else:
    resource = None
```

</div>

*(لا تستورد `win_sandbox` وحدة `resource` مطلقا وتعمل مباشرة على ويندوز.)*

---

## القسم 4: التغليف المستقل بدون بايثون والدمج مع اللغات الأخرى

لأن المحرك [lib/win_sandbox.py](lib/win_sandbox.py) يعتمد **حصريا على مكتبة بايثون القياسية واستدعاءات Win32 (`ctypes`)**، يمكنك تحويله مرة واحدة على جهاز التطوير إلى ملف تنفيذي مستقل `wwrap.exe` وتضمينه داخل تطبيقات **C# و .NET و Rust و Go و C++ و Node.js و Electron** لتشغيل العزل **دون وجود بايثون على أجهزة المستخدمين النهائيين**.

### الخطوة أ: بناء `wwrap.exe` (على جهاز المطور فقط)

<div dir="ltr">

```powershell
# الخيار الموصى به لأسرع إقلاع: PyInstaller --onedir (ينتج dist\wwrap\wwrap.exe)
py -m pip install pyinstaller
pyinstaller --onedir --clean --name wwrap --console lib/win_sandbox.py

# بديل: حزمة مستقلة مترجمة عبر Nuitka
# py -m nuitka --standalone --output-filename=wwrap.exe lib/win_sandbox.py
```

</div>

ينتج المجلد **`dist\wwrap\wwrap.exe`** (وزّع مجلد `dist\wwrap\` مع تطبيقك؛ راجع [WIN_SANDBOX.ar.md §8](WIN_SANDBOX.ar.md#8-النتائج-المخبرية-بعد-التسريع-على-ويندوز-10-و-11) لقياسات الحجم وسرعة الإقلاع الدافئ) ويدعم جميع خيارات سطر الأوامر (`--mcp` و `--python` و `--cleanup` و `--ro-bind` و `--bind` وغيرها). وتأتي أرشيفات الإصدار الجاهزة في GitHub Releases مرفقة بملف `SHA256SUMS.txt` وشهادة إثبات مصدر البناء.

> [!TIP]
> **نصيحة السرعة (`--onedir` مقابل `--onefile`) والوضع المستمر**:
> - فضّل **`--onedir`** (أو **Nuitka `--standalone`**) على `--onefile`؛ لأن `--onefile` يفك ضغط بايثون داخل `%TEMP%` في كل تشغيل ويضيف تأخيرا واضحا (استخدم `--onefile` فقط إذا كانت أولوية الملف الوحيد أهم من زمن الإقلاع).
> - للاستدعاءات المتكررة بكثافة من Node.js أو C# أو Rust أو Go أو C++، أبقِ عملية **`wwrap.exe --mcp`** واحدة مستمرة عبر stdio بدلا من تشغيل عملية CLI جديدة لكل أمر.
> - لعزل **برامج الطرفية الأصلية** (`ffmpeg.exe` أو `curl.exe` أو المترجمات أو أدوات التحويل)، وزّع **مجلد `dist\wwrap\` وحده فقط** دون حاجة لتثبيت بايثون على أجهزة العملاء. *(ملاحظة: يعمل **Node.js بثبات كمضيف خارجي** يستدعي `wwrap` أو `--mcp` عبر stdio، أما تشغيل `node.exe` كضيف داخل العزل فيفشل برمز `0xC0000142` لارتباطه بـ `USER32.dll`/`SHELL32.dll` تحت AppContainer خالي الصلاحيات.)*
> - ولعزل **سكربتات `.py` غير موثوقة** على أجهزة بدون بايثون، فك ضغط حزمة **Windows Embeddable Python** (`python-3.13.x-embed-amd64.zip`) بجانب `wwrap.exe` في مجلد مثل `YourApp\tools\py-embed\` ثم استدعِ `YourApp\tools\py-embed\python.exe` مع `--ro-bind YourApp\tools\py-embed`.

---

### الخطوة ب: أمثلة نسخ مباشر لاستدعاء `wwrap.exe` من 5 لغات

#### 1. لغة Node.js / TypeScript

<div dir="ltr">

```ts
import { spawnSync } from "node:child_process";

const res = spawnSync(
  "C:\\app\\tools\\wwrap.exe", // أو "wwrap" إذا كان مثبتا في PATH
  [
    "--ro-bind", "C:\\data\\input",
    "--bind", "C:\\data\\output",
    "--cwd", "C:\\data\\output",
    "--mem", "512",
    "--timeout", "20",
    "--max-procs", "2",
    "--env", "PYTHONIOENCODING=utf-8",
    "--",
    "C:\\app\\tools\\worker.exe", "C:\\data\\input\\job.json"
  ],
  { encoding: "utf-8" }
);

// رموز الخروج: 0..N = خروج البرنامج، 101 = venv مع max-procs=1، 124 = انتهاء المهلة، 125 = فشل العزل، 126 = نظام غير مدعوم
```

</div>

#### 2. لغة C# / .NET

<div dir="ltr">

```csharp
using System;
using System.Diagnostics;

var psi = new ProcessStartInfo
{
    FileName = @"C:\app\tools\wwrap.exe",
    UseShellExecute = false,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    CreateNoWindow = true,
};
foreach (var arg in new[] {
    "--ro-bind", @"C:\data\input",
    "--bind", @"C:\data\output",
    "--cwd", @"C:\data\output",
    "--mem", "512",
    "--timeout", "20",
    "--max-procs", "2",
    "--",
    @"C:\app\tools\worker.exe", @"C:\data\input\job.json"
})
{
    psi.ArgumentList.Add(arg);
}

using var proc = Process.Start(psi)!;
var outTask = proc.StandardOutput.ReadToEndAsync(); // قراءة متزامنة لمنع تعليق مخزن الأنابيب
string stderr = proc.StandardError.ReadToEnd();
string stdout = outTask.GetAwaiter().GetResult();
proc.WaitForExit();
// 124 = انتهاء المهلة، 125 = رفض وقائي/فشل العزل، 126 = النظام غير مدعوم
```

</div>

#### 3. لغة Go

<div dir="ltr">

```go
package main

import (
	"bytes"
	"fmt"
	"os/exec"
)

func main() {
	cmd := exec.Command(
		`C:\app\tools\wwrap.exe`,
		"--ro-bind", `C:\data\input`,
		"--bind", `C:\data\output`,
		"--cwd", `C:\data\output`,
		"--mem", "512",
		"--timeout", "20",
		"--max-procs", "2",
		"--",
		`C:\app\tools\worker.exe`, `C:\data\input\job.json`,
	)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	fmt.Println("exit err:", err, "stdout:", out.String(), "stderr:", errBuf.String())
}
```

</div>

#### 4. لغة Rust

<div dir="ltr">

```rust
use std::process::Command;

fn main() {
    let output = Command::new(r"C:\app\tools\wwrap.exe")
        .args([
            "--ro-bind", r"C:\data\input",
            "--bind", r"C:\data\output",
            "--cwd", r"C:\data\output",
            "--mem", "512",
            "--timeout", "20",
            "--max-procs", "2",
            "--",
            r"C:\app\tools\worker.exe",
            r"C:\data\input\job.json",
        ])
        .output()
        .expect("failed to start wwrap.exe");

    println!("code={:?}", output.status.code()); // 124=انتهاء المهلة، 125=فشل العزل، 126=نظام غير مدعوم
}
```

</div>

#### 5. لغة C++ (عبر Win32 `CreateProcessW`)

<div dir="ltr">

```cpp
#include <windows.h>
#include <iostream>
#include <string>

int wmain() {
    std::wstring cmd =
        L"\"C:\\app\\tools\\wwrap.exe\" "
        L"--ro-bind \"C:\\data\\input\" "
        L"--bind \"C:\\data\\output\" "
        L"--cwd \"C:\\data\\output\" "
        L"--mem 512 --timeout 20 --max-procs 2 -- "
        L"\"C:\\app\\tools\\worker.exe\" \"C:\\data\\input\\job.json\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::wcerr << L"CreateProcessW failed: " << GetLastError() << L"\n";
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode); // 124=انتهاء المهلة، 125=فشل العزل، 126=نظام غير مدعوم
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    std::wcout << L"exit_code=" << exitCode << L"\n";
    return static_cast<int>(exitCode);
}
```

</div>

---

## القسم 5: أفضل الممارسات والحدود التشغيلية

- **تقليل المسارات المسموحة**: امنح صلاحية القراءة والكتابة لأضيق مجلدات ضرورية فقط، ولا تمنح وصولا لمجلد `%USERPROFILE%` أو `C:\Windows\System32`.
- **سقف العمليات للبيئات الوهمية (`venv`)**: يطلق مشغل `venv\Scripts\python.exe` على ويندوز المفسّر الأساسي كعملية تابعة، لذا مرّر `--max-procs 2` فأكثر دائما (`max_processes=1` ترجع `101`).
- **التنظيف الدوري ومكان حفظ الحالة**: استدعِ `win_wrap.cleanup_sandbox()` أو `wwrap --cleanup` أو `wwrap.exe --cleanup` لإزالة بقايا الجلسات والأذونات من `%LOCALAPPDATA%\win_wrap` (مع بقاء كاش `py_mirror\`).
- **حدود النواة**: يعتمد العزل على حاوية خالية الصلاحيات (حظر الشبكة تلقائيا عبر النواة وجدار الحماية)، وأذونات NTFS (`0x001200A9` و `0x001301FF`)، وكائنات المهام (`WaitForSingleObject` + `TerminateJobObject` + `UI_RESTRICT_ALL = 0xFF`). راجع [WIN_SANDBOX.ar.md](WIN_SANDBOX.ar.md) و[SECURITY.ar.md](SECURITY.ar.md).

</div>
