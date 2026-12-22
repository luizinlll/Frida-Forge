#!/usr/bin/env python3
"""
Frida-Forge
===========
Intercept HTTPS traffic from an already-installed Android app WITHOUT root and
WITHOUT installing a CA certificate on the device.

How it works
------------
1. Pull the target app's APK(s) off the device.
2. Repackage the base APK with an embedded frida-gadget + an interception
   script that (a) forces traffic through your proxy and (b) disables TLS
   validation/pinning so the proxy's certificate is accepted transparently.
3. Re-align, re-sign and re-install every APK in the split set.
4. Bridge the proxy over USB with `adb reverse` and launch the app.

The whole pipeline is wrapped in a retry loop: on a recognised failure it
applies a targeted fix and tries again until it succeeds or gives up.

Usage
-----
    frida-forge doctor
    frida-forge list [--filter foo]
    frida-forge run <package> [--proxy 127.0.0.1:8080] [--no-reverse]
                              [--keep] [--attempts 4]
"""
from __future__ import annotations

import argparse
import lzma
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

# --------------------------------------------------------------------------- #
# Paths & constants
# --------------------------------------------------------------------------- #
ROOT = Path(__file__).resolve().parent
VENDOR = ROOT / "vendor"
GADGET_CACHE = VENDOR / "gadget"
SCRIPTS = ROOT / "scripts"
WORK = ROOT.parent / "work"
UBER_SIGNER = VENDOR / "uber-apk-signer.jar"
FRIDA_COMPILE = SCRIPTS / "node_modules" / ".bin" / "frida-compile"
INTERCEPT_SRC = SCRIPTS / "intercept.js"

FRIDA_VERSION = "17.16.4"
GADGET_URL = ("https://github.com/frida/frida/releases/download/"
              "{ver}/frida-gadget-{ver}-android-{abi}.so.xz")

# Map Android ABI -> frida gadget arch token
ABI_MAP = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "armeabi": "arm",
    "x86_64": "x86_64",
    "x86": "x86",
}

# Injected native-lib file names (kept inside lib/<abi>/ so Android extracts
# them to a real on-disk directory the gadget can read from).
GADGET_LIB = "libforgeg.so"          # the frida gadget itself
GADGET_CFG = "libforgeg.config.so"   # frida-gadget config (JSON)
SCRIPT_LIB = "libforgescript.so"     # our intercept.js, renamed so it extracts

ANSI = sys.stdout.isatty()
def c(txt, code): return f"\033[{code}m{txt}\033[0m" if ANSI else txt
def info(m):  print(c("[*] ", "36") + m)
def ok(m):    print(c("[+] ", "32") + m)
def warn(m):  print(c("[!] ", "33") + m)
def err(m):   print(c("[x] ", "31") + m, file=sys.stderr)
def step(m):  print(c("\n=== " + m + " ===", "1;35"))


class ForgeError(Exception):
    """Recoverable pipeline error; carries a short 'kind' tag for the retry loop."""
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


# --------------------------------------------------------------------------- #
# Shell helpers
# --------------------------------------------------------------------------- #
def _env():
    env = dict(os.environ)
    # Make sure brew's OpenJDK is reachable for apktool / keytool / signer.
    for p in ("/usr/local/opt/openjdk/bin", "/opt/homebrew/opt/openjdk/bin"):
        if os.path.isdir(p) and p not in env.get("PATH", ""):
            env["PATH"] = p + ":" + env.get("PATH", "")
    return env


def run(cmd, *, check=True, capture=True, timeout=None, quiet=False, cwd=None):
    """Run a command, return CompletedProcess. Raises subprocess.CalledProcessError."""
    if not quiet:
        info(c("$ " + " ".join(str(x) for x in cmd), "90"))
    return subprocess.run(
        [str(x) for x in cmd],
        check=check,
        capture_output=capture,
        text=True,
        timeout=timeout,
        env=_env(),
        cwd=cwd,
    )


def adb(*args, serial=None, **kw):
    base = ["adb"]
    if serial:
        base += ["-s", serial]
    return run(base + list(args), **kw)


# --------------------------------------------------------------------------- #
# Dependency / environment checks
# --------------------------------------------------------------------------- #
def which(name):
    for d in _env()["PATH"].split(os.pathsep):
        p = Path(d) / name
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    return None


def doctor():
    step("Environment check")
    all_ok = True
    # Install hints adapt to the OS (macOS/Homebrew vs. Linux/apt).
    _mac = sys.platform == "darwin"
    hints = {
        "adb":     "brew install --cask android-platform-tools" if _mac else "sudo apt install android-tools-adb  (ou: pacman -S android-tools)",
        "apktool": "brew install apktool"                       if _mac else "sudo apt install apktool",
        "java":    "brew install openjdk"                       if _mac else "sudo apt install default-jdk",
        "node":    "brew install node"                          if _mac else "sudo apt install nodejs npm",
    }
    for tool in ("adb", "apktool", "java", "node"):
        hint = hints[tool]
        path = which(tool)
        if path:
            ok(f"{tool:8s} -> {path}")
        else:
            err(f"{tool:8s} MISSING  ({hint})")
            all_ok = False
    if UBER_SIGNER.exists():
        ok(f"uber-apk-signer -> {UBER_SIGNER}")
    else:
        err("uber-apk-signer.jar MISSING under vendor/")
        all_ok = False
    if FRIDA_COMPILE.exists():
        ok(f"frida-compile -> {FRIDA_COMPILE}")
    else:
        err("frida-compile MISSING  (cd frida_forge/scripts && npm install)")
        all_ok = False
    return all_ok


def require_device(serial=None):
    r = adb("devices", quiet=True)
    lines = [l for l in r.stdout.strip().splitlines()[1:] if l.strip()]
    devices = []
    for l in lines:
        parts = l.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    online = [d for d in devices if d[1] == "device"]
    unauth = [d for d in devices if d[1] == "unauthorized"]
    if not devices:
        raise ForgeError("no-device",
            "Nenhum dispositivo detectado.\n"
            "    - Ative Opcoes do desenvolvedor + Depuracao USB\n"
            "    - Troque o modo USB para 'Transferencia de arquivos'\n"
            "    - Aceite o popup 'Permitir depuracao USB' no aparelho")
    if unauth and not online:
        raise ForgeError("unauthorized",
            "Dispositivo conectado mas NAO autorizado.\n"
            "    Desbloqueie o celular e toque OK em 'Permitir depuracao USB'.")
    if not online:
        # Devices are present but none are in the 'device' state (e.g. offline,
        # 'no permissions', recovery, sideload). Report it cleanly instead of
        # crashing with IndexError on online[0] below.
        raise ForgeError("no-device",
            "Dispositivo(s) detectado(s) mas nenhum pronto: " +
            ", ".join(f"{s} ({st})" for s, st in devices) + ".\n"
            "    Reconecte o cabo, troque o modo USB e aceite a depuracao.")
    if serial:
        if any(s == serial for s, _ in online):
            return serial
        raise ForgeError("no-device", f"Serial {serial} nao esta online.")
    if len(online) > 1:
        raise ForgeError("multi-device",
            "Varios dispositivos online: " + ", ".join(s for s, _ in online) +
            "\n    Use --serial <id> para escolher.")
    return online[0][0]


def device_abi(serial):
    r = adb("shell", "getprop", "ro.product.cpu.abi", serial=serial, quiet=True)
    abi = r.stdout.strip()
    if abi not in ABI_MAP:
        # fall back to abilist
        r2 = adb("shell", "getprop", "ro.product.cpu.abilist", serial=serial, quiet=True)
        for a in r2.stdout.strip().split(","):
            if a.strip() in ABI_MAP:
                return a.strip()
        raise ForgeError("abi", f"ABI nao suportada: {abi!r}")
    return abi


# --------------------------------------------------------------------------- #
# frida-gadget download (cached)
# --------------------------------------------------------------------------- #
def compile_agent(proxy_host, proxy_port) -> bytes:
    """Substitute proxy tokens into the ESM source, then bundle it (with the
    frida-java-bridge) into a single self-contained agent via frida-compile.

    Frida 17 removed the global `Java`; without this bundling step the embedded
    script throws `ReferenceError: Java is not defined` and silently does
    nothing. Tokens are replaced BEFORE compiling so the package byte-offsets
    stay valid.
    """
    if not FRIDA_COMPILE.exists():
        raise ForgeError("deps",
            "frida-compile ausente. Rode: (cd frida_forge/scripts && npm install)")
    src = INTERCEPT_SRC.read_text(encoding="utf-8")
    src = src.replace("__PROXY_HOST__", proxy_host).replace("__PROXY_PORT__", str(proxy_port))
    # frida-compile requires the entrypoint to live inside the project root.
    build_src = SCRIPTS / "_build_src.js"
    build_out = SCRIPTS / "_agent.js"
    build_src.write_text(src, encoding="utf-8")
    try:
        run([str(FRIDA_COMPILE), build_src.name, "-o", build_out.name],
            timeout=180, cwd=str(SCRIPTS))
    except subprocess.CalledProcessError as e:
        raise ForgeError("compile",
            "frida-compile falhou:\n" + ((e.stderr or "") + (e.stdout or ""))[-1200:])
    finally:
        build_src.unlink(missing_ok=True)
    data = build_out.read_bytes()
    if b"__PROXY_HOST__" in data or len(data) < 10000:
        raise ForgeError("compile", "agent compilado invalido")
    ok(f"agent compilado ({len(data)//1024} KB, com frida-java-bridge)")
    return data


def ensure_gadget(abi):
    GADGET_CACHE.mkdir(parents=True, exist_ok=True)
    out = GADGET_CACHE / f"gadget-{FRIDA_VERSION}-{abi}.so"
    if out.exists() and out.stat().st_size > 1_000_000:
        return out
    arch = ABI_MAP[abi]
    url = GADGET_URL.format(ver=FRIDA_VERSION, abi=arch)
    info(f"baixando frida-gadget {FRIDA_VERSION} ({arch}) ...")
    tmp_xz = out.with_suffix(".so.xz")
    urllib.request.urlretrieve(url, tmp_xz)
    with lzma.open(tmp_xz) as f, open(out, "wb") as w:
        shutil.copyfileobj(f, w)
    tmp_xz.unlink(missing_ok=True)
    ok(f"gadget pronto: {out.name} ({out.stat().st_size // 1024} KB)")
    return out


# --------------------------------------------------------------------------- #
# Package / APK discovery
# --------------------------------------------------------------------------- #
def list_packages(serial, filt=None, third_party=True):
    args = ["shell", "pm", "list", "packages", "--user", "0"]
    if third_party:
        args.append("-3")
    r = adb(*args, serial=serial, quiet=True)
    pkgs = sorted(l.split(":", 1)[1].strip()
                  for l in r.stdout.splitlines() if ":" in l)
    if filt:
        pkgs = [p for p in pkgs if filt.lower() in p.lower()]
    return pkgs


def apk_paths(serial, package):
    r = adb("shell", "pm", "path", "--user", "0", package, serial=serial, quiet=True)
    paths = [l.split(":", 1)[1].strip()
             for l in r.stdout.splitlines() if l.startswith("package:")]
    if not paths:
        raise ForgeError("no-package", f"Pacote nao encontrado: {package}")
    # Put base.apk first.
    paths.sort(key=lambda p: (0 if "base" in os.path.basename(p) else 1, p))
    return paths


def pull_apks(serial, package, dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    local = []
    for remote in apk_paths(serial, package):
        name = os.path.basename(remote)
        # split config apks sometimes share names; keep them distinct
        target = dest / name
        adb("pull", remote, str(target), serial=serial, quiet=True)
        if not target.exists():
            raise ForgeError("pull", f"Falha ao puxar {remote}")
        local.append(target)
        ok(f"pull {name} ({target.stat().st_size // 1024} KB)")
    # Guard against re-patching an already-forged app (would stack gadgets and
    # the pulled bits are no longer pristine).
    base = base_apk(local)
    try:
        import zipfile
        with zipfile.ZipFile(base) as z:
            if any(GADGET_LIB in n for n in z.namelist()):
                raise ForgeError("already-patched",
                    "O app instalado JA foi forjado pela Frida-Forge.\n"
                    "    Reinstale a versao limpa (Play Store) e rode de novo,\n"
                    "    ou use um APK original com --apk <arquivo.apk>.")
    except ForgeError:
        raise
    except Exception:
        pass
    return local


def base_apk(apks):
    for a in apks:
        if "base" in a.name.lower():
            return a
    return apks[0]


# --------------------------------------------------------------------------- #
# APK patching
# --------------------------------------------------------------------------- #
def apktool_decode(apk: Path, out: Path):
    if out.exists():
        shutil.rmtree(out)
    run(["apktool", "d", "-f", "-o", str(out), str(apk)], timeout=600)
    if not (out / "AndroidManifest.xml").exists():
        raise ForgeError("decode", "apktool nao produziu AndroidManifest.xml")


def find_launcher_activity(decoded: Path):
    """Return the fully-qualified class name of the LAUNCHER activity."""
    manifest = decoded / "AndroidManifest.xml"
    ns = "{http://schemas.android.com/apk/res/android}"
    tree = ET.parse(manifest)
    root = tree.getroot()
    pkg = root.get("package")
    app = root.find("application")
    if app is None:
        raise ForgeError("manifest", "Sem tag <application> no manifest")

    def resolve(name):
        if name is None:
            return None
        if name.startswith("."):
            return pkg + name
        if "." not in name:
            return pkg + "." + name
        return name

    for tag in ("activity", "activity-alias"):
        for act in app.findall(tag):
            for intent in act.findall("intent-filter"):
                actions = [a.get(ns + "name") for a in intent.findall("action")]
                cats = [ca.get(ns + "name") for ca in intent.findall("category")]
                if ("android.intent.action.MAIN" in actions and
                        "android.intent.category.LAUNCHER" in cats):
                    if tag == "activity-alias":
                        target = act.get(ns + "targetActivity")
                        return resolve(target)
                    return resolve(act.get(ns + "name"))
    # Fallback: application android:name (custom Application subclass)
    app_name = app.get(ns + "name")
    if app_name:
        warn("Sem activity LAUNCHER; usando classe Application")
        return resolve(app_name)
    raise ForgeError("manifest", "Nao achei activity LAUNCHER nem Application")


def application_class(decoded: Path):
    """Return the custom Application class name, or None."""
    manifest = decoded / "AndroidManifest.xml"
    ns = "{http://schemas.android.com/apk/res/android}"
    root = ET.parse(manifest).getroot()
    pkg = root.get("package")
    app = root.find("application")
    if app is None:
        return None
    name = app.get(ns + "name")
    if not name:
        return None
    if name.startswith("."):
        return pkg + name
    if "." not in name:
        return pkg + "." + name
    return name


def find_inject_target(decoded: Path, avoid_application=False):
    """Pick the earliest class whose static init we can hook.

    Prefer the custom Application (loaded before any Activity, so our proxy /
    unpinning hooks are in place before the app's HTTP stack initialises).
    Fall back to the LAUNCHER activity.

    `avoid_application` skips the Application class entirely and targets the
    LAUNCHER activity instead; the retry loop sets it after a smali-injection
    failure so the next attempt actually tries a different class.
    """
    if not avoid_application:
        appcls = application_class(decoded)
        if appcls and smali_path_for(decoded, appcls) is not None:
            return appcls
    return find_launcher_activity(decoded)


def smali_path_for(decoded: Path, klass: str):
    rel = klass.replace(".", "/") + ".smali"
    for d in sorted(decoded.glob("smali*")):
        p = d / rel
        if p.exists():
            return p
    return None


def inject_loadlibrary(decoded: Path, klass: str):
    """Inject System.loadLibrary(gadget) into the class's static initializer.

    A <clinit> static block runs the moment the class is loaded (for the
    Application, before it is even instantiated), which is the earliest and
    most robust place to bring up the gadget - before the app's HTTP stack
    exists. We clobber v0 at the very top of <clinit>; that is safe because the
    original code always writes its registers before reading them.
    """
    libname = GADGET_LIB[3:-3]  # 'libforgeg.so' -> 'forgeg' (strip 'lib'/'.so')
    smali = smali_path_for(decoded, klass)
    if smali is None:
        raise ForgeError("smali", f"smali nao encontrado para {klass}")
    text = smali.read_text(encoding="utf-8", errors="replace")
    load = (f'    const-string v0, "{libname}"\n'
            f'    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n')

    if re.search(r'\.method\s+static\s+constructor\s+<clinit>\(\)V', text):
        def repl(mm):
            body = mm.group(0)
            new = re.sub(r'\.locals\s+(\d+)\n',
                         lambda x: f'.locals {max(1, int(x.group(1)))}\n{load}',
                         body, count=1)
            if new == body:  # method uses .registers instead of .locals
                new = re.sub(r'\.registers\s+(\d+)\n',
                             lambda x: f'.registers {max(1, int(x.group(1)))}\n{load}',
                             body, count=1)
            return new
        new_text = re.sub(r'\.method\s+static\s+constructor\s+<clinit>\(\)V.*?\.end method',
                          repl, text, count=1, flags=re.DOTALL)
        if new_text == text:
            raise ForgeError("smali", "falha ao injetar em <clinit> existente")
        smali.write_text(new_text, encoding="utf-8")
        ok(f"loadLibrary('{libname}') injetado em <clinit> de {klass}")
        return

    # No <clinit>: add a fresh one.
    clinit = (
        ".method static constructor <clinit>()V\n"
        "    .locals 1\n"
        f"{load}"
        "    return-void\n"
        ".end method\n\n"
    )
    idx = text.find("# direct methods")
    if idx != -1:
        insert = idx + len("# direct methods\n")
        text = text[:insert] + clinit + text[insert:]
    else:
        m = re.search(r'^\.method', text, re.MULTILINE)
        if m:
            text = text[:m.start()] + clinit + text[m.start():]
        else:
            text = text.rstrip() + "\n\n# direct methods\n" + clinit
    smali.write_text(text, encoding="utf-8")
    ok(f"loadLibrary('{libname}') injetado via novo <clinit> em {klass}")


def neutralize_pairip(decoded: Path):
    """Disarm Google Play's PairIP license check (com.pairip.licensecheck).

    Apps protected with Play's "Automatic integrity protection" ship a
    LicenseClient that, on a repackaged/resigned build, pops the
    'Faca o download deste app no Google Play' dialog (LicenseActivity) and
    keeps re-checking to shut the app down. checkLicense(Context) is the single
    static entry point (called from com.pairip.application.Application's
    attachBaseContext); no-op'ing it disables the dialog, the installer-source
    check and the repeated re-checks in one shot.

    This build has NO VMRunner (only the licensecheck package), so nothing else
    depends on the license result - the app runs normally afterwards. If a
    build ever also carries com.pairip.VMRunner (bytecode encryption), warn:
    that is a different, harder protection and this alone won't be enough.
    """
    lc = None
    for d in sorted(decoded.glob("smali*")):
        p = d / "com/pairip/licensecheck/LicenseClient.smali"
        if p.exists():
            lc = p
            break
    if lc is None:
        return  # no PairIP -> nothing to do

    if any((decoded / d.name / "com/pairip/VMRunner.smali").exists()
           for d in decoded.glob("smali*")):
        warn("PairIP VMRunner (protecao de bytecode) detectado -> "
             "o bypass de licenca pode nao ser suficiente")

    text = lc.read_text(encoding="utf-8", errors="replace")
    noop = (".method public static checkLicense(Landroid/content/Context;)V\n"
            "    .locals 0\n"
            "    return-void\n"
            ".end method")
    new_text = re.sub(
        r'\.method\s+public\s+static\s+checkLicense\(Landroid/content/Context;\)V.*?\.end method',
        lambda _m: noop, text, count=1, flags=re.DOTALL)
    if new_text == text:
        warn("PairIP presente mas nao consegui neutralizar checkLicense()")
        return
    lc.write_text(new_text, encoding="utf-8")
    ok("PairIP: LicenseClient.checkLicense() neutralizado (sem dialog do Play)")


def repair_split_null_drawables(decoded: Path):
    """Fix drawables nulled out by decoding a split/bundle base in isolation.

    In an App Bundle, density/config-specific drawables (e.g. appcompat's
    abc_textfield_*_mtrl_alpha 9-patches) ship ONLY in the config split APKs.
    apktool decodes the BASE alone, can't resolve those cross-split references,
    and rewrites each as android:drawable="@null". On rebuild that becomes an
    <item> with no drawable, so inflating the parent StateListDrawable throws
    'XmlPullParserException: <item> tag requires a drawable' and the app crashes
    the moment such a widget renders - a TextInput on the login screen, a
    checkbox, the Google sign-in button, a tab indicator, etc.

    Repoint every nulled drawable at the framework transparent ColorDrawable
    (@android:color/transparent) - always present, valid wherever a drawable is
    expected. The widget renders without that state layer instead of crashing.
    """
    res = decoded / "res"
    if not res.is_dir():
        return
    n_files = n_items = 0
    for xml in res.rglob("*.xml"):
        txt = xml.read_text(encoding="utf-8", errors="replace")
        c = txt.count('android:drawable="@null"')
        if not c:
            continue
        xml.write_text(
            txt.replace('android:drawable="@null"',
                        'android:drawable="@android:color/transparent"'),
            encoding="utf-8")
        n_files += 1
        n_items += c
    if n_files:
        ok(f"drawables split @null reparados: {n_items} item(s) em {n_files} arquivo(s)")


def patch_manifest(decoded: Path):
    """Force extractNativeLibs=true and ensure INTERNET permission."""
    manifest = decoded / "AndroidManifest.xml"
    text = manifest.read_text(encoding="utf-8")
    changed = False

    # INTERNET permission
    if "android.permission.INTERNET" not in text:
        text = re.sub(
            r'(<manifest[^>]*>)',
            r'\1\n    <uses-permission android:name="android.permission.INTERNET"/>',
            text, count=1)
        changed = True

    # extractNativeLibs
    if 'android:extractNativeLibs="false"' in text:
        text = text.replace('android:extractNativeLibs="false"',
                            'android:extractNativeLibs="true"')
        changed = True
    elif "extractNativeLibs" not in text:
        text = re.sub(
            r'(<application\b)',
            r'\1 android:extractNativeLibs="true"',
            text, count=1)
        changed = True

    # Remove Play Store-injected meta-data. These are meaningless for a
    # sideloaded/repackaged build and routinely break apktool rebuilds of
    # split apps (splits/stamp descriptors, license check).
    play_meta = [
        "com.android.vending.splits.required",
        "com.android.vending.splits",
        "com.android.vending.derived.apk.id",
        "com.android.stamp.source",
        "com.android.stamp.type",
    ]
    for name in play_meta:
        pat = r'[ \t]*<meta-data[^>]*android:name="' + re.escape(name) + r'"[^>]*/>\n?'
        new = re.sub(pat, "", text)
        if new != text:
            text = new
            changed = True

    # Strip <meta-data> whose value/resource resolves to @null. aapt2 re-encodes
    # a null reference (data=0) and the installer then rejects the element
    # ("<meta-data> requires an android:value or android:resource attribute").
    # Two shapes trigger this:
    #   1. A literal android:resource="@null" (or android:value="@null") written
    #      straight in the manifest -- e.g. Firebase's
    #      com.google.firebase.messaging.default_notification_icon.
    #   2. android:resource="@ref" where @ref is itself defined as @null in
    #      res/values.
    # Dropping such (cosmetic) meta-data is safe. Order-insensitive so it works
    # regardless of how android:name/value/resource are arranged.
    null_refs = {"@null"} | _resources_valued_null(decoded)
    for ref in null_refs:
        pat = (r'[ \t]*<meta-data\b[^>]*android:(?:resource|value)="' +
               re.escape(ref) + r'"[^>]*/>\n?')
        new = re.sub(pat, "", text)
        if new != text:
            text = new
            changed = True
            warn(f"meta-data com recurso @null removido ({ref})")

    if changed:
        manifest.write_text(text, encoding="utf-8")
        ok("manifest atualizado (INTERNET + extractNativeLibs + limpeza)")


def _resources_valued_null(decoded: Path):
    """Collect resource refs (e.g. '@string/foo') whose defined value is @null."""
    refs = set()
    values_dirs = list((decoded / "res").glob("values*")) if (decoded / "res").exists() else []
    for d in values_dirs:
        for xml in d.glob("*.xml"):
            try:
                txt = xml.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            # <string name="x">@null</string> and <item type="t" name="x">@null</item>
            for m in re.finditer(
                    r'<(string|color|integer|bool|drawable|dimen)\s+name="([^"]+)"\s*>\s*@null\s*</\1>',
                    txt):
                refs.add(f"@{m.group(1)}/{m.group(2)}")
            for m in re.finditer(
                    r'<item\s+[^>]*type="([^"]+)"[^>]*name="([^"]+)"[^>]*>\s*@null\s*</item>',
                    txt):
                refs.add(f"@{m.group(1)}/{m.group(2)}")
    return refs


def place_gadget(decoded: Path, abi: str, gadget_so: Path, agent_bytes: bytes):
    libdir = decoded / "lib" / abi
    libdir.mkdir(parents=True, exist_ok=True)

    # gadget binary
    shutil.copy(gadget_so, libdir / GADGET_LIB)

    # gadget config -> run our script (relative path resolved next to gadget)
    cfg = (
        '{\n'
        '  "interaction": {\n'
        '    "type": "script",\n'
        f'    "path": "{SCRIPT_LIB}",\n'
        '    "on_change": "reload"\n'
        '  }\n'
        '}\n'
    )
    (libdir / GADGET_CFG).write_text(cfg, encoding="utf-8")

    # compiled agent, renamed to a .so so Android extracts it to the real
    # nativeLibraryDir alongside the gadget (relative path resolution).
    (libdir / SCRIPT_LIB).write_bytes(agent_bytes)

    ok(f"gadget + config + agent colocados em lib/{abi}/")


def apktool_build(decoded: Path, out_apk: Path):
    if out_apk.exists():
        out_apk.unlink()
    try:
        run(["apktool", "b", "-o", str(out_apk), str(decoded)], timeout=900)
    except subprocess.CalledProcessError as e:
        msg = (e.stderr or "") + (e.stdout or "")
        raise ForgeError("build", "apktool build falhou:\n" + msg[-1500:])
    if not out_apk.exists():
        raise ForgeError("build", "apktool nao gerou o APK")


def sign_apks(apks: list[Path]):
    """Align + sign every APK with a consistent debug key (uber-apk-signer)."""
    signed = []
    for apk in apks:
        run(["java", "-jar", str(UBER_SIGNER),
             "--apks", str(apk),
             "--allowResign", "--overwrite"], timeout=600)
        signed.append(apk)  # --overwrite signs in place
    ok(f"{len(signed)} APK(s) assinados")
    return signed


# --------------------------------------------------------------------------- #
# Install / launch
# --------------------------------------------------------------------------- #
def uninstall(serial, package):
    try:
        adb("shell", "pm", "uninstall", "--user", "0", package,
            serial=serial, quiet=True, check=False)
    except subprocess.CalledProcessError:
        pass


def install_apks(serial, apks: list[Path]):
    args = ["install-multiple", "-r", "-g", "-d", "--user", "0"] + [str(a) for a in apks] \
        if len(apks) > 1 else ["install", "-r", "-g", "-d", "--user", "0", str(apks[0])]
    try:
        r = adb(*args, serial=serial)
    except subprocess.CalledProcessError as e:
        out = (e.stderr or "") + (e.stdout or "")
        low = out.lower()
        if "signatures do not match" in low or "update_incompatible" in low:
            raise ForgeError("sig-mismatch", out)
        if "version_downgrade" in low or "downgrade" in low:
            raise ForgeError("downgrade", out)
        if "no_certificates" in low:
            raise ForgeError("no-cert", out)
        if "manifest_malformed" in low or "malformed" in low:
            raise ForgeError("manifest-malformed", out)
        if "insufficient" in low or "storage" in low:
            raise ForgeError("storage", out)
        raise ForgeError("install", out)
    if "Success" not in (r.stdout + r.stderr):
        raise ForgeError("install", r.stdout + r.stderr)
    ok("app instalado")


def host_lan_ip():
    """Best-effort LAN IP of this host (for off-cable / WiFi interception).

    Works on macOS and Linux. Primary method is portable: ask the OS which
    local address it would use to reach the internet (no packets are sent).
    Falls back to `ipconfig getifaddr` (macOS) and `hostname -I` (Linux).
    """
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    finally:
        s.close()
    # macOS fallback (no-op on Linux: `ipconfig` isn't present / fails fast).
    for iface in ("en0", "en1", "en2", "en3"):
        try:
            r = run(["ipconfig", "getifaddr", iface], check=False, quiet=True)
            ip = r.stdout.strip()
            if ip:
                return ip
        except Exception:
            pass
    # Linux fallback (macOS `hostname` has no -I, so this just fails there).
    try:
        r = run(["hostname", "-I"], check=False, quiet=True)
        for tok in r.stdout.split():
            if tok and not tok.startswith("127."):
                return tok
    except Exception:
        pass
    return None


def setup_reverse(serial, port):
    try:
        adb("reverse", "--remove-all", serial=serial, quiet=True, check=False)
        adb("reverse", f"tcp:{port}", f"tcp:{port}", serial=serial)
        ok(f"adb reverse tcp:{port} -> host:{port} (Caido)")
    except subprocess.CalledProcessError as e:
        warn(f"adb reverse falhou: {e.stderr}")


def launch(serial, package):
    r = adb("shell", "monkey", "-p", package, "-c",
            "android.intent.category.LAUNCHER", "1",
            serial=serial, quiet=True, check=False)
    ok(f"app iniciado: {package}")


def verify_gadget(serial, package, timeout=25):
    """Force-stop, clear logcat, relaunch, and poll for the agent's marker so
    we catch the <clinit> banner emitted at process start."""
    info("verificando carga do gadget (logcat) ...")
    adb("shell", "am", "force-stop", package, serial=serial, quiet=True, check=False)
    adb("logcat", "-c", serial=serial, quiet=True, check=False)
    launch(serial, package)
    deadline = time.time() + timeout
    seen = set()
    found = False
    while time.time() < deadline:
        r = adb("logcat", "-d", "-v", "brief", "-s", "FridaForge:I",
                serial=serial, quiet=True, check=False)
        for line in r.stdout.splitlines():
            s = line.strip()
            if "FridaForge" not in s or s in seen:
                continue
            seen.add(s)
            found = True
            print(c("    " + s, "36" if "->" in s else "32"))
        if found:
            # give the app a moment to emit a couple of intercepted requests
            if any("->" in x for x in seen):
                break
        time.sleep(1.5)
    return found


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def obtain_apks(serial, package, workdir: Path, source_apk=None):
    """Get the app's APK set once, cached under workdir/orig, so retries never
    re-pull (the original is uninstalled before install, which would make a
    re-pull fail)."""
    orig = workdir / "orig"
    if source_apk:
        orig.mkdir(parents=True, exist_ok=True)
        target = orig / Path(source_apk).name
        if Path(source_apk).resolve() != target.resolve():
            shutil.copy(source_apk, target)
        ok(f"usando APK fornecido: {target.name}")
        return [target]
    if orig.exists():
        cached = sorted(orig.glob("*.apk"))
        if cached:
            import zipfile
            try:
                with zipfile.ZipFile(base_apk(cached)) as z:
                    clean = not any(GADGET_LIB in n for n in z.namelist())
                if clean:
                    ok(f"reutilizando {len(cached)} APK(s) em cache (orig/)")
                    return cached
            except Exception:
                pass
    return pull_apks(serial, package, orig)


def build_and_install(serial, package, abi, proxy_host, proxy_port,
                      workdir: Path, fixes: dict, apks, state: dict):
    base = base_apk(apks)

    decoded = workdir / "decoded"
    step("Decodificando base APK")
    apktool_decode(base, decoded)
    if len(apks) > 1:  # split/bundle: repair cross-split refs nulled on decode
        repair_split_null_drawables(decoded)

    step("Compilando agent de interceptacao")
    agent = compile_agent(proxy_host, proxy_port)

    step("Injetando gadget + agent")
    patch_manifest(decoded)
    gadget_so = ensure_gadget(abi)
    place_gadget(decoded, abi, gadget_so, agent)

    klass = fixes.get("force_klass") or find_inject_target(
        decoded, avoid_application=fixes.get("avoid_application", False))
    inject_loadlibrary(decoded, klass)
    neutralize_pairip(decoded)

    step("Reempacotando")
    patched_base = workdir / "patched-base.apk"
    apktool_build(decoded, patched_base)

    # Assemble full set: patched base + original splits (resigned together).
    final_set = [patched_base]
    for a in apks:
        if a is base:
            continue
        dest = workdir / a.name
        shutil.copy(a, dest)
        final_set.append(dest)

    step("Alinhando + assinando")
    sign_apks(final_set)

    step("Instalando no dispositivo")
    # From here on the original app is gone from the device; if a later attempt
    # fails we must put it back (see restore_original in run_pipeline).
    state["app_removed"] = True
    uninstall(serial, package)
    install_apks(serial, final_set)


def restore_original(serial, package, apks):
    """Reinstall the pristine (Play-signed) APKs we pulled, so a failed patch
    doesn't leave the user without their app."""
    warn("restaurando o app original...")
    uninstall(serial, package)
    try:
        install_apks(serial, apks)
        ok("app original restaurado")
    except ForgeError as e:
        err("falha ao restaurar original: " + str(e)[:200])


def run_pipeline(args):
    if not doctor():
        raise ForgeError("deps", "Dependencias faltando (veja acima)")

    serial = require_device(args.serial)
    ok(f"device: {serial}")
    abi = device_abi(serial)
    ok(f"ABI: {abi}")

    proxy_host, proxy_port = args.proxy_host, args.proxy_port
    package = args.package

    workdir = WORK / package.replace(".", "_")
    if workdir.exists() and not args.keep:
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    # Pull the APK set once (cached); retries reuse it instead of re-pulling a
    # package that may already have been uninstalled.
    step("Obtendo APK(s) do app")
    apks = obtain_apks(serial, package, workdir, source_apk=args.apk)

    fixes = {}
    state = {}  # cross-attempt pipeline state (e.g. whether the app was removed)
    last = None
    for attempt in range(1, args.attempts + 1):
        step(f"Tentativa {attempt}/{args.attempts}  ->  {package}")
        try:
            build_and_install(serial, package, abi, proxy_host, proxy_port,
                              workdir, fixes, apks, state)
            last = None
            break
        except ForgeError as e:
            last = e
            err(f"falha ({e.kind}): {str(e)[:400]}")
            # ---- fatal: no point retrying without user action ----------- #
            if e.kind in ("already-patched", "deps", "no-package", "no-device",
                          "unauthorized", "abi"):
                if e.kind in ("no-device", "unauthorized"):
                    time.sleep(3)
                    try:
                        serial = require_device(args.serial)
                        continue
                    except ForgeError:
                        pass
                break
            # ---- targeted fixes ----------------------------------------- #
            if e.kind == "sig-mismatch":
                warn("assinatura difere -> desinstalando e re-tentando")
                uninstall(serial, package)
            elif e.kind == "downgrade":
                warn("downgrade -> mantendo flag -d (ja aplicada)")
            elif e.kind == "build":
                warn("build falhou -> limpando framework do apktool e re-tentando")
                run(["apktool", "empty-framework-dir", "--force"], check=False)
            elif e.kind == "smali":
                warn("injecao smali falhou -> tentando a activity LAUNCHER")
                fixes["avoid_application"] = True
            elif e.kind in ("no-device", "unauthorized"):
                # device problems: wait and re-detect
                time.sleep(3)
                serial = require_device(args.serial)
            else:
                warn("erro sem correcao automatica especifica; re-tentando")
            # small backoff
            time.sleep(2)

    if last is not None:
        # Every attempt failed. Only restore if we actually removed the app
        # (install phase reached); failures before that left it untouched, so
        # reinstalling would needlessly disturb a working app.
        if not args.apk and state.get("app_removed"):
            restore_original(serial, package, apks)
        raise last

    step("Finalizando")
    if not args.no_reverse:
        setup_reverse(serial, proxy_port)
    if verify_gadget(serial, package):
        ok("GADGET ATIVO - hooks instalados; trafego redirecionado para "
           f"{proxy_host}:{proxy_port}")
    else:
        warn("nao vi o marcador no logcat (pode ter carregado mesmo assim).")
        warn("Abra uma tela do app que faca rede e confira o Caido.")

    print()
    ok(f"Pronto! Configure o Caido escutando em 0.0.0.0:{proxy_port}.")
    if not args.no_reverse:
        info(f"O trafego do app chega via 'adb reverse' em 127.0.0.1:{proxy_port}.")
    if not args.keep:
        info("(use --keep para preservar os arquivos de trabalho)")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_proxy(s):
    if ":" not in s:
        raise argparse.ArgumentTypeError("use HOST:PORT")
    h, p = s.rsplit(":", 1)
    return h, int(p)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="frida-forge", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")

    ap_doc = sub.add_parser("doctor", help="checar dependencias e device")

    ap_list = sub.add_parser("list", help="listar apps instalados (3rd party)")
    ap_list.add_argument("--filter", default=None)
    ap_list.add_argument("--all", action="store_true", help="incluir apps do sistema")
    ap_list.add_argument("--serial", default=None)

    ap_run = sub.add_parser("run", help="patch + instalar + interceptar")
    ap_run.add_argument("package")
    ap_run.add_argument("--proxy", default="127.0.0.1:8080", type=parse_proxy,
                        help="HOST:PORT do proxy (default 127.0.0.1:8080 via adb reverse)")
    ap_run.add_argument("--no-reverse", action="store_true",
                        help="nao configurar adb reverse (use IP real do proxy)")
    ap_run.add_argument("--wifi", action="store_true",
                        help="modo sem cabo: usa o IP do Mac na rede como proxy "
                             "(app e Mac na mesma WiFi; Caido em 0.0.0.0:porta)")
    ap_run.add_argument("--attempts", type=int, default=4)
    ap_run.add_argument("--keep", action="store_true", help="manter arquivos de trabalho")
    ap_run.add_argument("--serial", default=None)
    ap_run.add_argument("--apk", default=None,
                        help="patchear este APK em vez de extrair do device")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "doctor":
            deps = doctor()
            try:
                s = require_device(None)
                ok(f"device online: {s}  (ABI {device_abi(s)})")
            except ForgeError as e:
                warn(str(e))
            return 0 if deps else 1

        if args.cmd == "list":
            serial = require_device(args.serial)
            pkgs = list_packages(serial, args.filter, third_party=not args.all)
            for p in pkgs:
                print("  " + p)
            info(f"{len(pkgs)} pacote(s)")
            return 0

        if args.cmd == "run":
            args.proxy_host, args.proxy_port = args.proxy
            if args.wifi:
                ip = host_lan_ip()
                if not ip:
                    err("nao consegui detectar o IP do Mac; use --proxy IP:porta")
                    return 2
                # keep whatever port the user asked for (default 8080)
                args.proxy_host = ip
                args.no_reverse = True
                ok(f"modo WiFi: proxy -> {args.proxy_host}:{args.proxy_port} "
                   f"(app deve estar na mesma rede; Caido em 0.0.0.0:{args.proxy_port})")
            run_pipeline(args)
            return 0

        ap.print_help()
        return 0

    except ForgeError as e:
        err(str(e))
        return 2
    except subprocess.CalledProcessError as e:
        err("comando externo falhou:\n" + (e.stderr or e.stdout or str(e)))
        return 3
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
