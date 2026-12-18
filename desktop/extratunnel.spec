# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
# PyInstaller spec for the ExtraTunnel desktop app, macOS and Windows.
#
#   pyinstaller desktop/extratunnel.spec --distpath desktop/dist --workpath desktop/build --noconfirm
#
# Use build-macos.sh or build-windows.ps1 instead of calling this by hand: they also make the icons, sign,
# and build the .dmg or the installer.
#
# One folder, not one file: the app starts its own gateway as a second process, and a one-file program
# would unpack itself again for every start.
import os
import sys

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

HERE = os.path.dirname(os.path.abspath(SPEC))                      # noqa: F821  (SPEC is given by PyInstaller)
ROOT = os.path.dirname(HERE)
APP = os.path.join(ROOT, "app")
sys.path[:0] = [HERE, APP]

from extratunnel.config import VERSION                             # noqa: E402
from extratunnel_desktop.core import APP_NAME, BUNDLE_ID           # noqa: E402

MAC, WIN = sys.platform == "darwin", sys.platform == "win32"

# Everything in the package that is not Python: the word lists, the web app, Guard's host catalogue.
# The web folder also holds its authors' own tests; those are not part of the app.
datas = collect_data_files("extratunnel", excludes=["**/__pycache__/**", "**/*.pyc", "**/*.test.mjs", "**/*.fixtures.json"])
# The engine runs this one file as a script in a separate process (table analysis), so it must exist as a file.
datas.append((os.path.join(APP, "extratunnel", "engine", "_runner.py"), os.path.join("extratunnel", "engine")))
# The Benchmarks screen reads these two files when they are there.
for source, target in (("RESULTS.md", "benchdata"), (os.path.join("competitors", "landscape.md"), os.path.join("benchdata", "competitors"))):
    path = os.path.join(ROOT, "bench", source)
    if os.path.isfile(path):
        datas.append((path, os.path.join("extratunnel", target)))

# The browser add-on, as a folder a browser can load: Contents/Resources/extension in the macOS app, _internal\extension
# on Windows. Without what only its developers need.
from extratunnel_desktop.tools import SKIP                         # noqa: E402
EXTENSION = os.path.join(ROOT, "extension")
if os.path.isfile(os.path.join(EXTENSION, "manifest.json")):
    for folder, names, files in os.walk(EXTENSION):
        names[:] = [n for n in names if n not in SKIP]
        for name in files:
            if name not in SKIP:
                datas.append((os.path.join(folder, name), os.path.join("extension", os.path.relpath(folder, EXTENSION))))
else:
    print("WARNING: no browser add-on at %s; the app is built without it" % EXTENSION)

# The roots the tunnel checks the real providers against (the new connect needs them as a file).
datas += collect_data_files("certifi")

# Every module of both packages, including ones added later (the certificate and interception code).
hidden = collect_submodules("extratunnel") + collect_submodules("extratunnel_desktop") + ["certifi", "h11", "segno", "serial", "serial.tools.list_ports"]
# The sign-in token lives in the OS keychain (macOS Keychain, Windows Credential Manager) through keyring.
hidden += collect_submodules("keyring")
if WIN:
    hidden += ["webview", "webview.platforms.edgechromium", "webview.platforms.winforms", "clr"]

# Installed in the build environment but not used by the app.
excludes = ["tkinter", "_tkinter", "pytest", "_pytest", "pygments", "setuptools", "pip", "wheel", "pkg_resources",
            "huggingface_hub", "hf_xet", "tqdm", "fsspec", "watchfiles", "IPython", "matplotlib", "PIL", "sympy",
            "onnxruntime.transformers", "onnxruntime.quantization", "onnxruntime.tools", "onnxruntime.training",
            "numpy.f2py", "numpy.testing", "numpy.distutils", "pydoc_data", "lib2to3", "distutils"]
if not WIN:
    excludes += ["webview", "pystray", "clr"]
else:
    # pywebview's Windows side (pythonnet) reaches distutils, which PyInstaller maps onto setuptools' copy:
    # excluding either makes the analysis stop with "already imported as ExcludedModule('distutils')".
    excludes = [m for m in excludes if m not in ("distutils", "setuptools", "pkg_resources", "wheel")]   # setuptools vendors wheel

a = Analysis([os.path.join(HERE, "launcher.py")], pathex=[HERE, APP], datas=datas, hiddenimports=hidden,   # noqa: F821
             excludes=excludes, noarchive=False)
pyz = PYZ(a.pure)                                                  # noqa: F821

icon = os.path.join(HERE, "icons", "ExtraTunnel.icns" if MAC else "ExtraTunnel.ico")
version_file = None
if WIN:                                                            # what Explorer shows under Properties > Details
    numbers = tuple(int(n) for n in (VERSION.split(".") + ["0"] * 4)[:4])
    version_file = os.path.join(workpath, "version_info.txt")      # noqa: F821  (workpath is given by PyInstaller)
    os.makedirs(workpath, exist_ok=True)                           # noqa: F821
    with open(version_file, "w", encoding="utf-8") as fh:
        fh.write("""VSVersionInfo(
  ffi=FixedFileInfo(filevers=%r, prodvers=%r, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
          StringStruct('CompanyName', 'ExtraTunnel'), StringStruct('FileDescription', 'ExtraTunnel'),
          StringStruct('FileVersion', %r), StringStruct('InternalName', 'ExtraTunnel'),
          StringStruct('OriginalFilename', 'ExtraTunnel.exe'), StringStruct('ProductName', 'ExtraTunnel'),
          StringStruct('ProductVersion', %r)])]),
        VarFileInfo([VarStruct('Translation', [1033, 1200])])])
""" % (numbers, numbers, VERSION, VERSION))
identity = os.environ.get("CODESIGN_IDENTITY") or None             # None means ad-hoc on macOS
entitlements = os.path.join(HERE, "macos", "entitlements.plist") if MAC and identity else None

app_exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name=APP_NAME, console=False, icon=icon, version=version_file,   # noqa: F821
              codesign_identity=identity, entitlements_file=entitlements, upx=False)
programs = [app_exe]
if WIN:
    # The same program with a console, for commands and for the gateway child, which need real input and output.
    programs.append(EXE(pyz, a.scripts, [], exclude_binaries=True, name="extratunnel-cli", console=True, icon=icon,   # noqa: F821
                        version=version_file, upx=False))
coll = COLLECT(*programs, a.binaries, a.datas, name=APP_NAME, upx=False)   # noqa: F821

if MAC:
    BUNDLE(coll, name=APP_NAME + ".app", icon=icon, bundle_identifier=BUNDLE_ID, version=VERSION, info_plist={   # noqa: F821
        "CFBundleName": APP_NAME,
        "CFBundleDisplayName": APP_NAME,
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": os.environ.get("BUILD_NUMBER") or VERSION,
        "LSMinimumSystemVersion": "12.0",
        "LSApplicationCategoryType": "public.app-category.utilities",
        "NSHighResolutionCapable": True,
        "NSPrincipalClass": "NSApplication",
        "NSHumanReadableCopyright": "ExtraTunnel",
        # The window loads the gateway on this computer over plain http. Nothing else is exempted.
        "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
        # Security checks: the Wi-Fi name needs Location; finding devices on the home network needs Local Network.
        "NSLocationUsageDescription": "ExtraTunnel reads the name of the Wi-Fi you are on to check its security. Your location is never stored or sent.",
        "NSLocationWhenInUseUsageDescription": "ExtraTunnel reads the name of the Wi-Fi you are on to check its security. Your location is never stored or sent.",
        "NSLocalNetworkUsageDescription": "ExtraTunnel looks for devices on your home network so it can tell you when a new one appears.",
        "NSBonjourServices": ["_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_companion-link._tcp", "_hap._tcp", "_homekit._tcp", "_smb._tcp", "_ssh._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_rfb._tcp", "_device-info._tcp", "_matter._tcp", "_amzn-wplay._tcp", "_androidtvremote2._tcp", "_workstation._tcp"],
    })
