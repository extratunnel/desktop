# ExtraTunnel desktop app

The gateway, the tunnel that opens AI traffic on this device, the web app and the browser add-on, packed as one program you install: `ExtraTunnel.app` in a `.dmg` for macOS and `ExtraTunnel-Setup.exe` for Windows. Open it, create an account or sign in, press Connect. It works like switching on a VPN: an item in the menu bar (or the tray) shows Connected, Not connected or Needs you, and the window shows what was kept on this device.

**Status on 24 November 2026.** The macOS app was built, installed from its `.dmg` into a temporary folder and run on one Mac (Apple silicon, macOS 27), with the switch in its sandbox. Real traffic was sent through the frozen gateway's proxy port with its certificate handed to that one command. **Connect was never pressed against the real machine: the password dialog, the keychain and the system proxy setting have not been exercised through the app. The Windows app, its installer and the build workflow have never run anywhere.** The macOS app is signed ad hoc, not with a Developer ID, and is not notarised, so another Mac will refuse to open a downloaded copy until that is done (`RELEASING.md`). "What was tested, and how" says exactly where the line is.

## What you get

| | macOS | Windows |
| --- | --- | --- |
| Window | The web app in a native window (WKWebView) | The web app in a native window (WebView2 through pywebview). Without the WebView2 runtime it opens in your browser instead |
| Always there | An item in the menu bar | An icon in the tray, near the clock |
| A click on it | Opens **the panel** (below) | Opens the window |
| The menu | On a right-click or a Control-click: state and what needs you, **Connect** or **Disconnect**, today's counts, **Open ExtraTunnel**, **Show browser add-on folder**, **Install command-line tool…**, **Open at login**, **Quit ExtraTunnel** | The same, on a right click |
| Closing the window | The tunnel and the menu-bar item keep running | The tunnel and the tray icon keep running |
| Quit | If connected, asks: Disconnect and Quit, Quit and Stay Connected, or Cancel | The same question as Yes, No, Cancel |
| Opening it twice | The second launch brings the first one's window forward and exits | The same |
| Title bar | The state and today's counts ("Connected · 12 requests sealed today · 40 details kept on this device") | Not shown there |

The app does not contain the switch or the interception. It starts the gateway and calls `POST /api/switch`, exactly as `extratunnel switch on` does. What Connect changes on a computer is in `app/SWITCH.md` and `app/INTERCEPT.md`.

### Connect, the first time

The first Connect on a computer makes the operating system ask for your password, to trust ExtraTunnel's certificate for your user. That dialog can stay open for minutes. While it does:

- the menu says **Waiting for your Mac's permission…** (on Windows: "Waiting for your permission in the Windows dialog…") and so does the title bar. There is no Connect to click a second time;
- the app waits up to 240 seconds for the gateway's answer (the gateway itself gives the dialog 3 minutes);
- Quit says "ExtraTunnel is still connecting" and does not quit under the dialog.

If you press Cancel in the dialog, the gateway puts back whatever it had changed and the menu says **You cancelled, so nothing was changed.** for a minute and a half. The state stays Not connected.

Later Connects need no password and say **Connecting…**.

The state is **Connected** only when the switch says everything is on and the certificate is trusted. If the switch is on but the certificate is not trusted, the state is **Needs you** and the menu lists "The certificate is not trusted on this computer".

Nothing in the menu removes the certificate. That is in "Uninstall completely" below, and in the Windows uninstaller.

### The panel (macOS)

A click on the menu-bar item opens a panel instead of a menu. From the top:

- **The request path**, the same picture as on the website: characters flow from your tools in orange, pass the green **Seal** brackets, leave the Mac in blue as stand-ins, go round the AI provider and turn orange again at **Restore**. Connected, the stream is sealed. Not connected, the whole loop is orange and the provider's label reads "sees everything", because that is what is happening. When a real request goes through while the panel is open it is spelled out in the stream as a count ("3 real values" becomes "3 stand-ins").
- **The switch**: one large one, Connected or Not connected, with the same waiting words as the menu ("Waiting for your Mac's permission…"). On first run it is a **Create your account** button; if the gateway did not start it is **Try again**.
- **Today**: requests, details kept on this Mac, blocked. **Last 30 minutes**: one bar a minute.
- **What is covered**: each surface with its state, as on the Tunnel screen.
- **The newest requests**: time, which tool, how many details were sealed.
- **Open ExtraTunnel**, **More** (Open at login, the command-line tool, the add-on folder, the logs) and **Quit**.

**Added 27 November 2026.** How long it has been connected is shown wherever the state is: ticking next to Connected in the panel and on the web app's Home ("Connected 1:04:07"), and in words in the menu, the tray tooltip and the title bar ("Connected for 1h 04m"). The panel and the menu also list **Phones**: each paired phone with its own state and time, and **Add a phone**, which opens the web app's Devices screen with a QR code. How phones work is in `app/PHONES.md`.

The panel is one page in `extratunnel_desktop/panel.py`, drawn by a web view inside a popover. It makes no network request: the app hands it `core.panel_model()` and it posts back the name of what was clicked. Requests reach it through `GET /api/switch/activity`, which the app reads with the local key; that feed holds a tool's name, a time and counts, and never a value, real or stand-in. It follows the Mac's light or dark appearance. Escape or a click anywhere else closes it. Windows still has the tray menu only.

### Quitting on Windows

On Windows the app asks the gateway to stop itself (`POST /api/shutdown`, accepted only with this computer's local key) and waits for it, so the gateway takes the proxy setting off the computer before it goes, as it does on macOS when asked to stop. Only if it has not stopped after 12 seconds is it killed, together with any process it started. Before 27 November the gateway was killed outright on Windows and could leave the proxy setting pointing at it.

## Build

### macOS

```
uv venv --python 3.12 app/.venv                                   # once
uv pip install --python app/.venv/bin/python -e "app[detector,mcp,dev,desktop]"
sh desktop/build-macos.sh
```

Output, in `desktop/dist/` (not in git):

```
ExtraTunnel.app                     142 MB
ExtraTunnel-0.9.1-arm64.dmg          52 MB
```

It takes 30 to 40 seconds and about 450 MB of disk while it runs. Each build deletes the one before it. `--no-dmg` builds the app only; `--dmg-only` packages the app that is already there. The build is for the processor it runs on (Apple silicon here); nothing has been built for Intel Macs.

The app is a snapshot of `app/extratunnel/` (gateway, tunnel, web app) and `extension/` (the browser add-on, without `node_modules`, `test` and `.tmp`) at the moment of the build. Build again after either changes.

On macOS 27 `hdiutil` prints a warning that `hdiutil create` is deprecated in favour of `diskutil image create`. It still works. The script keeps `hdiutil` because the older systems on build machines do not have the new command.

### Windows

```
python -m venv app\.venv
app\.venv\Scripts\python -m pip install -e "app[detector,mcp,dev,desktop]"
powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1
```

Needs [Inno Setup 6](https://jrsoftware.org/isinfo.php) for the installer (`-NoInstaller` skips it). Output: `desktop\dist\ExtraTunnel-Setup.exe` and the program folder `desktop\dist\ExtraTunnel\`. Built on GitHub's Windows machines on 27 November 2026; not yet on a person's PC.

### On a build server

`.github/workflows/desktop.yml` builds both, runs the test suite on both, starts each frozen app once without a window, installs and uninstalls the Windows one silently, and keeps the `.dmg` and the `Setup.exe` as artifacts. It is started by hand (Actions > Desktop app > Run workflow) or by a pull request that touches `desktop/` or `app/`. It passed for the first time on 27 November 2026.

## Install and first run

### macOS

1. Open `ExtraTunnel-0.9.1-arm64.dmg` and drag ExtraTunnel onto Applications.
2. Open ExtraTunnel. On the Mac that built it, it opens. On another Mac, see "Known limits".
3. First run: **Set up this device** (name, email, a password of 10 characters or more). This first account is the admin.
4. You land on the Tunnel screen. Press **Connect**. macOS asks for your password to trust the certificate; it may ask again for the proxy setting. See "Connect, the first time" above.

Later launches go straight to the Tunnel screen, signed in.

**If a gateway for the same data folder is already running** (for example a developer's `extratunnel serve --guard` in a terminal), the app does not start a second one on top of it. It uses the running one and says so: the title bar reads "… · using the gateway already running at 127.0.0.1:8787, not this app's own", the menu has the line "Using a gateway that was already running", and the log says the same. Quitting the app leaves that gateway running. Stop it first if you want to try the gateway inside the app.

### Windows

Run `ExtraTunnel-Setup.exe`. It installs for you alone, into `%LOCALAPPDATA%\Programs\ExtraTunnel`, and does not ask for an administrator. Tick "Start ExtraTunnel when I sign in to Windows" if you want that. Then the same first run as above.

## The browser add-on

The add-on's files are inside the app:

| | |
| --- | --- |
| macOS | `/Applications/ExtraTunnel.app/Contents/Resources/extension` |
| Windows | `%LOCALAPPDATA%\Programs\ExtraTunnel\_internal\extension` |

The app tells its gateway where that folder is (`EXTRATUNNEL_EXTENSION_DIR`), so the Tunnel screen's step "pick the ExtraTunnel extension folder" shows that path with a Copy button. **Show browser add-on folder** in the menu shows the folder selected in Finder or Explorer.

On a Mac the folder is inside the app, which a file dialog shows as one item. Two ways in: copy the path from the Tunnel screen, press ⌘⇧G in the browser's "Load unpacked" dialog and paste it; or use **Show browser add-on folder** and drag the folder onto the browser's extensions page.

The browser loads the add-on from that folder every time it starts. Installing a newer ExtraTunnel over the old one therefore updates the add-on too. Moving or deleting the app breaks it in the browser until you load it again.

## The command line

The app's own program is the `extratunnel` command when it is given arguments:

```
/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel switch status
/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel switch on
/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel switch off
/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel switch remove-certificate
```

(Windows: `"%LOCALAPPDATA%\Programs\ExtraTunnel\extratunnel-cli.exe" switch status`.)

**Install command-line tool…** in the menu writes a three-line launcher to `~/.local/bin/extratunnel` (Windows: `%USERPROFILE%\.local\bin\extratunnel.cmd`) that starts that program, so the hints in the web app (`extratunnel switch status`) work as written. It is written only when you choose that item. It never replaces an `extratunnel` it did not write (one installed with pip, say), and **Remove command-line tool** deletes it. On a Mac whose shell does not have `~/.local/bin` on its `PATH`, the message says which line to add.

When the app had to take another port than 8787, these commands find it: a `switch` or `down` command with no `--gateway` uses the port in `desktop.json`.

## How it is put together

```
ExtraTunnel  (the app: window, menu, one copy per data folder)
   └── ExtraTunnel serve --guard --port 8787 --guard-port 8788     (the gateway and the tunnel, a child process)
            └── ExtraTunnel -I -B …/_runner.py                      (table analysis, when used: no network, no writes)
```

A frozen app has no separate `python`, so one program plays every part, chosen by its arguments (`extratunnel_desktop/__main__.py`):

| Started as | It is |
| --- | --- |
| `ExtraTunnel` | The app |
| `ExtraTunnel --background` | The app with no window (how Open at login starts it) |
| `ExtraTunnel serve …`, `ExtraTunnel switch off`, any `extratunnel` command | The command-line tool |
| `ExtraTunnel --quit` | Asks the running app to quit (the Windows uninstaller uses it) |
| `ExtraTunnel --smoke [--port N] [--out file]` | The self-check the builds run |

- **The gateway is a child of the app.** It is started when the app starts and stopped when the app quits. If the app is force-quit or crashes, the gateway notices within a few seconds and stops too. If the gateway crashes, the app starts it again, up to three times in ten minutes.
- **The port stays the same.** 8787 for the gateway and 8788 for the tunnel's proxy, as on the command line. If another program has them, the app takes 8797 and 8798, then 8807, and so on, and remembers the choice in `desktop.json`. Connect writes these addresses into the computer's settings, so if the port has to change while connected, disconnect and connect again.
- **One copy per data folder.** A lock file held by the operating system (so a crash never leaves it stuck). A second launch leaves a note, the first shows its window, the second exits.
- **The name model** is not inside the app (it is 139 MB, about as large as the app). On first launch, if the data folder's `models` folder does not have it, the app downloads it with the engine's own command (`extratunnel.engine.detect.pull`), the small model first, and shows the percentage in the title bar and the menu. Until it is there, names are found by rules alone. If the download fails the menu says so and offers **Try the download again**.
- **Source layout:** `extratunnel_desktop/core.py` (no user interface: files, ports, the child, the menu's words, the order of quitting), `mac.py` (AppKit and WKWebView through `ctypes`, built on `app/extratunnel/menubar.py`), `panel.py` (the page the menu-bar panel shows), `win.py` (the tray through `ctypes`, the window through pywebview), `tools.py` (the add-on folder and the command-line launcher), `models.py`, `login.py`, `smoke.py`. No user-interface package is installed on macOS. On Windows the only one is pywebview with pythonnet.

## Where files live

| What | macOS | Windows |
| --- | --- | --- |
| The app, with the browser add-on inside | `/Applications/ExtraTunnel.app` | `%LOCALAPPDATA%\Programs\ExtraTunnel\` |
| Your data: accounts, receipts, keys, the certificate and its key, the switch's records, the name model | `~/.extratunnel/` (unchanged; `EXTRATUNNEL_HOME` moves it) | `%USERPROFILE%\.extratunnel\` |
| The app's own notes in the data folder | `desktop.json` (port, process ids), `desktop.lock`, and briefly `desktop.show` or `desktop.quit` | The same |
| Logs | `~/Library/Logs/ExtraTunnel/desktop.log` and `gateway.log` (each kept to 2 MB, plus one older copy) | `%LOCALAPPDATA%\ExtraTunnel\Logs\` |
| The window's sign-in and cache | `~/Library/WebKit/ai.extratunnel.desktop/`, `~/Library/Caches/ai.extratunnel.desktop/`, `~/Library/HTTPStorages/ai.extratunnel.desktop/` | `%LOCALAPPDATA%\ExtraTunnel\WebView\` |
| Window position | `~/Library/Preferences/ai.extratunnel.desktop.plist` | Not remembered |
| Open at login, only after you turn it on | `~/Library/LaunchAgents/ai.extratunnel.desktop.plist` | The value `ExtraTunnel` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| The command-line launcher, only after you ask for it | `~/.local/bin/extratunnel` | `%USERPROFILE%\.local\bin\extratunnel.cmd` |

Settings for testing, as environment variables:

| Variable | What it does |
| --- | --- |
| `EXTRATUNNEL_HOME` | Another data folder. A different folder is a different app: its own lock, its own sign-in store, its own name model |
| `EXTRATUNNEL_MODELS` | Another folder for the name model (wins over the data folder) |
| `EXTRATUNNEL_DESKTOP_PORT` | Use exactly this port (and the next one for the tunnel's proxy), or fail |
| `EXTRATUNNEL_DESKTOP_MODELS` | `none` for no download, or `fast`, `accurate`, `fast,accurate` |
| `EXTRATUNNEL_DESKTOP_LOGS`, `EXTRATUNNEL_DESKTOP_BIN`, `EXTRATUNNEL_DESKTOP_LAUNCHAGENTS` | Other folders for the logs, the command-line launcher and the Open at login file |
| `EXTRATUNNEL_EXTENSION_DIR` | Another browser add-on folder than the one inside the app |
| `EXTRATUNNEL_DESKTOP_WINDOW=browser` | Windows: use the browser even when WebView2 is there |
| `EXTRATUNNEL_SWITCH_SYSTEM=sandbox` | The switch changes a pretend machine (see `app/SWITCH.md`). The menu then says "Test mode: this computer is not changed" and the panel shows a **Test mode** tag |
| `EXTRATUNNEL_DESKTOP_SCRIPT`, `EXTRATUNNEL_DESKTOP_SCRIPT_LOG` | macOS: a file of timed steps for a run with nobody at the keyboard. This is how the app was tested |

An app opened from Finder does not see variables set in a terminal. Start the program inside the app directly: `EXTRATUNNEL_HOME=/tmp/x /Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel`.

## Uninstall completely

Do it in this order. The first two steps need the app's files, so they come before deleting it, and the gateway refuses to remove the certificate while connected, so disconnecting comes first.

### macOS

```
ET="/Applications/ExtraTunnel.app/Contents/MacOS/ExtraTunnel"

"$ET" switch off                     # 1. disconnect: puts the proxy setting and the variables back as they were
"$ET" switch remove-certificate      # 2. stop trusting the ExtraTunnel certificate and delete it and its key (asks for your password)
                                     # 3. quit the app: menu-bar item > Quit ExtraTunnel
                                     # 4. in each browser that loaded it: extensions page > ExtraTunnel > Remove
rm -rf /Applications/ExtraTunnel.app                                  # 5. the app, and the browser add-on inside it
rm -f  ~/Library/LaunchAgents/ai.extratunnel.desktop.plist           # 6. Open at login (only there if you turned it on)
grep -q "ExtraTunnel command-line launcher" ~/.local/bin/extratunnel 2>/dev/null && rm ~/.local/bin/extratunnel
                                                                      # 7. the command-line launcher (only if the app wrote it)
rm -rf ~/Library/Logs/ExtraTunnel ~/Library/WebKit/ai.extratunnel.desktop \
       ~/Library/Caches/ai.extratunnel.desktop ~/Library/HTTPStorages/ai.extratunnel.desktop
defaults delete ai.extratunnel.desktop 2>/dev/null                    # 8. logs, the window's sign-in, the window position
rm -rf ~/.extratunnel                                                 # 9. YOUR DATA: accounts, receipts, signing keys, the name model
```

Step 9 cannot be undone. Skip it if you will install ExtraTunnel again and want your account and receipts.

Then check that nothing still points at it:

```
networksetup -listallnetworkservices                 # for each service listed:
networksetup -getautoproxyurl "Wi-Fi"                # must not show http://127.0.0.1:8787/proxy.pac with Enabled: Yes
for v in HTTPS_PROXY HTTP_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE ANTHROPIC_BASE_URL OPENAI_BASE_URL; do
  echo "$v=$(launchctl getenv $v)"                   # none may mention 127.0.0.1:8788 or .extratunnel
done
security find-certificate -a -c "ExtraTunnel local tunnel" ~/Library/Keychains/login.keychain-db     # must print nothing
```

If something is left because the app was deleted before steps 1 and 2:

- the proxy setting: System Settings > Network > your network > Details > Proxies > Automatic proxy configuration off, or `networksetup -setautoproxystate "Wi-Fi" off`;
- the variables: `launchctl unsetenv HTTPS_PROXY` and so on for each one listed above, or log out and in (macOS forgets them at logout). Terminals opened while connected keep them until they are closed;
- the certificate: delete "ExtraTunnel local tunnel (this device only)" in Keychain Access > login > Certificates.

### Windows

Settings > Apps > Installed apps > ExtraTunnel > Uninstall. The uninstaller asks the running app to quit, offers to disconnect and then remove the certificate (say Yes), removes the program with the add-on inside it, the Start-menu entry, the start-at-login value, the command-line launcher if the app wrote one, the window's sign-in store and the logs, and then asks whether to delete your data in `%USERPROFILE%\.extratunnel` (No is the default). Remove the add-on from each browser's extensions page yourself.

To check by hand afterwards: Settings > Network & internet > Proxy > "Use setup script" is off; `certutil -user -store Root` does not list ExtraTunnel; the user variables `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and the others above are gone (System Properties > Environment Variables).

## What was tested, and how

Internal tests, one Mac (Apple silicon, macOS 27.0), 24 November 2026. Every run used a throwaway data folder (`/tmp/et-desktop-home`), ports 18951 and 18952, and `EXTRATUNNEL_SWITCH_SYSTEM=sandbox`. **Connect was never pressed against the real machine.** Screenshots and run records are in `desktop/verification/` (two of the window pictures, 05 and 07, were taken with a build made while the web screens were mid-edit, and show a certificate row that was not laid out yet; 12 is the final build).

| Check | How | Result |
| --- | --- | --- |
| Unit and integration tests | `cd app && .venv/bin/python -m pytest -q tests/test_desktop_*.py` | Pass. They cover the menu's words in every state, the wait for the password dialog, cancel, ports, one copy at a time, the order of starting and quitting, the model download, Open at login and the command-line launcher on both systems, the Windows tray and window against stand-ins, a real gateway child started and stopped, a real handshake through the tunnel, and the build files agreeing with each other |
| The frozen app, no window | `ExtraTunnel --smoke` in the sandbox: its own files are there (web app, host catalogue, public roots, add-on), `/healthz`, sign up, read the switch, connect, **the tunnel answers for `api.anthropic.com` with a certificate signed by this data folder's root and by nothing else**, the add-on's path inside the app is what the switch shows, disconnect, quit, no process left | Pass in about 2 seconds |
| Installed from the `.dmg` | Mounted the image, copied the app to a temporary folder (not `/Applications`), checked its signature, ran it | Opens. Window usable 1.7 to 2.2 seconds after launch |
| First run | A scripted run filled in the set-up form inside the real window | Account created, lands on the Tunnel screen with one Connect button |
| Cancel in the password dialog | The sandbox was told to answer as a cancelled dialog does; Connect pressed through the menu's own action | Not connected, nothing changed in the pretend machine, the menu said "You cancelled, so nothing was changed." |
| The long wait | The scripted run held the Connect back for 12 seconds | Menu and title bar said "Waiting for your Mac's permission…", the menu had nothing to click, a second Connect did nothing, and Quit showed "ExtraTunnel is still connecting" without quitting |
| **Real traffic through the frozen gateway** | With the sandboxed app connected: `curl --proxy http://127.0.0.1:18952 --cacert <data folder>/intercept-ca.pem https://api.anthropic.com/v1/models` | The certificate curl saw was issued by "ExtraTunnel local tunnel (this device only)" and verified against that one file; the real provider answered `401 authentication_error` with its own request id |
| **One sealed request, real provider** | The signed-in `claude` command, given only `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` for that one process, asked for a planted customer's surname and amount | Answered "Oyelaran $18,250.75". 2 requests sealed, 48 details kept. A copy of both outbound payloads was searched: 0 of the planted name, email, card number and amount; the customer line left as a made-up name, email and card and a placeholder for the amount |
| What is not opened | Same proxy: `example.com`, and a Bedrock address | `example.com` loads with its own public certificate (issued by its real certificate authority, not by ExtraTunnel), so it was relayed without being opened; Bedrock is refused at connect (403) |
| Quit while connected | The question appeared; "Quit and Stay Connected" chosen once, "Disconnect and Quit" in the earlier build | App and gateway gone both times; the first left the pretend machine connected, and the next launch showed Connected and disconnected it |
| A gateway already running | A gateway started from source on the same data folder and port, then the app | The app used it, said so in the title bar, the menu and the log, and left it running when it quit |
| The command line inside the app | `ExtraTunnel switch on`, `status`, `off`, `remove-certificate`, `certificate` against a sandboxed gateway | All work. `remove-certificate` is refused while connected and works after `switch off` |
| The command-line launcher | Installed from the menu into a temporary folder, run, removed | `extratunnel --version` and `extratunnel switch status` work through it; with no `--gateway` it found the app's port |
| Menu-bar item, close the window, open it twice, relaunch, force-quit, name model, Open at login, table analysis | As in the first round of testing (same day, earlier build) | Unchanged code; the scripted runs above passed through most of them again |

Sizes and timings:

| | |
| --- | --- |
| `ExtraTunnel.app` | 142 MB (onnxruntime 77 MB, Python 18 MB, cryptography 10 MB, tokenizers 9 MB, numpy 7 MB, the add-on 0.3 MB) |
| `.dmg` | 52 MB |
| Launch to usable window | 1.7 to 2.2 s. Not measured after a restart of the Mac |
| Memory after 30 s idle, connected (sandbox), window open | App 162 MB, gateway 186 MB, plus the system's web-view helpers: 50 MB page, 35 MB graphics, 24 MB networking (measured on the earlier build) |
| Through the tunnel | `GET /v1/models` at the real provider through the proxy: 0.48 s in all |

**Not tested:** Windows by a person (CI builds, tests, installs and uninstalls it since 27 November 2026); a Developer ID signature, the hardened runtime and notarisation; opening a downloaded copy on another Mac; an Intel Mac; macOS older than 27; **the real Connect through the app (the password dialog, the keychain, the proxy setting, the variables set with `launchctl`)**; a browser through the system proxy; the browser add-on loaded from inside the app, and **Show browser add-on folder** pressed (it would have opened a Finder window that could not be inspected); the default data folder `~/.extratunnel` and port 8787 (they belonged to a running instance that was left alone); the large name model's download; downloads, the file picker and copy and paste inside the window by a person; Open at login across a real login; logging out or shutting down while the app runs.

## Known limits

- **Another Mac will not open a downloaded copy.** The app is signed ad hoc. Until it is signed and notarised (`RELEASING.md`): System Settings > Privacy & Security > "Open Anyway", or `xattr -dr com.apple.quarantine /Applications/ExtraTunnel.app`.
- **Windows has only run in CI.** `win.py`, `build-windows.ps1`, `windows/extratunnel.iss` and the workflow were written on a Mac. Expect to fix things on the first real run, most likely in `Win32` (the raw calls) and in the installer script's code section. An unsigned `Setup.exe` also gets the SmartScreen "Windows protected your PC" screen.
- **Quit and Stay Connected leaves this computer pointed at a tunnel that is not running.** AI sites then fail, and terminals and coding tools opened while connected cannot reach anything on the internet, until ExtraTunnel is opened again (or `switch off` is run). That is why the question is asked and why Disconnect and Quit is the default button. A crash or a force-quit while connected has the same effect.
- **The password dialog belongs to the gateway, not the app.** macOS shows it for the `security` command the gateway runs. Whether it comes to the front by itself when Connect is pressed in the app's window has not been seen.
- **After a restart or logout the Mac forgets the variables the switch set** (`app/SWITCH.md`). The menu then says Needs you. Disconnect and Connect again. Nothing re-applies it automatically, with or without Open at login.
- **The add-on is loaded from inside the app.** See "The browser add-on". On a Mac that needs ⌘⇧G or a drag from Finder.
- **The app is a snapshot** of the gateway, the web app and the add-on at build time. There is no automatic update.
- **Apple silicon only**, and macOS 12 is declared as the minimum without having been tried below 27.
- **The scripted-run hook is in release builds.** Whoever can set environment variables for the app can drive its window with it. That person can already read the whole data folder, so it grants nothing new, but it should be compiled out before a public release.
- **One window, no tabs.** A link to another site opens in the browser. Printing and web inspector are not available.
