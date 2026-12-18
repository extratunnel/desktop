# Releasing the desktop app

What turns the build in `desktop/dist/` into something a stranger can download and open without a warning.

**Status on 24 November 2026: none of this has been done.** There is no Apple Developer account and no Windows signing certificate yet. The steps are written from Apple's and Microsoft's documented process; the commands that need an account were not run. The build script's Developer ID path (`CODESIGN_IDENTITY=…`) has only ever run with no identity, which signs ad hoc.

## macOS: Developer ID and notarisation

Without this, a Mac that downloads the `.dmg` says "ExtraTunnel cannot be opened because Apple cannot check it for malicious software".

### Once

1. **Join the Apple Developer Program** (developer.apple.com/programs, paid yearly, as a person or as the company). Note the **Team ID**, ten characters, on the Membership page.
2. **Create a "Developer ID Application" certificate.** Easiest in Xcode: Settings > Accounts > the team > Manage Certificates > + > Developer ID Application. Or on developer.apple.com > Certificates, with a signing request from Keychain Access. Only the account holder can create this kind.
3. Check that it is in the login keychain with its private key:
   ```
   security find-identity -v -p codesigning
   #  1) ABCDEF…  "Developer ID Application: Your Name (TEAMID1234)"
   ```
4. **Store a credential for the notary service.** Make an app-specific password at account.apple.com > Sign-In and Security > App-Specific Passwords, then:
   ```
   xcrun notarytool store-credentials "extratunnel-notary" --apple-id "you@example.com" --team-id "TEAMID1234" --password "abcd-efgh-ijkl-mnop"
   ```
   On a build server use an App Store Connect API key instead: `--key AuthKey_XXXX.p8 --key-id XXXX --issuer <issuer id>`.
5. **Decide the bundle identifier before the first public release.** It is `ai.extratunnel.desktop` (in `extratunnel_desktop/core.py`). The window's stored sign-in, its position and the Open at login file are all named after it, so changing it later signs everyone out. The domain it is modelled on is not bought yet.

### Each release

```
export CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID1234)"

# 1. Build and sign. With an identity set, the script signs every library inside the app and then the app,
#    with the hardened runtime, a secure timestamp and desktop/macos/entitlements.plist, and signs the .dmg.
sh desktop/build-macos.sh

# 2. Check the signature before sending anything to Apple.
codesign --verify --deep --strict --verbose=2 desktop/dist/ExtraTunnel.app
codesign -d --entitlements - desktop/dist/ExtraTunnel.app

# 3. Notarise the app and staple the ticket to it, so it opens on a Mac that is offline.
ditto -c -k --keepParent desktop/dist/ExtraTunnel.app /tmp/ExtraTunnel.zip
xcrun notarytool submit /tmp/ExtraTunnel.zip --keychain-profile "extratunnel-notary" --wait
xcrun stapler staple desktop/dist/ExtraTunnel.app

# 4. Make the disk image again around the stapled app, then notarise and staple the image too.
sh desktop/build-macos.sh --dmg-only
xcrun notarytool submit desktop/dist/ExtraTunnel-*.dmg --keychain-profile "extratunnel-notary" --wait
xcrun stapler staple desktop/dist/ExtraTunnel-*.dmg

# 5. Ask Gatekeeper what it thinks. Both should say: accepted, source=Notarized Developer ID.
spctl --assess --type execute -vv desktop/dist/ExtraTunnel.app
spctl --assess --type open --context context:primary-signature -vv desktop/dist/ExtraTunnel-*.dmg
```

If the notary service says `Invalid`, read why: `xcrun notarytool log <submission id> --keychain-profile "extratunnel-notary"`. The usual causes are a library inside the app that was not signed, a missing timestamp, or the hardened runtime not being on.

Then download the `.dmg` on a different Mac through a browser (so it gets the quarantine mark) and open it. That is the only real test.

### Things to expect on the first attempt

- **The signing loop is untested with a real identity.** `build-macos.sh` signs each `.dylib`, `.so` and executable file, then the app. If `codesign --verify --deep --strict` complains about a file, sign that file by hand and add its pattern to the loop.
- **The entitlements may be more than is needed.** `allow-unsigned-executable-memory` is there because the app calls AppKit through `ctypes`. `disable-library-validation` is there for the libraries packed inside. With every library signed by the same team, the second is probably not needed. Remove one at a time and run the app's whole flow each time: window, menu, Connect in the sandbox, a download, the file picker.
- **`sandbox-exec` under the hardened runtime.** The engine runs table analysis by starting the app's own program under `sandbox-exec`. This works in the ad hoc build. It has not been tried in a notarised one.
- **The certificate step in Connect.** Trusting the device certificate runs `security add-trusted-cert` from the gateway, a child of the app. This has never been run through the app, signed or not: every test used the switch's sandbox. A notarised app may get a different password dialog than a command line does, and the dialog may open behind the app's window. Try it on a spare Mac first, and check that Cancel leaves the menu saying "You cancelled, so nothing was changed."
- **The browser add-on is inside the signed app** (`Contents/Resources/extension`). A browser that loads it must not write into that folder, or the app's signature no longer verifies. The add-on as it is today declares nothing that makes Chrome write there. If it ever gains static blocking rules or anything else the browser indexes on disk, have the app copy the add-on out to the data folder on first launch and point `EXTRATUNNEL_EXTENSION_DIR` at the copy instead.
- **Intel Macs.** The build is for the processor it runs on. A build for Intel needs an Intel Mac or an x86_64 Python with every dependency available for it; check that `onnxruntime` still publishes one before promising it.

## Windows: signing

An unsigned `Setup.exe` shows "Windows protected your PC" (SmartScreen), and some antivirus products flag unsigned PyInstaller programs.

1. Get a code-signing certificate from a certificate authority, or use Microsoft's managed signing service. Check current options and prices before choosing; a certificate kept on a hardware token cannot be used on a hosted build server.
2. Install the Windows SDK for `signtool`.
3. Set the arguments once and build. The script signs `ExtraTunnel.exe`, `extratunnel-cli.exe` and `ExtraTunnel-Setup.exe`:
   ```
   $env:SIGNTOOL_ARGS = '/fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a'
   powershell -ExecutionPolicy Bypass -File desktop\build-windows.ps1
   signtool verify /pa /v desktop\dist\ExtraTunnel-Setup.exe
   ```
4. A new certificate still gets SmartScreen warnings until enough people have installed the program. Only time and downloads fix that.

**The WebView2 runtime** is part of Windows 11 and of most Windows 10 machines. Where it is missing the app opens the web app in the browser. To give everyone the built-in window, download Microsoft's "Evergreen Bootstrapper" and run it from the installer's `[Run]` section when `webview2_installed()` in `win.py` would say no. This is not done.

## Before the first public release

Never run, in rough order of how likely each is to need work:

1. Everything on Windows: build, install without admin rights, first run, tray, window, close-to-tray, second launch, quit question, start at login, the command-line launcher, upgrade over a running copy, uninstall with and without deleting data.
2. The real Connect through the app on a spare Mac and a spare PC: the password dialog (answered, and cancelled), the certificate, the proxy setting, real AI traffic from a terminal opened afterwards and from a browser, then Disconnect, `switch remove-certificate`, and a check that every setting is back (the commands are in `README.md`, "Uninstall completely"). So far real traffic has gone through the frozen gateway only with the certificate handed to one command, never with the machine itself trusting it.
3. A notarised build opened on a second Mac.
4. `.github/workflows/desktop.yml`, once the repository is on GitHub with Actions enabled.
5. Open at login across a real login, and logging out and shutting down while connected.
6. An upgrade: install a newer build over an older one and confirm the account, the receipts and the sign-in survive.

Also decide: whether the app should reconnect by itself after a restart; how updates reach people (there is no updater); and remove the scripted-run hook (`EXTRATUNNEL_DESKTOP_SCRIPT`) from release builds.

## Version numbers

The version is `VERSION` in `app/extratunnel/config.py`. The builds read it from there for the app's Info.plist, the Windows file properties, the installer and the `.dmg` name. Set `BUILD_NUMBER` in the environment to give two builds of one version different `CFBundleVersion`s.
