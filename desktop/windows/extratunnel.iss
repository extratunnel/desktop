; SPDX-License-Identifier: AGPL-3.0-only
; SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
; ExtraTunnel for Windows: the installer (Inno Setup 6).
;
;   iscc /DAppVersion=0.9.2 /DSourceDir=..\dist\ExtraTunnel /O..\dist extratunnel.iss
;   (desktop\build-windows.ps1 does this after freezing the program)
;
; What it does
;   Installs for the person running it, into %LOCALAPPDATA%\Programs\ExtraTunnel. No admin rights are asked for.
;   Adds a Start-menu entry, and "Start ExtraTunnel when I sign in" if that box is ticked: one value under
;   HKCU\Software\Microsoft\Windows\CurrentVersion\Run, the same value the app's own "Open at login" writes.
;   Uninstalling asks the running app to quit, offers to disconnect first and remove the certificate
;   (extratunnel-cli switch off, then extratunnel-cli switch remove-certificate, which the gateway refuses while
;   connected), removes the program, the browser add-on inside it, the command-line launcher if the app wrote one,
;   its sign-in store and its logs, and asks before deleting the data folder (accounts, receipts, keys), which it
;   keeps by default.
;
; Status on 24 November 2026: written on a Mac. It has never been compiled or run.

#ifndef AppVersion
  #define AppVersion "0.9.2"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\ExtraTunnel"
#endif
#define AppName "ExtraTunnel"
#define AppExe "ExtraTunnel.exe"
#define CliExe "extratunnel-cli.exe"
#define RunKey "Software\Microsoft\Windows\CurrentVersion\Run"
#define AppMutexName "ExtraTunnelDesktopApp"

[Setup]
AppId={{B6A1F1E4-6C0B-4C7B-9C55-7E0E5C0B8E21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=ExtraTunnel
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
OutputBaseFilename=ExtraTunnel-Setup
OutputDir=..\dist
SetupIconFile=..\icons\ExtraTunnel.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=no
VersionInfoVersion={#AppVersion}.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startlogin"; Description: "Start ExtraTunnel when I sign in to Windows"; Flags: unchecked
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "{#RunKey}"; ValueType: string; ValueName: "{#AppName}"; ValueData: """{app}\{#AppExe}"" --background"; Tasks: startlogin

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open ExtraTunnel"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; The window's sign-in store and the logs. The data folder is handled in the code below, because it is asked about.
Type: filesandordirs; Name: "{localappdata}\{#AppName}\WebView*"
Type: filesandordirs; Name: "{localappdata}\{#AppName}\Logs"
Type: dirifempty; Name: "{localappdata}\{#AppName}"

[Code]
function DataFolder(): String;
begin
  Result := GetEnv('EXTRATUNNEL_HOME');
  if Result = '' then
    Result := ExpandConstant('{%USERPROFILE}') + '\.extratunnel';
end;

{ Ask the running app to quit. It stops its gateway on the way out and does not ask anything. }
function AskAppToQuit(): Boolean;
var
  Code: Integer;
begin
  if FileExists(ExpandConstant('{app}\{#AppExe}')) then
    Exec(ExpandConstant('{app}\{#AppExe}'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := not CheckForMutexes('{#AppMutexName}');
end;

procedure RunCli(Params: String);
var
  Code: Integer;
begin
  if FileExists(ExpandConstant('{app}\{#CliExe}')) then
    Exec(ExpandConstant('{app}\{#CliExe}'), Params, '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ The `extratunnel` launcher the app writes when asked ("Install command-line tool"). Only one this app wrote is removed. }
procedure RemoveLauncher();
var
  Launcher: String;
  Text: AnsiString;
begin
  Launcher := ExpandConstant('{%USERPROFILE}') + '\.local\bin\extratunnel.cmd';
  if FileExists(Launcher) and LoadStringFromFile(Launcher, Text) and (Pos('ExtraTunnel command-line launcher', Text) > 0) then
    DeleteFile(Launcher);
end;

{ Installing over a running copy: close it first, so its files can be replaced. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not AskAppToQuit() then
    Result := 'ExtraTunnel is still running. Right-click its icon near the clock, choose Quit ExtraTunnel, then run this installer again.';
end;

function InitializeUninstall(): Boolean;
begin
  Result := AskAppToQuit();
  if not Result then
    MsgBox('ExtraTunnel is still running. Right-click its icon near the clock, choose Quit ExtraTunnel, then uninstall again.', mbError, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    { While the program is still on disk. A silent uninstall disconnects without asking: leaving this computer
      pointed at a program that is no longer there would stop AI sites and tools from loading. }
    if UninstallSilent() or (MsgBox('Disconnect before uninstalling?' + #13#10 + #13#10 +
        'Yes puts this computer''s network settings back as they were and removes the ExtraTunnel certificate. ' +
        'Choose No only if you are about to install ExtraTunnel again.', mbConfirmation, MB_YESNO) = IDYES) then
    begin
      RunCli('switch off');
      RunCli('switch remove-certificate');
    end;
    RegDeleteValue(HKEY_CURRENT_USER, '{#RunKey}', '{#AppName}');
    RemoveLauncher();
  end;
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent()) and DirExists(DataFolder()) then
  begin
    if MsgBox('Also delete your ExtraTunnel data?' + #13#10 + #13#10 + DataFolder() + #13#10 + #13#10 +
        'It holds your account, your receipts and the keys that sign them. This cannot be undone. ' +
        'Choose No to keep it for the next time you install ExtraTunnel.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(DataFolder(), True, True, True);
  end;
end;
