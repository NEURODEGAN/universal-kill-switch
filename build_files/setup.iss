; Installer. Uninstalling always removes the block first, so nobody is left without internet.
[Setup]
AppId={{6B1F3C2E-7A0D-4F5E-9C1B-2D8E4A6F0B32}
AppName=NEURODEGAN KillSwitch
AppVersion=1.0
AppPublisher=NEURODEGAN
AppPublisherURL=https://t.me/NEURODEGAN
AppSupportURL=https://t.me/NEURODEGAN
DefaultDirName={autopf}\KillSwitch
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=NEURODEGAN-KillSwitch-Setup
SetupIconFile=..\build\app.ico
UninstallDisplayIcon={app}\KillSwitch.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dark
WizardImageFile=..\build\wizard.bmp
WizardSmallImageFile=..\build\wizard_small.bmp
CloseApplications=no
ShowLanguageDialog=auto
VersionInfoVersion=1.0.0.0

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "uk"; MessagesFile: "compiler:Languages\Ukrainian.isl"
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[CustomMessages]
en.DeskIcon=Desktop icon
ru.DeskIcon=Значок на рабочем столе
uk.DeskIcon=Значок на робочому столі
es.DeskIcon=Icono en el escritorio
en.Emergency=Restore internet (emergency)
ru.Emergency=Вернуть интернет (аварийно)
uk.Emergency=Повернути інтернет (аварійно)
es.Emergency=Restaurar internet (emergencia)
en.RunApp=Start KillSwitch
ru.RunApp=Запустить KillSwitch
uk.RunApp=Запустити KillSwitch
es.RunApp=Iniciar KillSwitch
en.OpenTg=Open the NEURODEGAN Telegram channel
ru.OpenTg=Открыть Telegram-канал NEURODEGAN
uk.OpenTg=Відкрити Telegram-канал NEURODEGAN
es.OpenTg=Abrir el canal de Telegram NEURODEGAN
en.CleanFail=Could not remove the internet block, so uninstalling was stopped. Restart the computer and try again.
ru.CleanFail=Не удалось снять блокировку интернета, поэтому удаление остановлено. Перезагрузите компьютер и попробуйте ещё раз.
uk.CleanFail=Не вдалося зняти блокування інтернету, тому видалення зупинено. Перезавантажте комп'ютер і спробуйте ще раз.
es.CleanFail=No se pudo quitar el bloqueo de internet, así que la desinstalación se detuvo. Reinicia el ordenador e inténtalo de nuevo.

[Tasks]
Name: "desktopicon"; Description: "{cm:DeskIcon}"

[InstallDelete]
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\build\dist\KillSwitch\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\NEURODEGAN KillSwitch\KillSwitch"; Filename: "{app}\KillSwitch.exe"
Name: "{autoprograms}\NEURODEGAN KillSwitch\{cm:Emergency}"; Filename: "{app}\KillSwitch.exe"; Parameters: "--off"
Name: "{autodesktop}\KillSwitch"; Filename: "{app}\KillSwitch.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\KillSwitch.exe"; Description: "{cm:RunApp}"; Flags: postinstall nowait skipifsilent runascurrentuser
Filename: "https://t.me/NEURODEGAN"; Description: "{cm:OpenTg}"; Flags: postinstall shellexec nowait skipifsilent runasoriginaluser

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\KillSwitch"
Type: dirifempty; Name: "{app}"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  { a damaged old copy would only show an error box, so ask politely only when it can run }
  if FileExists(ExpandConstant('{app}\_internal\base_library.zip')) then
    Exec(ExpandConstant('{app}\KillSwitch.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM KillSwitch.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
    if (not Exec(ExpandConstant('{app}\KillSwitch.exe'), '--cleanup', '', SW_HIDE, ewWaitUntilTerminated, Code)) or (Code <> 0) then
    begin
      MsgBox(ExpandConstant('{cm:CleanFail}'), mbError, MB_OK);
      Abort;
    end;
end;
