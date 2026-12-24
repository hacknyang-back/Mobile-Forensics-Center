; HackNyang MFC Windows 설치 프로그램 (Inno Setup 6.7 이상)
; 만들기: uv run python scripts/build_windows.py --iscc "...\ISCC.exe"
; 관리자 권한 없이 지금 사용자에게만 설치한다. 드라이버와 Windows 설정은 건드리지 않는다.
; 검사 엔진은 넣지 않는다. 설치 뒤 '엔진' 화면이 받는 곳과 해시를 안내한다.

#ifndef AppVersion
  #error AppVersion이 필요합니다(scripts/build_windows.py가 넘긴다)
#endif

[Setup]
AppId={{B8535AFB-9EAE-4295-AEDD-79307A6EBE79}
AppName=HackNyang MFC
AppVersion={#AppVersion}
AppVerName=HackNyang MFC {#AppVersion}
AppPublisher=HackNyang
AppPublisherURL=https://github.com/hacknyang-back/Mobile-Forensics-Center
PrivilegesRequired=lowest
DefaultDirName={autopf}\HackNyang MFC
DisableDirPage=yes
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
AppMutex=HackNyangMFC
SetupMutex=HackNyangMFCSetup
CloseApplications=no
SetupIconFile=mfc.ico
UninstallDisplayIcon={app}\installer\windows\mfc.ico
UninstallDisplayName=HackNyang MFC
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputBaseFilename=HackNyang-MFC-Setup-{#AppVersion}-x64

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"

[Tasks]
Name: "desktopicon"; Description: "바탕 화면에 바로가기 만들기"

[InstallDelete]
; 업데이트할 때 옛 버전에만 있던 파일이 남지 않게. 우리가 설치한 폴더인지 확인한 뒤에만 지운다.
; Check는 줄마다 지우기 직전에 다시 계산된다. IsOurFolder가 src 안의 파일을 보므로 src를 마지막에 지운다
Type: filesandordirs; Name: "{app}\python"; Check: IsOurFolder
Type: filesandordirs; Name: "{app}\src"; Check: IsOurFolder

[Files]
Source: "{#AppDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\HackNyang MFC"; Filename: "{app}\python\python.exe"; Parameters: "-I -X utf8 -m hacknyang.winapp"; WorkingDir: "{app}"; IconFilename: "{app}\installer\windows\mfc.ico"; Comment: "휴대폰 보안 점검"
Name: "{autodesktop}\HackNyang MFC"; Filename: "{app}\python\python.exe"; Parameters: "-I -X utf8 -m hacknyang.winapp"; WorkingDir: "{app}"; IconFilename: "{app}\installer\windows\mfc.ico"; Comment: "휴대폰 보안 점검"; Tasks: desktopicon

[Run]
Filename: "{app}\python\python.exe"; Parameters: "-I -X utf8 -m hacknyang.winapp"; WorkingDir: "{app}"; Description: "HackNyang MFC 켜기"; Flags: postinstall nowait skipifsilent

[Code]
function IsOurFolder: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\build-info.json')) and FileExists(ExpandConstant('{app}\src\hacknyang\winapp.py'));
end;

function HasParam(const Name: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Name) = 0 then
      Result := True;
end;

{ 검사 기록은 묻고 지운다. 기본값은 남기기. 조용한 제거(/SILENT)는 /DELETEDATA를 함께 준 때만 지운다. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Data: String;
  Wipe: Boolean;
  Code: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  Data := ExpandConstant('{localappdata}\HackNyang\MFC');
  if not DirExists(Data) then
    Exit;
  if UninstallSilent then
    Wipe := HasParam('/DELETEDATA')
  else
    Wipe := MsgBox('검사 기록과 내려받은 검사 도구도 지울까요?' + #13#10#13#10 + '위치: ' + Data + #13#10#13#10 +
      '[예]를 누르면 모든 검사 기록이 지워지고 되돌릴 수 없습니다.' + #13#10 + '[아니요]를 누르면 그대로 남깁니다.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  if not Wipe then
    Exit;
  if not Exec(ExpandConstant('{app}\python\python.exe'), '-I -X utf8 -m hacknyang.winapp purge --yes', ExpandConstant('{app}'),
    SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
  begin
    Log('purge failed: ' + IntToStr(Code));
    { 조용한 제거는 창을 띄울 수 없다. 지운 것처럼 끝내지 않고 제거를 멈춘다(종료 코드가 0이 아님) }
    if UninstallSilent then
      RaiseException('검사 기록을 모두 지우지 못해 제거를 멈췄습니다: ' + Data);
    if Code = 3 then
      MsgBox('다른 곳으로 옮겨 연결해 둔 검사 기록은 지우지 않았습니다. 옮겨 둔 폴더는 직접 지우세요.', mbInformation, MB_OK)
    else
      MsgBox('검사 기록을 모두 지우지 못했습니다. 남은 파일은 직접 지우세요.' + #13#10 + Data, mbError, MB_OK);
  end;
end;
