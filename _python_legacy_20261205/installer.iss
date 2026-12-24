; Inno Setup 安装脚本
; 用于创建数据安全风险评估系统的 Windows 安装程序
; 需要先安装 Inno Setup 6.x 或更高版本

#define MyAppName "数据安全风险评估系统"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "数据安全团队"
#define MyAppURL "https://example.com"
#define MyAppExeName "数据安全风险评估系统.exe"
#define MyAppAssocName "数据安全风险评估项目"
#define MyAppAssocExt ".dsra"

[Setup]
; 安装程序基本信息
AppId={{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=
InfoBeforeFile=
InfoAfterFile=
OutputDir=release\installer
OutputBaseFilename=数据安全风险评估系统_v{#MyAppVersion}_Setup
SetupIconFile=assets\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
WizardImageFile=
WizardSmallImageFile=
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "quicklaunchicon"; Description: "{cm:CreateQuickLaunchIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked; OnlyBelowVersion: 6.1; Check: not IsAdminInstallMode

[Files]
; 主程序文件
Source: "dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: quicklaunchicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
// 安装前检查
function InitializeSetup(): Boolean;
begin
  Result := True;
end;

// 安装后创建必要目录
procedure CurStepChanged(CurStep: TSetupStep);
var
  DataDir, ExportsDir, BackupsDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    // 创建数据目录
    DataDir := ExpandConstant('{app}\data');
    if not DirExists(DataDir) then
      CreateDir(DataDir);
    
    // 创建导出目录
    ExportsDir := ExpandConstant('{app}\exports');
    if not DirExists(ExportsDir) then
      CreateDir(ExportsDir);
    
    // 创建备份目录
    BackupsDir := ExpandConstant('{app}\backups');
    if not DirExists(BackupsDir) then
      CreateDir(BackupsDir);
  end;
end;

// 卸载前询问是否删除数据
function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
  MsgResult: Integer;
begin
  Result := True;
  
  MsgResult := MsgBox('是否同时删除所有项目数据？' + #13#10 + 
                      '（如果选择"否"，数据文件将保留在数据目录中）', 
                      mbConfirmation, MB_YESNOCANCEL);
  
  if MsgResult = IDYES then
  begin
    // 删除数据目录
    if DirExists(ExpandConstant('{app}\data')) then
      DelTree(ExpandConstant('{app}\data'), True, True, True);
  end
  else if MsgResult = IDCANCEL then
  begin
    Result := False;
  end;
end;
