; =============================================================================
; DSRA-Go Inno Setup 安装脚本（开发方案 P6）
; 编译：ISCC.exe installer.iss（需 Inno Setup 6；本机未安装时 ZIP 便携包为交付主形态）
;
; WebView2 引导说明（可选增强）：
;   Win10 早期版本可能缺 WebView2 运行时。如需自动引导，在 [Files] 增加
;   MicrosoftEdgeWebview2Setup.exe（Evergreen Bootstrapper，微软官网下载）并在
;   [Run] 段添加：
;     Filename: "{tmp}\MicrosoftEdgeWebview2Setup.exe"; Parameters: "/silent /install";
;       StatusMsg: "正在安装 WebView2 运行时…"; Flags: skipifdoesntexist
; =============================================================================

#define MyAppName "单机版数据安全风险评估软件"
#define MyAppNameEn "DSRA-Go"
#define MyAppVersion "2.0.0"
#define MyAppPublisher "数据安全风险评估软件开发组"
#define ReleaseDir "release\DSRA-Go-v" + MyAppVersion

[Setup]
AppId={{8E6C1D42-7A55-4B0E-9C21-DSRAGO202601}
AppName={#MyAppName}（{#MyAppNameEn}）
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppNameEn}
DefaultGroupName={#MyAppName}
OutputDir=release
OutputBaseFilename=DSRA-Go-v{#MyAppVersion}-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\DSRA-Go.exe
; 与 Python 版（DSRA 安装目录）并行安装互不干扰：本版独立目录与独立 data/

[Languages]
Name: "chs"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："

[Files]
Source: "{#ReleaseDir}\DSRA-Go.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\rules\*.json"; DestDir: "{app}\rules"; Flags: ignoreversion
Source: "{#ReleaseDir}\使用手册.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\DSRA-Go.exe"
Name: "{group}\使用手册"; Filename: "{app}\使用手册.md"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\DSRA-Go.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\DSRA-Go.exe"; Description: "启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; 卸载提示保留 data/（用户评估数据），仅清理运行缓存
Type: files; Name: "{app}\data\*.tmp"

[Messages]
FinishedLabel=安装完成。%n%n首次启动将自动创建默认管理员（admin）并导入题库，请登录后立即修改密码。%n%n注意：评估数据保存在安装目录 data\ 下，卸载前请先备份。
