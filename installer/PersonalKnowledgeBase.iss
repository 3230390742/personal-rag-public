#define AppVersion GetEnv("PKB_APP_VERSION")
#define AppSourceDir GetEnv("PKB_APP_SOURCE_DIR")
#define InstallerOutputDir GetEnv("PKB_INSTALLER_OUTPUT_DIR")
#define DefaultVaultRoot GetEnv("PKB_DEFAULT_VAULT_ROOT")

#if AppVersion == ""
  #error PKB_APP_VERSION is required
#endif
#if AppSourceDir == ""
  #error PKB_APP_SOURCE_DIR is required
#endif
#if InstallerOutputDir == ""
  #error PKB_INSTALLER_OUTPUT_DIR is required
#endif
#if DefaultVaultRoot == ""
  #error PKB_DEFAULT_VAULT_ROOT is required
#endif

[Setup]
AppId={{6C6E8228-17AD-45DB-AB67-D61A84B451ED}
AppName=个人知识库
AppVersion={#AppVersion}
AppPublisher=Personal Knowledge Base
DefaultDirName={localappdata}\Programs\PersonalKnowledgeBase
DefaultGroupName=个人知识库
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
UsePreviousAppDir=no
CloseApplications=yes
CloseApplicationsFilter=PersonalKnowledgeBase.exe
RestartApplications=no
OutputDir={#InstallerOutputDir}
OutputBaseFilename=PersonalKnowledgeBase-Setup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayIcon={app}\PersonalKnowledgeBase.exe
ArchitecturesAllowed=x64compatible

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "快捷方式："; Flags: unchecked

[Files]
Source: "{#AppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{localappdata}\PersonalKnowledgeBase"; Flags: uninsneveruninstall

[Icons]
Name: "{group}\个人知识库"; Filename: "{app}\PersonalKnowledgeBase.exe"; WorkingDir: "{code:GetVaultRoot}"
Name: "{autodesktop}\个人知识库"; Filename: "{app}\PersonalKnowledgeBase.exe"; WorkingDir: "{code:GetVaultRoot}"; Tasks: desktopicon

[Run]
Filename: "{app}\PersonalKnowledgeBase.exe"; Description: "启动个人知识库"; WorkingDir: "{code:GetVaultRoot}"; Flags: nowait postinstall skipifsilent

[Code]
var
  VaultPage: TInputDirWizardPage;

function InstallConfigPath(): String;
begin
  Result := ExpandConstant('{localappdata}\PersonalKnowledgeBase\install.ini');
end;

function ReadInstallConfigVaultRoot(): String;
var
  ConfigLines: TArrayOfString;
  Index: Integer;
  InApplication: Boolean;
  Line: String;
begin
  Result := '';
  if not FileExists(InstallConfigPath()) then
    Exit;
  if not LoadStringsFromFile(InstallConfigPath(), ConfigLines) then
    Exit;

  InApplication := False;
  for Index := 0 to GetArrayLength(ConfigLines) - 1 do
  begin
    Line := Trim(ConfigLines[Index]);
    if Line = '[Application]' then
      InApplication := True
    else
    begin
      if (Length(Line) > 0) and (Line[1] = '[') then
        InApplication := False
      else if InApplication and (Pos('VaultRoot=', Line) = 1) then
      begin
        Result := Copy(Line, Length('VaultRoot=') + 1, Length(Line));
        Exit;
      end;
    end;
  end;
end;

function InitialVaultRoot(): String;
var
  RequestedRoot: String;
  ExistingRoot: String;
begin
  RequestedRoot := ExpandConstant('{param:VAULTROOT|}');
  if RequestedRoot <> '' then
  begin
    Result := RemoveQuotes(RequestedRoot);
    Exit;
  end;

  ExistingRoot := ReadInstallConfigVaultRoot();
  if ExistingRoot <> '' then
  begin
    Result := ExistingRoot;
    Exit;
  end;

  Result := '{#DefaultVaultRoot}';
end;

function GetVaultRoot(Param: String): String;
begin
  Result := RemoveBackslashUnlessRoot(VaultPage.Values[0]);
end;

function VaultValidationError(): String;
var
  VaultRoot: String;
begin
  VaultRoot := GetVaultRoot('');
  if not DirExists(VaultRoot) then
  begin
    Result := '选择的知识库目录不存在：' + VaultRoot;
    Exit;
  end;
  if not FileExists(AddBackslash(VaultRoot) + 'AGENTS.md') then
  begin
    Result := '该目录无法读取 AGENTS.md。如果这是 junction，请选择它指向的实际目录。';
    Exit;
  end;
  if not DirExists(AddBackslash(VaultRoot) + '00_Inbox') then
  begin
    Result := '该目录无法读取 00_Inbox。如果这是 junction，请选择它指向的实际目录。';
    Exit;
  end;
  Result := '';
end;

procedure InitializeWizard();
begin
  VaultPage := CreateInputDirPage(
    wpSelectDir,
    '选择知识库目录',
    '指定现有的 Obsidian Vault',
    '安装、升级或卸载只处理程序文件，不会删除这个目录中的笔记、索引、密钥或聊天记录。',
    False,
    ''
  );
  VaultPage.Add('');
  VaultPage.Values[0] := InitialVaultRoot();
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  ErrorText: String;
begin
  Result := True;
  if CurPageID = VaultPage.ID then
  begin
    ErrorText := VaultValidationError();
    if ErrorText <> '' then
    begin
      MsgBox(ErrorText, mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := VaultValidationError();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ConfigLines: TArrayOfString;
begin
  if CurStep = ssPostInstall then
  begin
    SetArrayLength(ConfigLines, 3);
    ConfigLines[0] := '[Application]';
    ConfigLines[1] := 'VaultRoot=' + GetVaultRoot('');
    ConfigLines[2] := 'Version={#AppVersion}';
    if not SaveStringsToUTF8FileWithoutBOM(
      InstallConfigPath(),
      ConfigLines,
      False
    ) then
      RaiseException('无法写入安装配置：' + InstallConfigPath());
  end;
end;
