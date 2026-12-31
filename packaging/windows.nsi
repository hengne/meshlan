Unicode true
!include MUI2.nsh
Name "meshlan"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\meshlan"
RequestExecutionLevel admin
SetCompress off          ; the program inside is already compressed
!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\meshlan"
!define MUI_WELCOMEPAGE_TEXT "这是 meshlan 的 Windows 受限版。$\r$\n$\r$\nmeshlan 的后台程序不能在 Windows 上运行。这台电脑通过官方 WireGuard 加入网络，本程序会一步步说明怎么做。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\meshlan.exe"
!define MUI_FINISHPAGE_RUN_TEXT "现在查看加入网络的步骤"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Section
  SetOutPath $INSTDIR
  File /oname=meshlan.exe "${EXE}"
  File "${README}"
  SetShellVarContext all
  CreateShortcut "$SMPROGRAMS\meshlan.lnk" "$INSTDIR\meshlan.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  SetRegView 64
  WriteRegStr HKLM "${UNINST}" DisplayName "meshlan（受限版）"
  WriteRegStr HKLM "${UNINST}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${UNINST}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST}" NoModify 1
  WriteRegDWORD HKLM "${UNINST}" NoRepair 1
SectionEnd

Section Uninstall
  ; the connection is a Windows service of its own: remove it and its key too
  nsExec::Exec '"$INSTDIR\meshlan.exe" disconnect'
  Pop $0
  SetShellVarContext all
  Delete "$SMPROGRAMS\meshlan.lnk"
  Delete "$INSTDIR\meshlan.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  SetRegView 64
  DeleteRegKey HKLM "${UNINST}"
SectionEnd
