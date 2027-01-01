; Uninstalling with "Delete the application data" also takes the sign-in out of the Windows Credential Manager. Only the
; app knows which entries are its own (src/forget.rs). It runs from a copy, after the uninstaller has closed the app, so
; that nothing writes them again. Not during an update.

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    InitPluginsDir
    CopyFiles /SILENT "$INSTDIR\${MAINBINARYNAME}.exe" "$PLUGINSDIR\forget.exe"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ExecWait '"$PLUGINSDIR\forget.exe" --forget-sign-in'
  ${EndIf}

  ; The installer notes its folder and language in HKCU\Software\passauth\PassAuth. Tauri's uninstaller removes that only
  ; together with the application data, so every other uninstall left it behind. An update keeps it: it tells the new version
  ; where to install. A key goes only when nothing else is in it.
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "${MANUPRODUCTKEY}" ""
    DeleteRegValue HKCU "${MANUPRODUCTKEY}" "Installer Language"
    DeleteRegKey /ifempty HKCU "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKCU "${MANUKEY}"
  ${EndIf}
!macroend
