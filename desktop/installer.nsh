; Removes the optional Windows integration with the app. An update keeps it.
!macro customUnInstall
  ${ifNot} ${isUpdated}
    DeleteRegKey HKCU "Software\Classes\*\shell\DropSync"
    DeleteRegKey HKCU "Software\Classes\Directory\shell\DropSync"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DropSync"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "DropSync"
    Delete "$APPDATA\Microsoft\Windows\SendTo\DropSync.lnk"
  ${endIf}
!macroend
