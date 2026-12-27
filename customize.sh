#!/system/bin/sh
set_perm_recursive "$MODPATH/bin" 0 0 0700 0700
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm_recursive "$MODPATH/initrc" 0 0 0755 0644
set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
state=/data/adb/network-chain-module
mkdir -p "$state" && chmod 0700 "$state" || abort "Cannot prepare private settings"
ui_print "Network Chain Guard · WebUI"
ui_print "Box automation requires local opt-in."
