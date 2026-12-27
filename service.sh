#!/system/bin/sh
# Older KSU builds without module initrc use late_start. An init-owned
# instance always takes priority. The supervisor also holds a singleton lock.
mod=${0%/*}
[ -z "$(getprop init.svc.ksu_network_chain)" ] || exit 0
[ ! -e "$mod/disable" ] && [ ! -e "$mod/remove" ] || exit 0
exec /data/adb/ksu/bin/busybox sh "$mod/bin/supervisor.sh"
