#!/system/bin/sh
set -u
umask 077
export PATH=/system/bin:/system/xbin
bin=${0%/*}
mod=${bin%/*}
state=/data/adb/network-chain-module
busybox=/data/adb/ksu/bin/busybox
box_dir=/data/user/0/com.boxproxy.box/files/box
boxctl=$box_dir/bin/boxctl

mkdir -p "$state" || exit 1
exec 9>"$state/leader.lock"
"$busybox" flock -n 9 || exit 1
. "$bin/policy.sh"
if [ -f "$state/home-ssids" ] && [ -f "$state/home-ssid" ] &&
    cmp -s "$state/home-ssids" "$state/home-ssid"; then
    rm -f "$state/home-ssid"
fi
event info system started
printf '%s\n' -1000 > "/proc/$$/oom_score_adj" 2>/dev/null || true
printf '%s\n' "$$" > "$state/supervisor.pid"

live_pid() {
    pid=''
    IFS= read -r pid 2>/dev/null < "$1" || [ -n "$pid" ] || return 1
    pid=${pid#pid=}
    case "$pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
    tr '\000' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fq "$2"
}

ensure_worker() {
    case "$1" in
        box_adguard_bridge.sh) pidfile=/data/adb/box-adguard-bridge/watcher.pid ;;
        vpn-coexist.sh) pidfile=$state/vpn.pid ;;
    esac
    if ! live_pid "$pidfile" "$bin/$1 --watch "; then
        log -t NetworkChainGuard "Starting $1"
        event info system worker "$1"
        /system/bin/sh "$bin/$1" --watch 9>&- &
    fi
}

trap 'event info system stopped; /system/bin/sh "$bin/stop.sh"; exit 0' TERM INT
while [ ! -e "$mod/disable" ] && [ ! -e "$mod/remove" ]; do
    if [ -x "$boxctl" ] && [ -r "$box_dir/box.db" ]; then
        ensure_worker box_adguard_bridge.sh
        ensure_worker vpn-coexist.sh
    fi
    # An exiting worker can interrupt the BusyBox shell's built-in sleep.
    /system/bin/sleep 5 9>&-
done
event info system stopped
/system/bin/sh "$bin/stop.sh"
