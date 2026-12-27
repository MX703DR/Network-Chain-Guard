#!/system/bin/sh

bin=${0%/*}
. "$bin/bridge-provider.sh"
set_bridge_provider empty

stop_worker() {
    [ -r "$1" ] || return 0
    IFS= read -r pid < "$1" || return 0
    case "$pid" in ''|*[!0-9]*|0|1) return 0 ;; esac
    if tr '\000' ' ' 2>/dev/null < "/proc/$pid/cmdline" | grep -Fq "$bin/$2 --watch "; then
        kill -TERM "$pid" 2>/dev/null || true
        for i in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.2
        done
    fi
}

stop_worker /data/adb/box-adguard-bridge/watcher.pid box_adguard_bridge.sh
stop_worker /data/adb/network-chain-module/vpn.pid vpn-coexist.sh
/system/bin/sh "$bin/vpn-coexist.sh" --cleanup
/system/bin/sh "$bin/box_adguard_bridge.sh" --cleanup
for pid in $(pidof bridge 2>/dev/null); do
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$bin/bridge" ]; then
        kill -TERM "$pid" 2>/dev/null || true
        for i in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.2
        done
    fi
done
