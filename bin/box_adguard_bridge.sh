#!/system/bin/sh
set -eu
base=/data/adb/box-adguard-bridge
bin=${0%/*}
binary=$bin/bridge
. "$bin/policy.sh"
read_policy
. "$bin/listener-guard.sh"
. "$bin/box_app_adguard_coexist.sh"
. "$bin/bridge-provider.sh"
umask 077
mkdir -p "$base" "$capture_state"
tag=box-adguard-selected-exit
mark=0x4000000/0x4000000
callback=127.77.0.0/16
exclusions=/data/user/0/com.boxproxy.box/files/box/mihomo/adguard-app-exclusions.yaml
app_exceptions=${exclusions%/*}/adguard-app-filtering-exceptions.yaml
app_prefs=/data/user/0/com.adguard.android/shared_prefs/base.xml
packages=/data/system/packages.list

filter_rule() {
    iptables -w 2 -t filter "$1" OUTPUT -p tcp -d "$callback" \
        -m multiport --dports 80,443 -m owner ! --uid-owner "$adguard" \
        -m comment --comment "$tag" -j REJECT
}

entry_rule() {
    iptables -w 2 -t filter "$1" OUTPUT -p tcp -d 127.0.0.1 \
        --dport 39100:39355 -m owner ! --uid-owner 0 \
        -m comment --comment "$tag" -j REJECT
}

nat_rule() {
    iptables -w 2 -t nat "$1" OUTPUT -p tcp -d "$callback" \
        -m multiport --dports 80,443 -m owner --uid-owner 0 \
        -m mark --mark "$mark" -m comment --comment "$tag" -j REDIRECT --to-ports "$2"
}

adguard_uid() {
    cmd package list packages --user 0 -U com.adguard.android 2>/dev/null |
        awk '$1=="package:com.adguard.android" {sub(/^uid:/,"",$2); print $2}'
}

refresh_app_exceptions() {
    stamp=$(stat -c '%i:%s:%y' "$app_prefs" "$packages") || return 1
    if [ "$stamp" = "${last_app_stamp:-}" ] && [ -f "$app_exceptions" ]; then
        return 0
    fi
    current=$app_exceptions.next
    if ! "$bin/app-policy" "$app_prefs" "$packages" > "$current"; then
        rm -f "$current"
        return 1
    fi
    if ! cmp -s "$current" "$app_exceptions"; then
        chmod 644 "$current" &&
            chcon u:object_r:app_data_file:s0 "$current" &&
            mv -f "$current" "$app_exceptions" || return 1
        pending_app=1
    else
        rm -f "$current"
    fi
    last_app_stamp=$stamp
}

reload_provider() {
    /system/bin/curl --noproxy '*' -fsS --max-time 2 -X PUT \
        "http://127.0.0.1:9090/providers/rules/$1" >/dev/null 2>&1
}

sync_bridge_ready() {
    if [ "${ready:-no}" = yes ] && [ -n "${child:-}" ] &&
        [ "$(readlink "/proc/$child/exe" 2>/dev/null)" = "$binary" ] &&
        printf '%s\n' "$listeners" | grep -F '127.0.0.1:39100 ' | grep -Fq "pid=$child,"; then
        set_bridge_provider ready
    else
        set_bridge_provider empty
    fi
}

refresh() {
    read_users
    entry_rule -C 2>/dev/null || entry_rule -I || return 1
    filter_rule -C 2>/dev/null || filter_rule -I || return 1
    nat_rules=$(iptables -w 2 -t nat -S ADGUARD_OUTPUT 2>/dev/null || true)
    port=$(printf '%s\n' "$nat_rules" |
        awk '/ -j REDIRECT / {for(i=1;i<NF;i++) if($i=="--to-ports") print $(i+1)}' |
        sort -u)
    case "$port" in ''|*[!0-9]*) port='' ;; esac
    listeners=$(ss -lnpt 2>/dev/null | grep -Ei 'adguard|127.0.0.1:39100 ' || true)
    if [ -n "$port" ] && ! printf '%s\n' "$listeners" | grep -F ":${port} " | grep -qi adguard; then
        port=''
    fi
    if [ -n "$port" ]; then
        refresh_capture || return 1
        if [ "${guard_state:-}" != live ]; then guard_refresh live; fi
        guard_state=live
    elif [ -n "$nat_rules" ] || [ "${guard_state:-}" != down ]; then
        guard_refresh down
        guard_state=down
    fi
    old=$(cat "$base/redirect-port" 2>/dev/null || true)
    if [ -n "$old" ] && [ "$old" != "$port" ]; then
        nat_rule -D "$old" 2>/dev/null || true
        rm -f "$base/redirect-port"
    fi
    if [ -n "$port" ]; then
        nat_rule -C "$port" 2>/dev/null || nat_rule -I "$port" || return 1
        if [ "$old" != "$port" ]; then
            printf '%s\n' "$port" > "$base/redirect-port" || return 1
        fi
    fi
    if [ -n "$port" ] && { [ "$nat_rules" != "${last_nat_rules:-}" ] ||
        [ "$user_ranges" != "${last_user_ranges:-}" ] || [ ! -f "$exclusions" ]; }; then
        current=$exclusions.next
        {
            printf 'payload:\n'
            {
                printf '%s\n' "$nat_rules" |
                    awk '/ -j RETURN$/ && !/gid-owner|ncg-active-vpn/ {for(i=1;i<NF;i++) if($i=="--uid-owner" && $(i+1)~/^[0-9]+$/) print "  - UID," $(i+1)}'
                for range in $user_ranges; do
                    printf '  - UID,%s\n' "$range"
                done
            } | sort -u
        } > "$current" || return 1
        if ! cmp -s "$current" "$exclusions"; then
            chmod 644 "$current" &&
                chcon u:object_r:app_data_file:s0 "$current" &&
                mv -f "$current" "$exclusions" || return 1
            pending=1
        else
            rm -f "$current"
        fi
        last_nat_rules=$nat_rules
        last_user_ranges=$user_ranges
    fi
    refresh_app_exceptions || return 1
    if pidof mihomo >/dev/null 2>&1; then
        if [ "${pending:-1}" -eq 1 ] && reload_provider adguard-app-exclusions; then
            pending=0
        fi
        if [ "${pending_app:-1}" -eq 1 ] && reload_provider adguard-app-filtering-exceptions; then
            pending_app=0
        fi
        [ "${pending_app:-1}" = 0 ] && [ "${pending:-1}" = 0 ] || return 1
    fi
    if [ -n "$port" ]; then ready=yes; fi
}

cleanup() {
    set +e
    set_bridge_provider empty
    guard_refresh live
    cleanup_capture
    old=$(cat "$base/redirect-port" 2>/dev/null || true)
    if [ -n "$old" ]; then nat_rule -D "$old" 2>/dev/null || true; fi
    if [ -n "${adguard:-}" ]; then filter_rule -D 2>/dev/null || true; fi
    entry_rule -D 2>/dev/null || true
    rm -f "$base/redirect-port" "$base/watcher.pid"
    if [ -n "${child:-}" ] && [ "$(readlink "/proc/$child/exe" 2>/dev/null)" = "$binary" ]; then
        kill "$child" 2>/dev/null || true
    fi
}

find_bridge() {
    for pid in $(pidof bridge 2>/dev/null); do
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$binary" ]; then
            printf '%s\n' "$pid"
            return
        fi
    done
}

case "${1:-}" in
    --cleanup)
        adguard=$(adguard_uid)
        cleanup
        ;;
    --apply)
        adguard=$(adguard_uid)
        case "$adguard" in ''|*[!0-9]*) exit 1 ;; esac
        refresh
        ;;
    --watch)
        # A pid file is useful for monitoring, but cannot serialize concurrent starts.
        exec 8>"$base/watcher.lock"
        # Android mksh closes extra FDs on exec. Pass the open lock via stdin.
        /data/adb/ksu/bin/busybox flock -n 0 <&8 || exit 0
        trap cleanup EXIT
        trap 'trap - EXIT; cleanup; exit 0' TERM INT
        umask 077
        printf '%s\n' "$$" > "$base/watcher.pid"
        child=$(find_bridge)
        adguard=''
        while [ -z "$adguard" ]; do
            adguard=$(adguard_uid)
            case "$adguard" in ''|*[!0-9]*) adguard=''; sleep 2 & wait "$!" || true ;; esac
        done
        while :; do
            read_policy
            ready=no
            if [ -z "$child" ] || [ "$(readlink "/proc/$child/exe" 2>/dev/null)" != "$binary" ]; then
                "$binary" 8>&- >>"$base/bridge.log" 2>&1 &
                child=$!
                event info filter bridge_start
            fi
            refresh || ready=no
            sync_bridge_ready
            if [ -z "${port:-}" ] && [ -z "${nat_rules:-}" ]; then
                level=info; phase=idle
            elif [ "$ready" = yes ] && grep -q 'NETWORK,tcp' "$bridge_provider"; then
                level=info; phase=linked
            else
                level=warn; phase=bypass
            fi
            if [ "${prev_phase:-}" != "$phase-${port:-}" ]; then
                event "$level" filter "$phase" "${port:-}"
                prev_phase=$phase-${port:-}
            fi
            sleep 2 8>&- & wait "$!" || true
        done
        ;;
    '')
        old=$(cat "$base/watcher.pid" 2>/dev/null || true)
        case "$old" in
            ''|*[!0-9]*) ;;
            *) if kill -0 "$old" 2>/dev/null; then exit 0; fi ;;
        esac
        nohup sh "$0" --watch </dev/null >/dev/null 2>&1 &
        ;;
    *) exit 1 ;;
esac
