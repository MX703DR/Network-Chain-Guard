#!/system/bin/sh
# Called only by the VPN watcher. Link changes refresh the outbound even if
# the access type stays the same. Toggle Box only on a policy transition.
box=/data/user/0/com.boxproxy.box/files/box

physical_link() {
    for af in -4 -6; do
        link=$(ip "$af" rule show | awk '
            $1=="31000:" && $NF~/^(wlan|rmnet|ccmni|eth)[A-Za-z0-9_.-]+$/ && $(NF-1)=="lookup" {print $NF; exit}')
        case "$wifi_only:$link" in
            1:rmnet*|1:ccmni*) continue ;;
        esac
        [ -n "$link" ] && [ -d "/sys/class/net/$link" ] || continue
        ip "$af" route show table "$link" 2>/dev/null | grep -q '^default ' || continue
        printf 'underlay %s\n' "$link"
        return 0
    done
    # A numeric route table can hide the interface. Only accept a single
    # connected Wi-Fi interface when this device is configured for Wi-Fi only.
    if [ "$wifi_only" = 1 ]; then
        link=$("$ksubb" timeout 3 /system/bin/dumpsys connectivity 2>/dev/null | awk '
            /NetworkAgentInfo.*ni\{WIFI CONNECTED/ && match($0,/InterfaceName: wlan[0-9]+/) {
                dev=substr($0,RSTART+15,RLENGTH-15)
                if (!seen[dev]++) n++
            }
            END {if (n==1) print dev}')
        if [ -n "$link" ] && ip -o addr show dev "$link" scope global 2>/dev/null | grep -q ' inet'; then
            printf 'underlay %s\n' "$link"
        fi
    fi
    return 0
}

link_class() {
    case "$1" in
        wlan*)
            current_ssid=$(wifi_name)
            case "$current_ssid" in ''|'<unknown ssid>') return 0 ;; esac
            if is_home "$current_ssid"; then echo home; else echo wifi; fi ;;
        rmnet*|ccmni*) if [ "$wifi_only" = 0 ]; then echo cellular; fi ;;
        eth*) echo ethernet ;;
    esac
}

repair_profile() (
    cd -P "$box/mihomo" || exit 1
    case "$(pwd -P)" in
        /data/user/0/com.boxproxy.box/files/box/mihomo|/data/data/com.boxproxy.box/files/box/mihomo) ;;
        *) exit 1 ;;
    esac
    [ -f "$profile_file" ] && [ ! -L "$profile_file" ] || exit 0
    owner=$(stat -c '%u:%g' .) || exit 1
    context=$(ls -Zd . | awk '{print $1}')
    case "$context" in u:object_r:app_data_file:s0:c*) ;; *) exit 1 ;; esac
    [ "$(stat -c '%u:%g' "$profile_file")" = "$owner" ] || chown -h "$owner" "$profile_file" || exit 1
    [ "$(ls -Zd "$profile_file" | awk '{print $1}')" = "$context" ] || chcon -h "$context" "$profile_file"
)

box_running() {
    [ -s "$box/run/box.pid" ] && pidof mihomo >/dev/null 2>&1
}

transition() {
    [ "$automation" = 1 ] && [ ! -e "$ncg/manual-only" ] && [ -n "$1" ] && [ "$1" != "$2" ] || { echo none; return; }
    case "$2" in
        home) [ "$home_off" = 1 ] && { echo down; return; } ;;
        wifi) [ "$auto_wifi" = 1 ] && { echo up; return; } ;;
        cellular) [ "$wifi_only" = 0 ] && [ "$auto_cell" = 1 ] && { echo up; return; } ;;
    esac
    echo none
}

box_action() {
    # Recheck local policy at the only call site that can change Box.
    read_policy
    [ "$(transition "$last_class" "$class")" = "$1" ] || return 1
    case "$1" in up|down) ;; *) return 1 ;; esac
    log -t NetworkChainGuard "Transport $last_class -> $class, Box $1"
    if "$busybox" timeout 24 "$box/bin/boxctl" --db "$box/box.db" "$1" >/dev/null 2>&1; then
        event info box "$1" "$class"
    else
        event warn box action_failed "$1"
        return 1
    fi
}

sync_transport() {
    link=$(cat "$state/vpn-underlay")
    class=$(link_class "$link")
    action=$(transition "${last_class:-}" "$class")
    if [ "$action" = down ] && box_running; then box_action down || return 1; fi

    if [ "$profile_fix" = 1 ] && [ -s "$state/box-profile" ]; then
        IFS= read -r profile_file < "$state/box-profile" || profile_file=''
        case "$profile_file" in
            ''|[-.]*|*/*|adguard-*) ;;
            *.yaml|*.yml)
                profile_stamp=$(stat -c '%i:%u:%g:%y' "$box/mihomo/$profile_file" 2>/dev/null || true)
                if [ "${prev_profile:-}" != "$profile_stamp" ] && repair_profile; then prev_profile=$profile_stamp; fi ;;
        esac
    fi
    resolver_stamp=$(stat -c '%i:%s:%y' "$state/resolver-policy.json" 2>/dev/null || true)
    override_stamp="$redir_host:$sniff_web:$resolver_stamp"
    if [ "${last_snapshot:-}" != "$snapshot" ] || [ "${prev_override:-}" != "$override_stamp" ]; then prepared=no; fi
    manifest=$box/run/state/config/mihomo-scripts.yaml
    manifest_stamp=$(stat -c '%i:%s:%y' "$manifest" 2>/dev/null || true)
    if [ "${prepared:-no}" != yes ] || [ -f "$state/reload-needed" ] ||
        [ "${prev_manifest:-}" != "$manifest_stamp" ]; then
        "$busybox" timeout 24 /system/bin/sh "$bin/prepare-box.sh" || return 1
        prepared=yes
        last_snapshot=$snapshot
        prev_override=$override_stamp
        prev_manifest=$(stat -c '%i:%s:%y' "$manifest" 2>/dev/null || true)
        log -t NetworkChainGuard "Box routing prepared on ${link:-auto}"
        event info routing prepared "${link:-auto}"
    fi
    if [ "$action" = up ] && ! box_running; then box_action up || return 1; fi
    if [ -n "$class" ]; then last_class=$class; fi
    if box_running; then observed=running; else observed=idle; fi
    if [ "$observed" != "${last_box:-}" ]; then
        event info box "$observed"
        last_box=$observed
    fi
    return 0
}
