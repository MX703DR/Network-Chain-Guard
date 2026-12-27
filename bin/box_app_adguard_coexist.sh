#!/system/bin/sh

# Sourced by the bridge watcher. Apply the exemptions before publishing readiness.
capture_state=/data/adb/box-app-coexist
startup=/data/user/0/com.boxproxy.box/files/box/run/state/config/startup-config

# Android allocates a block of 100000 UIDs per user. The same range goes
# into the Mihomo provider and AdGuard's transparent TCP hooks.
user_rule() {
    "$1" -w 2 -t "$2" "$3" ADGUARD_OUTPUT -p tcp -m owner \
        --uid-owner "$4" -m comment --comment ncg-user-tcp -j RETURN
}

sync_users() {
    # Remove only rules owned by this module. Reading the existing ranges
    # also handles accounts removed since the previous refresh.
    present=$(printf '%s\n' "$3" | awk '/ncg-user-tcp/ && / -p tcp / && / -j RETURN$/ {
        for(i=1;i<NF;i++) if($i=="--uid-owner" && $(i+1)~/^[0-9]+-[0-9]+$/) print $(i+1)
    }')
    for range in $present; do
        case " $4 " in *" $range "*) continue ;; esac
        user_rule "$1" "$2" -D "$range" || return 1
    done
    for range in $4; do
        user_rule "$1" "$2" -C "$range" 2>/dev/null || user_rule "$1" "$2" -I "$range" || return 1
    done
    return 0
}

core_rule() {
    "$1" -w 2 -t "$2" "$3" ADGUARD_OUTPUT -p "${4:-tcp}" \
        -m owner --uid-owner 0 --gid-owner 3005 -j RETURN
}

tun_rule() {
    "$1" -w 2 -t "$2" "$3" ADGUARD_OUTPUT -o "$4" -p tcp \
        -m comment --comment box-tun-owned-tcp -j RETURN
}

tun_interface() {
    name=$(ip -4 route show table 2022 2>/dev/null | awk '
        {for (i=1; i<NF; i++) if ($i=="dev") {if (iface && iface!=$(i+1)) exit 1; iface=$(i+1)}}
        END {if (iface) print iface}') || return 1
    case "$name" in ''|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    [ -r "/sys/class/net/$name/tun_flags" ] || return 1
    printf '%s\n' "$name"
}

configured_tun() {
    name=$(awk '
        /^tun:[[:space:]]*$/ {in_tun=1; next}
        /^[^[:space:]]/ {in_tun=0}
        in_tun && $1=="device:" {print $2; exit}
    ' "$startup" 2>/dev/null) || return 1
    case "$name" in ''|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    printf '%s\n' "$name"
}

refresh_tun() {
    file=$capture_state/tun-$1-$2
    previous=$(cat "$file" 2>/dev/null || true)
    next=$3
    if [ -n "$previous" ] && [ "$previous" != "$next" ] && tun_rule "$1" "$2" -C "$previous" 2>/dev/null; then
        tun_rule "$1" "$2" -D "$previous" || return 1
    fi
    if [ -n "$next" ]; then
        if ! tun_rule "$1" "$2" -C "$next" 2>/dev/null; then
            tun_rule "$1" "$2" -I "$next" || return 1
        fi
        [ "$previous" = "$next" ] || printf '%s\n' "$next" > "$file"
    elif [ -n "$previous" ]; then
        rm -f "$file"
    fi
}

refresh_family() {
    filter_rules=$("$1" -w 2 -t "$2" -S ADGUARD_OUTPUT 2>/dev/null) || return 0
    sync_users "$1" "$2" "$filter_rules" "$user_ranges" || return 1
    refresh_tun "$1" "$2" "$3" || return 1
    if ! core_rule "$1" "$2" -C 2>/dev/null; then
        core_rule "$1" "$2" -I || return 1
    fi
}

refresh_capture() {
    # Preinstall interface matches so they take effect as soon as TUN starts.
    iface=$(tun_interface) || iface=$(configured_tun) || iface=''
    refresh_family iptables nat "$iface" || return 1
    refresh_family ip6tables nat "$iface" || return 1
    refresh_family ip6tables mangle "$iface" || return 1
    # AdGuard may reject QUIC for apps, but must not reject a node's transport.
    for tool in iptables ip6tables; do
        "$tool" -w 2 -t filter -S ADGUARD_OUTPUT >/dev/null 2>&1 || continue
        core_rule "$tool" filter -C udp 2>/dev/null || core_rule "$tool" filter -I udp || return 1
    done
}

cleanup_capture() {
    for pair in 'iptables nat' 'ip6tables nat' 'ip6tables mangle'; do
        set -- $pair
        refresh_tun "$1" "$2" '' || true
        filter_rules=$("$1" -w 2 -t "$2" -S ADGUARD_OUTPUT 2>/dev/null || true)
        sync_users "$1" "$2" "$filter_rules" '' || true
        core_rule "$1" "$2" -D 2>/dev/null || true
    done
    for tool in iptables ip6tables; do
        core_rule "$tool" filter -D udp 2>/dev/null || true
    done
}
