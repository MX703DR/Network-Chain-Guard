#!/system/bin/sh
# Source from the Box bridge watcher. Bypass AdGuard's packet hooks while
# its transparent TCP port is missing, then resume normal filtering.
guard_rule() {
    "$1" -w 2 -t "$2" "$3" "$4" -m comment --comment adguard-listener-unavailable -j RETURN
}

guard_chain() {
    if [ "$1" = live ]; then
        guard_rule "$2" "$3" -D "$4" 2>/dev/null || true
        return
    fi
    guard_rule "$2" "$3" -C "$4" 2>/dev/null && return 0
    "$2" -w 2 -t "$3" -S "$4" >/dev/null 2>&1 || return 0
    guard_rule "$2" "$3" -I "$4"
}

guard_refresh() {
    guard_chain "$1" iptables nat ADGUARD_OUTPUT
    guard_chain "$1" ip6tables nat ADGUARD_OUTPUT
    guard_chain "$1" ip6tables mangle ADGUARD_OUTPUT
    guard_chain "$1" ip6tables mangle ADGUARD_PREROUTING
    guard_chain "$1" iptables filter ADGUARD_OUTPUT
    guard_chain "$1" ip6tables filter ADGUARD_OUTPUT
}
