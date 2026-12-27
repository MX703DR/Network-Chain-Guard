#!/system/bin/sh

set -u
umask 077
bin=${0%/*}
state=/data/adb/network-chain-module
pref=8988
protect_pref=8989
filter_pref=8991
target_pref=11000
tag=ncg-active-vpn
busybox=/data/adb/ksu/bin/busybox
mkdir -p "$state" || exit 1
. "$bin/policy.sh"
read_policy
. "$bin/transport.sh"

parse_vpn_snapshot() {
    awk '
        /NetworkAgentInfo.*ni\{VPN CONNECTED/ {
            if (!match($0, /InterfaceName: [A-Za-z0-9_.-]+/)) next
            iface = substr($0, RSTART+15, RLENGTH-15)
            if ($0 !~ /nc\{\[ Transports: [A-Z|]*VPN/ ||
                $0 !~ / OwnerUid: [1-9][0-9]*/) next
            match($0, / OwnerUid: [1-9][0-9]*/)
            uid = substr($0, RSTART+11, RLENGTH-11)
            if (iface == "meta" || iface == "lo") next
            print iface, uid
            if (match($0, /extra: VPN:[A-Za-z0-9_.]+/))
                print "package", iface, substr($0,RSTART+11,RLENGTH-11)
            if (match($0, /DnsAddresses: \[ \/[0-9A-Fa-f:.]+/)) {
                resolver=substr($0,RSTART+17,RLENGTH-17)
                if (match($0, /Domains: [^[]* MTU:/)) {
                    count=split(substr($0,RSTART+9,RLENGTH-14), domains, /[ ,]+/)
                    for (i=1; i<=count; i++)
                        if (domains[i] ~ /^[A-Za-z0-9.-]+$/ && domains[i] ~ /\./)
                            print "dns", iface, domains[i], resolver
                }
            }
        }
        ' | sort -u
}

vpn_snapshot() (
    set -o pipefail
    "$busybox" timeout 4 /system/bin/dumpsys connectivity | parse_vpn_snapshot || exit 1
    physical_link
)

prepared_vpn_owners() {
    "$busybox" timeout 3 /system/bin/dumpsys vpn_management |
        awk '/^[[:space:]]+Active package name:/ {app=$NF}
            /NetworkCapabilities:/ && app ~ /\./ && match($0,/ OwnerUid: [1-9][0-9]*/) {
                print substr($0,RSTART+11,RLENGTH-11)
            }'
}

route_rules() {
    # In full-tunnel mode our own 8988 rules have the same signature as
    # Android's originals. Never feed them back into the next snapshot.
    ip "$1" rule show | awk -v dev="$2" -v own="$pref:" '
        $1!=own && $2=="from" && $3=="all" && $4=="fwmark" &&
        ($5=="0x0/0x20000" || $5=="0x0/0x30000") &&
        $6=="iif" && $7=="lo" && $8=="uidrange" && $9~/^[0-9]+-[0-9]+$/ &&
        $10=="lookup" && $11==dev && NF==11 && !seen[$5,$9]++ { print $5, $9 }'
}

box_routes_active() {
    ip "$1" rule show | grep -Eq '^900[23]:.*lookup 2022([[:space:]]|$)'
}

# Native AdGuard redirects for apps excluded by Box originate new connections
# with the filter UID. Return these to Android. The bridge's 127.77/16
# callbacks still match the kernel's local rule at priority 0.
sync_filter_routes() {
    wanted=''
    if [ "$1" = live ] && [ -s /data/adb/box-adguard-bridge/redirect-port ]; then
        wanted=$(awk '$1=="com.adguard.android" && $2~/^[1-9][0-9]*$/ {print $2; exit}' /data/system/packages.list)
    fi
    for af in -4 -6; do
        desired=''
        rules=$(ip "$af" rule show) || return 1
        if [ -n "$wanted" ] && printf '%s\n' "$rules" | grep -Eq '^900[23]:.*lookup 2022([[:space:]]|$)' &&
            printf '%s\n' "$rules" | grep -q "^$target_pref:"; then
            desired=$wanted-$wanted
        fi
        installed=$(printf '%s\n' "$rules" | awk -v p="$filter_pref:" -v target="$target_pref" '
            $1==p && $4=="iif" && $5=="lo" && $6=="uidrange" &&
            $7~/^[0-9]+-[0-9]+$/ && $8=="goto" && $9==target && NF==9 {print $7}')
        [ "$installed" != "$desired" ] || continue
        for range in $installed; do
            ip "$af" rule del pref "$filter_pref" iif lo uidrange "$range" goto "$target_pref" || return 1
        done
        if [ -n "$desired" ]; then
            ip "$af" rule add pref "$filter_pref" iif lo uidrange "$desired" goto "$target_pref" || return 1
        fi
    done
}

apply_route() {
    if [ "$3" = route ]; then
        if [ "${7:-split}" = full ]; then
            ip "$1" rule "$2" pref "$pref" fwmark "$4" iif lo uidrange "$5" lookup "$6"
            return
        fi
        ip "$1" rule "$2" pref "$pref" fwmark "$4" iif lo uidrange "$5" \
            lookup "$6" suppress_prefixlength 1
    else
        ip "$1" rule "$2" pref "$protect_pref" fwmark 0x20000/0x20000 \
            iif lo uidrange "$4-$4" goto "$target_pref"
    fi
}

apply_firewall() {
    dev=$1
    uid=$2
    op=$3
    for pair in 'iptables nat' 'iptables filter' 'ip6tables nat' 'ip6tables mangle' 'ip6tables filter'; do
        set -- $pair
        "$1" -w 2 -t "$2" -S ADGUARD_OUTPUT >/dev/null 2>&1 || continue
        if [ "$dev" = - ]; then
            set -- "$@" -m owner --uid-owner "$uid" -m mark --mark 0x20000/0x20000
        else
            set -- "$@" -o "$dev"
        fi
        tool=$1 table=$2
        shift 2
        set -- "$@" -m comment --comment "$tag" -j RETURN
        if [ "$op" = add ]; then
            "$tool" -w 2 -t "$table" -C ADGUARD_OUTPUT "$@" 2>/dev/null ||
                "$tool" -w 2 -t "$table" -I ADGUARD_OUTPUT "$@"
        else
            "$tool" -w 2 -t "$table" -D ADGUARD_OUTPUT "$@" 2>/dev/null || true
        fi
    done
}

cleanup() {
    # Android displays a numeric table once its VPN interface has disappeared.
    # Read back the installed rules so deletion works before and after a disconnect.
    for family in -4 -6; do
        ip "$family" rule show | awk -v route="$pref:" -v protected="$protect_pref:" -v target="$target_pref" '
            $1==route && $4=="fwmark" && ($5=="0x0/0x20000" || $5=="0x0/0x30000") &&
            $6=="iif" && $7=="lo" && $8=="uidrange" && $10=="lookup" && (NF==11 || ($12=="suppress_prefixlength" && $13=="1")) {
                print "route", $5, $9, $11, (NF==11 ? "full" : "split")
            }
            $1==protected && $4=="fwmark" && $5=="0x20000/0x20000" &&
            $6=="iif" && $7=="lo" && $8=="uidrange" && $10=="goto" && $11==target {
                split($9,range,"-")
                if (range[1]==range[2]) print "protected", range[1], "-", "-"
            }
        ' | while read -r kind mask range table style; do
            apply_route "$family" del "$kind" "$mask" "$range" "$table" "$style" 2>/dev/null || true
        done
    done
    rm -f "$state/vpn-routes"
    if [ -f "$state/vpn-owners" ]; then
        while read -r iface uid; do apply_firewall "$iface" "$uid" del; done < "$state/vpn-owners"
        rm -f "$state/vpn-owners"
    fi
    if [ -f "$state/vpn-protected" ]; then
        while read -r uid; do apply_firewall - "$uid" del; done < "$state/vpn-protected"
        rm -f "$state/vpn-protected"
    fi
}

publish_snapshot() {
    # Avoid rewriting flash on every idle poll. A new worker republishes once.
    if [ "${published+set}" = set ] && [ "$published" = "$snapshot" ] &&
        [ "${published_dns:-}" = "$split_dns" ]; then return 0; fi
    if [ -n "$snapshot" ]; then printf '%s\n' "$snapshot"; fi > "$state/vpn-snapshot.next" || return 1
    mv -f "$state/vpn-snapshot.next" "$state/vpn-snapshot" || return 1
    profiles=$state/vpn-dns-profiles
    [ -f "$profiles" ] || profiles=$bin/vpn-dns-profiles
    awk '
        FILENAME==ARGV[1] {if ($1 !~ /^#/ && NF==3) {suffix[$1]=$2; resolver[$1]=$3}; next}
        $1=="package" {packages[$2]=$3}
        $1=="dns" {print $3, $4, $2; advertised[$2]=1}
        END {for (iface in packages) {
            app=packages[iface]
            if (!advertised[iface] && app in suffix) print suffix[app],resolver[app],iface
        }}
    ' "$profiles" "$state/vpn-snapshot" | sort -u > "$state/vpn-dns.next"
    if [ "$split_dns" = 0 ]; then : > "$state/vpn-dns.next"; fi
    awk '$1=="underlay" {print $2}' "$state/vpn-snapshot" > "$state/vpn-underlay.next" || return 1
    mv -f "$state/vpn-dns.next" "$state/vpn-dns" || return 1
    mv -f "$state/vpn-underlay.next" "$state/vpn-underlay" || return 1
    published=$snapshot
    published_dns=$split_dns
    prepared=no
    event info routing link "$(cat "$state/vpn-underlay")"
}

sync() {
    snapshot=$(vpn_snapshot) || return 1
    publish_snapshot || return 1
    awk 'NF==2 && $2~/^[0-9]+$/' "$state/vpn-snapshot" > "$state/vpn-owners.next"
    {
        awk '{print $2}' "$state/vpn-owners.next"
        prepared_vpn_owners
    } | sort -u > "$state/vpn-protected.next"
    if sync_transport; then
        transport_error=0
    elif [ "${transport_error:-0}" = 0 ]; then
        event warn routing retry
        transport_error=1
    fi
    style=split
    if [ "$vpn_default" = 1 ]; then style=full; fi
    : > "$state/vpn-routes.next"
    while read -r iface uid; do
        [ -e "/sys/class/net/$iface/tun_flags" ] || continue
        for family in -4 -6; do
            box_routes_active "$family" || continue
            route_rules "$family" "$iface" |
                while read -r mask range; do
                    printf '%s route %s %s %s %s\n' "$family" "$mask" "$range" "$iface" "$style"
                done >> "$state/vpn-routes.next"
        done
    done < "$state/vpn-owners.next"
    for family in -4 -6; do
        box_routes_active "$family" || continue
        ip "$family" rule show | grep -q "^$target_pref:" || continue
        while read -r uid; do
            printf '%s protected %s - -\n' "$family" "$uid" >> "$state/vpn-routes.next"
        done < "$state/vpn-protected.next"
    done
    if ! cmp -s "$state/vpn-owners.next" "$state/vpn-owners" ||
        ! cmp -s "$state/vpn-protected.next" "$state/vpn-protected" ||
        ! cmp -s "$state/vpn-routes.next" "$state/vpn-routes"; then
        cleanup
        mv -f "$state/vpn-owners.next" "$state/vpn-owners"
        mv -f "$state/vpn-protected.next" "$state/vpn-protected"
        mv -f "$state/vpn-routes.next" "$state/vpn-routes"
        failed=false
        while read -r family kind mask uidrange iface style; do
            apply_route "$family" add "$kind" "$mask" "$uidrange" "$iface" "$style" || failed=true
        done < "$state/vpn-routes"
        if "$failed"; then cleanup; return 1; fi
        event info vpn routes "$(awk 'END{print NR}' "$state/vpn-routes")"
    fi
    while read -r iface uid; do
        [ -e "/sys/class/net/$iface/tun_flags" ] && apply_firewall "$iface" "$uid" add
    done < "$state/vpn-owners"
    while read -r uid; do apply_firewall - "$uid" add; done < "$state/vpn-protected"
    return 0
}

cleanup_box_dns() {
    for tool in iptables ip6tables; do
        "$tool" -w 2 -t mangle -D OUTPUT -j NCG_BOX_DNS 2>/dev/null || true
        "$tool" -w 2 -t mangle -F NCG_BOX_DNS 2>/dev/null || true
        "$tool" -w 2 -t mangle -X NCG_BOX_DNS 2>/dev/null || true
    done
    for family in -4 -6; do
        ip "$family" rule del pref 8990 fwmark 0x2000000/0x2000000 lookup 2022 2>/dev/null || true
    done
}

sync_box_dns() {
    families=""
    for family in -4 -6; do
        if [ "$box_dns" = 1 ] && box_routes_active "$family"; then families="$families $family"; fi
    done
    if [ -z "$families" ]; then
        if [ "${dns_state+set}" = set ]; then cleanup_box_dns; unset dns_state; fi
        return 0
    fi
    dns_needed="$families:$(cat "$state/vpn-owners")"
    for family in $families; do
        ip "$family" rule show | grep -Eq '^8990:.*fwmark 0x2000000/0x2000000 lookup 2022' || unset dns_state
    done
    if [ "${dns_state-unset}" = "$dns_needed" ] &&
        iptables -w 2 -t mangle -C OUTPUT -j NCG_BOX_DNS 2>/dev/null &&
        ip6tables -w 2 -t mangle -C OUTPUT -j NCG_BOX_DNS 2>/dev/null; then
        return 0
    fi
    unset dns_state
    cleanup_box_dns
    box_uid=$(cmd package list packages --user 0 -U com.boxproxy.box |
        awk '$1=="package:com.boxproxy.box" && $2~/^uid:[0-9]+$/ {print substr($2,5)}')
    [ -n "$box_uid" ] || return 1
    for family in $families; do
        ip "$family" rule add pref 8990 fwmark 0x2000000/0x2000000 lookup 2022 || return 1
    done
    for tool in iptables ip6tables; do
        "$tool" -w 2 -t mangle -N NCG_BOX_DNS || return 1
        while read -r iface owner; do
            "$tool" -w 2 -t mangle -A NCG_BOX_DNS -o "$iface" -j RETURN || return 1
        done < "$state/vpn-owners"
        for proto in udp tcp; do
            "$tool" -w 2 -t mangle -A NCG_BOX_DNS -p "$proto" --dport 53 -m owner \
                --uid-owner 0 --gid-owner 0 -j MARK --set-xmark 0x2000000/0x2000000 || return 1
            "$tool" -w 2 -t mangle -A NCG_BOX_DNS -p "$proto" --dport 53 -m owner \
                --uid-owner "$box_uid" -j MARK --set-xmark 0x2000000/0x2000000 || return 1
        done
        "$tool" -w 2 -t mangle -I OUTPUT 1 -j NCG_BOX_DNS || return 1
    done
    dns_state=$dns_needed
}

case "${1:-}" in
    --snapshot) vpn_snapshot ;;
    --parse) parse_vpn_snapshot ;;
    --cleanup)
        sync_filter_routes down
        cleanup
        cleanup_box_dns
        : > "$state/vpn-dns"
        : > "$state/vpn-underlay"
        /system/bin/sh "$bin/prepare-box.sh" --release || true
        ;;
    --watch)
        exec 8>"$state/vpn.lock"
        "$busybox" flock -n 0 <&8 || exit 0
        printf '%s\n' "$$" > "$state/vpn.pid"
        trap 'sync_filter_routes down; cleanup; cleanup_box_dns; rm -f "$state/vpn.pid"; exit 0' TERM INT
        cleanup
        cleanup_box_dns
        while :; do
            read_policy
            health=ready
            if sync; then
                sync_box_dns || { cleanup_box_dns; health=dns_retry; }
            else
                health=vpn_retry
            fi
            sync_filter_routes live || health=filter_retry
            if [ "$health" != "${last_health:-}" ]; then
                if [ "$health" = ready ]; then event info routing ready; else event warn routing "$health"; fi
                last_health=$health
            fi
            sleep 3 8>&- & wait "$!"
        done
        ;;
    *) exit 1 ;;
esac
