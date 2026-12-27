#!/system/bin/sh
set -eu

bin=${0%/*}
. "$bin/policy.sh"
read_policy
. "$bin/bridge-provider.sh"
box=/data/user/0/com.boxproxy.box/files/box
config_dir=$box/mihomo
provider=$config_dir/adguard-bridge-ready.yaml
override=$config_dir/scripts/network-chain-guard.js

if [ ! -e "$bridge_provider" ]; then set_bridge_provider empty; fi
if [ ! -L "$provider" ]; then
    [ ! -e "$provider" ] || exit 1
    ln -s "$bridge_provider" "$provider"
fi
[ "$(readlink "$provider")" = "$bridge_provider" ]

for rules in adguard-app-exclusions adguard-app-filtering-exceptions; do
    if [ ! -e "$config_dir/$rules.yaml" ]; then
        (set -C; printf 'payload: []\n' > "$config_dir/$rules.yaml") 2>/dev/null || true
        chmod 644 "$config_dir/$rules.yaml"
        chcon u:object_r:app_data_file:s0 "$config_dir/$rules.yaml"
    fi
done

mkdir -p "${override%/*}"
next=$(mktemp "$override.XXXXXXXX")
trap 'rm -f "$next"' EXIT
policies=/data/adb/network-chain-module/vpn-dns
underlay=$(cat /data/adb/network-chain-module/vpn-underlay 2>/dev/null || true)
local_data=''
if [ -s "$ncg/resolver-policy.json" ]; then
    [ "$(stat -c %s "$ncg/resolver-policy.json")" -le 8192 ] || exit 1
    local_data=$(xxd -p "$ncg/resolver-policy.json" | tr -d '\n' | sed 's/../%&/g')
    case "$local_data" in ''|*[!%0-9a-f]*) exit 1 ;; esac
fi
awk -v policies="$policies" -v underlay="$underlay" -v data="$local_data" \
    -v redir="$redir_host" -v sniff="$sniff_web" '
/^  \/\/ VPN_UNDERLAY$/ {
    if (redir==1) print "  redir = true;"
    if (sniff==1) print "  inspectWeb = true;"
    if (length(data)) printf "  local = JSON.parse(decodeURIComponent(\047%s\047));\n",data
}
/^  \/\/ VPN_UNDERLAY$/ && underlay~/^[A-Za-z0-9_.-]+$/ {
    printf "  physical = \047%s\047;\n", underlay
}
/^  \/\/ VPN_DNS_POLICIES$/ {
    while ((getline policy < policies) > 0) {
        n=split(policy, fields, " ")
        if (n==3 && fields[1]~/^[A-Za-z0-9.-]+$/ && fields[2]~/^[A-Za-z0-9:._-]+$/ &&
            fields[3]~/^[A-Za-z0-9_.-]+$/)
            printf "  policy[\047+.%s\047] = \047%s#%s\047;\n", fields[1], fields[2], fields[3]
    }
    close(policies)
}
{print}' "$bin/box-coexist.js" > "$next"
state=/data/adb/network-chain-module
manifest=$box/run/state/config/mihomo-scripts.yaml
[ -f "$manifest" ] && [ ! -L "$manifest" ] || exit 1
list=$(mktemp "$manifest.XXXXXXXX")
trap 'rm -f "$next" "$list"' EXIT
# Keep other scripts in their original order.
awk -v mode="${1:-apply}" '
    /^[[:space:]]*-[[:space:]]*network-chain-guard\.js[[:space:]]*$/ {next}
    {print}
    END {if (mode!="--release") print "- network-chain-guard.js"}
' "$manifest" > "$list"
publish() {
    if ! cmp -s "$1" "$2"; then
        : > "$state/reload-needed"
        chmod 644 "$1"
        chcon u:object_r:app_data_file:s0 "$1"
        mv -f "$1" "$2"
    fi
}
if [ "${1:-}" != --release ]; then publish "$next" "$override"; fi
publish "$list" "$manifest"
generated=$box/run/state/config/startup-config
if [ -f "$state/reload-needed" ] || { [ "${1:-}" != --release ] && ! grep -q 'adguard-bridge-ready' "$generated" 2>/dev/null; }; then
    : > "$state/reload-needed"
    "$box/bin/boxctl" --db "$box/box.db" config sync >/dev/null
    if [ "${1:-}" = --release ]; then
        if grep -q 'adguard-bridge-ready' "$generated"; then exit 1; fi
    else
        grep -q 'adguard-bridge-ready' "$generated"
    fi
    if [ "${1:-}" != --release ] && [ -n "$underlay" ]; then
        grep -Fxq "interface-name: $underlay" "$generated"
    fi
    if [ -s "$box/run/box.pid" ] && pidof mihomo >/dev/null 2>&1; then
        /system/bin/sh "$bin/reload-dns.sh" >/dev/null
    fi
    rm -f "$state/reload-needed"
fi
