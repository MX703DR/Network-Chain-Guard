#!/system/bin/sh

bridge_provider=/dev/ksu-network-chain-adguard.yaml

set_bridge_provider() {
    case "$1" in
        ready) provider_content='payload:
  - NETWORK,tcp' ;;
        empty) provider_content='payload: []' ;;
        *) return 1 ;;
    esac
    if [ "$(cat "$bridge_provider" 2>/dev/null)" != "$provider_content" ]; then
        provider_temp=$(mktemp "$bridge_provider.XXXXXXXX") || return 1
        if ! printf '%s\n' "$provider_content" > "$provider_temp" ||
            ! chmod 644 "$provider_temp" ||
            ! mv -f "$provider_temp" "$bridge_provider"; then
            rm -f "$provider_temp"
            return 1
        fi
        pending_bridge_provider=1
    fi
    if [ "${pending_bridge_provider:-1}" -eq 1 ] && pidof mihomo >/dev/null 2>&1 &&
        /system/bin/curl --noproxy '*' -fsS --max-time 2 -X PUT \
            http://127.0.0.1:9090/providers/rules/adguard-bridge-ready >/dev/null 2>&1; then
        pending_bridge_provider=0
    fi
}
