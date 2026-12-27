#!/system/bin/sh
set -eu
umask 077
config=/data/user/0/com.boxproxy.box/files/box/run/state/config/startup-config
[ -s "$config" ] || exit 1
payload=$(mktemp /data/adb/network-chain-module/.dns-reload-XXXXXXXX)
trap 'rm -f "$payload"' EXIT
LC_ALL=C awk '
function emit(value,    index_, char_) {
    for (index_=1; index_<=length(value); index_++) {
        char_=substr(value,index_,1)
        if (char_ == "\"") printf "\\\""
        else if (char_ == "\\") printf "\\\\"
        else if (char_ in control) printf "\\u%04x", control[char_]
        else printf "%s", char_
    }
}
BEGIN {
    for (i=1; i<32; i++) control[sprintf("%c",i)]=i
    printf "{\"payload\":\""
}
{ emit($0); printf "\\n" }
END { printf "\"}\n" }
' "$config" > "$payload"
/system/bin/curl --noproxy '*' -fsS --max-time 8 -X PUT -H 'Content-Type: application/json' --data-binary @"$payload" http://127.0.0.1:9090/configs -w 'RELOAD_HTTP=%{http_code}\n'
