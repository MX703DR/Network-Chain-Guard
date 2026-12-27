#!/system/bin/sh
bin=${0%/*}
while [ -e "${bin%/*}/disable" ] || [ -e "${bin%/*}/remove" ]; do
    sleep 2
done
exec /data/adb/ksu/bin/busybox sh "$bin/supervisor.sh"
