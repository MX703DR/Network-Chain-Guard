#!/system/bin/sh

mod=${0%/*}
/system/bin/sh "$mod/bin/stop.sh"
setprop ctl.stop ksu_network_chain 2>/dev/null || true
