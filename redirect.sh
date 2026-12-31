#!/bin/sh
# Redirects the inform traffic of the devices to the unifimon proxy.
#   redirect.sh on                 every device
#   redirect.sh on 192.0.2.10      only the listed APs/switches (for a trial)
#   redirect.sh off                back to the original state
#   redirect.sh status
# It only manages its own UNIFIMON chain and touches no other rule. The proxy's own connection to the
# controller goes over lo and does not pass PREROUTING, so there can be no loop.
set -eu
IFACE=${IFACE:-eth0} PORT=${PORT:-8080} PROXY=${PROXY:-8081}
ipt() { iptables -w 5 -t nat "$@"; }
JUMP="PREROUTING -i $IFACE -p tcp --dport $PORT -j UNIFIMON"

off() {
    while ipt -D $JUMP 2>/dev/null; do :; done
    ipt -F UNIFIMON 2>/dev/null || true
    ipt -X UNIFIMON 2>/dev/null || true
}

case "${1:-}" in
on)
    shift
    off
    ipt -N UNIFIMON
    if [ $# -eq 0 ]; then
        ipt -A UNIFIMON -p tcp -j REDIRECT --to-ports "$PROXY"
    else
        for ip; do ipt -A UNIFIMON -s "$ip" -p tcp -j REDIRECT --to-ports "$PROXY"; done
    fi
    ipt -A $JUMP
    ;;
off) off ;;
status) ipt -vnL UNIFIMON 2>/dev/null || echo "not redirected" ;;
*) echo "usage: $0 on [ip...] | off | status" >&2; exit 2 ;;
esac
