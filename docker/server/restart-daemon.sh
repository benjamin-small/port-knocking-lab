#!/bin/sh
# (Re)start the daemon for this server's MODE and return once it is listening.
# The entrypoint uses it to start the daemon, and the tests use it to wipe any
# half-finished knock sequence between cases.
set -eu

MODE=${MODE:-classic}

# stop <name>: kill every process called <name> and wait up to 10 s for
# them to exit.
stop() {
  pkill -x "$1" || true
  i=0
  while pgrep -x "$1" >/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
      echo "restart-daemon: $1 did not exit" >&2
      exit 1
    fi
    sleep 0.1
  done
}

# wait_for_log <file> <first new line> <text>: wait up to 10 s for <text> to
# appear in <file> at or after line <first new line>.
wait_for_log() {
  i=0
  until tail -n "+$2" "$1" 2>/dev/null | grep -q "$3"; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
      echo "restart-daemon: timed out waiting for '$3' in $1" >&2
      exit 1
    fi
    sleep 0.1
  done
}

case "$MODE" in
  classic)
    stop knockd
    touch /var/log/knockd.log
    from=$(($(wc -l < /var/log/knockd.log) + 1))
    knockd -d -c /etc/knockd.conf -i eth0
    wait_for_log /var/log/knockd.log "$from" 'starting up'
    ;;
  spa)
    # fwknopd flushes its own FWKNOP_INPUT chain when it starts and when it
    # exits, so a restart also closes anything a previous SPA packet opened.
    # Its digest cache survives, so a replay is still a replay afterwards.
    stop fwknopd
    rm -f /run/fwknop/fwknopd.pid
    touch /var/log/fwknopd.log
    from=$(($(wc -l < /var/log/fwknopd.log) + 1))
    # In the foreground fwknopd logs to stderr; send that to the log file.
    nohup fwknopd --foreground >>/var/log/fwknopd.log 2>&1 &
    wait_for_log /var/log/fwknopd.log "$from" 'Starting fwknopd'
    ;;
  *)
    echo "restart-daemon: unknown MODE '$MODE'" >&2
    exit 1
    ;;
esac
