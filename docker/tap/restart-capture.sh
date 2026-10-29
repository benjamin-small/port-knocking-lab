#!/bin/sh
# Start a fresh capture of the server's eth0 into /captures/<MODE>.pcap and
# return once tcpdump is listening. Packets are handed over as they arrive
# (--immediate-mode; otherwise libpcap batches them for up to a second) and
# written straight to the file (-U), so a reader sees them straight away.
set -eu

MODE=${MODE:-classic}
pcap=/captures/$MODE.pcap
err=/tmp/tcpdump.err

pkill -x tcpdump || true
i=0
while pgrep -x tcpdump >/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 100 ]; then
    echo "restart-capture: the old tcpdump did not exit" >&2
    exit 1
  fi
  sleep 0.1
done

rm -f "$pcap"
: > "$err"
# -Z root: Debian's tcpdump drops to its own user, which can't write here.
nohup tcpdump --immediate-mode -U -n -i eth0 -Z root -w "$pcap" >/dev/null 2>"$err" &

i=0
until grep -q 'listening on' "$err"; do
  i=$((i + 1))
  if [ "$i" -gt 100 ] || ! pgrep -x tcpdump >/dev/null; then
    echo "restart-capture: tcpdump did not start" >&2
    cat "$err" >&2
    exit 1
  fi
  sleep 0.1
done
chmod 644 "$pcap"
echo "tap: capturing to $pcap"
