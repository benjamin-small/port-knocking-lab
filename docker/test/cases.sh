# Test cases for the Docker lab. Sourced by run.sh, which runs each case in
# its own subshell with `set -e`, from the lab directory, after resetting the
# server's KNOCK chain, its knock daemon and the tap's capture file.
#
# A case is a shell function named test_* and passes when it returns 0.
# <MODE>_CASES lists the cases for each server mode, in run order.

SERVER=203.0.113.7

in_client()   { docker compose exec -T client "$@"; }
in_attacker() { docker compose exec -T attacker "$@"; }

# port_open <service>: can <service> reach the server's SSH port right now?
port_open() { docker compose exec -T "$1" nc -z -w2 "$SERVER" 22; }

# knock_ports_in_capture <mode>: the destination port of every bare SYN (not
# a SYN-ACK) sent to the server in captures/<mode>.pcap, except SSH ones, in
# capture order, read by the attacker.
# (pcap filters have no `port != 22`; `not dst port 22` is how to say it.)
knock_ports_in_capture() {
  in_attacker tcpdump -nr "/captures/$1.pcap" \
      "tcp[tcpflags] == tcp-syn and dst host $SERVER and not dst port 22" \
      2>/dev/null |
    awk '{ sub(/:$/, "", $5); n = split($5, a, "."); print a[n] }'
}

# ---------------------------------------------------------------- classic

CLASSIC_CASES=(
  test_closed_before_knock
  test_wrong_order_stays_closed
  test_open_after_knock
  test_other_ip_still_closed
  test_wrong_then_right_opens
  test_slow_knock_stays_closed
  test_replay_opens_for_attacker
)

test_closed_before_knock() {
  ! port_open client
}

test_wrong_order_stays_closed() {
  # the old ascending order, as a plain in-order port scan would send it
  in_client knock "$SERVER" 7000 8000 9001
  ! port_open client
}

test_open_after_knock() {
  in_client knock "$SERVER" 8000 7000 9001
  port_open client
  local name
  name=$(in_client ssh -o BatchMode=yes you@"$SERVER" hostname)
  echo "ssh hostname: $name"
  [ "$name" = server ]
}

test_other_ip_still_closed() {
  in_client knock "$SERVER" 8000 7000 9001
  port_open client
  ! port_open attacker
}

# Real knockd (0.8) only watches the ports in its sequence: a knock on any
# other port (say 1234) is invisible to it and changes nothing. A watched
# port out of order (9001 where 7000 was due) resets the attempt, and that
# packet is used up by the reset, so a fresh, correct sequence then opens.
test_wrong_then_right_opens() {
  in_client knock "$SERVER" 8000 9001
  if port_open client; then return 1; fi   # the fumble opened nothing
  in_client knock "$SERVER" 8000 7000 9001
  port_open client
}

test_slow_knock_stays_closed() {
  in_client knock "$SERVER" 8000
  sleep 11
  in_client knock "$SERVER" 7000 9001
  ! port_open client
}

test_replay_opens_for_attacker() {
  in_client knock "$SERVER" 8000 7000 9001
  sleep 0.5
  local ports
  ports=$(knock_ports_in_capture classic | paste -sd ' ' -)
  echo "ports sniffed by the attacker: $ports"
  [ "$ports" = "8000 7000 9001" ]
  # shellcheck disable=SC2086  # one argument per port
  in_attacker knock "$SERVER" $ports
  port_open attacker
}

# -------------------------------------------------------------------- spa

SPA_CASES=(
  test_spa_closed_before
  test_spa_opens_for_client
  test_spa_replay_rejected
  test_spa_knock_ports_do_nothing
)

# fwknopd_log_lines: how many lines the server's fwknopd log has now.
fwknopd_log_lines() {
  docker compose exec -T server sh -c 'wc -l < /var/log/fwknopd.log'
}

test_spa_closed_before() {
  ! port_open client
}

# The client's SPA keys come from the keys volume, through its ~/.fwknoprc.
test_spa_opens_for_client() {
  in_client fwknop -A tcp/22 -a 203.0.113.10 -D "$SERVER" --use-hmac
  port_open client
}

# The attacker resends the exact UDP payload it sniffed, from its own address.
# fwknopd has seen that packet before, so it refuses it.
test_spa_replay_rejected() {
  in_client fwknop -A tcp/22 -a 203.0.113.10 -D "$SERVER" --use-hmac
  port_open client
  local from
  from=$(( $(fwknopd_log_lines) + 1 ))
  in_attacker replay-spa /captures/spa.pcap
  sleep 0.5
  if port_open attacker; then return 1; fi
  docker compose exec -T server tail -n "+$from" /var/log/fwknopd.log |
    tee /dev/stderr | grep -q 'Replay detected from source IP: 203.0.113.66'
}

test_spa_knock_ports_do_nothing() {
  in_client knock "$SERVER" 8000 7000 9001
  ! port_open client
}
