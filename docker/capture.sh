#!/usr/bin/env bash
# Record the walkthrough as seven transcripts, one per beat.
#
#   ./capture.sh                 writes ./captures/*.txt
#   CAPTURE_DIR=/some/dir ./capture.sh
#   (in the ideating repo: CAPTURE_DIR=../../film/captures ./capture.sh)
#
# Each file holds the commands (after "$ ") and their real output. Setup that
# happens in another terminal (a client's knock before the attacker looks at
# the wire) runs first and isn't recorded. The lab is left running; stop it
# with `docker compose down -v`.
set -uo pipefail

cd "$(dirname "$0")" || exit 2
out=${CAPTURE_DIR:-$(pwd)/captures}
mkdir -p "$out"
S=203.0.113.7

up() { MODE=$1 docker compose up -d --build --wait >/dev/null 2>&1; }

# Back to "nobody has knocked", with a fresh capture file.
reset() {
  docker compose exec -T server iptables -F KNOCK &&
    docker compose exec -T server restart-daemon >/dev/null &&
    docker compose exec -T tap restart-capture >/dev/null
}

# quiet <service> <command...>: unrecorded setup.
quiet() { docker compose exec -T "$@" >/dev/null 2>&1; }

# note <file> <text>: append a comment line, such as which machine runs the next command.
note() { printf '# %s\n' "$2" >>"$out/$1"; }

# rec <file> <service> <command...>: append "$ command" and its output.
rec() {
  local file=$1 service=$2; shift 2
  printf '$ %s\n' "$*" >>"$out/$file"
  docker compose exec -T "$service" sh -c "$*" >>"$out/$file" 2>&1
  return 0   # a refused connection is part of the story, not an error
}

rm -f "$out"/0*.txt

up classic || { echo "capture: the classic lab did not start" >&2; exit 1; }

reset
rec 01-nmap-closed.txt client "nmap -Pn $S"

reset
rec 02-knock.txt client "knock $S 8000 7000 9001"
rec 02-knock.txt client "nmap -Pn -p 22 $S"
note 02-knock.txt "on the server: the rule knockd just added"
rec 02-knock.txt server "iptables -L KNOCK -n"

# The window opened by the knock above lasts 30 s, so ssh goes straight in.
rec 03-ssh-in.txt client "ssh you@$S 'echo \"\$(whoami)@\$(hostname)\"'"

reset
quiet client knock $S 8000 7000 9001
rec 04-attacker-nmap.txt attacker "nmap -Pn -p 22 $S"

reset
quiet client knock $S 8000 7000 9001
sleep 1
rec 05-sniff-replay.txt attacker "tcpdump -nr /captures/classic.pcap 'tcp[tcpflags] == tcp-syn and dst host $S and not dst port 22'"
rec 05-sniff-replay.txt attacker "knock $S 8000 7000 9001"
rec 05-sniff-replay.txt attacker "nc -zv -w2 $S 22"

up spa || { echo "capture: the SPA lab did not start" >&2; exit 1; }

reset
rec 06-spa.txt client "nmap -Pn -p 22 $S"
rec 06-spa.txt client "fwknop -A tcp/22 -a 203.0.113.10 -D $S --use-hmac"
rec 06-spa.txt client "nmap -Pn -p 22 $S"
rec 06-spa.txt client "ssh you@$S 'echo \"\$(whoami)@\$(hostname)\"'"

reset
quiet client fwknop -A tcp/22 -a 203.0.113.10 -D $S --use-hmac
sleep 1
rec 07-spa-replay-fails.txt attacker "tcpdump -nr /captures/spa.pcap udp and dst port 62201"
rec 07-spa-replay-fails.txt attacker "replay-spa /captures/spa.pcap"
rec 07-spa-replay-fails.txt attacker "nc -zv -w2 $S 22"
note 07-spa-replay-fails.txt "on the server"
rec 07-spa-replay-fails.txt server "grep Replay /var/log/fwknopd.log"

wc -c "$out"/0*.txt
