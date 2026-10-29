FROM debian:trixie-slim

# The attacker reads the tap's captures and replays what it saw: knock ports
# with `knock`, an SPA packet with scapy (replay-spa). fwknop-client is here
# so it can try SPA itself, without the keys.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      knockd fwknop-client python3-scapy tcpdump nmap netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*

COPY replay-spa.py /usr/local/bin/replay-spa
RUN chmod 755 /usr/local/bin/replay-spa

CMD ["sleep", "infinity"]
