FROM debian:trixie-slim

# The on-path observer: shares the server's network namespace and records
# everything on its eth0 into the captures volume.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump procps \
 && rm -rf /var/lib/apt/lists/*

COPY restart-capture.sh /usr/local/bin/restart-capture
RUN chmod 755 /usr/local/bin/restart-capture

CMD ["sh", "-c", "rm -f /run/tap-ready && restart-capture && touch /run/tap-ready && echo 'tap: ready' && exec sleep infinity"]
