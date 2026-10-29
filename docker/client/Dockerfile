FROM debian:trixie-slim

# knockd ships the `knock` client; fwknop-client sends SPA packets.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      knockd fwknop-client openssh-client netcat-openbsd nmap \
 && rm -rf /var/lib/apt/lists/*

# SSH to the server with the lab key. The server's host key changes whenever
# its image is rebuilt, so the lab doesn't pin it.
RUN printf '%s\n' \
      'Host 203.0.113.7 server' \
      '    IdentityFile /root/.ssh/id_ed25519' \
      '    StrictHostKeyChecking accept-new' \
      '    UserKnownHostsFile /dev/null' \
      '    LogLevel ERROR' \
      > /etc/ssh/ssh_config.d/lab.conf

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
