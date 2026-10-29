FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      knockd fwknop-server openssh-server iptables procps \
 && rm -rf /var/lib/apt/lists/*

# Key-only SSH for the user "you". The authorised key is the client's public
# key, which the client copies into the shared keys volume (mounted read-only
# here) at first start. The client's private key never reaches the server.
RUN useradd --create-home --shell /bin/bash you \
 && usermod -p '*' you \
 && mkdir -p /run/sshd \
 && printf '%s\n' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'PermitRootLogin no' \
      'AuthorizedKeysFile /keys/client_ed25519.pub' \
      > /etc/ssh/sshd_config.d/lab.conf

COPY knockd.conf /etc/knockd.conf
COPY fwknop/fwknopd.conf fwknop/access.conf.tmpl /etc/fwknop/
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY restart-daemon.sh /usr/local/bin/restart-daemon
RUN chmod 600 /etc/fwknop/fwknopd.conf \
 && chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/restart-daemon

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
