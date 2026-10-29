#!/bin/sh
# Server entrypoint: firewall, sshd, then the daemon for MODE
# (classic = knockd, spa = fwknopd).
set -eu

MODE=${MODE:-classic}
rm -f /run/lab-ready   # the healthcheck file, left over if the container restarted
echo "server: mode $MODE"

# iptables talks to the kernel through nf_tables by default. Some Docker
# hosts lack nf_tables support; fall back to the legacy backend there.
if iptables-nft -L -n >/dev/null 2>&1; then
  update-alternatives --set iptables /usr/sbin/iptables-nft >/dev/null
else
  update-alternatives --set iptables /usr/sbin/iptables-legacy >/dev/null
fi
echo "server: $(iptables -V)"

# Firewall. Rebuilt from scratch so a restarted container starts clean.
iptables -F INPUT
iptables -N KNOCK 2>/dev/null || iptables -F KNOCK
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -j KNOCK
iptables -A INPUT -p tcp --dport 22 -j DROP

/usr/sbin/sshd

case "$MODE" in
  classic) log=/var/log/knockd.log ;;
  spa)
    log=/var/log/fwknopd.log
    # Fill in access.conf with the SPA keys the client made. They are
    # symmetric keys (Rijndael + HMAC), so both ends hold the same pair.
    keys=/keys/fwknop.keys
    if [ ! -s "$keys" ]; then
      echo "server: no SPA keys in $keys (the client makes them)" >&2
      exit 1
    fi
    key=$(sed -n 's/^KEY_BASE64: *//p' "$keys")
    hmac=$(sed -n 's/^HMAC_KEY_BASE64: *//p' "$keys")
    umask 077
    sed -e "s|@KEY_BASE64@|$key|" -e "s|@HMAC_KEY_BASE64@|$hmac|" \
      /etc/fwknop/access.conf.tmpl > /etc/fwknop/access.conf
    umask 022
    ;;
  *) echo "server: unknown MODE '$MODE'" >&2; exit 1 ;;
esac
touch "$log"
restart-daemon

touch /run/lab-ready
echo "server: ready"
exec tail -n +1 -F "$log"
