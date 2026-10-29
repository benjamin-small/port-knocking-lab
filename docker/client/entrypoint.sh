#!/bin/sh
# Client entrypoint: make the lab's keys on first start, then idle.
#
#   /root/.ssh/id_ed25519      SSH private key. Client only (its own volume).
#   /keys/client_ed25519.pub   SSH public key, for the server's sshd.
#   /keys/fwknop.keys          SPA keys from `fwknop --key-gen`. They are
#                              symmetric, so the server reads the same file.
#
# /keys is the shared keys volume; the server mounts it read-only. All of
# these are throwaway test keys and never leave the lab.
set -eu

rm -f /run/client-ready   # the healthcheck file, left over from a restart

if [ ! -s /root/.ssh/id_ed25519 ] || [ ! -s /root/.ssh/id_ed25519.pub ]; then
  rm -f /root/.ssh/id_ed25519 /root/.ssh/id_ed25519.pub
  ssh-keygen -q -t ed25519 -N '' -C 'you@client (port-knocking lab)' \
    -f /root/.ssh/id_ed25519
  echo "client: generated a new SSH key"
fi
chmod 700 /root/.ssh
chmod 600 /root/.ssh/id_ed25519
# sshd refuses an authorised-keys file that others can write to.
chmod 755 /keys
install -m 644 /root/.ssh/id_ed25519.pub /keys/client_ed25519.pub

if [ ! -s /keys/fwknop.keys ]; then
  (umask 077; fwknop --key-gen --key-gen-file /keys/fwknop.keys.new >/dev/null)
  mv /keys/fwknop.keys.new /keys/fwknop.keys
  echo "client: generated new SPA keys"
fi
chmod 600 /keys/fwknop.keys

# fwknop reads its keys from ~/.fwknoprc, so a plain
# `fwknop -A tcp/22 -a 203.0.113.10 -D 203.0.113.7 --use-hmac` just works.
umask 077
{
  echo '[default]'
  sed -n 's/^KEY_BASE64: */KEY_BASE64          /p' /keys/fwknop.keys
  sed -n 's/^HMAC_KEY_BASE64: */HMAC_KEY_BASE64     /p' /keys/fwknop.keys
} > /root/.fwknoprc
umask 022

touch /run/client-ready
echo "client: ready"
exec sleep infinity
