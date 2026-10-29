// Port-knocking simulation core. Classic script (no import/export) so index.html
// works over file://. Mirrors the Docker lab: knockd 0.8 and fwknopd.
(function () {
  const SPA_PORT = 62201;
  const SPA_WINDOW_MS = 120000;
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

  const unhex = (s) => new Uint8Array((s.match(/../g) || []).map((b) => parseInt(b, 16)));

  async function hmacHex(key, text) {
    const enc = new TextEncoder();
    const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', k, enc.encode(text)));
  }

  // The encryption key is derived from the shared secret, kept apart from the HMAC key (fwknop uses two keys too).
  async function aesKey(key) {
    const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`spa-encryption|${key}`));
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  const macInput = (p) => `${p.iv}|${p.ct}`;

  // Encrypt, then sign the ciphertext, like fwknop: what's on the wire is an IV, ciphertext and an HMAC. Only someone
  // with the secret can read which IP to open, or make a packet the server will take.
  async function makeSpaPacket(key, allowIp, nowMs, nonce) {
    const plain = new TextEncoder().encode(JSON.stringify({ allowIp, open: 'tcp/22', ts: nowMs, nonce }));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(key), plain);
    const payload = { iv: hex(iv), ct: hex(ct) };
    payload.mac = await hmacHex(key, macInput(payload));
    return { src: allowIp, proto: 'udp', dport: SPA_PORT, payload };
  }

  async function openSpaPacket(key, p) {
    try {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(p.iv) }, await aesKey(key), unhex(p.ct));
      return JSON.parse(new TextDecoder().decode(plain));
    } catch (e) {
      return null;
    }
  }

  function createServer({ mode, sequence = [8000, 7000, 9001], seqTimeoutMs = 10000, openMs = 30000, key }) {
    const progress = new Map(); // src -> { step, startedAt }  (classic mode)
    const seen = new Map(); // SPA digest cache: mac -> who first sent it; a mac is accepted once
    let open = []; // Rule[]

    // One rule per source at most; expired rules are filtered out on read.
    const openRule = (src, now) => {
      open = open.filter((r) => r.src !== src).concat({ src, port: 22, expiresAt: now + openMs });
    };

    // knockd: ports outside the sequence are invisible; a watched port out of
    // order resets that source and is consumed (it does not start a new attempt).
    function classicKnock(pkt, now) {
      const ev = (kind, detail) => [{ kind, src: pkt.src, detail }];
      if (pkt.proto !== 'tcp' || !sequence.includes(pkt.dport)) return ev('ignored', `port ${pkt.dport}`);
      let p = progress.get(pkt.src) || { step: 0, startedAt: now };
      if (p.step > 0 && now - p.startedAt > seqTimeoutMs) p = { step: 0, startedAt: now };
      if (pkt.dport !== sequence[p.step]) {
        progress.delete(pkt.src);
        return ev('knock-reset', `port ${pkt.dport} out of order`);
      }
      if (p.step === 0) p.startedAt = now;
      p.step += 1;
      if (p.step < sequence.length) {
        progress.set(pkt.src, p);
        return ev('knock-progress', `${p.step} of ${sequence.length}`);
      }
      progress.delete(pkt.src);
      openRule(pkt.src, now);
      return ev('open', 'port 22 open');
    }

    // fwknopd: valid HMAC over the ciphertext, a never-seen digest, then decrypt and check the timestamp. The rule
    // opens for the allowIp inside the encrypted payload, whoever sent the packet. A replay is caught on the raw
    // packet's digest, before decrypting, and the event names who first sent it.
    async function spaReceive(pkt, now) {
      const ev = (kind, detail, extra) => [{ kind, src: pkt.src, detail, ...extra }];
      if (pkt.proto !== 'udp' || pkt.dport !== SPA_PORT) return ev('ignored', `port ${pkt.dport}`);
      const p = pkt.payload || {};
      if ((await hmacHex(key, macInput(p))) !== p.mac) return ev('spa-bad', 'bad mac');
      if (seen.has(p.mac)) return ev('spa-replay', 'digest already seen', { original: seen.get(p.mac) });
      const body = await openSpaPacket(key, p);
      if (!body) return ev('spa-bad', 'does not decrypt');
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(body.allowIp || '')) return ev('spa-bad', 'no valid allowIp');
      if (Math.abs(now - body.ts) > SPA_WINDOW_MS) return ev('spa-bad', 'stale timestamp');
      seen.set(p.mac, pkt.src);
      openRule(body.allowIp, now);
      return ev('spa-ok', `port 22 open for ${body.allowIp}`, { allow: body.allowIp });
    }

    // Read-only views: never prune or expose the internal rule list.
    const liveView = (now) => open.filter((r) => r.expiresAt > now);

    return {
      // Classic returns Event[] synchronously, SPA a Promise<Event[]>: always await receive().
      receive: (pkt, now) => (mode === 'spa' ? spaReceive(pkt, now) : classicKnock(pkt, now)),
      isOpen: (ip, port, now) => port === 22 && liveView(now).some((r) => r.src === ip),
      rules: (now) => liveView(now).map((r) => ({ ...r })),
    };
  }

  globalThis.PortKnockSim = { createServer, makeSpaPacket };
})();
