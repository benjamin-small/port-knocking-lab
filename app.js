// Port knock lab page. Classic script, loaded after sim.js, so it works over file://.
(function () {
  'use strict';

  const SERVER = '203.0.113.7';
  const CLIENT = '203.0.113.10';
  const ATTACKER = '203.0.113.66';
  const SEQ = [8000, 7000, 9001];
  const SEQ_TIMEOUT_MS = 10000;
  const OPEN_MS = 30000;
  const SPA_PORT = 62201;
  const REPLAY_GAP_MS = 220;
  const CAPTURE_MAX = 30;
  const LOG_MAX = 200;
  // The daemons' process ids in the log, and the kernel's uptime when the page loaded.
  const PID = { knockd: 412, fwknopd: 513 };
  const BOOT_UPTIME_S = 4211.337;

  // ---- Pure helpers (no DOM), smoke-tested from node ----

  const pad2 = (n) => String(n).padStart(2, '0');
  function clock(ms) {
    const d = new Date(ms);
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')}`;
  }

  // A syslog timestamp: "Oct 28 09:35:39".
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function syslogTime(ms) {
    const d = new Date(ms);
    return `${MONTHS[d.getMonth()]} ${String(d.getDate()).padStart(2, ' ')} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  // The kernel line iptables' LOG target writes for one packet reaching the server, as [text, class] runs so the
  // source address and the destination port can be coloured. spt and id are the packet's source port and IP id.
  function kernelRuns(pkt, uptimeS, spt, id, srcCls) {
    const head = `[${uptimeS.toFixed(6).padStart(12)}] IN=eth0 OUT= SRC=`;
    const tcp = pkt.proto === 'tcp';
    const len = tcp ? 60 : 28 + JSON.stringify(pkt.payload || {}).length;
    const mid = ` DST=${SERVER} LEN=${len} TOS=0x00 PREC=0x00 TTL=64 ID=${id}${tcp ? ' DF' : ''} PROTO=${pkt.proto.toUpperCase()} SPT=${spt} DPT=`;
    const tail = tcp ? ' WINDOW=64240 RES=0x00 SYN URGP=0' : ` LEN=${len - 20}`;
    return [[head, null], [pkt.src, srcCls], [mid, null], [String(pkt.dport), 'dpt'], [tail, null]];
  }

  // What knockd or fwknopd writes to syslog for one event: [process, message, class] lines, often none.
  function daemonLines(ev, pkt, now) {
    const knockd = (msg, cls) => ['knockd', msg, cls];
    const fwknopd = (msg, cls) => ['fwknopd', msg, cls];
    const bad = pkt.src === ATTACKER ? 'from-bad' : null;
    switch (ev.kind) {
      case 'knock-progress':
        return [knockd(`${pkt.src}: openSSH: Stage ${parseInt(ev.detail, 10)}`, bad)];
      case 'open':
        return [
          knockd(`${pkt.src}: openSSH: Stage ${SEQ.length}`, bad),
          knockd(`${pkt.src}: openSSH: OPEN SESAME`, bad || 'good'),
          knockd(`openSSH: running command: iptables -I KNOCK -s ${pkt.src} -p tcp --dport 22 -j ACCEPT`, bad),
        ];
      case 'spa-ok': {
        const allow = ev.allow || pkt.src; // the IP is inside the encrypted payload: only fwknopd can read it
        return [
          fwknopd(`(stanza #1) SPA Packet from IP: ${pkt.src} received with access source match`, bad),
          fwknopd(`Added access rule to FWKNOP_INPUT for ${allow} -> 0.0.0.0/0 tcp/22, expires at ${Math.floor((now + OPEN_MS) / 1000)}`, bad || 'good'),
        ];
      }
      case 'spa-replay':
        return [fwknopd(`Replay detected from source IP: ${pkt.src}, Destination proto/port: 17/${SPA_PORT}, Original source IP: ${ev.original || CLIENT}`, 'warn')];
      case 'spa-bad':
        return [fwknopd(`(stanza #1) SPA packet from IP: ${pkt.src} dropped: ${ev.detail}`, 'warn')];
      case 'error':
        return [['lab', `error: ${ev.detail}`, 'warn']];
      default:
        return []; // knockd says nothing about ports it doesn't watch, or a knock out of order
    }
  }

  const secondsLeft = (expiresAt, now) => Math.max(0, (expiresAt - now) / 1000);

  // The moment card for an SSH connection attempt (a SYN to tcp/22), accepted or dropped by the firewall.
  function sshMoment(accepted, who) {
    const att = who === 'attacker';
    if (accepted) {
      return att
        ? { tone: 'm-bad', title: 'ATTACKER REACHED SSH', text: `ACCEPT let ${ATTACKER} through to port 22. Only sshd's login stands between them and a shell now.` }
        : { tone: 'm-good', title: 'SSH: SYN-ACK', text: `ACCEPT let ${CLIENT} through to port 22. sshd answers and asks for your key: an open port still needs real authentication.` };
    }
    return att
      ? { tone: 'm-good', title: 'ATTACKER DROPPED', text: `No ACCEPT rule for ${ATTACKER}, so DROP swallowed the SYN. Port 22 looks like nothing is there.` }
      : { tone: 'm-dim', title: 'SSH: NO REPLY', text: 'No ACCEPT rule for you yet, so DROP swallowed the SYN. Port 22 looks like nothing is there. Knock first.' };
  }

  function describePacket(pkt) {
    if (pkt.proto === 'udp') {
      const { ct = '', mac = '' } = pkt.payload || {};
      return `${pkt.src} → ${SERVER}:${pkt.dport} udp [encrypted ${ct.slice(0, 10)}…${ct.slice(-4)} · hmac ${mac.slice(0, 8)}…]`;
    }
    return `${pkt.src} → ${SERVER}:${pkt.dport} tcp SYN`;
  }

  const nextPort = (step) => SEQ[step];

  // The big "moment" card for an event. who is 'client' or 'attacker'.
  function momentFor(ev, pkt, who, mode) {
    const att = who === 'attacker';
    switch (ev.kind) {
      case 'ignored':
        if (att) return null;
        return mode === 'spa'
          ? { tone: 'm-dim', title: 'NOTHING HAPPENED', text: `fwknopd doesn't watch TCP knocks. It only listens on UDP ${SPA_PORT}, and it never replies.` }
          : { tone: 'm-dim', title: `${pkt.dport}: NOT HEARD`, text: `knockd only watches ${SEQ.join(', ')}. A knock on any other port is invisible to it and changes nothing.` };
      case 'knock-progress': {
        if (att) return null;
        const step = parseInt(ev.detail, 10);
        return { tone: 'm-info', title: `KNOCK ${step}/${SEQ.length}`, text: `knockd heard ${pkt.dport}. Next: ${nextPort(step)}, within ${SEQ_TIMEOUT_MS / 1000} s of your first knock.` };
      }
      case 'knock-reset':
        if (att) return null;
        return { tone: 'm-bad', title: 'COMBO BROKEN', text: `${pkt.dport} came out of order. knockd resets your attempt and that knock is used up: start again from ${SEQ[0]}.` };
      case 'open':
        return att
          ? { tone: 'm-bad', title: 'REPLAY ATTACK', text: `The attacker repeated your knocks and port 22 opened for ${ATTACKER}. A knock is a password anyone on the path can read.` }
          : { tone: 'm-gold', title: 'ACHIEVEMENT UNLOCKED · SPEAKEASY REGULAR', text: `Port 22 is open for ${CLIENT} only, for ${OPEN_MS / 1000} s. Hit 22 to connect, then look at what the sniffer caught.` };
      case 'spa-ok':
        return att
          ? { tone: 'm-bad', title: 'SPA ACCEPTED', text: `fwknopd opened port 22 for the IP inside the packet: ${ev.detail.replace('port 22 open for ', '')}.` }
          : { tone: 'm-gold', title: 'ACHIEVEMENT UNLOCKED · ONE PACKET WONDER', text: `HMAC good, digest never seen, decrypts, timestamp fresh: port 22 opens for ${CLIENT} for ${OPEN_MS / 1000} s. Now try replaying it.` };
      case 'spa-replay':
        return { tone: att ? 'm-good' : 'm-bad', title: 'REPLAY BLOCKED', text: `fwknopd remembers the digest of every valid packet and refuses a second copy. ${pkt.src} stays filtered.` };
      case 'spa-bad':
        return { tone: att ? 'm-good' : 'm-bad', title: 'PACKET REJECTED', text: `fwknopd dropped it (${ev.detail}) without a reply.` };
      default:
        return { tone: 'm-bad', title: 'ERROR', text: String(ev.detail) };
    }
  }

  // Which quest an event completes, if any.
  function questFor(ev, who) {
    if (who === 'client' && ev.kind === 'open') return 'open';
    if (who === 'client' && ev.kind === 'knock-reset') return 'fumble';
    if (who === 'attacker' && ev.kind === 'open') return 'copycat';
    if (who === 'client' && ev.kind === 'spa-ok') return 'spa';
    if (who === 'attacker' && ev.kind === 'spa-replay') return 'blocked';
    return null;
  }

  const helpers = { clock, syslogTime, kernelRuns, daemonLines, sshMoment, describePacket, momentFor, questFor };
  if (typeof document === 'undefined') {
    globalThis.PortKnockAppHelpers = helpers;
    return;
  }

  // ---- Page ----

  const Sim = globalThis.PortKnockSim;
  const hasSubtle = !!(globalThis.crypto && globalThis.crypto.subtle);
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const QUESTS = [
    ['open', 'SPEAKEASY REGULAR', 'Knock 8000, 7000, 9001 and get port 22 open.'],
    ['fumble', 'COMBO BREAKER', 'Knock out of order and see what knockd does.'],
    ['copycat', 'COPYCAT', 'Replay your knock from the sniffer, as the attacker.'],
    ['spa', 'ONE PACKET WONDER', 'Switch to SPA and open the door with one packet.'],
    ['blocked', 'REPLAY BLOCKED', 'Replay the SPA packet as the attacker and watch it fail.'],
  ];

  const MODE_NOTES = {
    classic: `knockd watches TCP ${SEQ.join(', ')}. Hit them in order within ${SEQ_TIMEOUT_MS / 1000} s and the firewall lets your IP reach port 22 for ${OPEN_MS / 1000} s. Any other port is invisible to it.`,
    spa: `fwknopd here is a silent UDP listener on ${SPA_PORT}: it never replies. One encrypted, signed packet carries the IP to open. fwknopd checks the HMAC and its digest cache, decrypts it, checks the timestamp, then opens port 22 for that IP for ${OPEN_MS / 1000} s.`,
  };

  const SNIFF_NOTES = {
    classic: 'Knocks are plain TCP packets. The port numbers are the secret, and they are right there on the wire.',
    spa: 'One opaque blob: encrypted (AES) and signed (HMAC), like real fwknop, so the sniffer cannot read which IP it opens. The attacker can still resend it byte for byte from their own address. Replay protection is the digest cache. REQUIRE_SOURCE_ADDRESS does not tie the packet to its sender: it only stops the packet naming 0.0.0.0.',
  };

  const state = {
    mode: 'classic',
    gen: 0,
    key: '',
    server: null,
    queue: Promise.resolve(),
    capture: [],
    combo: { step: 0, startedAt: 0, ports: [] },
    replaying: false,
    lastOpen: new Set(),
    logHitUntil: 0,
    dropHitUntil: 0,
    acceptHit: { src: '', until: 0 },
    quests: loadQuests(),
    toastTimer: 0,
  };

  function randomHex(bytes) {
    try {
      const a = new Uint8Array(bytes);
      globalThis.crypto.getRandomValues(a);
      return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (e) {
      let s = '';
      while (s.length < bytes * 2) s += Math.floor(Math.random() * 16).toString(16);
      return s;
    }
  }

  function loadQuests() {
    try {
      const raw = localStorage.getItem('pkl.quests');
      return new Set(raw ? JSON.parse(raw) : []);
    } catch (e) {
      return new Set();
    }
  }
  function saveQuests() {
    try { localStorage.setItem('pkl.quests', JSON.stringify([...state.quests])); } catch (e) { /* per-viewer nicety only */ }
  }

  // ---- Lab lifecycle ----

  function resetLab(mode) {
    state.mode = mode;
    state.gen += 1;
    state.key = randomHex(32); // shared by the client and fwknopd, like the lab's generated keys
    state.server = Sim.createServer({ mode, sequence: SEQ, seqTimeoutMs: SEQ_TIMEOUT_MS, openMs: OPEN_MS, key: state.key });
    state.queue = Promise.resolve();
    state.capture = [];
    state.combo = { step: 0, startedAt: 0, ports: [] };
    state.replaying = false;
    state.lastOpen = new Set();
    $('log').textContent = '';
    setMoment(null);

    for (const b of document.querySelectorAll('.mode')) b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
    $('mode-note').textContent = MODE_NOTES[mode];
    $('sniff-note').textContent = SNIFF_NOTES[mode];
    $('spa-send').hidden = mode !== 'spa';
    const spaBlocked = mode === 'spa' && !hasSubtle;
    $('spa-send').disabled = spaBlocked;
    $('spa-unavailable').hidden = !spaBlocked;
    $('spa-unavailable').textContent = spaBlocked
      ? 'SPA mode needs Web Crypto, which this browser turns off for pages opened from a file. Use the hosted page, or serve this folder locally: python3 -m http.server'
      : '';

    if (mode === 'spa') {
      daemonLog('fwknopd', 'Starting fwknopd');
      daemonLog('fwknopd', `Sniffing interface: eth0, filter: udp port ${SPA_PORT}`);
    } else {
      daemonLog('knockd', 'starting up, listening on eth0');
    }
    renderSlots();
    renderCapture();
    tick();
  }

  // from is the element the packet leaves: a knock key, the SPA button or the replay button.
  function send(pkt, who, from) {
    const gen = state.gen;
    state.queue = state.queue.then(() => deliver(pkt, who, gen, from)).catch((e) => daemonLog('lab', `error: ${e && e.message ? e.message : e}`, 'warn'));
    return state.queue;
  }

  // The packet flies to the firewall's LOG rule, the rule lights up, the server handles the packet, and the log line
  // flies on to the console, where it's written as it lands.
  async function deliver(pkt, who, gen, from) {
    if (gen !== state.gen) return;
    if (who === 'client') capture(pkt, Date.now());
    const flyCls = who === 'attacker' ? 'fly-bad' : pkt.proto === 'udp' ? 'fly-spa' : '';
    await flyTo(from, document.querySelector('.rule-log'), pkt.proto === 'udp' ? 'SPA' : String(pkt.dport), flyCls, 380);
    if (gen !== state.gen) return;
    state.logHitUntil = Date.now() + 450;
    tick();
    const now = Date.now();
    let events;
    try {
      events = await state.server.receive(pkt, now); // SPA receive is async: always await.
    } catch (e) {
      events = [{ kind: 'error', src: pkt.src, detail: e && e.message ? e.message : String(e) }];
    }
    if (gen !== state.gen) return;
    // From the LOG rule, the log line flies to the console while the packet carries on down the chain: an SSH SYN from
    // an address with an ACCEPT rule stops there (green); everything else, knocks included, falls through to DROP (red).
    const ssh = pkt.proto === 'tcp' && pkt.dport === 22;
    const accepted = ssh && state.server.isOpen(pkt.src, 22, now);
    const logRule = document.querySelector('.rule-log');
    const verdictRule = accepted ? document.querySelector(`.rule-accept[data-src="${pkt.src}"]`) : document.querySelector('.rule-drop-all');
    await Promise.all([
      flyTo(logRule, $('log-cursor'), 'LOG', 'fly-log', 320),
      flyTo(logRule, verdictRule, pkt.proto === 'udp' ? 'SPA' : String(pkt.dport), flyCls, 240).then(() => {
        if (gen !== state.gen) return;
        if (accepted) state.acceptHit = { src: pkt.src, until: Date.now() + 450 };
        else state.dropHitUntil = Date.now() + 450;
        tick();
      }),
    ]);
    if (gen !== state.gen) return;
    kernelLog(now, pkt);
    if (ssh) { // not a knock: knockd and fwknopd ignore it, and the firewall's verdict is the story
      setMoment(sshMoment(accepted, who));
      tick();
      return;
    }
    for (const ev of events) {
      for (const [proc, msg, cls] of daemonLines(ev, pkt, now)) daemonLog(proc, msg, cls, now);
      react(ev, pkt, who, now);
    }
    tick();
  }

  function react(ev, pkt, who, now) {
    if (who === 'client' && state.mode === 'classic') {
      if (ev.kind === 'knock-progress') {
        const step = parseInt(ev.detail, 10);
        if (step === 1) state.combo = { step: 0, startedAt: now, ports: [] };
        state.combo.step = step;
        state.combo.ports.push(pkt.dport);
        state.combo.just = step - 1;
      } else if (ev.kind === 'knock-reset') {
        state.combo = { step: 0, startedAt: 0, ports: [], broken: true };
        locksFx('shake');
      } else if (ev.kind === 'open') {
        state.combo = { step: SEQ.length, startedAt: 0, ports: SEQ.slice(), done: true, just: SEQ.length - 1 };
      }
      renderSlots();
    }
    setMoment(momentFor(ev, pkt, who, state.mode));
    const q = questFor(ev, who);
    if (q) completeQuest(q);
  }

  // ---- Client actions ----

  function knock(port) {
    if (port > 9000 && state.mode === 'classic') scouterPeek(); // a knock that does nothing in SPA mode gets no meme
    send({ src: CLIENT, proto: 'tcp', dport: port }, 'client', document.querySelector(`.key[data-port="${port}"]`));
  }

  // It's over 9000: the scouter photo slides in head first from a screen edge, holds, and slides back out.
  // The square photo is turned so the head always leads: upright from the bottom, on its side from the left or right.
  const PEEK_EDGES = [
    { side: 'bottom', turn: 0, out: (s) => `translateY(${s}px)` },
    { side: 'left', turn: 90, out: (s) => `translateX(${-s}px)` },
    { side: 'right', turn: -90, out: (s) => `translateX(${s}px)` },
  ];
  let peeking = false;
  function scouterPeek() {
    if (peeking || reducedMotion) return;
    peeking = true;
    const edge = PEEK_EDGES[Math.floor(Math.random() * PEEK_EDGES.length)];
    const size = Math.round(Math.min(225, innerHeight * 0.27));
    const img = el('img', `peek peek-${edge.side}`);
    img.src = 'img/over9000.jpg';
    img.alt = '';
    img.style.width = img.style.height = `${size}px`;
    const along = 0.18 + Math.random() * 0.5; // where along the edge it appears
    if (edge.side === 'bottom') img.style.left = `${Math.round((innerWidth - size) * along)}px`;
    else img.style.top = `${Math.round((innerHeight - size) * along)}px`;
    document.body.append(img);
    const hidden = { transform: `${edge.out(size + 12)} rotate(${edge.turn}deg)` };
    const shown = { transform: `${edge.out(Math.round(size * 0.12))} rotate(${edge.turn}deg)` };
    const anim = img.animate(
      [hidden, { ...shown, offset: 0.3, easing: 'ease-in-out' }, { ...shown, offset: 0.68, easing: 'ease-in' }, hidden],
      { duration: 2400, easing: 'ease-out' },
    );
    anim.finished.catch(() => {}).then(() => { img.remove(); peeking = false; });
  }

  async function sendSpa() {
    if (!hasSubtle) return;
    const btn = $('spa-send');
    btn.disabled = true;
    try {
      const gen = state.gen;
      const pkt = await Sim.makeSpaPacket(state.key, CLIENT, Date.now(), randomHex(8));
      if (gen === state.gen) await send(pkt, 'client', btn);
    } catch (e) {
      setMoment({ tone: 'm-bad', title: 'COULD NOT BUILD PACKET', text: String(e && e.message ? e.message : e) });
    } finally {
      btn.disabled = state.mode === 'spa' && !hasSubtle;
    }
  }

  // ---- Attacker ----

  async function replay() {
    if (state.replaying || state.capture.length === 0) return;
    state.replaying = true;
    renderCapture();
    const gen = state.gen;
    const packets = state.capture.map((c) => ({ ...c.pkt, src: ATTACKER }));
    for (const pkt of packets) {
      if (gen !== state.gen) return;
      await send(pkt, 'attacker', $('replay'));
      await sleep(REPLAY_GAP_MS);
    }
    if (gen !== state.gen) return;
    state.replaying = false;
    renderCapture();
  }

  function capture(pkt, now) {
    state.capture.push({ t: now, pkt });
    if (state.capture.length > CAPTURE_MAX) state.capture.shift();
    renderCapture();
  }

  // ---- Rendering ----

  // A 12x15 pixel-art padlock. Shut, the shackle sits in the body; open, it lifts and its right leg comes free.
  function lockSvg(open) {
    const s = open ? 0 : 2;
    const legR = open ? `<rect x="9" y="1" width="1" height="3"/>` : `<rect x="9" y="${s + 1}" width="1" height="${6 - s}"/>`;
    return `<svg class="lock-art" viewBox="0 0 12 15" shape-rendering="crispEdges" aria-hidden="true">`
      + `<g class="lk-shackle"><rect x="3" y="${s}" width="6" height="1"/><rect x="2" y="${s + 1}" width="1" height="${7 - s - 1}"/>${legR}</g>`
      + `<rect class="lk-body" x="1" y="7" width="10" height="7"/><rect class="lk-hi" x="1" y="7" width="10" height="1"/>`
      + `<rect class="lk-lo" x="1" y="13" width="10" height="1"/><rect class="lk-hole" x="5" y="9" width="2" height="3"/></svg>`;
  }

  // The locks panel: one padlock per knock in the sequence (one for the SPA port), opening as the knocks land.
  function renderSlots() {
    const row = $('locks');
    row.textContent = '';
    const c = state.combo;
    const spa = state.mode === 'spa';
    // In SPA mode the one lock is open while your SPA packet's ACCEPT rule lasts.
    const spaOpen = spa && !!state.server && state.server.isOpen(CLIENT, 22, Date.now());
    row.className = 'lock-row' + (spa ? ' single' : '') + ((spa ? spaOpen : c.done) ? ' done' : '') + (!spa && c.broken ? ' broken' : '');
    const locks = spa ? [{ label: `udp ${SPA_PORT}`, open: spaOpen }] : SEQ.map((port, i) => ({ label: String(port), open: i < c.step }));
    locks.forEach((lock, i) => {
      const li = el('li', 'lock' + (lock.open ? ' open' : '') + (!spa && i === c.just ? ' just' : ''));
      li.innerHTML = lockSvg(lock.open);
      li.append(el('span', 'lock-port', lock.label));
      li.setAttribute('aria-label', `${lock.label}, ${lock.open ? 'unlocked' : 'locked'}`);
      row.append(li);
    });
    c.just = -1; // the pop plays once
  }

  function locksFx(kind) {
    const row = $('locks');
    row.classList.remove('shake');
    void row.offsetWidth; // restart the animation
    requestAnimationFrame(() => row.classList.add(kind));
  }

  function renderTimer(now) {
    const fill = $('timer-fill');
    const label = $('timer-label');
    const c = state.combo;
    if (state.mode !== 'classic' || c.step === 0 || c.done) {
      fill.style.width = '0';
      label.textContent = state.mode === 'classic' ? `sequence ${SEQ.join(' → ')} · ${SEQ_TIMEOUT_MS / 1000} s window` : 'one packet, no combo to steal';
      return;
    }
    const left = SEQ_TIMEOUT_MS - (now - c.startedAt);
    if (left <= 0) {
      state.combo = { step: 0, startedAt: 0, ports: [] };
      renderSlots();
      setMoment({ tone: 'm-dim', title: 'TOO SLOW', text: `More than ${SEQ_TIMEOUT_MS / 1000} s since your first knock. knockd forgot it: start again from ${SEQ[0]}.` });
      fill.style.width = '0';
      return;
    }
    fill.style.width = `${(left / SEQ_TIMEOUT_MS) * 100}%`;
    label.textContent = `${(left / 1000).toFixed(1)} s to open the rest`;
  }

  function renderRules(rules, now) {
    const list = $('rule-list');
    list.textContent = '';
    for (const r of rules) {
      const hit = state.acceptHit.src === r.src && now < state.acceptHit.until;
      const li = el('li', 'rule rule-accept' + (r.src === ATTACKER ? ' is-bad' : '') + (hit ? ' hit-accept' : ''));
      li.dataset.src = r.src;
      li.append(
        el('span', 'verdict v-accept', 'ACCEPT'),
        el('span', 'rule-what', `src ${r.src} → dport 22`),
        el('span', 'rule-left', `${secondsLeft(r.expiresAt, now).toFixed(1)}s`),
      );
      const bar = el('span', 'rule-bar');
      const fill = el('span');
      fill.style.width = `${Math.min(100, ((r.expiresAt - now) / OPEN_MS) * 100)}%`;
      bar.append(fill);
      li.append(bar);
      list.append(li);
    }
    // The LOG rule comes first, so every packet that reaches the server shows up in the iptables log. It lights up
    // as a packet hits it.
    const log = el('li', 'rule rule-drop rule-log' + (now < state.logHitUntil ? ' hit' : ''));
    log.append(el('span', 'verdict v-log', 'LOG'), el('span', 'rule-what', 'src any → any, new'), el('span', 'rule-left', 'always'));
    list.prepend(log);
    // Everything not accepted above is dropped, knocks included: knockd and fwknopd sniff the interface, so they see
    // a knock even though the firewall drops it. It flashes red as a packet hits it.
    const drop = el('li', 'rule rule-drop rule-drop-all' + (now < state.dropHitUntil ? ' hit-drop' : ''));
    drop.append(el('span', 'verdict v-drop', 'DROP'), el('span', 'rule-what', 'src any → any'), el('span', 'rule-left', 'always'));
    list.append(drop);
  }

  function tick() {
    if (!state.server) return;
    const now = Date.now();
    const rules = state.server.rules(now);
    const open = new Set(rules.map((r) => r.src));
    for (const ip of state.lastOpen) {
      if (open.has(ip)) continue;
      const bad = ip === ATTACKER ? 'from-bad' : null;
      if (state.mode === 'spa') {
        daemonLog('fwknopd', `Removed rule 1 from FWKNOP_INPUT with expire time of ${Math.floor(now / 1000)}`, bad);
      } else {
        daemonLog('knockd', `${ip}: openSSH: command timeout`, bad);
        daemonLog('knockd', `openSSH: running command: iptables -D KNOCK -s ${ip} -p tcp --dport 22 -j ACCEPT`, bad);
      }
    }
    // The SPA lock follows your ACCEPT rule: redraw it when the rule appears or expires.
    if (state.mode === 'spa' && open.has(CLIENT) !== state.lastOpen.has(CLIENT)) renderSlots();
    state.lastOpen = open;
    renderRules(rules, now);
    renderTimer(now);
  }

  function renderCapture() {
    const list = $('capture');
    list.textContent = '';
    if (state.capture.length === 0) {
      list.append(el('li', 'cap-empty', 'Nothing captured yet. Knock or send a packet as 203.0.113.10.'));
    }
    state.capture.forEach((c, i) => {
      const li = el('li');
      li.append(el('span', 't', `#${i + 1} `), document.createTextNode(describePacket(c.pkt)));
      list.append(li);
    });
    list.scrollTop = list.scrollHeight;
    $('replay').disabled = state.replaying || state.capture.length === 0;
    $('replay').textContent = state.replaying ? 'Replaying…' : `Replay as attacker (${ATTACKER})`;
  }

  // The iptables log: the server's /var/log/messages, tailed. New lines go at the bottom, and the view follows them
  // unless the reader has scrolled up.
  function addLogLine(now, proc, runs) {
    const term = $('log-term');
    const follow = term.scrollHeight - term.scrollTop - term.clientHeight < 24;
    const li = el('li');
    li.append(el('span', 'ls-time', syslogTime(now)), el('span', 'ls-host', ' server '), el('span', `ls-proc ls-${proc}`, proc === 'kernel' ? 'kernel: ' : `${proc}[${PID[proc] || 1}]: `));
    for (const [text, cls] of runs) li.append(cls ? el('span', `ls-${cls}`, text) : document.createTextNode(text));
    $('log').append(li);
    while ($('log').children.length > LOG_MAX) $('log').firstChild.remove();
    if (follow) term.scrollTop = term.scrollHeight;
  }

  function kernelLog(now, pkt) {
    const uptime = BOOT_UPTIME_S + performance.now() / 1000;
    const spt = 32768 + Math.floor(Math.random() * 28232);
    const id = Math.floor(Math.random() * 65536);
    addLogLine(now, 'kernel', kernelRuns(pkt, uptime, spt, id, pkt.src === ATTACKER ? 'from-bad' : 'from-you'));
  }

  function daemonLog(proc, msg, cls, now) {
    addLogLine(now || Date.now(), proc, [[msg, cls || null]]);
  }

  function setMoment(m) {
    const box = $('moment');
    box.textContent = '';
    if (!m) return;
    const card = el('div', `moment-card ${m.tone}`);
    card.append(el('p', 'moment-title', m.title), el('p', 'moment-text', m.text));
    box.append(card);
  }

  // A labelled chip that arcs from one element to another. Resolves when it lands, or at once if either end isn't
  // on screen or the reader prefers reduced motion.
  const reducedMotion = !!(globalThis.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
  function flyTo(fromEl, toEl, label, cls, ms) {
    if (reducedMotion || !fromEl || !toEl) return Promise.resolve();
    const a = fromEl.getBoundingClientRect();
    const b = toEl.getBoundingClientRect();
    if (!a.width || !b.width) return Promise.resolve();
    const chip = el('span', `fly ${cls}`, label);
    document.body.append(chip);
    const w = chip.offsetWidth;
    const h = chip.offsetHeight;
    const x0 = a.left + a.width / 2 - w / 2;
    const y0 = a.top + a.height / 2 - h / 2;
    const x1 = b.left + Math.min(b.width / 2, 40) - w / 2;
    const y1 = b.top + b.height / 2 - h / 2;
    const lift = Math.min(80, Math.abs(x1 - x0) / 4);
    const at = (x, y, s) => ({ transform: `translate(${x}px, ${y}px) scale(${s})` });
    const anim = chip.animate(
      [at(x0, y0, 1.25), { ...at((x0 + x1) / 2, Math.min(y0, y1) - lift, 1), offset: 0.5 }, at(x1, y1, 0.9)],
      { duration: ms, easing: 'ease-in' },
    );
    return anim.finished.catch(() => {}).then(() => chip.remove());
  }

  // Only the current quest: the first one not yet done. Its name stays a mystery until it's done.
  function renderQuests() {
    const box = $('quests');
    box.textContent = '';
    const done = QUESTS.filter(([id]) => state.quests.has(id)).length;
    $('quest-count').textContent = `${Math.min(done + 1, QUESTS.length)} of ${QUESTS.length}`;
    const next = QUESTS.find(([id]) => !state.quests.has(id));
    if (!next) {
      $('quest-count').textContent = `${QUESTS.length} of ${QUESTS.length}`;
      box.append(el('p', 'quest-name quest-all', 'ALL QUESTS COMPLETE'), el('p', 'quest-text', 'Reset the lab and play it again, or try the Docker lab for the real tools.'));
      return;
    }
    box.append(el('p', 'quest-name', '???'), el('p', 'quest-text', next[2]));
  }

  function completeQuest(id) {
    if (state.quests.has(id)) return;
    state.quests.add(id);
    saveQuests();
    renderQuests();
    const q = QUESTS.find(([qid]) => qid === id);
    const toast = $('toast');
    toast.textContent = '';
    toast.append(document.createTextNode(`QUEST COMPLETE · ${q[1]}`), el('small', null, q[2]));
    toast.classList.add('show');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => toast.classList.remove('show'), 2600);
  }

  // ---- Wiring ----

  for (const b of document.querySelectorAll('.mode')) {
    b.addEventListener('click', () => { if (b.dataset.mode !== state.mode) resetLab(b.dataset.mode); });
  }
  for (const k of document.querySelectorAll('.key')) {
    k.addEventListener('click', () => knock(Number(k.dataset.port)));
  }
  $('spa-send').addEventListener('click', sendSpa);
  $('replay').addEventListener('click', replay);
  $('clear-capture').addEventListener('click', () => { state.capture = []; renderCapture(); });
  $('reset').addEventListener('click', () => resetLab(state.mode));
  // Keyboard: 1-4 knock (8000, 7000, 9001, 1234), 5 tries SSH on 22, space sends SPA in SPA mode.
  document.addEventListener('keydown', (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey || e.repeat) return;
    const t = e.target;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA')) return;
    const ports = { 1: 8000, 2: 7000, 3: 9001, 4: 1234, 5: 22 };
    if (ports[e.key]) {
      const key = document.querySelector(`.key[data-port="${ports[e.key]}"]`);
      key.classList.add('pressed');
      setTimeout(() => key.classList.remove('pressed'), 90);
      knock(ports[e.key]);
    }
  });

  renderQuests();
  resetLab('classic');
  setInterval(tick, 100);
})();
