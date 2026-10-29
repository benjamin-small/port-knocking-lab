import test from 'node:test';
import assert from 'node:assert/strict';

await import('../sim.js');
const { createServer, makeSpaPacket } = globalThis.PortKnockSim;

const CLIENT = '203.0.113.10';
const ATTACKER = '203.0.113.66';
const SEQ = [8000, 7000, 9001];
const KEY = 'test-key';

const classic = () => createServer({ mode: 'classic', sequence: SEQ, seqTimeoutMs: 10000, openMs: 30000 });
const spa = () => createServer({ mode: 'spa', openMs: 30000, key: KEY });
const tcp = (src, dport) => ({ src, proto: 'tcp', dport });

async function knock(server, src, ports, t0 = 0, gap = 100) {
  let events = [];
  for (let i = 0; i < ports.length; i++) {
    events = await server.receive(tcp(src, ports[i]), t0 + i * gap);
  }
  return events;
}

test('closed before knocking', () => {
  const s = classic();
  assert.equal(s.isOpen(CLIENT, 22, 0), false);
  assert.deepEqual(s.rules(0), []);
});

test('right sequence opens 22 for that ip only', async () => {
  const s = classic();
  const events = await knock(s, CLIENT, SEQ);
  assert.equal(events.at(-1).kind, 'open');
  assert.equal(s.isOpen(CLIENT, 22, 500), true);
  assert.equal(s.isOpen(ATTACKER, 22, 500), false);
});

test('wrong order stays closed', async () => {
  const s = classic();
  await knock(s, CLIENT, [7000, 8000, 9001]);
  assert.equal(s.isOpen(CLIENT, 22, 500), false);
});

test('wrong then right opens', async () => {
  const s = classic();
  await knock(s, CLIENT, [8000, 9001]);
  assert.equal(s.isOpen(CLIENT, 22, 500), false);
  await knock(s, CLIENT, SEQ, 1000);
  assert.equal(s.isOpen(CLIENT, 22, 1500), true);
});

test('non-sequence ports are ignored', async () => {
  const s = classic();
  const first = await s.receive(tcp(CLIENT, 1234), 0);
  assert.equal(first[0].kind, 'ignored');
  await s.receive(tcp(CLIENT, 8000), 100);
  const mid = await s.receive(tcp(CLIENT, 1234), 200);
  assert.equal(mid[0].kind, 'ignored');
  await s.receive(tcp(CLIENT, 7000), 300);
  await s.receive(tcp(CLIENT, 9001), 400);
  assert.equal(s.isOpen(CLIENT, 22, 500), true);
});

test('slow knock stays closed', async () => {
  const s = classic();
  await knock(s, CLIENT, SEQ, 0, 11000);
  assert.equal(s.isOpen(CLIENT, 22, 23000), false);
});

test('rule expires after openMs', async () => {
  const s = classic();
  await knock(s, CLIENT, SEQ); // opens at t = 200
  assert.equal(s.isOpen(CLIENT, 22, 200 + 29999), true);
  assert.equal(s.isOpen(CLIENT, 22, 200 + 30000), false);
  assert.deepEqual(s.rules(200 + 30000), []);
});

test('classic replay from another ip opens for attacker', async () => {
  const s = classic();
  await knock(s, CLIENT, SEQ);
  await knock(s, ATTACKER, SEQ, 1000);
  assert.equal(s.isOpen(ATTACKER, 22, 1500), true);
});

test('spa valid packet opens for allowIp', async () => {
  const s = spa();
  const pkt = { ...(await makeSpaPacket(KEY, CLIENT, 1000, 'n1')), src: CLIENT };
  assert.equal(pkt.proto, 'udp');
  assert.equal(pkt.dport, 62201);
  const events = await s.receive(pkt, 1000);
  assert.equal(events[0].kind, 'spa-ok');
  assert.equal(s.isOpen(CLIENT, 22, 1100), true);
  assert.equal(s.isOpen(ATTACKER, 22, 1100), false);
});

test('spa replayed packet rejected', async () => {
  const s = spa();
  const pkt = { ...(await makeSpaPacket(KEY, CLIENT, 1000, 'n1')), src: CLIENT };
  await s.receive(pkt, 1000);
  const events = await s.receive({ ...pkt, src: ATTACKER }, 2000);
  assert.equal(events[0].kind, 'spa-replay');
  assert.equal(s.isOpen(ATTACKER, 22, 2100), false);
  assert.deepEqual(s.rules(2100).map((r) => r.src), [CLIENT]);
});

test('spa tampered ciphertext rejected', async () => {
  const s = spa();
  const good = await makeSpaPacket(KEY, CLIENT, 1000, 'n1');
  const flip = (good.payload.ct[0] === '0' ? '1' : '0') + good.payload.ct.slice(1);
  const pkt = { ...good, src: ATTACKER, payload: { ...good.payload, ct: flip } };
  const events = await s.receive(pkt, 1000);
  assert.equal(events[0].kind, 'spa-bad');
  assert.equal(s.isOpen(ATTACKER, 22, 1100), false);
  assert.equal(s.isOpen(CLIENT, 22, 1100), false);
});

test('spa packet is encrypted: the allowed IP is not on the wire', async () => {
  const pkt = await makeSpaPacket(KEY, CLIENT, 1000, 'n1');
  assert.deepEqual(Object.keys(pkt.payload).sort(), ['ct', 'iv', 'mac']);
  assert.ok(!JSON.stringify(pkt.payload).includes(CLIENT));
});

test('spa packet from the wrong key rejected', async () => {
  const s = spa();
  const pkt = { ...(await makeSpaPacket('not-the-key', ATTACKER, 1000, 'n1')), src: ATTACKER };
  const events = await s.receive(pkt, 1000);
  assert.equal(events[0].kind, 'spa-bad');
  assert.equal(s.isOpen(ATTACKER, 22, 1100), false);
});

test('spa stale timestamp rejected', async () => {
  const s = spa();
  const pkt = { ...(await makeSpaPacket(KEY, CLIENT, 0, 'n1')), src: CLIENT };
  const events = await s.receive(pkt, 120001);
  assert.equal(events[0].kind, 'spa-bad');
  assert.equal(s.isOpen(CLIENT, 22, 120002), false);
});

test('knock ports ignored in spa mode', async () => {
  const s = spa();
  const events = await knock(s, CLIENT, SEQ);
  assert.equal(events.at(-1).kind, 'ignored');
  assert.equal(s.isOpen(CLIENT, 22, 500), false);
});

test('out-of-order first port is consumed', async () => {
  const s = classic();
  const events = [];
  for (const [i, port] of [8000, 8000, 7000, 9001].entries()) {
    events.push(...(await s.receive(tcp(CLIENT, port), i * 100)));
  }
  assert.equal(events[1].kind, 'knock-reset');
  assert.equal(s.isOpen(CLIENT, 22, 500), false);
});

test('spa opens for allowIp whoever sends it', async () => {
  const s = spa();
  const pkt = { ...(await makeSpaPacket(KEY, CLIENT, 1000, 'n1')), src: ATTACKER };
  const events = await s.receive(pkt, 1000);
  assert.equal(events[0].kind, 'spa-ok');
  assert.equal(s.isOpen(CLIENT, 22, 1100), true);
  assert.equal(s.isOpen(ATTACKER, 22, 1100), false);
});
