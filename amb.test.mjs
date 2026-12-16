// Offline tests for amb.mjs: node --test amb.test.mjs
// Nothing here touches the network or a real key folder: global fetch is stubbed to record and refuse,
// AMB_HOME and HOME point into a temp dir, and every clock is passed in.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { getEventListeners } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, afterEach, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as amb from './amb.mjs';

const M = 60_000;
const H = 3_600_000;
const NOW = Date.UTC(2026, 11, 10, 12, 0, 0); // 2026-12-10T12:00:00.000Z

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'amb-test-'));
after(() => fs.rmSync(ROOT, { recursive: true, force: true }));

let n = 0;
const tmpHome = () => path.join(ROOT, `h${n++}`);

// A spy: an async function that records its calls.
function spy() {
    const calls = [];
    const fn = async (...args) => {
        calls.push(args);
    };
    fn.calls = calls;
    return fn;
}

const netCalls = [];
let saved;
const setEnv = (k, v) => (v === undefined ? delete process.env[k] : (process.env[k] = v));
beforeEach(() => {
    netCalls.length = 0;
    saved = { AMB_HOME: process.env.AMB_HOME, HOME: process.env.HOME, fetch: globalThis.fetch };
    process.env.AMB_HOME = path.join(ROOT, 'default-home');
    process.env.HOME = path.join(ROOT, 'fake-home'); // os.homedir() reads $HOME: never the real one
    globalThis.fetch = async (url) => {
        netCalls.push(String(url));
        throw new Error('network is off in tests');
    };
});
afterEach(() => {
    setEnv('AMB_HOME', saved.AMB_HOME);
    setEnv('HOME', saved.HOME);
    globalThis.fetch = saved.fetch;
});

// alice listens, bob sends; each trusts the other; both on alice's topic
function pair() {
    const alice = tmpHome();
    const bob = tmpHome();
    const ab = amb.keygen(alice, 'alice', { now: NOW });
    const bb = amb.keygen(bob, 'bob', { now: NOW });
    amb.addPeer(alice, bb);
    amb.addPeer(bob, ab);
    amb.setTopic(bob, amb.readTopic(alice));
    return { alice, bob, ab, bb };
}

function payload(over = {}) {
    return { v: 1, id: crypto.randomUUID(), ts: NOW, from: 'bob', to: 'alice', kind: 'claim', ref: '#4491', text: 'hi', ...over };
}

// seal a raw payload, skipping send-side checks
function sealAs(senderHome, recipientHome, p) {
    const me = amb.loadMe(senderHome);
    const rc = amb.loadMe(recipientHome);
    return amb.seal(p, me.signPriv, { encPub: crypto.createPublicKey(rc.encPriv), encRaw: rc.encRaw });
}

// seal `sent` under a signature made over `signed`: a forger who changed one field
function forge(senderHome, recipientHome, signed, sent) {
    const me = amb.loadMe(senderHome);
    const rc = amb.loadMe(recipientHome);
    const sig = crypto.sign(null, Buffer.from(amb.canonical(signed)), me.signPriv).toString('base64');
    return amb.encrypt(Buffer.from(JSON.stringify({ payload: sent, sig })), crypto.createPublicKey(rc.encPriv), rc.encRaw);
}

function cap(extra = {}) {
    const outs = [];
    const errs = [];
    return { outs, errs, out: (l) => outs.push(l), err: (l) => errs.push(l), ...extra };
}

const enc = new TextEncoder();
const ev = (id, message, event = 'message') => JSON.stringify({ id, event, message }) + '\n';
const newCtx = () => ({ urls: [], out: [], err: [] });
const mode = (file) => fs.statSync(file).mode & 0o777;

// One stream of `chunks`, then the next connect aborts. deps can be overridden.
function listenWith(home, chunks, ctx, deps = {}, headers = {}) {
    const ac = new AbortController();
    const body =
        typeof chunks === 'function'
            ? chunks
            : async function* () {
                  for (const c of chunks) yield enc.encode(c);
              };
    return amb.listen(home, {
        fetch: async (url) => {
            ctx.urls.push(url);
            if (ctx.urls.length === 1) return { ok: true, status: 200, headers: new Headers(headers), body: body() };
            ac.abort();
            throw new Error('aborted');
        },
        out: (l) => ctx.out.push(l),
        err: (l) => ctx.err.push(l),
        signal: ac.signal,
        sleep: async () => {},
        now: () => NOW,
        ...deps,
    });
}

// ---------- age window and seen ids (literal numbers, never the constants) ----------

test('age window is 12 h: 11h59m old is accepted, 12h+1ms old is stale; 2 min ahead ok, 2 min+1ms is future', () => {
    const { alice, bob } = pair();
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ ts: NOW - (11 * H + 59 * M) })), NOW).ok, true);
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ ts: NOW - (12 * H + 1) })), NOW).reason, 'stale');
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ ts: NOW + 2 * M })), NOW).ok, true);
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ ts: NOW + 2 * M + 1 })), NOW).reason, 'future');
});

test('seen ids outlive the age window: still a replay at t0+12h+2min; pruned only after 24 h', () => {
    const { alice, bob } = pair();
    const t0 = NOW;
    // the sender's clock runs 2 min fast (the most allowed), so the note stays young until t0+12h+2min
    const p = payload({ ts: t0 + 2 * M });
    const wire = sealAs(bob, alice, p);
    assert.equal(amb.receive(alice, wire, t0).ok, true);
    assert.equal(amb.receive(alice, wire, t0 + 12 * H + 2 * M).reason, 'replay');
    const seenIds = () => Object.keys(JSON.parse(fs.readFileSync(path.join(alice, 'seen.json'), 'utf8')));
    // a fresh note makes receive rewrite seen.json, pruning as it goes
    amb.receive(alice, sealAs(bob, alice, payload({ ts: t0 + 23 * H + 59 * M })), t0 + 23 * H + 59 * M);
    assert.ok(seenIds().includes(p.id));
    amb.receive(alice, sealAs(bob, alice, payload({ ts: t0 + 24 * H + 1 })), t0 + 24 * H + 1);
    assert.ok(!seenIds().includes(p.id));
});

// ---------- core ----------

test('keygen: files private, bundle public only, peer round-trips', () => {
    const h = tmpHome();
    const b = amb.keygen(h, 'alice', { now: NOW });
    assert.deepEqual(Object.keys(b).sort(), ['encPub', 'name', 'signPub', 'v']);
    assert.equal(Buffer.from(b.signPub, 'base64').length, 32);
    assert.equal(Buffer.from(b.encPub, 'base64').length, 32);
    assert.equal(mode(h), 0o700);
    for (const name of ['me.json', 'topic', 'me.pub.json']) assert.equal(mode(path.join(h, name)), 0o600, name);
    assert.match(amb.readTopic(h), /^[a-z0-9]{32}$/);
    assert.ok(!JSON.stringify(b).includes('PRIVATE'));
    assert.deepEqual(amb.publicBundleOf(amb.loadMe(h)), b);
    assert.throws(() => amb.keygen(h, 'alice', { now: NOW }), /already exist/);

    const other = tmpHome();
    amb.keygen(other, 'bob', { now: NOW });
    amb.addPeer(other, b);
    assert.equal(amb.loadPeer(other, 'alice').name, 'alice');
    assert.throws(() => amb.addPeer(h, b), /our own name/);
    const changed = { ...b, signPub: amb.publicBundleOf(amb.loadMe(other)).signPub };
    assert.throws(() => amb.addPeer(other, changed), /DIFFERENT keys/);
    assert.throws(() => amb.addPeer(other, { ...b, encPub: 'AAAA' }), /32 bytes/);
});

test('CLI keygen prints only the public bundle on stdout', () => {
    const h = tmpHome();
    const r = spawnSync(process.execPath, [path.join(HERE, 'amb.mjs'), 'keygen', '--me', 'alice'], {
        env: { ...process.env, AMB_HOME: h },
        encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr);
    const b = JSON.parse(r.stdout);
    assert.deepEqual(Object.keys(b).sort(), ['encPub', 'name', 'signPub', 'v']);
    assert.doesNotMatch(r.stdout + r.stderr, /PRIVATE|BEGIN/);
});

test('send -> receive round-trip via injected post; our own post is skipped silently', async () => {
    const { alice, bob } = pair();
    const posts = [];
    const r = await amb.send(
        bob,
        { to: 'alice', kind: 'claim', ref: '#4491', text: 'taking it\n"quoted"', now: NOW },
        { post: async (url, body) => posts.push({ url, body }) },
    );
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, `https://ntfy.sh/${amb.readTopic(bob)}`);
    assert.ok(Buffer.byteLength(posts[0].body) <= 4096);
    const got = amb.receive(alice, posts[0].body, NOW);
    assert.equal(got.ok, true);
    assert.deepEqual(got.payload, r.payload);
    const line = amb.formatLine(got.payload);
    assert.equal(line.split('\n').length, 1);
    assert.match(line, /^AMB-MSG from=bob kind=claim ref=#4491 id=[0-9a-f-]{36} ts=\d+ text="taking it\\n\\"quoted\\""$/);
    assert.deepEqual(amb.readInbox(alice), [r.payload]);
    assert.deepEqual(amb.readInbox(alice, r.payload.ts + 1), []);
    const own = amb.receive(bob, posts[0].body, NOW);
    assert.deepEqual([own.ok, own.reason, own.silent], [false, 'own', true]);
    // and bob's own listener neither counts nor prints it
    const ctx = newCtx();
    const stats = await listenWith(bob, [ev('m1', posts[0].body)], ctx);
    assert.deepEqual(stats, { accepted: 0, dropped: 0, reasons: {} });
    assert.deepEqual(ctx.err, []);
});

test('tampered ciphertext is dropped', () => {
    const { alice, bob } = pair();
    const wire = sealAs(bob, alice, payload());
    const buf = Buffer.from(wire, 'base64url');
    for (const pos of [0, 5, 40, Math.floor(buf.length / 2), buf.length - 1]) {
        const b = Buffer.from(buf);
        b[pos] = b[pos] ^ 0x01;
        assert.equal(amb.receive(alice, b.toString('base64url'), NOW).reason, 'undecryptable', `byte ${pos}`);
    }
    assert.equal(amb.receive(alice, 'not base64 !!', NOW).reason, 'undecryptable');
    assert.equal(amb.receive(alice, '', NOW).reason, 'undecryptable');
    assert.equal(amb.readInbox(alice).length, 0);
});

test('valid encryption but signed by an unknown key is dropped', () => {
    const { alice } = pair();
    const mallory = tmpHome();
    amb.keygen(mallory, 'mallory', { now: NOW });
    assert.equal(amb.receive(alice, sealAs(mallory, alice, payload({ from: 'bob' })), NOW).reason, 'bad-signature');
    assert.equal(amb.receive(alice, sealAs(mallory, alice, payload({ from: 'mallory' })), NOW).reason, 'unknown-sender');
    assert.equal(amb.receive(alice, sealAs(mallory, alice, payload({ from: '../me' })), NOW).reason, 'unknown-sender');
});

// Each case: the field a forger changes, what was signed, what is sent. `from` needs a second peer
// name that holds bob's keys, so only a signed `from` tells the two apart.
const FORGERIES = [
    ['to', { to: 'carol' }, { to: 'alice' }],
    ['ts', {}, { ts: NOW - 1000 }],
    ['text', {}, { text: 'bye' }],
    ['id', {}, { id: '00000000-0000-4000-8000-000000000000' }],
    ['from', {}, { from: 'bob-alias' }],
    ['ref', {}, { ref: '#4492' }],
    ['kind', {}, { kind: 'release' }],
];
for (const [field, signedOver, sentOver] of FORGERIES) {
    test(`the signature covers ${field}: change it and the note is refused`, () => {
        const { alice, bob, bb } = pair();
        amb.addPeer(alice, { ...bb, name: 'bob-alias' });
        const signed = payload(signedOver);
        const sent = { ...signed, ...sentOver };
        assert.equal(amb.receive(alice, forge(bob, alice, signed, sent), NOW).reason, 'bad-signature');
        // control: the same note, unchanged, is accepted
        assert.equal(amb.receive(alice, forge(bob, alice, sent, sent), NOW).ok, true);
    });
}

test('message encrypted to someone else is dropped', () => {
    const { alice, bob } = pair();
    const carol = tmpHome();
    amb.keygen(carol, 'carol', { now: NOW });
    assert.equal(amb.receive(alice, sealAs(bob, carol, payload({ to: 'carol' })), NOW).reason, 'undecryptable');
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ to: 'carol' })), NOW).reason, 'not-for-us');
});

test('replay of the same id is dropped', () => {
    const { alice, bob } = pair();
    const p = payload();
    const wire = sealAs(bob, alice, p);
    assert.equal(amb.receive(alice, wire, NOW).ok, true);
    assert.equal(amb.receive(alice, wire, NOW).reason, 'replay');
    assert.equal(amb.receive(alice, sealAs(bob, alice, p), NOW).reason, 'replay');
    assert.equal(amb.readInbox(alice).length, 1);
});

test('files written on receive and send are mode 600', async () => {
    const { alice, bob } = pair();
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload()), NOW).ok, true);
    for (const name of ['inbox.jsonl', 'seen.json']) assert.equal(mode(path.join(alice, name)), 0o600, name);
    await amb.send(bob, { to: 'alice', kind: 'free', text: 'x', now: NOW }, { post: async () => {} });
    assert.equal(mode(path.join(bob, 'sent.json')), 0o600);
});

test('an inbox.jsonl that already exists at 0644 is made 600 on the next append (whatever the umask)', () => {
    const { alice, bob } = pair();
    const inbox = path.join(alice, 'inbox.jsonl');
    fs.writeFileSync(inbox, '');
    fs.chmodSync(inbox, 0o644);
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload()), NOW).ok, true);
    assert.equal(mode(inbox), 0o600);
});

test('keygen makes an existing 0755 folder 0700', () => {
    const h = tmpHome();
    fs.mkdirSync(path.join(h, 'peers'), { recursive: true });
    fs.chmodSync(h, 0o755);
    fs.chmodSync(path.join(h, 'peers'), 0o755);
    amb.keygen(h, 'alice', { now: NOW });
    assert.equal(mode(h), 0o700);
    assert.equal(mode(path.join(h, 'peers')), 0o700);
});

test('schema violations are dropped on receive and refused on send', async () => {
    const { alice, bob } = pair();
    const bad = {
        'bad kind': { kind: 'merge' },
        'long text': { text: 'x'.repeat(601) },
        'bad ref': { ref: 'https://evil.example/x' },
        'ref uppercase': { ref: 'ABC' },
        'ref dash': { ref: '-' },
        'ref --force': { ref: '--force' },
        'ref dot-dot path': { ref: 'https://github.com/acme/../other-org/x' },
        'ref dot-dot id': { ref: 'a..b' },
        'ref over 200': { ref: 'a'.repeat(201) },
        'ref github without a repo': { ref: 'https://github.com/acme' },
        'bell char': { text: 'hi\u0007' },
        'carriage return': { text: 'a\rb' },
        'escape seq': { text: '\u001b[2J' },
        'bidi override': { text: 'a‮b' },
        'extra field': { extra: 1 },
        'bad id': { id: 'nope' },
        'text not string': { text: 5 },
        'ts a string': { ts: 'abc' },
        'ts negative': { ts: -1 },
        'ts fraction': { ts: 1.5 },
        'ts past what a Date can show': { ts: 9e15 },
        'v 2': { v: 2 },
        'v string': { v: '1' },
    };
    for (const [label, over] of Object.entries(bad)) {
        assert.equal(amb.receive(alice, sealAs(bob, alice, payload(over)), NOW).reason, 'schema', label);
    }
    const ok = [
        { text: 'x'.repeat(600) },
        { text: 'line1\nline2' },
        { ref: 'proj-8ox' },
        { ref: 'proj-abc12.44' },
        { ref: 'https://github.com/acme/widgets/pull/3540#discussion' },
        { ref: 'https://github.com/acme/' + 'a'.repeat(176) },
    ];
    for (const over of ok)
        assert.equal(amb.receive(alice, sealAs(bob, alice, payload(over)), NOW).ok, true, JSON.stringify(over).slice(0, 60));
    const noRef = payload();
    delete noRef.ref;
    assert.equal(amb.receive(alice, sealAs(bob, alice, noRef), NOW).ok, true);

    const post = async () => {
        throw new Error('must not post');
    };
    const s = (a) => amb.send(bob, { to: 'alice', kind: 'ask', text: 'x', now: NOW, ...a }, { post });
    await assert.rejects(s({ kind: 'merge' }), /invalid message: kind/);
    await assert.rejects(s({ text: 'x'.repeat(601) }), /text-too-long/);
    await assert.rejects(s({ ref: 'bad ref' }), /ref/);
    await assert.rejects(s({ ref: '--force' }), /invalid message: ref/);
    await assert.rejects(s({ text: 'a\u0000' }), /invalid message: bad-char/);
    await assert.rejects(s({ to: 'carol' }), /unknown peer/);
});

// ---------- characters: one test per class (send refuses, receive drops) ----------

const cps = (text) => [...text].map((c) => c.codePointAt(0).toString(16)).join(' ');

const HIDDEN = [
    ['Tag characters', ['done\u{E0041}\u{E0042}', '\u{E0001}x', 'x\u{E007F}']],
    ['zero-width characters', ['a​b', 'a‌b', 'a‍b', 'a⁠b', 'a﻿b']],
    ['LRM/RLM', ['a‎b', 'a‏b']],
    ['bidi isolates', ['a⁦b', 'a⁧b', 'a⁨b', 'a⁩b']],
    ['U+2028 line separator', ['a b']],
    ['U+2029 paragraph separator', ['a b']],
    ['C1 control U+0085', ['a\u0085b', 'a\u0080b', 'a\u009Fb']],
    ['NBSP and other non-plain spaces', ['a b', 'a b', 'a　b']],
    ['variation selectors other than U+FE0F', ['a︀', 'a︎', 'a\u{E0100}']],
    ['Hangul fillers', ['aㅤb', 'aᅟb', 'aᅠb', 'aﾠb']],
    ['braille blank U+2800', ['a⠀b']],
];
for (const [label, texts] of HIDDEN) {
    test(`${label} are refused on send and dropped on receive`, () => {
        const { alice, bob } = pair();
        for (const text of texts) {
            assert.throws(
                () => amb.buildPayload({ from: 'bob', to: 'alice', kind: 'free', text, now: NOW }),
                /invalid message: bad-char/,
                cps(text),
            );
            assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ text })), NOW).reason, 'schema', cps(text));
        }
    });
}

test('other hidden characters are refused too: soft hyphen, CGJ, Mongolian selectors, private use, lone surrogate, tab', () => {
    const { alice, bob } = pair();
    for (const text of ['a­b', 'a͏b', 'a᠋b', 'a᠎b', 'ab', 'a\uD800b', 'a\tb', 'a\u001Fb', 'a\u007Fb']) {
        assert.throws(() => amb.buildPayload({ from: 'bob', to: 'alice', kind: 'free', text, now: NOW }), /bad-char/, cps(text));
        assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ text })), NOW).reason, 'schema', cps(text));
    }
});

test('ordinary text passes both ways: emoji with U+FE0F, accents, CJK, newlines, punctuation', () => {
    const { alice, bob } = pair();
    const texts = [
        'ship it \u{1F33E} ❤️ \u{1F44D}\u{1F3FD} 1️⃣',
        'café café naïve',
        '中文 日本語 한국어',
        'line one\nline two',
        '#4491: "quoted" — dash… ½ €5 (ok)?',
    ];
    for (const text of texts) {
        assert.doesNotThrow(() => amb.buildPayload({ from: 'bob', to: 'alice', kind: 'free', text, now: NOW }), text);
        assert.equal(amb.receive(alice, sealAs(bob, alice, payload({ text })), NOW).ok, true, text);
    }
});

// ---------- send ----------

test('oversize wire is refused before posting; the largest legal note still fits', async () => {
    const { bob } = pair();
    const alicePeer = amb.loadPeer(bob, 'alice');
    assert.throws(() => amb.seal(payload({ text: 'x'.repeat(4000) }), amb.loadMe(bob).signPriv, alicePeer), amb.OversizeError);
    const r = await amb.send(
        bob,
        { to: 'alice', kind: 'heads-up', ref: 'https://github.com/acme/' + 'a'.repeat(176), text: '\u{1F33E}'.repeat(600), now: NOW },
        { post: async () => {} },
    );
    assert.ok(Buffer.byteLength(r.wire) <= 4096);
});

test('send refuses text that looks like a secret, and never echoes it', async () => {
    const { bob } = pair();
    const me = JSON.parse(fs.readFileSync(path.join(bob, 'me.json'), 'utf8'));
    const ownD = crypto.createPrivateKey(me.signPriv).export({ format: 'jwk' }).d;
    const ownPemBody = me.encPriv
        .split('\n')
        .filter((l) => l && !l.startsWith('-----'))
        .join('');
    const secrets = {
        'PEM header': 'here: -----BEGIN PRIVATE KEY-----',
        'sk- key': 'use sk-A1b2C3d4E5f6G7h8J9k0',
        'ghp_ token': 'ghp_' + 'a1'.repeat(18),
        'github_pat_ token': 'github_pat_' + 'B2'.repeat(11),
        'gho_ token': 'gho_' + 'c3'.repeat(10),
        'Slack token': 'xoxb-1234-5678',
        'AWS key id': 'AKIA' + 'ABCDEFGHIJKLMNOP',
        'Google key': 'AIza' + 'x9'.repeat(18),
        'GitLab token': 'glpat-' + 'y8'.repeat(10),
        'own private key (jwk)': `mine: ${ownD}`,
        'own private key (pem body)': ownPemBody,
    };
    const post = spy();
    for (const [label, text] of Object.entries(secrets)) {
        const e = await amb.send(bob, { to: 'alice', kind: 'ask', text, now: NOW }, { post }).then(
            () => null,
            (x) => x,
        );
        assert.ok(e instanceof Error, label);
        assert.match(e.message, /^send refused/, label);
        assert.ok(!e.message.includes(text.slice(-10)), label);
    }
    assert.equal(post.calls.length, 0);
    // plain words that only look close pass
    await amb.send(bob, { to: 'alice', kind: 'ask', text: 'task-12 done; ask-me later; risk-free; sk-short', now: NOW }, { post });
    assert.equal(post.calls.length, 1);
});

test('POST times out (15 s by default); the wire stays in sent.json, since it may have gone out', async () => {
    assert.equal(amb.POST_TIMEOUT_MS, 15_000);
    const { bob } = pair();
    const bodies = [];
    globalThis.fetch = (url, init) => {
        netCalls.push(String(url));
        bodies.push(String(init?.body));
        const signal = init?.signal;
        if (!signal) return Promise.reject(new Error('no timeout signal'));
        return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
    };
    // AbortSignal.timeout's timer does not hold the event loop open, and this fake fetch has no socket
    // that would; without a held timer Node can exit before the abort fires (seen on CI, Node 20 and 22).
    const hold = setTimeout(() => {}, 5_000);
    try {
        await assert.rejects(
            amb.send(bob, { to: 'alice', kind: 'free', text: 'x', now: NOW }, { base: 'http://127.0.0.1:1', timeoutMs: 20 }),
            /timed out/,
        );
    } finally {
        clearTimeout(hold);
    }
    const hash = crypto.createHash('sha256').update(bodies[0]).digest('hex');
    assert.ok(fs.existsSync(path.join(bob, 'sent.json')));
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(bob, 'sent.json'), 'utf8')), { [hash]: NOW });
});

test('our own note is skipped silently even when our listener gets it back during the POST', async () => {
    const { bob } = pair();
    const during = [];
    await amb.send(
        bob,
        { to: 'alice', kind: 'claim', text: 'mine', now: NOW },
        { post: async (_url, wire) => during.push(amb.receive(bob, wire, NOW)) },
    );
    assert.deepEqual(during, [{ ok: false, reason: 'own', silent: true }]);
});

// ---------- listen ----------

test('listen: parses ntfy stream, prints accepted, drops junk, resumes with since', async () => {
    const { alice, bob } = pair();
    const good = sealAs(bob, alice, payload({ text: 'ping' }));
    const lines = [ev('open1', undefined, 'open'), ev('ka1', undefined, 'keepalive'), ev('m1', 'garbage'), ev('m2', good)].join('');
    const mid = Math.floor(lines.length / 2); // split mid-line to exercise buffering
    const ctx = newCtx();
    const stats = await listenWith(alice, [lines.slice(0, mid), lines.slice(mid)], ctx);
    const topic = amb.readTopic(alice);
    assert.equal(ctx.urls[0], `https://ntfy.sh/${topic}/json?since=12h`);
    assert.equal(ctx.urls[1], `https://ntfy.sh/${topic}/json?since=m2`);
    assert.equal(ctx.out.length, 1);
    assert.match(ctx.out[0], /^AMB-MSG from=bob kind=claim ref=#4491 .* text="ping"$/);
    assert.deepEqual(stats, { accepted: 1, dropped: 1, reasons: { undecryptable: 1 } });
    assert.ok(ctx.err.some((l) => l.startsWith('AMB-STATS accepted=0 dropped=1 undecryptable:1')));
    assert.ok(!ctx.err.join('').includes('garbage'));
});

test('listen backs off on network errors', async () => {
    const { alice } = pair();
    const waits = [];
    const ac = new AbortController();
    let calls = 0;
    await amb.listen(alice, {
        fetch: async () => {
            if (++calls === 4) ac.abort();
            throw new Error('offline');
        },
        out: () => {},
        err: () => {},
        signal: ac.signal,
        sleep: async (ms) => waits.push(ms),
        now: () => NOW,
    });
    assert.equal(waits.length, 3);
    assert.ok(waits[0] >= 1000 && waits[0] < 1250, String(waits[0]));
    assert.ok(waits[1] >= 2000 && waits[1] < 2250, String(waits[1]));
    assert.ok(waits[2] >= 4000 && waits[2] < 4250, String(waits[2]));
});

test('a trusted note dropped for age or a fast clock prints one AMB-DROP line', async () => {
    const { alice, bob } = pair();
    const old = payload({ ts: NOW - (12 * H + 1), ref: '#77', text: 'secret words' });
    const ahead = payload({ ts: NOW + 2 * M + 1, kind: 'release', text: 'secret words' });
    delete ahead.ref;
    const ctx = newCtx();
    const stats = await listenWith(
        alice,
        [ev('m1', sealAs(bob, alice, old)), ev('m2', sealAs(bob, alice, ahead)), ev('m3', 'garbage')],
        ctx,
    );
    assert.deepEqual(
        ctx.err.filter((l) => l.startsWith('AMB-DROP')),
        [
            `AMB-DROP stale from=bob kind=claim ref=#77 id=${old.id} ts=2026-12-09T23:59:59.999Z`,
            `AMB-DROP future from=bob kind=release ref=- id=${ahead.id} ts=2026-12-10T12:02:00.001Z`,
        ],
    );
    assert.ok(!ctx.err.join('\n').includes('secret words'));
    assert.deepEqual(stats.reasons, { stale: 1, future: 1, undecryptable: 1 });
});

test('a note that claims our own name is counted, not silent', async () => {
    const { alice } = pair();
    const mallory = tmpHome();
    amb.keygen(mallory, 'mallory', { now: NOW });
    const forged = sealAs(mallory, alice, payload({ from: 'alice', to: 'alice' }));
    const r = amb.receive(alice, forged, NOW);
    assert.deepEqual([r.ok, r.reason], [false, 'own']);
    assert.ok(!r.silent);
    const ctx = newCtx();
    const stats = await listenWith(alice, [ev('m1', forged)], ctx);
    assert.deepEqual(stats.reasons, { own: 1 });
    assert.ok(ctx.err.some((l) => /^AMB-STATS .*own:1/.test(l)));
});

test('the stats line prints at most once per 60 s', async () => {
    const { alice } = pair();
    let clock = NOW;
    const body = async function* () {
        yield enc.encode(ev('m1', 'garbage'));
        clock = NOW + 1000;
        yield enc.encode(ev('m2', 'garbage'));
        clock = NOW + 60_000;
        yield enc.encode(ev('m3', 'garbage'));
    };
    const ctx = newCtx();
    await listenWith(alice, body, ctx, { now: () => clock });
    assert.deepEqual(
        ctx.err.filter((l) => l.startsWith('AMB-STATS')),
        ['AMB-STATS accepted=0 dropped=1 undecryptable:1', 'AMB-STATS accepted=0 dropped=3 undecryptable:3'],
    );
});

test('a truncated ntfy catch-up prints a warning', async () => {
    const { alice } = pair();
    const ctx = newCtx();
    await listenWith(alice, [], ctx, {}, { 'X-Messages-Truncated': '1' });
    assert.ok(ctx.err.some((l) => /^AMB-WARN .*X-Messages-Truncated/.test(l)));
    const quiet = newCtx();
    await listenWith(alice, [], quiet);
    assert.ok(!quiet.err.some((l) => l.startsWith('AMB-WARN')));
});

test('the topic is read again on each reconnect', async () => {
    const { alice } = pair();
    const urls = [];
    const ac = new AbortController();
    await amb.listen(alice, {
        fetch: async (url) => {
            urls.push(url);
            if (urls.length === 1) {
                amb.setTopic(alice, 'newtopic123');
                throw new Error('offline');
            }
            ac.abort();
            throw new Error('aborted');
        },
        out: () => {},
        err: () => {},
        signal: ac.signal,
        sleep: async () => {},
        now: () => NOW,
    });
    assert.equal(urls[1], 'https://ntfy.sh/newtopic123/json?since=12h');
});

test('an accepted note: inbox row first, then the print, then seen.json', async () => {
    const { alice, bob } = pair();
    const p = payload({ text: 'order' });
    const atPrint = [];
    const ctx = newCtx();
    await listenWith(alice, [ev('m1', sealAs(bob, alice, p))], ctx, {
        out: () => {
            const seenFile = path.join(alice, 'seen.json');
            atPrint.push({
                inbox: amb.readInbox(alice).map((q) => q.id),
                seen: fs.existsSync(seenFile) && p.id in JSON.parse(fs.readFileSync(seenFile, 'utf8')),
            });
        },
    });
    assert.deepEqual(atPrint, [{ inbox: [p.id], seen: false }]);
    assert.ok(Object.keys(JSON.parse(fs.readFileSync(path.join(alice, 'seen.json'), 'utf8'))).includes(p.id));
});

test('a failed local write stops listen naming the file, never an AMB-NET line', async () => {
    const { alice, bob } = pair();
    fs.mkdirSync(path.join(alice, 'inbox.jsonl')); // the append fails: EISDIR
    const ctx = newCtx();
    await assert.rejects(listenWith(alice, [ev('m1', sealAs(bob, alice, payload()))], ctx), /inbox\.jsonl/);
    assert.doesNotMatch(ctx.err.join('\n'), /AMB-NET/);
    assert.equal(ctx.urls.length, 1);
    // not marked seen, so the note comes again once the disk is fixed
    assert.ok(!fs.existsSync(path.join(alice, 'seen.json')));
});

for (const file of ['seen.json', 'sent.json', 'peers/bob.json']) {
    test(`a corrupt ${file} stops listen with its name (no refetch loop)`, async () => {
        const { alice, bob } = pair();
        fs.writeFileSync(path.join(alice, file), '{not json');
        const ctx = newCtx();
        await assert.rejects(listenWith(alice, [ev('m1', sealAs(bob, alice, payload()))], ctx), (e) =>
            e.message.includes(path.basename(file)),
        );
        assert.equal(ctx.urls.length, 1);
        assert.doesNotMatch(ctx.err.join('\n'), /AMB-NET/);
    });
}

test('one listener per key folder: a second listen refuses; a stale lock is taken over', async () => {
    const { alice } = pair();
    const lock = path.join(alice, 'listen.lock');
    const ac = new AbortController();
    const hang = (_url, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
    const first = amb.listen(alice, {
        fetch: hang,
        out: () => {},
        err: () => {},
        signal: ac.signal,
        sleep: async () => {},
        now: () => NOW,
    });
    try {
        assert.equal(fs.readFileSync(lock, 'utf8').trim(), String(process.pid));
        await assert.rejects(listenWith(alice, [], newCtx()), /another listen/);
    } finally {
        ac.abort();
        await first;
    }
    assert.ok(!fs.existsSync(lock));
    // a lock left by a process that is gone is taken over
    const dead = spawnSync(process.execPath, ['-e', '']).pid;
    fs.writeFileSync(lock, String(dead));
    const ctx = newCtx();
    await listenWith(alice, [], ctx);
    assert.ok(ctx.urls.length > 0);
    assert.ok(!fs.existsSync(lock));
});

// ---------- alive ping: listen answers an amb-ping ask by itself, silently ----------

const readStatus = (home) => JSON.parse(fs.readFileSync(path.join(home, 'status.json'), 'utf8'));
const seedStatus = (home, s) => fs.writeFileSync(path.join(home, 'status.json'), JSON.stringify(s), { mode: 0o600 });

test('listen auto-answers an amb-ping ask once, prints no line for it; a plain ask gets no answer and prints', async () => {
    const { alice, bob } = pair();
    const ping = payload({ kind: 'ask', ref: 'amb-ping-abcd1234', text: 'Alive check.' });
    const pingWire = sealAs(bob, alice, ping);
    const again = sealAs(bob, alice, payload({ kind: 'ask', ref: 'amb-ping-abcd1234', text: 'Alive check.' })); // same ping id, new note
    const plain = sealAs(bob, alice, payload({ kind: 'ask', ref: '#4491', text: 'are you there?' }));
    const post = spy();
    const ctx = newCtx();
    const stats = await listenWith(alice, [ev('m1', pingWire), ev('m2', pingWire), ev('m3', again), ev('m4', plain)], ctx, { post });
    // a ping wakes no agent: only the plain ask prints
    assert.equal(ctx.out.length, 1);
    assert.match(ctx.out[0], /^AMB-MSG from=bob kind=ask ref=#4491 /);
    assert.deepEqual(stats, { accepted: 3, dropped: 1, reasons: { replay: 1 } });
    // but every accepted note is in the inbox
    assert.deepEqual(
        amb.readInbox(alice).map((p) => p.ref),
        ['amb-ping-abcd1234', 'amb-ping-abcd1234', '#4491'],
    );
    // one pong, to bob, on alice's topic
    assert.equal(post.calls.length, 1);
    assert.equal(post.calls[0][0], `https://ntfy.sh/${amb.readTopic(alice)}`);
    const pong = amb.receive(bob, post.calls[0][1], NOW);
    assert.equal(pong.ok, true);
    assert.deepEqual(
        { from: pong.payload.from, to: pong.payload.to, kind: pong.payload.kind, ref: pong.payload.ref, text: pong.payload.text },
        { from: 'alice', to: 'bob', kind: 'answer', ref: 'amb-pong-abcd1234', text: 'alive' },
    );
    assert.equal(readStatus(alice).peers.bob.lastPingInTs, NOW);
    assert.deepEqual(netCalls, []);
});

test('a pong prints nothing; status.json records it per peer, with rtt for our own ping', async () => {
    const { alice, bob } = pair();
    seedStatus(alice, { peers: { bob: { pingOut: { id: 'abcd1234', ts: NOW - 1500 } } } });
    const pong = sealAs(bob, alice, payload({ kind: 'answer', ref: 'amb-pong-abcd1234', text: 'alive' }));
    const plain = sealAs(bob, alice, payload({ kind: 'free', text: 'hello' }));
    const ctx = newCtx();
    await listenWith(alice, [ev('o1', undefined, 'open'), ev('m1', pong), ev('m2', plain)], ctx);
    assert.equal(ctx.out.length, 1);
    assert.match(ctx.out[0], /text="hello"$/);
    assert.deepEqual(
        amb.readInbox(alice).map((p) => p.ref ?? null),
        ['amb-pong-abcd1234', '#4491'],
    );
    const s = readStatus(alice);
    assert.equal(mode(path.join(alice, 'status.json')), 0o600);
    assert.deepEqual(s.listener, { startedAt: NOW, lastEventTs: NOW, heartbeatMs: null });
    const b = s.peers.bob;
    assert.deepEqual(
        { lastSeenTs: b.lastSeenTs, lastPongInTs: b.lastPongInTs, lastRttMs: b.lastRttMs, pongs: b.pongs },
        { lastSeenTs: NOW, lastPongInTs: NOW, lastRttMs: 1500, pongs: true },
    );
    assert.equal(b.lastPingInTs, undefined);
});

test('a failing auto-reply logs one stderr line and listen goes on', async () => {
    const { alice, bob } = pair();
    const ping = sealAs(bob, alice, payload({ kind: 'ask', ref: 'amb-ping-0f0f0f0f', text: 'Alive check.' }));
    const later = sealAs(bob, alice, payload({ kind: 'free', text: 'after the ping' }));
    const ctx = newCtx();
    const post = async () => {
        throw new Error('ntfy POST failed: HTTP 500');
    };
    const stats = await listenWith(alice, [ev('m1', ping), ev('m2', later)], ctx, { post });
    assert.equal(stats.accepted, 2);
    assert.deepEqual(ctx.out.length, 1);
    assert.match(ctx.out[0], /text="after the ping"$/);
    const warns = ctx.err.filter((l) => /amb-pong-0f0f0f0f/.test(l));
    assert.equal(warns.length, 1);
    assert.match(warns[0], /^AMB-WARN .*to=bob .*HTTP 500/);
});

test('listen --heartbeat pings, every period, only trusted peers that have answered a ping before', async () => {
    const { alice, bob } = pair();
    const carol = tmpHome();
    amb.addPeer(alice, amb.keygen(carol, 'carol', { now: NOW }));
    // carol never answered a ping (maybe an old amb.mjs: our ping would wake her agent); dave is no longer trusted
    seedStatus(alice, { peers: { bob: { pongs: true }, carol: { lastSeenTs: NOW - H }, dave: { pongs: true } } });
    let clock = NOW;
    const body = async function* () {
        yield enc.encode(ev('o1', undefined, 'open'));
        clock = NOW + 4 * M;
        yield enc.encode(ev('k1', undefined, 'keepalive'));
        clock = NOW + 5 * M;
        yield enc.encode(ev('k2', undefined, 'keepalive'));
    };
    const post = spy();
    const ctx = newCtx();
    await listenWith(alice, body, ctx, { post, now: () => clock, heartbeatMs: 5 * M });
    assert.equal(post.calls.length, 2); // at the start, then 5 min later
    const asks = post.calls.map(([, wire], k) => amb.receive(bob, wire, NOW + k * 5 * M).payload);
    for (const a of asks) {
        assert.deepEqual([a.to, a.kind, a.text], ['bob', 'ask', amb.PING_TEXT]);
        assert.match(a.ref, /^amb-ping-[0-9a-f]{8}$/);
    }
    assert.notEqual(asks[0].ref, asks[1].ref);
    const s = readStatus(alice);
    assert.deepEqual(s.peers.bob.pingOut, { id: asks[1].ref.slice('amb-ping-'.length), ts: NOW + 5 * M });
    assert.equal(s.peers.carol.pingOut, undefined);
    assert.deepEqual(s.listener, { startedAt: NOW, lastEventTs: NOW + 5 * M, heartbeatMs: 5 * M });
    assert.deepEqual(ctx.out, []);
    // off by default: no ping at all
    const quiet = spy();
    await listenWith(alice, [ev('o2', undefined, 'open')], newCtx(), { post: quiet });
    assert.equal(quiet.calls.length, 0);
    assert.equal(await amb.main(['listen', '--home', alice, '--heartbeat', '0'], cap()), 2);
});

test('sleep removes its abort listener when the timer fires', async () => {
    const ac = new AbortController();
    await amb.defaultSleep(1, ac.signal);
    assert.equal(getEventListeners(ac.signal, 'abort').length, 0);
});

// ---------- keys ----------

test('fingerprint: 4x4 hex of sha256(signPub || encPub), stable, differs per bundle', () => {
    const fixed = {
        v: 1,
        name: 'zed',
        signPub: 'zvDvDNMOKUA4px2qOY23YVKPe19SPWErWUpqUWF0vq8=',
        encPub: 'tU5U01MGYloEEZ6qAxIJIJivWnMLxZF6iCCRbygfTj8=',
    };
    assert.equal(amb.fingerprint(fixed), 'dae2 89f7 aa22 f1ed');
    assert.equal(amb.fingerprint({ ...fixed, name: 'other' }), 'dae2 89f7 aa22 f1ed');
    const { ab, bb } = pair();
    assert.match(amb.fingerprint(ab), /^[0-9a-f]{4}( [0-9a-f]{4}){3}$/);
    assert.equal(amb.fingerprint(ab), amb.fingerprint({ ...ab }));
    assert.notEqual(amb.fingerprint(ab), amb.fingerprint(bb));
});

test('CLI: keygen, pubkey and add-peer print the fingerprint', async () => {
    const h = tmpHome();
    const io = cap({ now: () => NOW });
    assert.equal(await amb.main(['keygen', '--home', h, '--me', 'alice'], io), 0);
    const bundle = amb.publicBundleOf(amb.loadMe(h));
    const fp = amb.fingerprint(bundle);
    assert.ok(io.errs.join('\n').includes(fp));
    const io2 = cap();
    assert.equal(await amb.main(['pubkey', '--home', h], io2), 0);
    assert.deepEqual(JSON.parse(io2.outs.join('\n')), bundle);
    assert.ok(io2.errs.join('\n').includes(fp));
    const other = tmpHome();
    amb.keygen(other, 'bob', { now: NOW });
    const file = path.join(ROOT, `bundle-${n++}.json`);
    fs.writeFileSync(file, JSON.stringify(bundle));
    const io3 = cap();
    assert.equal(await amb.main(['add-peer', '--home', other, file], io3), 0);
    assert.ok(io3.outs.join('\n').includes(fp));
});

test('keygen --force keeps the old me.json as a dated backup (600); the refusal does not suggest --force', () => {
    const h = tmpHome();
    const first = amb.keygen(h, 'alice', { now: NOW });
    const oldRaw = fs.readFileSync(path.join(h, 'me.json'), 'utf8');
    let msg = '';
    try {
        amb.keygen(h, 'alice', { now: NOW });
    } catch (e) {
        msg = e.message;
    }
    assert.match(msg, /already exist/);
    assert.doesNotMatch(msg, /--force/);
    const second = amb.keygen(h, 'alice', { force: true, now: NOW });
    assert.notEqual(second.signPub, first.signPub);
    assert.deepEqual(amb.publicBundleOf(amb.loadMe(h)), second);
    const bak = path.join(h, 'me.20261210T120000000Z.bak.json');
    assert.equal(fs.readFileSync(bak, 'utf8'), oldRaw);
    assert.equal(mode(bak), 0o600);
});

test('add-peer --force accepts changed keys', () => {
    const { alice, bb } = pair();
    const mallory = tmpHome();
    const changed = { ...bb, signPub: amb.keygen(mallory, 'mallory', { now: NOW }).signPub };
    assert.throws(() => amb.addPeer(alice, changed), /DIFFERENT keys/);
    amb.addPeer(alice, changed, { force: true });
    assert.equal(JSON.parse(fs.readFileSync(path.join(alice, 'peers', 'bob.json'), 'utf8')).signPub, changed.signPub);
});

test('remove-peer stops trusting a peer', async () => {
    const { alice, bob, bb } = pair();
    amb.removePeer(alice, 'bob');
    assert.equal(amb.loadPeer(alice, 'bob'), null);
    assert.equal(amb.receive(alice, sealAs(bob, alice, payload()), NOW).reason, 'unknown-sender');
    assert.throws(() => amb.removePeer(alice, 'bob'), /no peer/);
    assert.throws(() => amb.removePeer(alice, '../x'));
    amb.addPeer(alice, bb);
    assert.equal(await amb.main(['remove-peer', '--home', alice, 'bob'], cap()), 0);
    assert.equal(amb.loadPeer(alice, 'bob'), null);
});

// ---------- CLI ----------

test('CLI: a flag value never starts with --, unknown flags and commands exit 2 with usage; nothing posted', async () => {
    const { bob } = pair();
    const post = spy();
    const io = cap({ post, now: () => NOW });
    assert.equal(await amb.main(['send', '--home', bob, '--to', 'alice', '--kind', 'free', '--text', '--dry-run'], io), 2);
    assert.match(io.errs.join('\n'), /usage:/);
    assert.match(io.errs.join('\n'), /--home <dir>/);
    const twos = [
        ['send', '--home', bob, '--to', 'alice', '--kind', 'free', '--text', 'x', '--bogus', 'y'],
        ['send', '--home', bob, '--to', 'alice', '--kind', 'free', '--text', 'x', '--to', 'alice'],
        ['inbox', '--home', bob, '--force'],
        ['pubkey', '--home', '--force'],
        ['topic', '--home', bob, 'extra'],
        ['no-such-command'],
    ];
    for (const argv of twos) assert.equal(await amb.main(argv, cap({ post, now: () => NOW })), 2, argv.join(' '));
    assert.equal(post.calls.length, 0);
    assert.deepEqual(netCalls, []);
});

// Run fn with a file open as stdin.
async function withStdin(content, fn) {
    const file = path.join(ROOT, `stdin-${n++}`);
    fs.writeFileSync(file, content);
    const fd = fs.openSync(file, 'r');
    try {
        return await fn(fd);
    } finally {
        fs.closeSync(fd);
    }
}

test('send --text - reads at most 8 KiB from stdin', async () => {
    assert.equal(amb.STDIN_CAP, 8 * 1024);
    const { bob } = pair();
    const post = spy();
    const argv = ['send', '--home', bob, '--to', 'alice', '--kind', 'ask', '--text', '-'];
    await withStdin('a'.repeat(8 * 1024 + 1), (fd) => assert.rejects(amb.main(argv, cap({ post, stdinFd: fd, now: () => NOW })), /8 KiB/));
    assert.equal(post.calls.length, 0);
    const io = cap({ post, now: () => NOW });
    await withStdin('a short note\n', async (fd) => assert.equal(await amb.main(argv, { ...io, stdinFd: fd }), 0));
    assert.equal(post.calls.length, 1);
    assert.match(io.outs[0], /^sent id=/);
});

test('inbox prints the last 50 by default; --last N and --all', async () => {
    const h = tmpHome();
    amb.keygen(h, 'alice', { now: NOW });
    const rows = Array.from({ length: 60 }, (_, i) =>
        amb.buildPayload({ from: 'bob', to: 'alice', kind: 'free', text: `n${i}`, now: NOW + i }),
    );
    fs.writeFileSync(path.join(h, 'inbox.jsonl'), rows.map((p) => JSON.stringify({ receivedAt: NOW, payload: p })).join('\n') + '\n', {
        mode: 0o600,
    });
    const run = async (args) => {
        const io = cap();
        assert.equal(await amb.main(['inbox', '--home', h, ...args], io), 0);
        return io.outs;
    };
    const def = await run([]);
    assert.equal(def.length, 50);
    assert.ok(def[0].includes('text="n10"'));
    assert.ok(def[49].includes('text="n59"'));
    assert.equal((await run(['--last', '3'])).length, 3);
    assert.equal((await run(['--all'])).length, 60);
    assert.equal(await amb.main(['inbox', '--home', h, '--last', '0'], cap()), 2);
});

// A clock that only the injected sleep moves.
function fakeTime(onSleep = () => {}) {
    const t = { clock: NOW, sleeps: [] };
    t.now = () => t.clock;
    t.sleep = async (ms) => {
        t.sleeps.push(ms);
        t.clock += ms;
        await onSleep(t);
    };
    return t;
}

test('ping sends an amb-ping ask and finds the pong in the inbox: AMB-ALIVE, exit 0', async () => {
    const { alice, bob } = pair();
    fs.writeFileSync(path.join(alice, 'listen.lock'), String(process.pid)); // a live listener on alice's folder
    const post = spy();
    let ask;
    const t = fakeTime(async () => {
        if (ask || post.calls.length === 0) return;
        // bob's listener gets the ping and answers; alice's listener files the pong in her inbox
        ask = amb.receive(bob, post.calls[0][1], t.clock).payload;
        const bobPost = spy();
        const pongRef = ask.ref.replace('amb-ping-', 'amb-pong-');
        await amb.send(bob, { to: 'alice', kind: 'answer', ref: 'amb-pong-00000000', text: 'alive', now: t.clock }, { post: bobPost });
        await amb.send(bob, { to: 'alice', kind: 'answer', ref: pongRef, text: 'alive', now: t.clock }, { post: bobPost });
        for (const [, wire] of bobPost.calls) assert.equal(amb.receive(alice, wire, t.clock).ok, true);
    });
    const io = cap({ post, now: t.now, sleep: t.sleep });
    assert.equal(await amb.main(['ping', '--home', alice, '--to', 'bob'], io), 0);
    assert.equal(ask.kind, 'ask');
    assert.match(ask.ref, /^amb-ping-[0-9a-f]{8}$/);
    assert.equal(
        ask.text,
        'Alive check. An updated amb.mjs listener answers this by itself; if you read this, your amb.mjs is older: update it, or reply with anything.',
    );
    assert.deepEqual(io.outs, ['AMB-ALIVE peer=bob rtt=2000ms']);
    assert.ok(t.sleeps.every((ms) => ms <= 2000));
    assert.doesNotMatch(io.errs.join('\n'), /no listen/);
    // ping updates status too
    const b = readStatus(alice).peers.bob;
    assert.deepEqual(
        { pingOut: b.pingOut, lastRttMs: b.lastRttMs, pongs: b.pongs },
        { pingOut: { id: ask.ref.slice('amb-ping-'.length), ts: NOW }, lastRttMs: 2000, pongs: true },
    );
    assert.deepEqual(netCalls, []);
});

test('status: one line for our listener, one per peer; alive=yes only for a recent pong; no network', async () => {
    const { alice } = pair();
    const carol = tmpHome();
    amb.addPeer(alice, amb.keygen(carol, 'carol', { now: NOW }));
    const run = async (args, at = NOW) => {
        const io = cap({ now: () => at });
        assert.equal(await amb.main(['status', '--home', alice, ...args], io), 0);
        return io.outs;
    };
    // nothing yet
    assert.deepEqual(await run([]), [
        'AMB-STATUS listener running=no started=never last_event=never heartbeat=off',
        'AMB-STATUS peer=bob alive=unknown last_seen=never last_pong=never rtt=- version=unknown',
        'AMB-STATUS peer=carol alive=unknown last_seen=never last_pong=never rtt=- version=unknown',
    ]);
    const bob = { lastSeenTs: NOW - 3 * M, lastPongInTs: NOW - 3 * M, lastRttMs: 1840, pongs: true };
    seedStatus(alice, { listener: { startedAt: NOW - 10 * M, lastEventTs: NOW - 40_000, heartbeatMs: null }, peers: { bob } });
    fs.writeFileSync(path.join(alice, 'listen.lock'), String(process.pid));
    assert.deepEqual(await run([]), [
        'AMB-STATUS listener running=yes started=10m ago last_event=40s ago heartbeat=off',
        'AMB-STATUS peer=bob alive=yes last_seen=3m ago last_pong=3m ago rtt=1840ms version=new',
        'AMB-STATUS peer=carol alive=unknown last_seen=never last_pong=never rtt=- version=unknown',
    ]);
    assert.deepEqual(await run(['--to', 'bob']), [
        'AMB-STATUS listener running=yes started=10m ago last_event=40s ago heartbeat=off',
        'AMB-STATUS peer=bob alive=yes last_seen=3m ago last_pong=3m ago rtt=1840ms version=new',
    ]);
    // no heartbeat: a pong counts for 15 min
    assert.match((await run(['--to', 'bob'], NOW + 12 * M))[1], /alive=yes last_seen=15m ago/);
    assert.match((await run(['--to', 'bob'], NOW + 13 * M))[1], /alive=unknown last_seen=16m ago/);
    // a heartbeat of 10 min: a pong counts for two periods
    seedStatus(alice, { listener: { startedAt: NOW - 3 * H, lastEventTs: NOW, heartbeatMs: 10 * M }, peers: { bob } });
    fs.rmSync(path.join(alice, 'listen.lock'));
    const hb = await run(['--to', 'bob'], NOW + 17 * M);
    assert.deepEqual(hb, [
        'AMB-STATUS listener running=no started=3h ago last_event=17m ago heartbeat=10m',
        'AMB-STATUS peer=bob alive=yes last_seen=20m ago last_pong=20m ago rtt=1840ms version=new',
    ]);
    assert.match((await run(['--to', 'bob'], NOW + 18 * M))[1], /alive=unknown/);
    await assert.rejects(amb.main(['status', '--home', alice, '--to', 'nobody'], cap()), /unknown peer/);
    assert.deepEqual(netCalls, []);
});

test('ping with no pong: AMB-NO-REPLY after --wait, exit 3; warns when no listen runs', async () => {
    const { alice } = pair();
    const post = spy();
    const t = fakeTime();
    const io = cap({ post, now: t.now, sleep: t.sleep });
    assert.equal(await amb.main(['ping', '--home', alice, '--to', 'bob', '--wait', '5'], io), 3);
    assert.equal(post.calls.length, 1); // still sent
    assert.deepEqual(io.outs, ['AMB-NO-REPLY peer=bob after=5s']);
    assert.equal(t.clock - NOW, 5000);
    assert.ok(t.sleeps.every((ms) => ms <= 2000));
    assert.match(io.errs.join('\n'), /no listen runs/);
    // default wait is 90 s
    const t90 = fakeTime();
    const io90 = cap({ post: spy(), now: t90.now, sleep: t90.sleep });
    assert.equal(await amb.main(['ping', '--home', alice, '--to', 'bob'], io90), 3);
    assert.deepEqual(io90.outs, ['AMB-NO-REPLY peer=bob after=90s']);
    // bad input
    assert.equal(await amb.main(['ping', '--home', alice], cap({ post })), 2);
    assert.equal(await amb.main(['ping', '--home', alice, '--to', 'bob', '--wait', '0'], cap({ post })), 2);
    assert.match(amb.USAGE, /ping --to <peer>/);
    assert.match(amb.USAGE, /status \[--to <peer>\]/);
    assert.match(amb.USAGE, /listen \[--heartbeat <minutes>\]/);
});

test('the CLI ends by process.exitCode, never process.exit', () => {
    const src = fs.readFileSync(path.join(HERE, 'amb.mjs'), 'utf8');
    assert.doesNotMatch(src, /process\.exit\(/);
    assert.match(src, /process\.exitCode = /);
});

// ---------- channels: one key folder per channel ----------

// A fake home dir; channel folders go under <it>/.config/ambassador.
const fakeHome = () => {
    const h = path.join(ROOT, `home${n++}`);
    fs.mkdirSync(h, { recursive: true });
    return h;
};
const chanDir = (home, name) => path.join(home, '.config', 'ambassador', name);
const legacyDir = (home) => path.join(home, '.config', 'numanac-ambassador');

test('home: --home beats $AMB_HOME beats the channel folder', () => {
    const home = fakeHome();
    assert.equal(amb.resolveHome({ home: '/x', channel: 'jr' }, { env: { AMB_HOME: '/y' }, homedir: home }), '/x');
    assert.equal(amb.resolveHome({ channel: 'jr' }, { env: { AMB_HOME: '/y' }, homedir: home }), '/y');
    assert.equal(amb.resolveHome({ channel: 'jr' }, { env: {}, homedir: home }), chanDir(home, 'jr'));
    for (const bad of ['../x', 'Jr', '', 'a/b'])
        assert.throws(() => amb.resolveHome({ channel: bad }, { env: {}, homedir: home }), /channel/, bad);
});

test('channel "numanac" uses the legacy folder when it exists', () => {
    const home = fakeHome();
    assert.equal(amb.resolveHome({ channel: 'numanac' }, { env: {}, homedir: home }), chanDir(home, 'numanac'));
    fs.mkdirSync(legacyDir(home), { recursive: true });
    assert.equal(amb.resolveHome({ channel: 'numanac' }, { env: {}, homedir: home }), legacyDir(home));
    assert.equal(amb.resolveHome({ channel: 'jr' }, { env: {}, homedir: home }), chanDir(home, 'jr'));
});

test('no --channel: use the only channel; none or several asks for --channel', () => {
    const r = (home) => amb.resolveHome({}, { env: {}, homedir: home });
    const empty = fakeHome();
    assert.throws(() => r(empty), /--channel/);
    const legacyOnly = fakeHome();
    fs.mkdirSync(legacyDir(legacyOnly), { recursive: true });
    assert.equal(r(legacyOnly), legacyDir(legacyOnly));
    const one = fakeHome();
    fs.mkdirSync(chanDir(one, 'jr'), { recursive: true });
    fs.writeFileSync(path.join(one, '.config', 'ambassador', 'notes.txt'), ''); // files and bad names are not channels
    fs.mkdirSync(chanDir(one, 'Bad Name'));
    assert.equal(r(one), chanDir(one, 'jr'));
    // the legacy folder counts as a channel, so a new channel never silently replaces it as the default
    fs.mkdirSync(legacyDir(one), { recursive: true });
    assert.throws(() => r(one), /several channels \(jr, numanac\).*--channel/);
    const two = fakeHome();
    fs.mkdirSync(chanDir(two, 'jr'), { recursive: true });
    fs.mkdirSync(chanDir(two, 'kk'), { recursive: true });
    assert.throws(() => r(two), /several channels \(jr, kk\)/);
});

test('channels lists folder names only, without reading inside them', async () => {
    const home = fakeHome();
    assert.deepEqual(amb.listChannels(home), []);
    fs.mkdirSync(chanDir(home, 'kk'), { recursive: true });
    fs.mkdirSync(chanDir(home, 'jr'));
    fs.mkdirSync(legacyDir(home));
    fs.chmodSync(chanDir(home, 'jr'), 0o000); // unreadable inside, still listed
    try {
        assert.deepEqual(amb.listChannels(home), ['jr', 'kk', 'numanac']);
        const io = cap({ env: {}, homedir: home });
        assert.equal(await amb.main(['channels'], io), 0);
        assert.deepEqual(io.outs, ['jr', 'kk', 'numanac']);
    } finally {
        fs.chmodSync(chanDir(home, 'jr'), 0o700);
    }
});

test('CLI: keygen --channel makes the channel folder; later commands find it without --channel', async () => {
    const home = fakeHome();
    const io = cap({ env: {}, homedir: home, now: () => NOW });
    assert.equal(await amb.main(['keygen', '--channel', 'jr', '--me', 'alice'], io), 0);
    assert.ok(fs.existsSync(path.join(chanDir(home, 'jr'), 'me.json')));
    assert.equal(mode(chanDir(home, 'jr')), 0o700);
    const t = cap({ env: {}, homedir: home });
    assert.equal(await amb.main(['topic'], t), 0);
    assert.deepEqual(t.outs, [amb.readTopic(chanDir(home, 'jr'))]);
    assert.equal(await amb.main(['topic', '--channel', '../x'], cap({ env: {}, homedir: home })), 2);
});

test('CLI process: the channel folder sits under $HOME/.config/ambassador', () => {
    const home = fakeHome();
    const env = { ...process.env, HOME: home };
    delete env.AMB_HOME;
    const run = (...args) => spawnSync(process.execPath, [path.join(HERE, 'amb.mjs'), ...args], { env, encoding: 'utf8' });
    const k = run('keygen', '--channel', 'jr', '--me', 'alice');
    assert.equal(k.status, 0, k.stderr);
    assert.ok(fs.existsSync(path.join(chanDir(home, 'jr'), 'me.json')));
    const c = run('channels');
    assert.equal(c.status, 0, c.stderr);
    assert.equal(c.stdout, 'jr\n');
});

// ---------- long text: numbered parts ----------

const strip = (part) => part.replace(/^\(\d+\/\d+\) /, '');

test('splitText: up to 600 stays one part; longer splits into "(i/n) " parts that each fit', () => {
    assert.deepEqual(amb.splitText('hi'), ['hi']);
    assert.deepEqual(amb.splitText('x'.repeat(600)), ['x'.repeat(600)]);
    const two = amb.splitText('x'.repeat(601));
    assert.equal(two.length, 2);
    assert.ok(two[0].startsWith('(1/2) ') && two[1].startsWith('(2/2) '));
    assert.equal(two.map(strip).join(''), 'x'.repeat(601));
    // words stay whole: a cut falls after a space
    const words = 'word '.repeat(300);
    const parts = amb.splitText(words);
    assert.equal(parts.map(strip).join(''), words);
    for (const p of parts.slice(0, -1)) assert.ok(p.endsWith(' '), p.slice(-10));
    // counted in characters, never cutting one in half
    const emoji = '\u{1F33E}'.repeat(1300);
    const e = amb.splitText(emoji);
    assert.equal(e.map(strip).join(''), emoji);
    for (const p of e) assert.ok([...p].length <= 600);
    // two-digit part counts still fit
    const big = amb.splitText('x'.repeat(6000));
    assert.equal(big.length, 11);
    assert.ok(big[10].startsWith('(11/11) '));
    for (const p of big) assert.ok([...p].length <= 600, String([...p].length));
    assert.equal(big.map(strip).join(''), 'x'.repeat(6000));
});

test('CLI send: long text goes as numbered parts; every part is checked before the first post', async () => {
    const { alice, bob } = pair();
    const post = spy();
    const argv = ['send', '--home', bob, '--to', 'alice', '--kind', 'ask', '--text', '-'];
    const long = 'word '.repeat(299) + 'end';
    const io = cap({ post, now: () => NOW });
    await withStdin(long, async (fd) => assert.equal(await amb.main(argv, { ...io, stdinFd: fd }), 0));
    assert.equal(post.calls.length, 3);
    assert.deepEqual(
        io.outs.map((l) => l.replace(/ id=\S+ bytes=\d+/, '')),
        ['sent part=1/3', 'sent part=2/3', 'sent part=3/3'],
    );
    const got = post.calls.map(([, wire]) => amb.receive(alice, wire, NOW).payload.text);
    assert.equal(got.map(strip).join(''), long);

    // a bad character in the last part: nothing is posted
    const none = spy();
    await withStdin('word '.repeat(200) + 'a​b', (fd) =>
        assert.rejects(amb.main(argv, cap({ post: none, stdinFd: fd, now: () => NOW })), /bad-char/),
    );
    // a token cut across two parts is still caught
    await withStdin('x'.repeat(590) + ' ghp_' + 'a1'.repeat(18), (fd) =>
        assert.rejects(amb.main(argv, cap({ post: none, stdinFd: fd, now: () => NOW })), /^Error: send refused/),
    );
    // --dry-run checks every part and posts none
    const dry = cap({ post: none, now: () => NOW });
    await withStdin(long, async (fd) => assert.equal(await amb.main([...argv, '--dry-run'], { ...dry, stdinFd: fd }), 0));
    assert.equal(dry.outs.length, 3);
    assert.ok(dry.outs.every((l) => l.startsWith('dry-run ok')));
    assert.equal(none.calls.length, 0);
});

test('a text over 20 parts is refused before any post', async () => {
    const { bob } = pair();
    const post = spy();
    await assert.rejects(amb.sendText(bob, { to: 'alice', kind: 'ask', text: 'x'.repeat(13_000), now: NOW }, { post }), /parts/);
    assert.equal(post.calls.length, 0);
});
