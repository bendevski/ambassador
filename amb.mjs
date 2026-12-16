#!/usr/bin/env node
// amb.mjs: signed, end-to-end-encrypted notes between agent sessions over a public ntfy.sh topic.
// Node >= 20, built-in crypto only.
//
// Wire (base64url): [ver=1][ephemeral X25519 pub 32][nonce 12][ciphertext][tag 16]
// Key: HKDF-SHA256(X25519(eph, recipient), salt = ephPub || recipientPub, info "numanac-amb-v1")
// AEAD: AES-256-GCM, AAD = ver || ephPub. Plaintext = {"payload":{...},"sig":"<Ed25519 over canonical payload>"}
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const KINDS = Object.freeze(['claim', 'release', 'busy', 'free', 'ask', 'answer', 'heads-up']);
// #123, a short issue id (starts with a letter or digit, dots only between parts), or a GitHub link
// to an owner/repo. schemaError also refuses `..` and anything over MAX_REF.
export const REF_RE = /^(#\d{1,6}|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9]+)*|https:\/\/github\.com\/[\w.-]+\/[\w./#-]+)$/;
export const MAX_REF = 200;
export const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOPIC_RE = /^[A-Za-z0-9_-]{1,64}$/;
const NTFY_ID_RE = /^[A-Za-z0-9]{1,64}$/;

// What a person sees must be what the agent reads. A text may hold only: letters (L), marks (M),
// numbers (N), punctuation (P), symbols (S), the plain space U+0020 and \n. Everything else is out:
//   Cf     format: Tag chars U+E0000-E007F (hidden ASCII), zero-width U+200B-200D, U+2060-2064, U+FEFF,
//          LRM/RLM U+200E/200F, bidi embeds and overrides U+202A-202E, isolates U+2066-2069, soft
//          hyphen U+00AD. Invisible, or they reorder what is shown.
//   Cc     controls: C0 except \n, DEL, C1 (U+0085 too). They move the cursor or break lines.
//   Zs     spaces other than U+0020 (NBSP and the like): look like a space, are not one.
//   Zl/Zp  U+2028/2029: break lines.
//   Co     private use: no agreed glyph.
//   Cs     lone surrogates: not text.
//   Cn     unassigned: no glyph yet.
// Also out, though inside L/M/S, because they render blank or change a glyph unseen: variation
// selectors U+FE00-FE0E and U+E0100-E01EF (U+FE0F, emoji style, stays), Mongolian selectors and
// vowel separator U+180B-180F, combining grapheme joiner U+034F, Hangul fillers U+115F, U+1160,
// U+3164, U+FFA0, braille blank U+2800.
const TEXT_RE =
    /^(?:(?![\uFE00-\uFE0E\u{E0100}-\u{E01EF}\u180B-\u180F\u034F\u115F\u1160\u3164\uFFA0\u2800])[\p{L}\p{M}\p{N}\p{P}\p{S} \n])*$/u;

// Shapes of common secrets; send refuses a text that holds one. The error names the kind, never the match.
const SECRET_SHAPES = [
    ['a PEM header', /-----BEGIN/],
    ['an API key (sk-)', /\bsk-[A-Za-z0-9_-]{16,}/],
    ['a GitHub token', /(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{16,}/],
    ['a Slack token', /xox[abprs]-/],
    ['an AWS key id', /AKIA[0-9A-Z]{16}/],
    ['a Google API key', /AIza[0-9A-Za-z_-]{30,}/],
    ['a GitLab token', /glpat-/],
];

export const NTFY_BASE = 'https://ntfy.sh';
export const MAX_TEXT = 600;
export const MAX_WIRE = 4096;
const WIRE_VERSION = 1;
// The tool started in the numanac project; this label is part of the wire format, so it stays.
const HKDF_INFO = 'numanac-amb-v1';
// ntfy.sh keeps notes 12 h ("caches messages on disk for 12 hours"), so a listener away up to 12 h
// still gets them. Seen ids live 24 h, more than 12 h + the 2 min skew, so any replay a note's age
// still allows hits a seen id.
export const MAX_AGE_MS = 12 * 3600_000;
export const MAX_SKEW_MS = 2 * 60_000;
export const SEEN_TTL_MS = 24 * 3600_000;
const MAX_TS = 8.64e15; // the largest ms a Date can show
export const POST_TIMEOUT_MS = 15_000;
export const STDIN_CAP = 8 * 1024;
export const STATS_EVERY_MS = 60_000;
export const INBOX_LAST = 50;
export const MAX_PARTS = 20;
const HEADER_LEN = 1 + 32;
const MIN_WIRE_BYTES = HEADER_LEN + 12 + 1 + 16;

// ---------- storage ----------

/** A key-folder file that cannot be read, parsed or written. listen stops on it, naming the file. */
export class LocalFileError extends Error {}

/** A bad command line: the CLI prints usage and exits 2. */
class UsageError extends Error {}

// ---------- channels: one key folder each ----------

// Before channels there was one folder, ~/.config/numanac-ambassador. It is still the "numanac" channel.
export const LEGACY_CHANNEL = 'numanac';
const channelsRoot = (homedir) => path.join(homedir, '.config', 'ambassador');
const legacyDir = (homedir) => path.join(homedir, '.config', 'numanac-ambassador');

const isDir = (p) => {
    try {
        return fs.statSync(p).isDirectory();
    } catch {
        return false;
    }
};

/** Channel names: folder names under ~/.config/ambassador, plus "numanac" if the legacy folder exists. Never looks inside one. */
export function listChannels(homedir = os.homedir()) {
    let names = [];
    try {
        names = fs
            .readdirSync(channelsRoot(homedir), { withFileTypes: true })
            .filter((d) => d.isDirectory() && NAME_RE.test(d.name))
            .map((d) => d.name);
    } catch (e) {
        if (e.code !== 'ENOENT') throw e;
    }
    if (!names.includes(LEGACY_CHANNEL) && isDir(legacyDir(homedir))) names.push(LEGACY_CHANNEL);
    return names.sort();
}

function channelDir(channel, homedir) {
    if (channel === LEGACY_CHANNEL && isDir(legacyDir(homedir))) return legacyDir(homedir);
    return path.join(channelsRoot(homedir), channel);
}

/**
 * The key folder: --home, else $AMB_HOME, else the channel's folder. With no --channel, the only
 * channel there is. The legacy folder counts as one, so adding a channel never silently moves the default.
 */
export function resolveHome({ home, channel } = {}, { env = process.env, homedir = os.homedir() } = {}) {
    if (channel !== undefined && !NAME_RE.test(channel)) throw new UsageError('--channel must match ' + NAME_RE);
    if (home) return home;
    if (env.AMB_HOME) return env.AMB_HOME;
    if (channel !== undefined) return channelDir(channel, homedir);
    const names = listChannels(homedir);
    if (names.length === 1) return channelDir(names[0], homedir);
    if (names.length === 0) throw new UsageError('no channel yet: pass --channel <name> (e.g. keygen --channel <name> --me <you>)');
    throw new UsageError(`several channels (${names.join(', ')}): pass --channel <name>`);
}

function ensureHome(home) {
    fs.mkdirSync(path.join(home, 'peers'), { recursive: true, mode: 0o700 });
    fs.chmodSync(home, 0o700);
    fs.chmodSync(path.join(home, 'peers'), 0o700);
}

const why = (e) => e?.code || e?.message || String(e);

function writeSecure(file, data) {
    const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    try {
        fs.writeFileSync(tmp, data, { mode: 0o600 });
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, file);
    } catch (e) {
        try {
            fs.rmSync(tmp, { force: true });
        } catch {
            /* best effort */
        }
        throw new LocalFileError(`cannot write ${file} (${why(e)})`);
    }
}

function appendSecure(file, line) {
    try {
        fs.appendFileSync(file, line, { mode: 0o600 });
        fs.chmodSync(file, 0o600); // appendFileSync's mode applies only when it creates the file
    } catch (e) {
        throw new LocalFileError(`cannot write ${file} (${why(e)})`);
    }
}

function readJson(file, fallback) {
    let raw;
    try {
        raw = fs.readFileSync(file, 'utf8');
    } catch (e) {
        if (e.code === 'ENOENT') return fallback;
        throw new LocalFileError(`cannot read ${file} (${why(e)})`);
    }
    try {
        return JSON.parse(raw);
    } catch {
        throw new LocalFileError(`corrupt file ${file}`);
    }
}

// seen.json and sent.json: { key: ms }
function readMap(file) {
    const m = readJson(file, {});
    if (!m || typeof m !== 'object' || Array.isArray(m)) throw new LocalFileError(`corrupt file ${file}`);
    return m;
}

const f = (home, name) => path.join(home, name);

// ---------- keys ----------

const rawPublic = (keyObj) => Buffer.from(keyObj.export({ format: 'jwk' }).x, 'base64url');
const publicFromRaw = (raw, crv) =>
    crypto.createPublicKey({ key: { kty: 'OKP', crv, x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });

function decodeKey32(s, label) {
    if (typeof s !== 'string') throw new Error(`${label}: not a string`);
    const b = Buffer.from(s, 'base64');
    if (b.length !== 32 || b.toString('base64') !== s) throw new Error(`${label}: not 32 bytes of base64`);
    return b;
}

function randomTopic() {
    const abc = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let t = '';
    for (let i = 0; i < 32; i++) t += abc[crypto.randomInt(abc.length)];
    return t;
}

export function publicBundleOf(me) {
    return { v: 1, name: me.name, signPub: me.signRaw.toString('base64'), encPub: me.encRaw.toString('base64') };
}

/** Short fingerprint: first 16 hex chars of sha256(signPub bytes || encPub bytes), as 4 groups of 4. */
export function fingerprint(bundle) {
    const b = parseBundle(bundle);
    const raw = Buffer.concat([Buffer.from(b.signPub, 'base64'), Buffer.from(b.encPub, 'base64')]);
    const hex = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
    return hex.match(/.{4}/g).join(' ');
}

/** Create our key pairs. Private keys never leave the config dir. Returns the public bundle. */
export function keygen(home, name, { force = false, now = Date.now() } = {}) {
    if (!NAME_RE.test(name || '')) throw new Error('name must match ' + NAME_RE);
    ensureHome(home);
    if (fs.existsSync(f(home, 'me.json'))) {
        if (!force)
            throw new Error(
                `keys already exist in ${home}; \`pubkey\` prints yours. New keys cut you off from every peer: ` +
                    'make them only after a leak (README: Keys).',
            );
        backupMe(home, now);
    }
    const sign = crypto.generateKeyPairSync('ed25519');
    const enc = crypto.generateKeyPairSync('x25519');
    const rec = {
        v: 1,
        name,
        signPriv: sign.privateKey.export({ format: 'pem', type: 'pkcs8' }),
        encPriv: enc.privateKey.export({ format: 'pem', type: 'pkcs8' }),
    };
    writeSecure(f(home, 'me.json'), JSON.stringify(rec));
    if (!fs.existsSync(f(home, 'topic'))) writeSecure(f(home, 'topic'), randomTopic());
    const bundle = publicBundleOf(loadMe(home));
    writeSecure(f(home, 'me.pub.json'), JSON.stringify(bundle, null, 2) + '\n');
    return bundle;
}

// The old private keys can still read notes sealed to them, so they are kept: me.<UTC stamp>.bak.json, mode 600.
function backupMe(home, now) {
    const stamp = new Date(now).toISOString().replace(/[-:.]/g, '');
    const bak = f(home, `me.${stamp}.bak.json`);
    fs.copyFileSync(f(home, 'me.json'), bak, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(bak, 0o600);
    return bak;
}

export function loadMe(home) {
    const rec = readJson(f(home, 'me.json'), null);
    if (!rec) throw new Error(`no keys in ${home} (run keygen first)`);
    const signPriv = crypto.createPrivateKey(rec.signPriv);
    const encPriv = crypto.createPrivateKey(rec.encPriv);
    return {
        name: rec.name,
        signPriv,
        encPriv,
        signRaw: rawPublic(crypto.createPublicKey(signPriv)),
        encRaw: rawPublic(crypto.createPublicKey(encPriv)),
    };
}

export function parseBundle(b) {
    if (!b || typeof b !== 'object') throw new Error('bundle: not an object');
    if (!NAME_RE.test(b.name || '')) throw new Error('bundle: bad name');
    const signRaw = decodeKey32(b.signPub, 'signPub');
    const encRaw = decodeKey32(b.encPub, 'encPub');
    publicFromRaw(signRaw, 'Ed25519');
    publicFromRaw(encRaw, 'X25519');
    return { v: 1, name: b.name, signPub: b.signPub, encPub: b.encPub };
}

export function addPeer(home, bundle, { force = false } = {}) {
    const b = parseBundle(bundle);
    ensureHome(home);
    const me = readJson(f(home, 'me.json'), null);
    if (me && me.name === b.name) throw new Error(`peer name "${b.name}" is our own name`);
    const file = path.join(home, 'peers', `${b.name}.json`);
    const old = readJson(file, null);
    if (old && (old.signPub !== b.signPub || old.encPub !== b.encPub) && !force)
        throw new Error(`peer "${b.name}" already known with DIFFERENT keys (use --force if the change is expected)`);
    writeSecure(file, JSON.stringify(b, null, 2) + '\n');
    return b;
}

export function removePeer(home, name) {
    if (!NAME_RE.test(name || '')) throw new Error('name must match ' + NAME_RE);
    const file = path.join(home, 'peers', `${name}.json`);
    if (!fs.existsSync(file)) throw new Error(`no peer "${name}"`);
    fs.rmSync(file);
}

export function loadPeer(home, name) {
    if (typeof name !== 'string' || !NAME_RE.test(name)) return null;
    const file = path.join(home, 'peers', `${name}.json`);
    const b = readJson(file, null);
    if (!b) return null;
    try {
        return {
            name: b.name,
            signPub: publicFromRaw(decodeKey32(b.signPub, 'signPub'), 'Ed25519'),
            encPub: publicFromRaw(decodeKey32(b.encPub, 'encPub'), 'X25519'),
            encRaw: Buffer.from(b.encPub, 'base64'),
        };
    } catch {
        throw new LocalFileError(`corrupt file ${file}`);
    }
}

export function readTopic(home) {
    let t;
    try {
        t = fs.readFileSync(f(home, 'topic'), 'utf8').trim();
    } catch {
        throw new Error('no topic set (run keygen or set-topic)');
    }
    if (!TOPIC_RE.test(t)) throw new Error('stored topic is invalid');
    return t;
}

export function setTopic(home, topic) {
    if (!TOPIC_RE.test(topic || '')) throw new Error('topic must match ' + TOPIC_RE);
    ensureHome(home);
    writeSecure(f(home, 'topic'), topic);
    fs.rmSync(f(home, 'since'), { force: true }); // old resume point belongs to the old topic
}

// ---------- payload ----------

export function canonical(v) {
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
    return (
        '{' +
        Object.keys(v)
            .sort()
            .map((k) => JSON.stringify(k) + ':' + canonical(v[k]))
            .join(',') +
        '}'
    );
}

const ALLOWED_KEYS = new Set(['v', 'id', 'ts', 'from', 'to', 'kind', 'ref', 'text']);

/** Returns null when valid, else a short reason. The same check runs on send and on receive. */
export function schemaError(p) {
    if (!p || typeof p !== 'object' || Array.isArray(p)) return 'not-object';
    for (const k of Object.keys(p)) if (!ALLOWED_KEYS.has(k)) return 'extra-field';
    if (p.v !== 1) return 'version';
    if (typeof p.id !== 'string' || !UUID_V4_RE.test(p.id)) return 'id';
    if (!Number.isSafeInteger(p.ts) || p.ts < 0 || p.ts > MAX_TS) return 'ts';
    if (typeof p.from !== 'string' || !NAME_RE.test(p.from)) return 'from';
    if (typeof p.to !== 'string' || !NAME_RE.test(p.to)) return 'to';
    if (!KINDS.includes(p.kind)) return 'kind';
    if ('ref' in p && (typeof p.ref !== 'string' || p.ref.length > MAX_REF || p.ref.includes('..') || !REF_RE.test(p.ref))) return 'ref';
    if (typeof p.text !== 'string') return 'text';
    if ([...p.text].length > MAX_TEXT) return 'text-too-long';
    if (!TEXT_RE.test(p.text)) return 'bad-char';
    return null;
}

export function buildPayload({ from, to, kind, ref, text, now = Date.now(), id = crypto.randomUUID() }) {
    const p = { v: 1, id, ts: now, from, to, kind };
    if (ref !== undefined && ref !== null && ref !== '') p.ref = ref;
    p.text = text ?? '';
    const err = schemaError(p);
    if (err) throw new Error(`invalid message: ${err}`);
    return p;
}

// ---------- crypto ----------

function deriveKey(shared, ephRaw, recipientRaw) {
    return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.concat([ephRaw, recipientRaw]), HKDF_INFO, 32));
}

export function encrypt(plaintext, recipientEncPub, recipientEncRaw) {
    const eph = crypto.generateKeyPairSync('x25519');
    const ephRaw = rawPublic(eph.publicKey);
    const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: recipientEncPub });
    const key = deriveKey(shared, ephRaw, recipientEncRaw);
    const header = Buffer.concat([Buffer.from([WIRE_VERSION]), ephRaw]);
    const nonce = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
    c.setAAD(header);
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return Buffer.concat([header, nonce, ct, c.getAuthTag()]).toString('base64url');
}

export function decrypt(wire, myEncPriv, myEncRaw) {
    if (typeof wire !== 'string' || wire.length > MAX_WIRE || !/^[A-Za-z0-9_-]+$/.test(wire)) throw new Error('format');
    const buf = Buffer.from(wire, 'base64url');
    if (buf.length < MIN_WIRE_BYTES || buf[0] !== WIRE_VERSION) throw new Error('format');
    const header = buf.subarray(0, HEADER_LEN);
    const ephRaw = buf.subarray(1, HEADER_LEN);
    const nonce = buf.subarray(HEADER_LEN, HEADER_LEN + 12);
    const tag = buf.subarray(buf.length - 16);
    const ct = buf.subarray(HEADER_LEN + 12, buf.length - 16);
    const shared = crypto.diffieHellman({ privateKey: myEncPriv, publicKey: publicFromRaw(ephRaw, 'X25519') });
    const key = deriveKey(shared, ephRaw, myEncRaw);
    const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    d.setAAD(header);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]);
}

export class OversizeError extends Error {}

/** Sign + encrypt a payload. Low-level: does not validate the payload (tests use that). */
export function seal(payload, signPriv, recipient) {
    const sig = crypto.sign(null, Buffer.from(canonical(payload)), signPriv).toString('base64');
    const pt = Buffer.from(JSON.stringify({ payload, sig }), 'utf8');
    const wire = encrypt(pt, recipient.encPub, recipient.encRaw);
    if (Buffer.byteLength(wire) > MAX_WIRE)
        throw new OversizeError(`message is ${Buffer.byteLength(wire)} bytes on the wire; ntfy limit is ${MAX_WIRE}`);
    return wire;
}

// ---------- send ----------

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function pruneMap(m, now) {
    const out = {};
    for (const [k, t] of Object.entries(m || {})) if (typeof t === 'number' && now - t < SEEN_TTL_MS) out[k] = t;
    return out;
}

// Our own private keys as text: the PEM body, and the raw key as base64, base64url and hex.
function ownSecretStrings(home) {
    const rec = readJson(f(home, 'me.json'), null);
    const out = [];
    for (const pem of [rec.signPriv, rec.encPriv]) {
        out.push(
            pem
                .split('\n')
                .filter((l) => l && !l.startsWith('-----'))
                .join(''),
        );
        const d = Buffer.from(crypto.createPrivateKey(pem).export({ format: 'jwk' }).d, 'base64url');
        out.push(d.toString('base64url'), d.toString('base64').replace(/=+$/, ''), d.toString('hex'));
    }
    return out.filter((s) => s.length >= 16);
}

/** What kind of secret a text seems to hold, or null. Never returns the match itself. */
export function secretKind(home, text) {
    for (const [what, re] of SECRET_SHAPES) if (re.test(text)) return what;
    const lower = text.toLowerCase();
    for (const s of ownSecretStrings(home)) if (text.includes(s) || lower.includes(s)) return 'your own private key';
    return null;
}

function makePost(timeoutMs = POST_TIMEOUT_MS) {
    return async (url, body) => {
        let r;
        try {
            r = await fetch(url, {
                method: 'POST',
                body,
                headers: { 'Content-Type': 'text/plain' },
                signal: AbortSignal.timeout(timeoutMs),
            });
        } catch (e) {
            if (e?.name === 'TimeoutError') throw new Error(`ntfy POST timed out after ${timeoutMs} ms; it may or may not have gone out`);
            throw e;
        }
        if (!r.ok) throw new Error(`ntfy POST failed: HTTP ${r.status}`);
    };
}

function refuseSecrets(home, text) {
    const secret = typeof text === 'string' ? secretKind(home, text) : null;
    if (secret)
        throw new Error(`send refused: the text holds what looks like ${secret}. Never send keys, tokens, env values or file contents.`);
}

/** Build, sign, encrypt and post. deps: post(url, body), base, timeoutMs. */
export async function send(home, { to, kind, ref, text, now = Date.now(), dryRun = false }, deps = {}) {
    const me = loadMe(home);
    const peer = loadPeer(home, to);
    if (!peer) throw new Error(`unknown peer "${to}" (run add-peer first)`);
    refuseSecrets(home, text);
    const payload = buildPayload({ from: me.name, to, kind, ref, text, now });
    const wire = seal(payload, me.signPriv, peer);
    if (dryRun) return { payload, wire, posted: false };
    const topic = readTopic(home);
    // Recorded BEFORE the POST, so our own listener skips the note even if it comes back first. Kept if the
    // POST fails: a timed-out POST may still have gone out, and a wire that never went out can never match.
    const sent = pruneMap(readMap(f(home, 'sent.json')), now);
    sent[sha(wire)] = now;
    writeSecure(f(home, 'sent.json'), JSON.stringify(sent));
    await (deps.post || makePost(deps.timeoutMs))(`${deps.base || NTFY_BASE}/${topic}`, wire);
    return { payload, wire, posted: true };
}

// Cut code points into runs of at most `size`, after the last space or newline in a run's back half
// when there is one, so words stay whole.
function chunk(cps, size) {
    const parts = [];
    let i = 0;
    while (i < cps.length) {
        let end = Math.min(i + size, cps.length);
        if (end < cps.length)
            for (let j = end; j > i + size / 2; j--)
                if (cps[j - 1] === ' ' || cps[j - 1] === '\n') {
                    end = j;
                    break;
                }
        parts.push(cps.slice(i, end).join(''));
        i = end;
    }
    return parts;
}

/** A text of up to `max` characters stays whole; a longer one becomes parts "(1/n) ...", each at most `max`. */
export function splitText(text, max = MAX_TEXT) {
    const cps = [...text];
    if (cps.length <= max) return [text];
    // The prefix width depends on n, so try 1-digit counts, then 2, and so on.
    for (let digits = 1; ; digits++) {
        const size = max - `(${'9'.repeat(digits)}/${'9'.repeat(digits)}) `.length;
        const parts = chunk(cps, size);
        if (String(parts.length).length <= digits) return parts.map((p, k) => `(${k + 1}/${parts.length}) ${p}`);
    }
}

/** send(), but a text over MAX_TEXT goes as numbered parts. Every part is checked before the first is posted. */
export async function sendText(home, args, deps = {}) {
    const parts = splitText(args.text ?? '');
    if (parts.length === 1) return [await send(home, args, deps)];
    if (parts.length > MAX_PARTS) throw new Error(`text needs ${parts.length} parts; the most is ${MAX_PARTS}`);
    refuseSecrets(home, args.text); // a secret cut across two parts would pass each part's own check
    const checked = [];
    for (const text of parts) checked.push(await send(home, { ...args, text, dryRun: true }, deps));
    if (args.dryRun) return checked;
    const sent = [];
    for (const [k, text] of parts.entries()) {
        try {
            sent.push(await send(home, { ...args, text }, deps));
        } catch (e) {
            throw new Error(`part ${k + 1}/${parts.length} failed after ${k} went out: ${e.message}`, { cause: e });
        }
    }
    return sent;
}

// ---------- receive ----------

/**
 * Decrypt, verify and check one wire string. An accepted note is appended to inbox.jsonl, passed to
 * show(payload), then its id is marked seen: a crash in between shows a note twice, never zero times.
 * Returns {ok:true,payload} or {ok:false,reason,silent?,note?}. Reasons are categories only; `note`
 * (sender, kind, ref, id, ts) is set only for a signed, well-formed note for us that is dropped for age.
 */
export function receive(home, wire, now = Date.now(), show = undefined) {
    const me = loadMe(home);
    const drop = (reason, extra) => ({ ok: false, reason, ...extra });
    if (typeof wire === 'string' && readMap(f(home, 'sent.json'))[sha(wire)]) return { ok: false, reason: 'own', silent: true };
    let inner;
    try {
        inner = JSON.parse(decrypt(wire, me.encPriv, me.encRaw).toString('utf8'));
    } catch {
        return drop('undecryptable');
    }
    if (
        !inner ||
        typeof inner !== 'object' ||
        typeof inner.sig !== 'string' ||
        !inner.payload ||
        typeof inner.payload !== 'object' ||
        Array.isArray(inner.payload)
    )
        return drop('malformed');
    const p = inner.payload;
    if (p.from === me.name) return drop('own'); // a forgery in our name, or our note sent back: counted
    const peer = loadPeer(home, p.from);
    if (!peer) return drop('unknown-sender');
    let good = false;
    try {
        good = crypto.verify(null, Buffer.from(canonical(p)), peer.signPub, Buffer.from(inner.sig, 'base64'));
    } catch {
        good = false;
    }
    if (!good) return drop('bad-signature');
    if (schemaError(p)) return drop('schema');
    if (p.to !== me.name) return drop('not-for-us');
    // signed by a trusted peer, well formed, for us: safe to name on stderr
    const note = { from: p.from, kind: p.kind, ref: p.ref, id: p.id, ts: p.ts };
    if (p.ts < now - MAX_AGE_MS) return drop('stale', { note });
    if (p.ts > now + MAX_SKEW_MS) return drop('future', { note });
    const seen = pruneMap(readMap(f(home, 'seen.json')), now);
    if (seen[p.id]) return drop('replay');
    appendSecure(f(home, 'inbox.jsonl'), JSON.stringify({ receivedAt: now, payload: p }) + '\n');
    show?.(p);
    seen[p.id] = now;
    writeSecure(f(home, 'seen.json'), JSON.stringify(seen));
    return { ok: true, payload: p };
}

/** One line, framed as data. Text is JSON-escaped so it can never span lines. */
export function formatLine(p) {
    return `AMB-MSG from=${p.from} kind=${p.kind} ref=${p.ref ?? '-'} id=${p.id} ts=${p.ts} text=${JSON.stringify(p.text)}`;
}

/** One stderr line for a trusted note dropped for age or a fast clock. Never the text. */
export function formatDrop(reason, n) {
    return `AMB-DROP ${reason} from=${n.from} kind=${n.kind} ref=${n.ref ?? '-'} id=${n.id} ts=${new Date(n.ts).toISOString()}`;
}

export function readInbox(home, since = 0) {
    let raw;
    try {
        raw = fs.readFileSync(f(home, 'inbox.jsonl'), 'utf8');
    } catch (e) {
        if (e.code === 'ENOENT') return [];
        throw e;
    }
    const out = [];
    for (const line of raw.split('\n')) {
        if (!line) continue;
        try {
            const { payload } = JSON.parse(line);
            if (!schemaError(payload) && payload.ts >= since) out.push(payload);
        } catch {
            /* skip corrupt line */
        }
    }
    return out;
}

// ---------- alive ping ----------

// A ping is an ordinary `ask`, so a peer on an older amb.mjs still accepts it (its schema refuses new
// kinds). Refs use `-`, not `:`: REF_RE, old and new, has no `:`. An updated listener answers by itself.
const PING_REF_RE = /^amb-ping-([a-z0-9]{1,32})$/;
const PONG_REF_RE = /^amb-pong-([a-z0-9]{1,32})$/;
export const PING_TEXT =
    'Alive check. An updated amb.mjs listener answers this by itself; if you read this, your amb.mjs is older: update it, or reply with anything.';
export const PING_WAIT_S = 90;
export const PING_POLL_MS = 2000;
// Without a heartbeat, a pong says "alive" for 15 min; with one, for two heartbeat periods.
export const ALIVE_NO_HEARTBEAT_MS = 15 * 60_000;
const pongRef = (id) => `amb-pong-${id}`;
const pingId = (p) => (p.kind === 'ask' && typeof p.ref === 'string' ? PING_REF_RE.exec(p.ref)?.[1] : undefined);
const pongId = (p) => (p.kind === 'answer' && typeof p.ref === 'string' ? PONG_REF_RE.exec(p.ref)?.[1] : undefined);

// status.json: what listen and ping learned, so `status` can answer with no network.
// { listener: { startedAt, lastEventTs, heartbeatMs }, peers: { <name>: { lastSeenTs, lastPingInTs,
//   lastPongInTs, lastRttMs, pongs, pingOut: { id, ts } } } }. pongs: true once the peer ever answered a
// ping, so it runs a listen that answers by itself. pingOut is our last ping to them, for the rtt.
// Derived data: a missing or corrupt file starts over instead of stopping listen.
function readStatus(home) {
    let s;
    try {
        s = readJson(f(home, 'status.json'), null);
    } catch (e) {
        if (!(e instanceof LocalFileError) || !/^corrupt/.test(e.message)) throw e;
    }
    const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
    s = obj(s);
    return { listener: obj(s.listener), peers: obj(s.peers) };
}

function updateStatus(home, fn) {
    const s = readStatus(home);
    fn(s);
    writeSecure(f(home, 'status.json'), JSON.stringify(s));
}

const peerStatus = (s, name) => (s.peers[name] = s.peers[name] && typeof s.peers[name] === 'object' ? s.peers[name] : {});

// What an accepted note tells us about its sender.
function noteSeen(s, p, t) {
    const ps = peerStatus(s, p.from);
    ps.lastSeenTs = t;
    if (pingId(p) !== undefined) ps.lastPingInTs = t;
    const id = pongId(p);
    if (id !== undefined) {
        ps.lastPongInTs = t;
        ps.pongs = true;
        if (ps.pingOut?.id === id && Number.isFinite(ps.pingOut.ts)) ps.lastRttMs = t - ps.pingOut.ts;
    }
}

/** Send one ping and note it in status.json as our last ping to that peer. Returns the ping id. */
async function sendPing(home, to, now, deps) {
    const id = crypto.randomBytes(4).toString('hex');
    if (!loadPeer(home, to)) throw new Error(`unknown peer "${to}" (run add-peer first)`);
    updateStatus(home, (s) => {
        peerStatus(s, to).pingOut = { id, ts: now };
    });
    await send(home, { to, kind: 'ask', ref: `amb-ping-${id}`, text: PING_TEXT, now }, deps);
    return id;
}

// "3m ago": seconds under a minute, minutes under an hour, hours under two days, then days.
function ago(ts, now) {
    if (!Number.isFinite(ts)) return 'never';
    const s = Math.max(0, Math.floor((now - ts) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 48 * 3600) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
}

function trustedPeers(home) {
    try {
        return fs
            .readdirSync(path.join(home, 'peers'))
            .filter((n) => n.endsWith('.json'))
            .map((n) => n.slice(0, -5))
            .filter((n) => NAME_RE.test(n));
    } catch (e) {
        if (e.code === 'ENOENT') return [];
        throw e;
    }
}

/** AMB-STATUS lines: our listener first, then each peer (trusted or in status.json), or only `to`. */
export function statusLines(home, { to, now = Date.now() } = {}) {
    const s = readStatus(home);
    const L = s.listener;
    const hb = Number.isFinite(L.heartbeatMs) && L.heartbeatMs > 0 ? L.heartbeatMs : null;
    const lines = [
        `AMB-STATUS listener running=${listenRuns(home) ? 'yes' : 'no'} started=${ago(L.startedAt, now)} ` +
            `last_event=${ago(L.lastEventTs, now)} heartbeat=${hb ? `${Math.round(hb / 60_000)}m` : 'off'}`,
    ];
    let names = [...new Set([...trustedPeers(home), ...Object.keys(s.peers).filter((n) => NAME_RE.test(n))])].sort();
    if (to !== undefined) {
        if (!names.includes(to)) throw new Error(`unknown peer "${to}"`);
        names = [to];
    }
    const window = hb ? 2 * hb : ALIVE_NO_HEARTBEAT_MS;
    for (const name of names) {
        const ps = s.peers[name] && typeof s.peers[name] === 'object' ? s.peers[name] : {};
        const alive = Number.isFinite(ps.lastPongInTs) && now - ps.lastPongInTs <= window;
        lines.push(
            `AMB-STATUS peer=${name} alive=${alive ? 'yes' : 'unknown'} last_seen=${ago(ps.lastSeenTs, now)} ` +
                `last_pong=${ago(ps.lastPongInTs, now)} rtt=${Number.isFinite(ps.lastRttMs) ? `${ps.lastRttMs}ms` : '-'} ` +
                `version=${ps.pongs === true ? 'new' : 'unknown'}`,
        );
    }
    return lines;
}

// ---------- listen ----------

export const defaultSleep = (ms, signal) =>
    new Promise((resolve) => {
        if (signal?.aborted) return resolve();
        const onAbort = () => {
            clearTimeout(t);
            resolve();
        };
        const t = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        signal?.addEventListener('abort', onAbort, { once: true });
    });

function pidAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    } catch (e) {
        return e.code === 'EPERM';
    }
}

/** True when listen.lock names a live process: some listen is filing notes into this folder's inbox. */
function listenRuns(home) {
    try {
        const pid = Number(fs.readFileSync(f(home, 'listen.lock'), 'utf8').trim());
        return Number.isSafeInteger(pid) && pid > 0 && pidAlive(pid);
    } catch {
        return false;
    }
}

// One listener per key folder: two would split notes between them (one prints, one counts a replay).
// listen.lock holds the pid; a lock whose process is gone is taken over. Returns the release function.
function takeLock(home) {
    const file = f(home, 'listen.lock');
    for (let tries = 0; tries < 2; tries++) {
        try {
            fs.writeFileSync(file, String(process.pid), { flag: 'wx', mode: 0o600 });
            return () => {
                try {
                    if (fs.readFileSync(file, 'utf8').trim() === String(process.pid)) fs.rmSync(file, { force: true });
                } catch {
                    /* already gone */
                }
            };
        } catch (e) {
            if (e.code !== 'EEXIST') throw new LocalFileError(`cannot write ${file} (${why(e)})`);
        }
        let pid = NaN;
        try {
            pid = Number(fs.readFileSync(file, 'utf8').trim());
        } catch {
            /* vanished: try again */
        }
        if (Number.isSafeInteger(pid) && pid > 0 && pidAlive(pid))
            throw new Error(
                `another listen (pid ${pid}) runs on ${home}; a second session reads \`inbox\` instead ` +
                    `(if no listen runs, delete ${file})`,
            );
        fs.rmSync(file, { force: true });
    }
    throw new Error(`could not take ${file}`);
}

/**
 * Stream https://ntfy.sh/<topic>/json, reconnecting with backoff, resuming from the
 * last persisted ntfy message id. deps: fetch, base, out, err, signal, sleep, now, post (send's POST seam),
 * heartbeatMs. Stops (throws) on a key-folder file it cannot read or write, naming it.
 * Pings and pongs are silent: they go to the inbox and status.json, never to `out`, so they wake no agent.
 * An accepted `ask` with ref amb-ping-<id> gets an automatic `answer` amb-pong-<id>, text "alive", once
 * per id. With heartbeatMs, every period it pings each trusted peer that has answered a ping before (an
 * older peer would print our ping and wake its agent). A failed send is one AMB-WARN line; listen goes on.
 */
export async function listen(home, deps = {}) {
    const {
        fetch: fetchImpl = fetch,
        base = NTFY_BASE,
        out = console.log,
        err = console.error,
        signal,
        sleep = defaultSleep,
        now = Date.now,
        post,
        heartbeatMs = null,
    } = deps;
    loadMe(home);
    readTopic(home);
    const release = takeLock(home);
    // Pings and pongs post in the background so a slow POST never holds up the stream; listen waits for them before it returns.
    const jobs = new Set();
    const background = (what, fn) => {
        const job = (async () => {
            try {
                await fn();
            } catch (e) {
                err(`AMB-WARN ${what} (${String(e?.message || e).slice(0, 80)})`);
            }
        })();
        jobs.add(job);
        job.finally(() => jobs.delete(job));
    };
    const answered = new Set();
    const pong = (p) => {
        const id = pingId(p);
        if (id === undefined || answered.has(p.from + ' ' + id)) return;
        answered.add(p.from + ' ' + id);
        const ref = pongRef(id);
        background(`auto-reply failed to=${p.from} ref=${ref}`, () =>
            send(home, { to: p.from, kind: 'answer', ref, text: 'alive', now: now() }, { post, base }),
        );
    };
    let lastBeat = -Infinity;
    const beat = (t) => {
        if (!heartbeatMs || t - lastBeat < heartbeatMs) return;
        lastBeat = t;
        for (const [name, ps] of Object.entries(readStatus(home).peers))
            if (ps?.pongs === true && NAME_RE.test(name) && loadPeer(home, name))
                background(`heartbeat ping failed to=${name}`, () => sendPing(home, name, t, { post, base }));
    };
    try {
        updateStatus(home, (s) => {
            s.listener = { startedAt: now(), lastEventTs: null, heartbeatMs: heartbeatMs || null };
        });
        const stats = { accepted: 0, dropped: 0, reasons: {} };
        const statsLine = () =>
            `AMB-STATS accepted=${stats.accepted} dropped=${stats.dropped} ` +
            Object.entries(stats.reasons)
                .map(([k, v]) => `${k}:${v}`)
                .join(',');
        let lastStats = -Infinity;
        const show = (p) => {
            stats.accepted++;
            if (pingId(p) === undefined && pongId(p) === undefined) out(formatLine(p));
        };

        const handleLine = (line) => {
            if (!line.trim()) return;
            let ev;
            try {
                ev = JSON.parse(line);
            } catch {
                return;
            }
            if (!ev || typeof ev !== 'object') return;
            const t = now();
            if (ev.event !== 'message') {
                // open, keepalive (ntfy sends one about every 45 s): proof the stream lives, and the heartbeat's clock
                updateStatus(home, (s) => {
                    s.listener.lastEventTs = t;
                });
                beat(t);
                return;
            }
            const r = typeof ev.message === 'string' ? receive(home, ev.message, t, show) : { ok: false, reason: 'malformed' };
            updateStatus(home, (s) => {
                s.listener.lastEventTs = t;
                if (r.ok) noteSeen(s, r.payload, t);
            });
            if (r.ok) pong(r.payload);
            beat(t);
            if (!r.ok && !r.silent) {
                stats.dropped++;
                stats.reasons[r.reason] = (stats.reasons[r.reason] || 0) + 1;
                if (r.note) err(formatDrop(r.reason, r.note));
                if (t - lastStats >= STATS_EVERY_MS) {
                    lastStats = t;
                    err(statsLine());
                }
            }
            if (typeof ev.id === 'string' && NTFY_ID_RE.test(ev.id)) writeSecure(f(home, 'since'), ev.id);
        };

        let backoff = 1000;
        while (!signal?.aborted) {
            const topic = readTopic(home); // read on each connect, so set-topic needs no restart
            let since = '12h'; // ntfy keeps 12 h: a first listen takes all of it
            try {
                const s = fs.readFileSync(f(home, 'since'), 'utf8').trim();
                if (NTFY_ID_RE.test(s)) since = s;
            } catch {
                /* first run */
            }
            try {
                const res = await fetchImpl(`${base}/${topic}/json?since=${encodeURIComponent(since)}`, { signal });
                if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
                backoff = 1000;
                if (res.headers?.get?.('x-messages-truncated') === '1')
                    err('AMB-WARN ntfy cut this catch-up short (X-Messages-Truncated: 1): some older notes were not delivered');
                const dec = new TextDecoder();
                let buf = '';
                for await (const chunk of res.body) {
                    buf += dec.decode(chunk, { stream: true });
                    let i;
                    while ((i = buf.indexOf('\n')) >= 0) {
                        handleLine(buf.slice(0, i));
                        buf = buf.slice(i + 1);
                    }
                    if (buf.length > 64 * 1024) buf = ''; // runaway line: discard
                    if (signal?.aborted) break;
                }
                if (buf) handleLine(buf);
            } catch (e) {
                if (e instanceof LocalFileError) throw e;
                if (signal?.aborted) break;
                err(`AMB-NET error (${String(e?.message || e).slice(0, 80)}); reconnecting in ${backoff} ms`);
            }
            if (signal?.aborted) break;
            await sleep(backoff + crypto.randomInt(250), signal);
            backoff = Math.min(backoff * 2, 60_000);
        }
        return stats;
    } finally {
        await Promise.allSettled([...jobs]);
        release();
    }
}

// ---------- CLI ----------

// Closed option table per command: [positional count, { flag: 'value' | 'bool' }]. Every command takes --home and --channel.
const COMMANDS = {
    channels: [0, {}],
    keygen: [0, { me: 'value', force: 'bool' }],
    pubkey: [0, {}],
    'add-peer': [1, { force: 'bool' }],
    'remove-peer': [1, {}],
    'set-topic': [1, {}],
    topic: [0, {}],
    send: [0, { to: 'value', kind: 'value', ref: 'value', text: 'value', 'dry-run': 'bool' }],
    listen: [0, { heartbeat: 'value' }],
    inbox: [0, { since: 'value', last: 'value', all: 'bool' }],
    ping: [0, { to: 'value', wait: 'value' }],
    status: [0, { to: 'value' }],
};

function parseArgs(argv) {
    const [cmd, ...rest] = argv;
    if (!Object.hasOwn(COMMANDS, cmd)) throw new UsageError(`unknown command "${cmd}"`);
    const [nPos, table] = COMMANDS[cmd];
    const kinds = { ...table, home: 'value', channel: 'value' };
    const pos = [];
    const flags = {};
    for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (!a.startsWith('--')) {
            pos.push(a);
            continue;
        }
        const k = a.slice(2);
        if (!Object.hasOwn(kinds, k)) throw new UsageError(`${cmd}: unknown option ${a}`);
        if (Object.hasOwn(flags, k)) throw new UsageError(`${cmd}: ${a} given twice`);
        if (kinds[k] === 'bool') {
            flags[k] = true;
            continue;
        }
        const v = rest[i + 1];
        if (v === undefined || v.startsWith('--')) throw new UsageError(`${cmd}: ${a} needs a value (and a value never starts with --)`);
        flags[k] = v;
        i++;
    }
    if (pos.length !== nPos) throw new UsageError(`${cmd} takes ${nPos} argument(s), got ${pos.length}`);
    return { cmd, pos, flags };
}

// Read at most `cap` bytes; more is an error, before anything is parsed.
function readCapped(fd, cap) {
    const buf = Buffer.alloc(cap + 1);
    let n = 0;
    while (n <= cap) {
        let got;
        try {
            got = fs.readSync(fd, buf, n, cap + 1 - n, null);
        } catch (e) {
            if (e.code === 'EAGAIN') {
                Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
                continue;
            }
            if (e.code === 'EOF') break;
            throw e;
        }
        if (got === 0) break;
        n += got;
    }
    if (n > cap) throw new Error(`stdin text is over ${cap / 1024} KiB`);
    return buf.subarray(0, n).toString('utf8');
}

export const USAGE = `usage:
  node amb.mjs channels                           list channels (key folders)
  node amb.mjs keygen --me <name> [--force]       make keys; print public bundle and fingerprint
  node amb.mjs pubkey                             print our public bundle and fingerprint again
  node amb.mjs add-peer <bundle.json> [--force]   trust a peer's public keys; print their fingerprint
  node amb.mjs remove-peer <name>                 stop trusting a peer
  node amb.mjs set-topic <topic>                  use a shared ntfy topic
  node amb.mjs topic                              print current topic
  node amb.mjs send --to <peer> --kind <kind> [--ref <ref>] --text <text|-> [--dry-run]
  node amb.mjs listen [--heartbeat <minutes>]     stream, verify, print AMB-MSG lines (one per key folder);
                                                  pings and pongs print nothing (status.json); --heartbeat pings,
                                                  every N minutes, the peers that have answered a ping before
  node amb.mjs inbox [--since <unix-ms|date, UTC>] [--last <n> | --all]   past notes, last 50 by default
  node amb.mjs ping --to <peer> [--wait <seconds, default ${PING_WAIT_S}>]
                                                  is their listen up? AMB-ALIVE (exit 0) or AMB-NO-REPLY (exit 3);
                                                  needs our own listen running to see the reply
  node amb.mjs status [--to <peer>]               what listen and ping learned: our listener, then each peer
                                                  (alive=yes: a pong in the last 15 min, or 2 heartbeats); offline
  text over 600 characters goes as numbered parts "(1/n) ...", at most ${MAX_PARTS}
every command takes --channel <name> (folder ~/.config/ambassador/<name>; optional when there is only one)
  or --home <dir>; the order is --home, then $AMB_HOME, then --channel
kinds: ${KINDS.join(', ')} (ping sends an ask with ref amb-ping-<id>; the reply is an answer with ref amb-pong-<id>)`;

/**
 * Run one command. io: out, err, plus test seams post (send, listen, ping), stdinFd, now, sleep (ping),
 * env, homedir. Returns the exit code: 0 ok, 2 usage, 3 ping got no reply. Other errors reject.
 */
export async function main(argv, io = {}) {
    const { out = console.log, err = console.error } = io;
    if (argv.length === 0 || ['help', '--help', '-h'].includes(argv[0])) {
        err(USAGE);
        return 0;
    }
    try {
        return await run(parseArgs(argv), io, out, err);
    } catch (e) {
        if (!(e instanceof UsageError)) throw e;
        err(`amb: ${e.message}`);
        err(USAGE);
        return 2;
    }
}

async function run({ cmd, pos, flags }, io, out, err) {
    const where = { env: io.env ?? process.env, homedir: io.homedir ?? os.homedir() };
    if (cmd === 'channels') {
        const names = listChannels(where.homedir);
        for (const name of names) out(name);
        if (names.length === 0) err('no channels yet (keygen --channel <name> --me <you> makes one)');
        return 0;
    }
    const home = resolveHome(flags, where);
    const now = io.now ? io.now() : Date.now();
    switch (cmd) {
        case 'keygen': {
            if (flags.me === undefined) throw new UsageError('keygen needs --me <name>');
            const b = keygen(home, flags.me, { force: !!flags.force, now });
            out(JSON.stringify(b, null, 2));
            err(`keys saved in ${home} (bundle also at ${f(home, 'me.pub.json')}); topic: ${readTopic(home)}`);
            err(`fingerprint: ${fingerprint(b)} (read it to each peer on a second channel, e.g. a call)`);
            return 0;
        }
        case 'pubkey': {
            const b = publicBundleOf(loadMe(home));
            out(JSON.stringify(b, null, 2));
            err(`fingerprint: ${fingerprint(b)}`);
            return 0;
        }
        case 'add-peer': {
            const b = addPeer(home, JSON.parse(fs.readFileSync(pos[0], 'utf8')), { force: !!flags.force });
            out(`added peer ${b.name}, fingerprint ${fingerprint(b)}`);
            err(`check it with ${b.name} on a second channel (a call, in person). If it differs: remove-peer ${b.name}.`);
            return 0;
        }
        case 'remove-peer':
            removePeer(home, pos[0]);
            out(`removed peer ${pos[0]}`);
            return 0;
        case 'set-topic':
            setTopic(home, pos[0]);
            out('topic set');
            return 0;
        case 'topic':
            out(readTopic(home));
            return 0;
        case 'send': {
            let text = flags.text;
            if (text === undefined) throw new UsageError('send needs --text');
            if (text === '-') text = readCapped(io.stdinFd ?? 0, STDIN_CAP).replace(/\n$/, '');
            const args = { to: flags.to, kind: flags.kind, ref: flags.ref, text, now, dryRun: !!flags['dry-run'] };
            const rs = await sendText(home, args, { post: io.post });
            for (const [k, r] of rs.entries()) {
                const part = rs.length > 1 ? ` part=${k + 1}/${rs.length}` : '';
                out(`${r.posted ? 'sent' : 'dry-run ok'} id=${r.payload.id} bytes=${Buffer.byteLength(r.wire)}${part}`);
            }
            return 0;
        }
        case 'listen': {
            const ac = new AbortController();
            process.once('SIGINT', () => ac.abort());
            process.once('SIGTERM', () => ac.abort());
            if (flags.heartbeat !== undefined && !/^[1-9]\d{0,3}$/.test(flags.heartbeat))
                throw new UsageError('listen: --heartbeat needs whole minutes above 0');
            const heartbeatMs = flags.heartbeat === undefined ? null : Number(flags.heartbeat) * 60_000;
            await listen(home, { signal: ac.signal, out, err, post: io.post, heartbeatMs });
            return 0;
        }
        case 'ping': {
            if (flags.to === undefined) throw new UsageError('ping needs --to <peer>');
            if (flags.wait !== undefined && !/^[1-9]\d{0,4}$/.test(flags.wait))
                throw new UsageError('ping: --wait needs whole seconds above 0');
            const waitS = Number(flags.wait ?? PING_WAIT_S);
            const clock = io.now ?? Date.now;
            const sleep = io.sleep ?? defaultSleep;
            if (!listenRuns(home))
                err(`AMB-WARN no listen runs on ${home}: the reply lands only through a running listen, so it can't be seen. Sending anyway.`);
            const t0 = clock();
            const ref = pongRef(await sendPing(home, flags.to, t0, { post: io.post }));
            const deadline = t0 + waitS * 1000;
            for (;;) {
                if (readInbox(home).some((p) => p.from === flags.to && p.kind === 'answer' && p.ref === ref)) {
                    const rtt = clock() - t0;
                    updateStatus(home, (s) => {
                        const ps = peerStatus(s, flags.to);
                        ps.lastRttMs = rtt;
                        ps.pongs = true;
                    });
                    out(`AMB-ALIVE peer=${flags.to} rtt=${rtt}ms`);
                    return 0;
                }
                const left = deadline - clock();
                if (left <= 0) break;
                await sleep(Math.min(PING_POLL_MS, left));
            }
            out(`AMB-NO-REPLY peer=${flags.to} after=${waitS}s`);
            return 3;
        }
        case 'status':
            for (const line of statusLines(home, { to: flags.to, now })) out(line);
            return 0;
        case 'inbox': {
            let since = 0;
            if (flags.since !== undefined) {
                since = /^\d+$/.test(flags.since) ? Number(flags.since) : Date.parse(flags.since);
                if (!Number.isFinite(since)) throw new UsageError('inbox: bad --since (unix ms or a date, read as UTC)');
            }
            if (flags.all && flags.last !== undefined) throw new UsageError('inbox: --last and --all do not mix');
            if (flags.last !== undefined && !/^[1-9]\d{0,6}$/.test(flags.last))
                throw new UsageError('inbox: --last needs a whole number above 0');
            const rows = readInbox(home, since);
            const shown = flags.all ? rows : rows.slice(-Number(flags.last ?? INBOX_LAST));
            for (const p of shown) out(formatLine(p));
            if (shown.length < rows.length) err(`(${rows.length - shown.length} older not shown; --all shows them)`);
            return 0;
        }
    }
    throw new UsageError(`unknown command "${cmd}"`);
}

const isMain = (() => {
    try {
        return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
    } catch {
        return false;
    }
})();

// exitCode, not exit(): exit() can cut piped output short.
if (isMain) {
    main(process.argv.slice(2)).then(
        (code) => {
            process.exitCode = code;
        },
        (e) => {
            console.error(`amb: ${e.message}`);
            process.exitCode = 1;
        },
    );
}
