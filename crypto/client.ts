/**
 * NodeMode transport encryption, v3 compatible.
 * Existing v3 containers and the two-argument API remain supported.
 * Optional steps changes only newly encrypted containers.
 * IMPORTANT: Do not use encryption as a substitute for server authorization.
 */
export type ICryptoKey = string[];
export type CryptoAlgorithm = 'GCM' | 'CTR-HMAC' | 'CBC-HMAC';
export type CryptoSteps = number | CryptoAlgorithm[];

interface LayerMeta { a: CryptoAlgorithm; sl: string; iv: string; tg: string }
interface Envelope {
  v: 3; kdf: string; s: string; t: number; n: number;
  layers: LayerMeta[]; ct: string;
  /** Present only in non-default steps mode, documents key count. */
  kc?: number;
}

const CONFIG = {
  pbkdf2Iterations: 310_000,
  pbkdf2SaltLen: 16,
  hkdfSaltLen: 16,
  gcmIvLen: 12,
  ctrIvLen: 16,
  cbcIvLen: 16,
  gcmTagLen: 128,
  maxKeys: 32,
  maxSteps: 32,
  maxKeyBytes: 4096,
  maxPayloadBytes: 8 * 1024 * 1024,
  maxEnvelopeBytes: 12 * 1024 * 1024,
} as const;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const cryptoAPI = (): Crypto => {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new Error('Secure WebCrypto is unavailable. Use HTTPS or a supported Node.js runtime.');
  }
  return globalThis.crypto;
};
const subtle = () => cryptoAPI().subtle;
const encode = (s: string) => encoder.encode(s);
const decode = (b: Uint8Array) => decoder.decode(b);
const ab = (b: Uint8Array): ArrayBuffer => Uint8Array.from(b).buffer;
const random = (size: number) => cryptoAPI().getRandomValues(new Uint8Array(size));
const concat = (...pieces: Uint8Array[]): Uint8Array => {
  const result = new Uint8Array(pieces.reduce((n, b) => n + b.length, 0));
  let offset = 0;
  for (const piece of pieces) { result.set(piece, offset); offset += piece.length; }
  return result;
};

// Browser and Node 18+ compatible; chunking prevents argument-limit exceptions.
const b64 = (bytes: Uint8Array): string => {
  let result = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    result += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(result);
};
const isCanonicalB64 = (s: string): boolean =>
  s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);
const unb64 = (s: string, maxBytes: number): Uint8Array => {
  if (!isCanonicalB64(s) || (s.length / 4) * 3 > maxBytes + 2) {
    throw new Error('Invalid Base64 data or size limit exceeded.');
  }
  let bin: string;
  try { bin = atob(s); } catch { throw new Error('Invalid Base64 encoding.'); }
  if (bin.length > maxBytes) throw new Error('Decoded data exceeds size limit.');
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64(out) !== s) throw new Error('Non-canonical Base64 encoding.');
  return out;
};
const exactB64 = (s: unknown, len: number): Uint8Array => {
  if (typeof s !== 'string') throw new Error('Invalid cryptographic field.');
  const bytes = unb64(s, len);
  if (bytes.length !== len) throw new Error('Invalid cryptographic field length.');
  return bytes;
};
const validKeys = (keys: ICryptoKey): void => {
  if (!Array.isArray(keys) || !keys.length || keys.length > CONFIG.maxKeys) {
    throw new Error('Valid non-empty keys[] is required (max 32).');
  }
  for (const k of keys) {
    if (typeof k !== 'string' || !k.trim() || encode(k).length > CONFIG.maxKeyBytes) {
      throw new Error('Every key must be a non-empty string of at most 4096 bytes.');
    }
  }
};
const joinKeys = (keys: ICryptoKey): Uint8Array => {
  validKeys(keys);
  const parts: Uint8Array[] = [];
  for (const k of keys) {
    const value = encode(k);
    const size = new Uint8Array(4);
    new DataView(size.buffer).setUint32(0, value.length);
    parts.push(size, value, new Uint8Array([0]));
  }
  return concat(...parts);
};
const masterKey = async (keys: ICryptoKey, salt: Uint8Array): Promise<CryptoKey> => {
  const raw = joinKeys(keys);
  const base = await subtle().importKey('raw', ab(raw), 'PBKDF2', false, ['deriveBits']);
  raw.fill(0);
  const bits = new Uint8Array(await subtle().deriveBits({
    name: 'PBKDF2', salt: ab(salt), iterations: CONFIG.pbkdf2Iterations, hash: 'SHA-256',
  }, base, 256));
  try { return await subtle().importKey('raw', ab(bits), 'HKDF', false, ['deriveBits']); }
  finally { bits.fill(0); }
};
const derive = async (master: CryptoKey, salt: Uint8Array, index: number, algorithm: CryptoAlgorithm, bytes: number) =>
  new Uint8Array(await subtle().deriveBits({
    name: 'HKDF', hash: 'SHA-256', salt: ab(salt),
    info: ab(encode(`layer-${index}|alg=${algorithm}`)),
  }, master, bytes * 8));
const importAES = (bytes: Uint8Array, mode: 'AES-GCM' | 'AES-CTR' | 'AES-CBC') =>
  subtle().importKey('raw', ab(bytes), { name: mode }, false, ['encrypt', 'decrypt']);
const importHMAC = (bytes: Uint8Array) =>
  subtle().importKey('raw', ab(bytes), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const context = (index: number): Uint8Array => encode(
  `ctx:v3|purpose=app-transport|suite=GCM+CTR-HMAC+CBC-HMAC|v=3|pbkdf2SaltLen=${CONFIG.pbkdf2SaltLen}|layer=${index}`
);
const algorithmAt = (i: number): CryptoAlgorithm =>
  (['GCM', 'CTR-HMAC', 'CBC-HMAC'] as const)[i % 3];
const isAlgorithm = (s: unknown): s is CryptoAlgorithm =>
  s === 'GCM' || s === 'CTR-HMAC' || s === 'CBC-HMAC';

/** steps omitted: legacy-compatible one layer per key. */
const normalizeSteps = (steps: CryptoSteps | undefined, keysLength: number): CryptoAlgorithm[] => {
  if (steps === undefined) return Array.from({ length: keysLength }, (_, i) => algorithmAt(i));
  if (typeof steps === 'number') {
    if (!Number.isSafeInteger(steps) || steps < 1 || steps > CONFIG.maxSteps) {
      throw new Error('steps must be an integer between 1 and 32.');
    }
    return Array.from({ length: steps }, (_, i) => algorithmAt(i));
  }
  if (!Array.isArray(steps) || !steps.length || steps.length > CONFIG.maxSteps || !steps.every(isAlgorithm)) {
    throw new Error('steps must be a nonempty CryptoAlgorithm[] of up to 32 elements.');
  }
  return [...steps];
};

// Legacy CBC double-PKCS#7 padding is intentionally retained, since old v3
// ciphertext requires it. WebCrypto adds/removes its own padding automatically.
const legacyPad = (payload: Uint8Array): Uint8Array => {
  const count = 16 - (payload.length % 16);
  const padded = new Uint8Array(payload.length + count);
  padded.set(payload);
  padded.fill(count, payload.length);
  return padded;
};
const legacyUnpad = (payload: Uint8Array): Uint8Array => {
  if (!payload.length || payload.length % 16) throw new Error('Invalid legacy CBC padding.');
  const count = payload[payload.length - 1];
  if (count < 1 || count > 16) throw new Error('Invalid legacy CBC padding.');
  let bad = 0;
  for (let i = 1; i <= 16; i++) {
    const current = payload[payload.length - i];
    if (i <= count) bad |= current ^ count;
  }
  if (bad) throw new Error('Invalid legacy CBC padding.');
  return payload.slice(0, payload.length - count);
};

const cryptLayer = async (
  operation: 'encrypt' | 'decrypt', payload: Uint8Array,
  master: CryptoKey, index: number, meta: LayerMeta,
): Promise<{ data: Uint8Array; meta: LayerMeta }> => {
  const salt = exactB64(meta.sl, 16);
  const iv = exactB64(meta.iv, meta.a === 'GCM' ? 12 : 16);
  const tag = operation === 'decrypt' ? exactB64(meta.tg, meta.a === 'GCM' ? 16 : 32) : new Uint8Array();
  const info = context(index);
  const material = await derive(master, salt, index, meta.a, meta.a === 'GCM' ? 32 : 64);
  try {
    if (meta.a === 'GCM') {
      const key = await importAES(material, 'AES-GCM');
      const args: AesGcmParams = { name: 'AES-GCM', iv: ab(iv), tagLength: 128, additionalData: ab(info) };
      if (operation === 'encrypt') {
        const encrypted = new Uint8Array(await subtle().encrypt(args, key, ab(payload)));
        return { data: encrypted.slice(0, -16), meta: { ...meta, tg: b64(encrypted.slice(-16)) } };
      }
      const decrypted = await subtle().decrypt(args, key, ab(concat(payload, tag)));
      return { data: new Uint8Array(decrypted), meta };
    }
    const enc = await importAES(material.subarray(0, 32), meta.a === 'CTR-HMAC' ? 'AES-CTR' : 'AES-CBC');
    const mac = await importHMAC(material.subarray(32));
    const params: AesCtrParams | AesCbcParams = meta.a === 'CTR-HMAC'
      ? { name: 'AES-CTR', counter: ab(iv), length: 64 }
      : { name: 'AES-CBC', iv: ab(iv) };
    if (operation === 'encrypt') {
      const input = meta.a === 'CBC-HMAC' ? legacyPad(payload) : payload;
      const encrypted = new Uint8Array(await subtle().encrypt(params, enc, ab(input)));
      const signed = await subtle().sign('HMAC', mac, ab(concat(iv, encrypted, info)));
      return { data: encrypted, meta: { ...meta, tg: b64(new Uint8Array(signed)) } };
    }
    const verified = await subtle().verify('HMAC', mac, ab(tag), ab(concat(iv, payload, info)));
    if (!verified) throw new Error('Ciphertext authentication failed.');
    const output = new Uint8Array(await subtle().decrypt(params, enc, ab(payload)));
    return { data: meta.a === 'CBC-HMAC' ? legacyUnpad(output) : output, meta };
  } finally { material.fill(0); }
};

const validateEnvelope = (value: unknown, keysLength: number): Envelope => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Malformed encryption envelope.');
  const e = value as Partial<Envelope>;
  if (e.v !== 3 || e.kdf !== `PBKDF2-${CONFIG.pbkdf2Iterations}->HKDF` || e.t !== 128 ||
      !Number.isSafeInteger(e.n) || !e.n || e.n > CONFIG.maxSteps ||
      !Array.isArray(e.layers) || e.layers.length !== e.n || typeof e.ct !== 'string') {
    throw new Error('Unsupported or invalid v3 encryption envelope.');
  }
  if (e.kc !== undefined) {
    if (!Number.isSafeInteger(e.kc) || e.kc !== keysLength) throw new Error('Incorrect number of keys.');
  } else if (e.n !== keysLength) {
    // Old v3 envelopes have exactly one layer per key.
    throw new Error('Incorrect number of keys for legacy v3 envelope.');
  }
  exactB64(e.s, CONFIG.pbkdf2SaltLen);
  unb64(e.ct, CONFIG.maxPayloadBytes + CONFIG.maxSteps * 32);
  for (const layer of e.layers) {
    if (!layer || typeof layer !== 'object' || !isAlgorithm(layer.a)) throw new Error('Invalid encryption layer.');
    exactB64(layer.sl, CONFIG.hkdfSaltLen);
    exactB64(layer.iv, layer.a === 'GCM' ? CONFIG.gcmIvLen : CONFIG.ctrIvLen);
    exactB64(layer.tg, layer.a === 'GCM' ? 16 : 32);
  }
  return e as Envelope;
};

/**
 * encryptedDataClient(data, keys)
 * encryptedDataClient(data, keys, 5)
 * encryptedDataClient(data, keys, ['GCM', 'CBC-HMAC', 'GCM'])
 */
export const encryptedDataClient = async (
  data: unknown, keys: ICryptoKey, steps?: CryptoSteps,
): Promise<string> => {
  if (data === null || data === undefined) throw new Error('No data to encrypt.');
  validKeys(keys);
  const algorithms = normalizeSteps(steps, keys.length);
  const json = JSON.stringify(data);
  if (typeof json !== 'string') throw new Error('Data must be JSON serializable.');
  let payload = encode(json);
  if (payload.length > CONFIG.maxPayloadBytes) throw new Error('Data exceeds encryption size limit.');
  const salt = random(CONFIG.pbkdf2SaltLen);
  const master = await masterKey(keys, salt);
  const layers: LayerMeta[] = [];
  for (let i = 0; i < algorithms.length; i++) {
    const algorithm = algorithms[i];
    const meta: LayerMeta = {
      a: algorithm, sl: b64(random(16)), iv: b64(random(algorithm === 'GCM' ? 12 : 16)), tg: '',
    };
    const out = await cryptLayer('encrypt', payload, master, i, meta);
    // Keep the byte representation stable across Node/Web Crypto versions.
    payload = Uint8Array.from(out.data);
    layers.push(out.meta);
  }
  const env: Envelope = {
    v: 3, kdf: `PBKDF2-${CONFIG.pbkdf2Iterations}->HKDF`, s: b64(salt), t: 128,
    n: layers.length, layers, ct: b64(payload),
  };
  // New steps containers specify key count to preserve old one-layer-per-key semantics.
  if (steps !== undefined) env.kc = keys.length;
  return b64(encode(JSON.stringify(env)));
};

/**
 * Decryption discovers order/algorithms from the envelope.
 * Optional steps asserts the EXPECTED configuration and rejects a mismatch.
 * Non-encrypted objects and non-Base64 strings preserve legacy pass-through.
 * Valid-looking but damaged v3 containers always throw.
 */
export const decryptedDataClient = async (
  encryptedData: unknown, keys: ICryptoKey, steps?: CryptoSteps,
): Promise<any> => {
  if (encryptedData === null || encryptedData === undefined) throw new Error('No data to decrypt.');
  validKeys(keys);
  if (typeof encryptedData !== 'string') return encryptedData;
  const input = encryptedData.trim();
  if (!input) throw new Error('Empty encrypted payload.');
  if (!isCanonicalB64(input)) return encryptedData;
  if ((input.length / 4) * 3 > CONFIG.maxEnvelopeBytes + 2) throw new Error('Encryption envelope too large.');
  let parsed: unknown;
  try { parsed = JSON.parse(decode(unb64(input, CONFIG.maxEnvelopeBytes))); }
  catch { return encryptedData; } // Legacy plain strings, including Base64 of arbitrary data.
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return encryptedData;
  if (!(['v', 'kdf', 's', 't', 'n', 'layers', 'ct'].some(field => field in parsed))) return encryptedData;
  const env = validateEnvelope(parsed, keys.length);
  if (steps !== undefined) {
    const expected = normalizeSteps(steps, keys.length);
    if (expected.length !== env.n || expected.some((a, i) => a !== env.layers[i].a)) {
      throw new Error('Encryption steps do not match the expected configuration.');
    }
  }
  const master = await masterKey(keys, exactB64(env.s, CONFIG.pbkdf2SaltLen));
  let payload = unb64(env.ct, CONFIG.maxPayloadBytes + CONFIG.maxSteps * 32);
  try {
    for (let i = env.layers.length - 1; i >= 0; i--) {
      payload = (await cryptLayer('decrypt', payload, master, i, env.layers[i])).data;
      if (payload.length > CONFIG.maxPayloadBytes + CONFIG.maxSteps * 32) throw new Error('Layer data too large.');
    }
  } catch {
    throw new Error('Decryption failed: wrong keys or corrupted encrypted data.');
  }
  try { return JSON.parse(decode(payload)); }
  catch { throw new Error('Decrypted payload is not valid JSON.'); }
};

/**
 * v4 is deliberately separate from v3: v3 containers must retain their exact
 * wire format and KDF semantics for existing user data.  v4 has a readable
 * prefix so a malformed encrypted value can never be treated as plaintext by
 * a strict caller.
 */
export type CryptoContext = Readonly<{
  purpose: string;
  ownerId: string | number;
  recordId: string | number;
}>;
export type StrictDecryptOptions = Readonly<{
  context?: CryptoContext;
  allowedVersions?: readonly (3 | 4)[];
  steps?: CryptoSteps;
}>;
interface EnvelopeV4 {
  v: 4;
  suite: 'AES-256-GCM';
  kdf: 'HKDF-SHA-256';
  keyId: string;
  salt: string;
  nonce: string;
  context: { purpose: string; ownerId: string; recordId: string };
  ct: string;
}
const V4_PREFIX = 'nm:v4:';
const V4_FIELDS = ['v', 'suite', 'kdf', 'keyId', 'salt', 'nonce', 'context', 'ct'] as const;
const canonicalContext = (value: CryptoContext): EnvelopeV4['context'] => {
  const purpose = String(value?.purpose || '').trim();
  const ownerId = String(value?.ownerId ?? '').trim();
  const recordId = String(value?.recordId ?? '').trim();
  if (!purpose || !ownerId || !recordId || purpose.length > 120 || ownerId.length > 160 || recordId.length > 160)
    throw new Error('Invalid v4 encryption context.');
  return { purpose, ownerId, recordId };
};
const canonicalV4Header = (e: Omit<EnvelopeV4, 'ct'>): string =>
  `nm:v4|${e.suite}|${e.kdf}|${e.keyId}|${e.salt}|${e.nonce}|${JSON.stringify(e.context)}`;
const v4KeyMaterial = async (keys: ICryptoKey, salt: Uint8Array, contextValue: EnvelopeV4['context']): Promise<CryptoKey> => {
  validKeys(keys);
  // New v4 callers must provide a 256-bit random key encoded as 64 hex chars.
  // This prevents silently treating a human password as a high-entropy key.
  if (keys.length !== 1 || !/^[a-f0-9]{64}$/i.test(keys[0]))
    throw new Error('v4 requires exactly one random 256-bit hexadecimal key.');
  const raw = new Uint8Array(keys[0].match(/.{2}/g)!.map(part => Number.parseInt(part, 16)));
  try {
    const base = await subtle().importKey('raw', ab(raw), 'HKDF', false, ['deriveKey']);
    return await subtle().deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: ab(salt), info: ab(encode(`nodemode:v4:${JSON.stringify(contextValue)}`)),
    }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { raw.fill(0); }
};
const parseV4 = (value: unknown): EnvelopeV4 => {
  if (typeof value !== 'string' || !value.startsWith(V4_PREFIX)) throw new Error('Encrypted v4 container required.');
  const encoded = value.slice(V4_PREFIX.length);
  if (!isCanonicalB64(encoded) || (encoded.length / 4) * 3 > CONFIG.maxEnvelopeBytes + 2) throw new Error('Invalid v4 container encoding.');
  let parsed: unknown;
  try { parsed = JSON.parse(decode(unb64(encoded, CONFIG.maxEnvelopeBytes))); }
  catch { throw new Error('Malformed v4 encryption container.'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Malformed v4 encryption container.');
  const e = parsed as Partial<EnvelopeV4>;
  const actual = Object.keys(e).sort();
  const expected = [...V4_FIELDS].sort();
  if (actual.length !== expected.length || actual.some((field, index) => field !== expected[index]) ||
      e.v !== 4 || e.suite !== 'AES-256-GCM' || e.kdf !== 'HKDF-SHA-256' ||
      typeof e.keyId !== 'string' || !/^[A-Za-z0-9._-]{1,96}$/.test(e.keyId) || typeof e.salt !== 'string' || typeof e.nonce !== 'string' ||
      !e.context || typeof e.context !== 'object' || Array.isArray(e.context) || typeof e.ct !== 'string')
    throw new Error('Unsupported or invalid v4 encryption container.');
  const contextValue = canonicalContext(e.context);
  exactB64(e.salt, 16);
  exactB64(e.nonce, 12);
  const ciphertext = unb64(e.ct, CONFIG.maxPayloadBytes + 16);
  if (ciphertext.length < 17) throw new Error('Invalid v4 ciphertext.');
  return { v: 4, suite: e.suite, kdf: e.kdf, keyId: e.keyId, salt: e.salt, nonce: e.nonce, context: contextValue, ct: e.ct };
};
const sameContext = (left: EnvelopeV4['context'], right: CryptoContext): boolean => {
  const expected = canonicalContext(right);
  return left.purpose === expected.purpose && left.ownerId === expected.ownerId && left.recordId === expected.recordId;
};

/** Encrypt new high-value records with a single standard AEAD construction. */
export const encryptV4 = async (data: unknown, keys: ICryptoKey, contextValue: CryptoContext, keyId = 'default'): Promise<string> => {
  if (data === undefined || data === null) throw new Error('No data to encrypt.');
  if (!/^[A-Za-z0-9._-]{1,96}$/.test(keyId)) throw new Error('Invalid v4 key identifier.');
  const json = JSON.stringify(data);
  if (typeof json !== 'string') throw new Error('Data must be JSON serializable.');
  const payload = encode(json);
  if (payload.length > CONFIG.maxPayloadBytes) throw new Error('Data exceeds encryption size limit.');
  const context = canonicalContext(contextValue);
  const salt = random(16);
  const nonce = random(12);
  const header: Omit<EnvelopeV4, 'ct'> = { v: 4, suite: 'AES-256-GCM', kdf: 'HKDF-SHA-256', keyId, salt: b64(salt), nonce: b64(nonce), context };
  const key = await v4KeyMaterial(keys, salt, context);
  const ciphertext = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: ab(nonce), additionalData: ab(encode(canonicalV4Header(header))), tagLength: 128 }, key, ab(payload)));
  return V4_PREFIX + b64(encode(JSON.stringify({ ...header, ct: b64(ciphertext) })));
};

/** Decrypts only a fully validated v4 envelope; there is no plaintext fallback. */
export const decryptV4 = async (container: unknown, keys: ICryptoKey, contextValue: CryptoContext): Promise<any> => {
  const e = parseV4(container);
  if (!sameContext(e.context, contextValue)) throw new Error('v4 encryption context mismatch.');
  const salt = exactB64(e.salt, 16);
  const nonce = exactB64(e.nonce, 12);
  const key = await v4KeyMaterial(keys, salt, e.context);
  const header: Omit<EnvelopeV4, 'ct'> = { v: e.v, suite: e.suite, kdf: e.kdf, keyId: e.keyId, salt: e.salt, nonce: e.nonce, context: e.context };
  let plain: ArrayBuffer;
  try { plain = await subtle().decrypt({ name: 'AES-GCM', iv: ab(nonce), additionalData: ab(encode(canonicalV4Header(header))), tagLength: 128 }, key, ab(unb64(e.ct, CONFIG.maxPayloadBytes + 16))); }
  catch { throw new Error('v4 decryption failed.'); }
  try { return JSON.parse(decode(new Uint8Array(plain))); }
  catch { throw new Error('v4 decrypted payload is not valid JSON.'); }
};

/** Strict APIs reject plaintext and require an explicitly allowed version. */
export const encryptStrict = encryptV4;
export const decryptStrict = async (container: unknown, keys: ICryptoKey, options: StrictDecryptOptions = {}): Promise<any> => {
  const allowed = options.allowedVersions || [4];
  if (typeof container !== 'string') throw new Error('Encrypted container required.');
  if (container.startsWith(V4_PREFIX)) {
    if (!allowed.includes(4) || !options.context) throw new Error('v4 encrypted container is not allowed for this field.');
    return decryptV4(container, keys, options.context);
  }
  if (!allowed.includes(3)) throw new Error('Unsupported encrypted container version.');
  // v3 has no authenticated application context. Callers must opt in per field.
  if (!isEncryptedContainer(container)) throw new Error('Encrypted v3 container required.');
  return decryptedDataClient(container, keys, options.steps);
};

export const isEncryptedContainer = (value: unknown): boolean => {
  if (typeof value !== 'string') return false;
  if (value.startsWith(V4_PREFIX)) { try { parseV4(value); return true; } catch { return false; } }
  if (!isCanonicalB64(value.trim())) return false;
  try {
    const parsed = JSON.parse(decode(unb64(value.trim(), CONFIG.maxEnvelopeBytes)));
    return Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed) && (parsed as any).v === 3);
  } catch { return false; }
};

/** Returns non-secret metadata only. It never decrypts a payload. */
export const inspectCryptoEnvelope = (value: unknown): Readonly<Record<string, unknown>> => {
  if (typeof value !== 'string') throw new Error('Encrypted container required.');
  if (value.startsWith(V4_PREFIX)) {
    const e = parseV4(value);
    return { version: 4, suite: e.suite, kdf: e.kdf, keyId: e.keyId, context: { ...e.context } };
  }
  if (!isEncryptedContainer(value)) throw new Error('Unsupported encrypted container.');
  const e = JSON.parse(decode(unb64(value.trim(), CONFIG.maxEnvelopeBytes))) as Envelope;
  return { version: 3, suite: e.layers.map(layer => layer.a), kdf: e.kdf, layers: e.n };
};

export const serverDecryptedDataFromClient = decryptedDataClient;
export const serverEncryptedDataFromClient = encryptedDataClient;
