/**
 * DPoP-style proof-of-possession for refresh-token binding.
 *
 * A non-extractable ECDSA P-256 key is generated via WebCrypto and stored in IndexedDB. The private
 * key material can never be read by JavaScript or exfiltrated (XSS, localStorage/cookie theft) — so a
 * stolen refresh token is useless without the key, which stays on this device. Per request to a
 * token-issuing / refresh endpoint we sign a short-lived proof JWT; the server binds the refresh
 * token to the key's JWK thumbprint and requires a matching proof to rotate.
 *
 * Cross-platform: pure WebCrypto + IndexedDB (all modern browsers, any OS, secure context only).
 *
 * SAFETY: proof generation MUST NOT be able to stall the auth flow — every login/refresh awaits it.
 * So all IndexedDB/WebCrypto work is wrapped in a hard timeout; on any failure or timeout
 * {@link createDpopProof} returns null. A sign-in then goes ahead unbound. A session that is
 * already bound must not renew without a proof: its renewal uses {@link createRequiredDpopProof},
 * which tries again, and fails the renewal rather than sending it without one.
 */

const DB_NAME = 'modularca-auth';
const STORE = 'keys';
const KEY_ID = 'dpop-es256';
const PROOF_TIMEOUT_MS = 2500;

/** A key load still pending after this long is forgotten, so the next proof starts a new one. */
export const KEY_LOAD_STALE_MS = 5000;

/** How many times {@link createRequiredDpopProof} tries, and the pause before each retry (times the attempt number). */
export const REQUIRED_PROOF_ATTEMPTS = 3;
export const REQUIRED_PROOF_PAUSE_MS = 250;

// Single shared connection promise — avoid reopening (and leaking) a connection per operation.
let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
    if (dbPromise) return dbPromise;
    const opening: Promise<IDBDatabase> = new Promise<IDBDatabase>((resolve, reject) => {
        let req: IDBOpenDBRequest;
        try {
            req = indexedDB.open(DB_NAME, 1);
        } catch (e) {
            reject(e);
            return;
        }
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
        };
        req.onsuccess = () => {
            const db = req.result;
            // A connection the browser closed (storage cleared, another tab upgrading) is never reused.
            const forget = () => { if (dbPromise === opening) dbPromise = null; };
            db.onclose = forget;
            db.onversionchange = () => { db.close(); forget(); };
            resolve(db);
        };
        req.onerror = () => reject(req.error);
        // A version-change deadlock (another tab) would otherwise hang forever — fail fast instead.
        req.onblocked = () => reject(new Error('indexeddb blocked'));
    }).catch((e) => { if (dbPromise === opening) dbPromise = null; throw e; }); // allow a later retry if this attempt failed
    dbPromise = opening;
    return opening;
}

function idbGet<T>(key: string): Promise<T | undefined> {
    return openDb().then((db) => new Promise<T | undefined>((resolve, reject) => {
        const r = db.transaction(STORE, 'readonly').objectStore(STORE).get(key);
        r.onsuccess = () => resolve(r.result as T | undefined);
        r.onerror = () => reject(r.error);
    }));
}

const isP256Ecdsa = (algorithm: KeyAlgorithm | undefined): boolean =>
    algorithm?.name === 'ECDSA' && (algorithm as EcKeyAlgorithm).namedCurve === 'P-256';

/**
 * Whether `v` is a key pair this module would have made: an ECDSA P-256 pair whose private key is
 * not extractable and can sign, and whose public key can verify. Anything else found in storage
 * (a planted or damaged entry) is not used; a new pair is generated and stored over it.
 */
function isDeviceKeyPair(v: unknown): v is CryptoKeyPair {
    const pair = v as Partial<CryptoKeyPair> | null | undefined;
    const priv = pair?.privateKey;
    const pub = pair?.publicKey;
    return !!priv && !!pub
        && priv.type === 'private' && pub.type === 'public'
        && priv.extractable === false
        && isP256Ecdsa(priv.algorithm) && isP256Ecdsa(pub.algorithm)
        && Array.isArray(priv.usages) && priv.usages.includes('sign')
        && Array.isArray(pub.usages) && pub.usages.includes('verify');
}

/**
 * Stores `pair` under `key` unless a usable key pair is already there, in one transaction, and
 * resolves to the pair that is stored afterwards: another tab that generated a key at the same
 * moment keeps its own only if it stored it first, and then this tab uses that one too. An entry
 * that is not a usable pair is overwritten.
 */
function idbPutIfAbsent(key: string, pair: CryptoKeyPair): Promise<CryptoKeyPair> {
    return openDb().then((db) => new Promise<CryptoKeyPair>((resolve, reject) => {
        const tx = db.transaction(STORE, 'readwrite');
        const store = tx.objectStore(STORE);
        let kept = pair;
        const r = store.get(key);
        r.onsuccess = () => {
            if (isDeviceKeyPair(r.result)) kept = r.result;
            else store.put(pair, key); // CryptoKey objects are structured-cloneable into IndexedDB
        };
        tx.oncomplete = () => resolve(kept);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
    }));
}

interface DeviceKey {
    pair: CryptoKeyPair;
    jwk: { crv: 'P-256'; kty: 'EC'; x?: string; y?: string };
}

/**
 * The device key, loaded (or created) once per page: concurrent and later callers share one
 * load, so a proof that timed out does not start a second load or generate a second key. A load
 * that failed, or is still pending after {@link KEY_LOAD_STALE_MS}, is forgotten with its
 * connection, so the next proof starts again. A forgotten load that finishes late never replaces
 * the newer one, and it settles on the same stored key: both store through
 * {@link idbPutIfAbsent}.
 */
let keyPromise: Promise<DeviceKey> | null = null;

function getKey(): Promise<DeviceKey> {
    if (!keyPromise) {
        const loading = loadKey();
        const openedWith = dbPromise;
        keyPromise = loading;
        const stale = setTimeout(() => {
            if (keyPromise !== loading) return;
            keyPromise = null;
            if (dbPromise === openedWith) dbPromise = null;
        }, KEY_LOAD_STALE_MS);
        loading.then(() => clearTimeout(stale), () => {
            clearTimeout(stale);
            if (keyPromise === loading) keyPromise = null;
        });
    }
    return keyPromise;
}

async function loadKey(): Promise<DeviceKey> {
    const existing = await idbGet<CryptoKeyPair>(KEY_ID);
    let pair: CryptoKeyPair;
    if (isDeviceKeyPair(existing)) {
        pair = existing;
    } else {
        // extractable=false → the PRIVATE key cannot be exported; the public key stays exportable.
        const generated = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
        pair = await idbPutIfAbsent(KEY_ID, generated);
    }
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    return { pair, jwk: { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y } };
}

function b64url(bytes: Uint8Array): string {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const b64urlJson = (obj: unknown) => b64url(new TextEncoder().encode(JSON.stringify(obj)));

async function buildProof(method: string, url: string): Promise<string> {
    const abs = new URL(url, window.location.origin);
    const { pair, jwk } = await getKey();
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk };
    const payload = {
        htu: abs.origin + abs.pathname,
        htm: method.toUpperCase(),
        iat: Math.floor(Date.now() / 1000),
        jti: b64url(crypto.getRandomValues(new Uint8Array(16))),
    };
    const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(signingInput));
    return `${signingInput}.${b64url(new Uint8Array(sig))}`;
}

/**
 * `work`, or null when it has not settled `ms` after the call. When the timer fires, the work
 * gets one more turn of the event loop first: after the main thread was stalled, the timer and
 * the work's completion can be queued together, and the timer must not win for work already done.
 */
function withinTime<T>(work: Promise<T>, ms: number): Promise<T | null> {
    return new Promise<T | null>((resolve, reject) => {
        let settled = false;
        work.then((v) => { settled = true; resolve(v); }, (e) => { settled = true; reject(e); });
        setTimeout(() => {
            if (settled) return;
            setTimeout(() => { if (!settled) resolve(null); }, 0);
        }, ms);
    });
}

/** Whether this browser can make proofs at all: WebCrypto and IndexedDB in a secure context. */
export function dpopSupported(): boolean {
    try {
        return typeof window !== 'undefined' && !!window.crypto?.subtle && !!window.indexedDB;
    } catch {
        return false;
    }
}

/**
 * Builds a DPoP proof JWT for (method, url), signed by this device's non-extractable key.
 * Returns null (never throws, never hangs) when WebCrypto/IndexedDB is unavailable, errors, or
 * does not complete within the timeout — callers then omit the header and the session stays unbound.
 */
export async function createDpopProof(method: string, url: string): Promise<string | null> {
    try {
        if (!dpopSupported()) return null;
        return await withinTime(buildProof(method, url), PROOF_TIMEOUT_MS);
    } catch {
        return null;
    }
}

/**
 * A proof for a request that must carry one (the renewal of a session bound to this device's
 * key): {@link createDpopProof}, tried up to {@link REQUIRED_PROOF_ATTEMPTS} times with a short
 * pause between. A retry joins the key load still under way rather than starting over. Null when
 * this browser cannot make proofs or every attempt failed; the caller then sends nothing.
 */
export async function createRequiredDpopProof(method: string, url: string): Promise<string | null> {
    if (!dpopSupported()) return null;
    for (let attempt = 0; attempt < REQUIRED_PROOF_ATTEMPTS; attempt++) {
        if (attempt > 0) await new Promise((r) => setTimeout(r, REQUIRED_PROOF_PAUSE_MS * attempt));
        const proof = await createDpopProof(method, url);
        if (proof) return proof;
    }
    return null;
}
