import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The device key behind DPoP proofs is loaded once per page and shared: a proof that timed out
 * does not start a second load or generate a second key, a failed load is tried again, a load that
 * never settles is given up after a while without a late finish changing the key, and two tabs
 * that generate a key at once end up using the one that was stored. A stored entry that is not a
 * non-extractable ECDSA P-256 signing pair is replaced. A browser that cannot make proofs gets null
 * at once.
 */

type Dpop = typeof import('@shared-auth/api/dpop');

interface FakeKey {
    id: string;
    type: 'private' | 'public';
    extractable: boolean;
    algorithm: { name: string; namedCurve?: string };
    usages: string[];
}

/** A key pair shaped as WebCrypto makes it for ECDSA P-256, non-extractable; `change` alters the private key. */
function fakePair(id: string, change: Partial<FakeKey> = {}): { privateKey: FakeKey; publicKey: FakeKey } {
    const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
    return {
        privateKey: { id, type: 'private', extractable: false, algorithm, usages: ['sign'], ...change },
        publicKey: { id, type: 'public', extractable: true, algorithm, usages: ['verify'] },
    };
}

function fakeWorld() {
    const data = new Map<string, unknown>();
    let release!: () => void;
    let gate: Promise<void> = Promise.resolve();
    const counts = { opens: 0, puts: 0, generated: 0, failNextOpen: false };
    let onGenerate: (() => void) | null = null;

    const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => undefined,
        close: () => undefined,
        transaction: () => {
            const tx: Record<string, any> = {};
            const store = {
                get: (key: string) => {
                    const r: Record<string, any> = {};
                    queueMicrotask(() => { r.result = data.get(key); r.onsuccess?.(); });
                    return r;
                },
                put: (value: unknown, key: string) => { counts.puts++; data.set(key, value); },
            };
            tx.objectStore = () => store;
            Promise.resolve().then(() => undefined).then(() => undefined).then(() => tx.oncomplete?.());
            return tx;
        },
    };
    const indexedDB = {
        open: () => {
            counts.opens++;
            const req: Record<string, any> = { result: db };
            const fail = counts.failNextOpen;
            counts.failNextOpen = false;
            gate.then(() => (fail ? req.onerror?.() : req.onsuccess?.()));
            return req;
        },
    };
    const subtle = {
        generateKey: async () => {
            counts.generated++;
            onGenerate?.();
            return fakePair(`k${counts.generated}`);
        },
        exportKey: async (_f: string, key: FakeKey) => ({ x: key.id, y: key.id }),
        sign: async () => new Uint8Array(64).buffer,
    };
    const crypto = { subtle, getRandomValues: (a: Uint8Array) => a };
    return {
        data, counts, indexedDB, crypto,
        hold() { gate = new Promise<void>((r) => { release = r; }); },
        release: () => release(),
        /** Later opens succeed at once; one already held stays held until release(). */
        unhold() { gate = Promise.resolve(); },
        onGenerate(fn: () => void) { onGenerate = fn; },
    };
}

let world: ReturnType<typeof fakeWorld>;

async function load(): Promise<Dpop> {
    vi.resetModules();
    return import('@shared-auth/api/dpop');
}

const jwkOf = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[0], 'base64url').toString()).jwk;

beforeEach(() => {
    world = fakeWorld();
    vi.stubGlobal('window', { crypto: world.crypto, indexedDB: world.indexedDB, location: { origin: 'https://ca.test' } });
    vi.stubGlobal('indexedDB', world.indexedDB);
    vi.stubGlobal('crypto', world.crypto);
});

afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
});

describe('device key', () => {
    it('concurrent proofs share one load and one key', async () => {
        const dpop = await load();

        const [a, b] = await Promise.all([dpop.createDpopProof('POST', '/auth/refresh'), dpop.createDpopProof('POST', '/auth/refresh')]);

        expect(world.counts.opens).toBe(1);
        expect(world.counts.generated).toBe(1);
        expect(world.counts.puts).toBe(1);
        expect(jwkOf(a!)).toEqual(jwkOf(b!));
    });

    it('a required proof retries, joining the load still under way, without a second key', async () => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
        const dpop = await load();
        world.hold();

        const proof = dpop.createRequiredDpopProof('POST', '/auth/refresh');
        await vi.advanceTimersByTimeAsync(2_600);
        expect(world.counts.opens).toBe(1);
        world.release();
        await vi.advanceTimersByTimeAsync(dpop.REQUIRED_PROOF_PAUSE_MS);

        expect(await proof).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
        expect(world.counts.opens).toBe(1);
        expect(world.counts.generated).toBe(1);
    });

    it('a failed load is not kept: the next proof tries again', async () => {
        const dpop = await load();
        world.counts.failNextOpen = true;

        expect(await dpop.createDpopProof('POST', '/auth/refresh')).toBeNull();
        expect(await dpop.createDpopProof('POST', '/auth/refresh')).not.toBeNull();
        expect(world.counts.opens).toBe(2);
    });

    it('a key load that never settles is given up, and a late finish does not change the key', async () => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
        const dpop = await load();
        world.hold();

        const first = dpop.createDpopProof('POST', '/auth/refresh');
        await vi.advanceTimersByTimeAsync(3_000);
        expect(await first).toBeNull();
        await vi.advanceTimersByTimeAsync(dpop.KEY_LOAD_STALE_MS);

        world.unhold();
        const second = dpop.createDpopProof('POST', '/auth/refresh');
        await vi.advanceTimersByTimeAsync(10);
        const settled = await second;
        expect(world.counts.opens).toBe(2);
        expect(jwkOf(settled!).x).toBe('k1');

        world.release();
        await vi.advanceTimersByTimeAsync(10);
        const third = dpop.createDpopProof('POST', '/auth/refresh');
        await vi.advanceTimersByTimeAsync(10);
        expect(jwkOf((await third)!).x).toBe('k1');
        expect(world.counts.generated).toBe(1);
        expect(world.counts.puts).toBe(1);
    });

    it('a stored genuine pair is used as it is', async () => {
        const dpop = await load();
        world.data.set('dpop-es256', fakePair('stored'));

        const proof = await dpop.createDpopProof('POST', '/auth/refresh');

        expect(jwkOf(proof!).x).toBe('stored');
        expect(world.counts.generated).toBe(0);
        expect(world.counts.puts).toBe(0);
    });

    it.each([
        ['an extractable private key', { extractable: true }],
        ['another curve', { algorithm: { name: 'ECDSA', namedCurve: 'P-384' } }],
        ['another algorithm', { algorithm: { name: 'RSASSA-PKCS1-v1_5' } }],
        ['a private key that cannot sign', { usages: [] }],
        ['a public key in the private slot', { type: 'public' as const }],
    ])('a stored pair with %s is replaced by a new one', async (_what, change) => {
        const dpop = await load();
        world.data.set('dpop-es256', fakePair('planted', change));

        const proof = await dpop.createDpopProof('POST', '/auth/refresh');

        expect(jwkOf(proof!).x).toBe('k1');
        expect(world.counts.puts).toBe(1);
        expect((world.data.get('dpop-es256') as { publicKey: FakeKey }).publicKey.id).toBe('k1');
    });

    it('a stored entry that is not a pair at all is replaced', async () => {
        const dpop = await load();
        world.data.set('dpop-es256', { privateKey: 'x', publicKey: 'y' });

        expect(jwkOf((await dpop.createDpopProof('POST', '/auth/refresh'))!).x).toBe('k1');
        expect(world.counts.puts).toBe(1);
    });

    it('a key another tab stored first is the one used', async () => {
        const dpop = await load();
        world.onGenerate(() => world.data.set('dpop-es256', fakePair('theirs')));

        const proof = await dpop.createDpopProof('POST', '/auth/refresh');

        expect(jwkOf(proof!).x).toBe('theirs');
        expect(world.counts.puts).toBe(0);
    });

    it('a browser that cannot make proofs gets null at once', async () => {
        vi.stubGlobal('window', { location: { origin: 'https://ca.test' } });
        const dpop = await load();

        expect(dpop.dpopSupported()).toBe(false);
        expect(await dpop.createRequiredDpopProof('POST', '/auth/refresh')).toBeNull();
        expect(world.counts.opens).toBe(0);
    });
});
