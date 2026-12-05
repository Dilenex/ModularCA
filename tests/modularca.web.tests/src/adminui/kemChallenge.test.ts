import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { ServerKeyOption } from '@shared/generated';
import {
    KEM_ANSWER_COMMANDS, KEM_FILES, KEM_KEYGEN_COMMANDS, KEM_OWN_KEY_NOTICE, type KemChallenge,
    challengeExpired, ciphertextBytes, isPrivateKeyPem, kemSubmission, looksLikePublicKey, normalizeProof, offersOwnKemKey, timeLeft,
} from '@adminui/pages/kemChallenge';

/**
 * The request form's "I Have an ML-KEM Key" path: when it is offered, what it accepts as a key and
 * as a proof, the commands it shows, and the body it sends. The commands were run against OpenSSL
 * 3.5.5 with a challenge from the server's own code; here they are pinned so the page and the
 * downloads keep naming the same files.
 */

const option = (algorithm: string): ServerKeyOption => ({ algorithm, keySize: null, signatureAlgorithm: '' } as ServerKeyOption);
const words = (text: string) => text.trim().split(/\s+/).length;
const challenge: KemChallenge = { token: 'abc_DEF-123', ciphertext: btoa('\x00\x01\xff'), algorithm: 'ML-KEM-768', expiresAt: '2026-12-04T12:10:00Z' };
const hex = 'a60a3c695bda8cbc959cc38a60adbc686ef797a3e5cafad42149d4972df76312';

describe('when the path is offered', () => {
    it('needs both endpoints and an ML-KEM key among the offered ones', () => {
        expect(offersOwnKemKey(true, [option('RSA'), option('ML-KEM-768')])).toBe(true);
        expect(offersOwnKemKey(true, [option('ml-kem-1024')])).toBe(true);
        expect(offersOwnKemKey(true, [option('RSA'), option('ML-DSA-65')])).toBe(false);
        expect(offersOwnKemKey(false, [option('ML-KEM-768')])).toBe(false);
        expect(offersOwnKemKey(true, null)).toBe(false);
        expect(offersOwnKemKey(true, [])).toBe(false);
    });

    it('is wired on the user side only', () => {
        const repo = resolve(__dirname, '../../../..');
        const read = (p: string) => readFileSync(join(repo, p), 'utf8');
        expect(read('modularca.adminui/src/pages/self/RequestCertificate.tsx')).toContain("kemChallenge: '/api/v1/user/requests/kem/challenge'");
        expect(read('modularca.adminui/src/pages/IssueCertificate.tsx')).not.toContain('kemChallenge');
    });
});

describe('the key and the proof', () => {
    it('takes a PEM public key or base64, and refuses a private key before it leaves the browser', () => {
        expect(looksLikePublicKey('-----BEGIN PUBLIC KEY-----\nMIIDMjALBglghkgBZQMEBAED\n-----END PUBLIC KEY-----')).toBe(true);
        expect(looksLikePublicKey('A'.repeat(64))).toBe(true);
        expect(looksLikePublicKey('')).toBe(false);
        expect(looksLikePublicKey('-----BEGIN CERTIFICATE REQUEST-----\nAA\n-----END CERTIFICATE REQUEST-----')).toBe(false);
        expect(isPrivateKeyPem('-----BEGIN PRIVATE KEY-----\nMFQ\n-----END PRIVATE KEY-----')).toBe(true);
        expect(isPrivateKeyPem('-----BEGIN ENCRYPTED PRIVATE KEY-----')).toBe(true);
        expect(isPrivateKeyPem('-----BEGIN PUBLIC KEY-----')).toBe(false);
    });

    it('reads the proof as the hex alone or the whole line openssl prints, in lower case', () => {
        expect(normalizeProof(hex)).toBe(hex);
        expect(normalizeProof(hex.toUpperCase())).toBe(hex);
        expect(normalizeProof(`HMAC-SHA2-256(token.txt)= ${hex}`)).toBe(hex);
        expect(normalizeProof(`${hex} *token.txt`)).toBe(hex);
        expect(normalizeProof(`  ${hex}\n`)).toBe(hex);
        expect(normalizeProof(hex.slice(1))).toBeNull();
        expect(normalizeProof(`${hex}00`)).toBeNull();
        expect(normalizeProof('z'.repeat(64))).toBeNull();
        expect(normalizeProof('')).toBeNull();
    });
});

describe('the challenge', () => {
    it('expires at its time and counts down to it', () => {
        expect(challengeExpired(challenge, new Date('2026-12-04T12:09:59Z'))).toBe(false);
        expect(challengeExpired(challenge, new Date('2026-12-04T12:10:00Z'))).toBe(true);
        expect(challengeExpired({ ...challenge, expiresAt: 'nonsense' }, new Date())).toBe(true);
        expect(timeLeft(challenge, new Date('2026-12-04T12:00:19Z'))).toBe('9:41');
        expect(timeLeft(challenge, new Date('2026-12-04T12:11:00Z'))).toBe('0:00');
    });

    it('gives challenge.bin the ciphertext bytes', () => {
        expect([...ciphertextBytes(challenge)]).toEqual([0, 1, 255]);
    });

    it('shows the commands that were checked, over the files the page downloads', () => {
        expect(KEM_KEYGEN_COMMANDS).toEqual([
            'openssl genpkey -algorithm ML-KEM-768 -out mlkem-key.pem',
            'openssl pkey -in mlkem-key.pem -pubout -out mlkem-pub.pem',
        ]);
        expect(KEM_ANSWER_COMMANDS).toEqual([
            'openssl pkeyutl -decap -inkey mlkem-key.pem -in challenge.bin -out secret.bin',
            "openssl dgst -sha256 -mac HMAC -macopt hexkey:$(od -An -v -tx1 secret.bin | tr -d ' \\n') token.txt",
            'rm secret.bin',
        ]);
        expect([KEM_FILES.challenge, KEM_FILES.token]).toEqual(['challenge.bin', 'token.txt']);
    });

    it('has a notice of 20 to 40 words that says the challenge is the product\'s own', () => {
        expect(words(KEM_OWN_KEY_NOTICE)).toBeGreaterThanOrEqual(20);
        expect(words(KEM_OWN_KEY_NOTICE)).toBeLessThanOrEqual(40);
        expect(KEM_OWN_KEY_NOTICE).toContain('specific to ModularCA');
    });
});

describe('the submission', () => {
    it('sends the token unchanged, the key, the proof, the profiles and the names as the whole subject', () => {
        const body = kemSubmission(challenge, '  -----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----\n', hex,
            { certificateProfileId: 'c', signingProfileId: 's', requestProfileId: 'r' }, { CN: 'alice' }, [{ type: 'Email', value: 'alice@example.test' }]);
        expect(body).toEqual({
            token: 'abc_DEF-123', subjectPublicKeyInfo: '-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----', proof: hex,
            certificateProfileId: 'c', signingProfileId: 's', requestProfileId: 'r',
            subjectOverrides: { CN: 'alice' }, sanOverrides: [{ type: 'Email', value: 'alice@example.test' }],
        });
        expect(kemSubmission(challenge, 'k', hex, { certificateProfileId: 'c', signingProfileId: 's', requestProfileId: 'r' }, { CN: 'a' }, []).sanOverrides).toBeUndefined();
    });
});
