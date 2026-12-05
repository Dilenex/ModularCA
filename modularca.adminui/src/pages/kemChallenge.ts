import type { ServerKeyOption } from '@shared/generated';
import { isMlKem } from '@shared/mlKem';

/**
 * The request form's "I Have an ML-KEM Key" path: the holder pastes an ML-KEM public key, the
 * server encapsulates to it (`requests/kem/challenge`), and the holder answers with
 * HMAC-SHA-256 under the decapsulated secret over the token. The challenge is specific to
 * ModularCA. No React here, so it is covered by tests/modularca.web.tests.
 */

/** The answer of `POST /api/v1/user/requests/kem/challenge`. */
export interface KemChallenge {
    token: string;
    /** The ML-KEM ciphertext, base64. */
    ciphertext: string;
    algorithm: string;
    expiresAt: string;
}

/** The file names the instruction uses, so the downloads and the commands agree. */
export const KEM_FILES = {
    privateKey: 'mlkem-key.pem',
    publicKey: 'mlkem-pub.pem',
    challenge: 'challenge.bin',
    token: 'token.txt',
    secret: 'secret.bin',
} as const;

/** Whether the path is offered: on the user side, where the chosen profiles offer an ML-KEM key. */
export function offersOwnKemKey(hasEndpoints: boolean, options: readonly ServerKeyOption[] | null | undefined): boolean {
    return hasEndpoints && !!options && options.some((o) => isMlKem(o.algorithm));
}

/** Whether the pasted text could be a public key: a PEM PUBLIC KEY block, or base64 alone. */
export function looksLikePublicKey(text: string): boolean {
    const t = text.trim();
    if (!t) return false;
    if (t.startsWith('-----BEGIN')) return /-----BEGIN PUBLIC KEY-----[\s\S]+-----END PUBLIC KEY-----/.test(t);
    return /^[A-Za-z0-9+/=\s]+$/.test(t) && t.replace(/\s/g, '').length >= 64;
}

/** A pasted private key is refused before it leaves the browser: only the public key is sent. */
export function isPrivateKeyPem(text: string): boolean {
    return /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text);
}

/**
 * The proof as the server reads it: 64 hexadecimal characters, lower case. Takes the hex alone or
 * the whole line `openssl dgst` prints (`HMAC-SHA2-256(token.txt)= …`, or `… *token.txt` with
 * `-r`). Null for anything else.
 */
export function normalizeProof(text: string): string | null {
    const t = text.trim();
    const afterEquals = t.includes('= ') ? t.slice(t.lastIndexOf('= ') + 2) : t;
    const candidate = afterEquals.trim().split(/\s+/)[0] ?? '';
    return /^[0-9a-fA-F]{64}$/.test(candidate) ? candidate.toLowerCase() : null;
}

/** Whether the challenge can no longer be answered. */
export function challengeExpired(challenge: KemChallenge, now: Date): boolean {
    const end = Date.parse(challenge.expiresAt);
    return Number.isNaN(end) || now.getTime() >= end;
}

/** Minutes and seconds left, "9:41", for the line under the challenge; "0:00" once expired. */
export function timeLeft(challenge: KemChallenge, now: Date): string {
    const ms = Math.max(0, Date.parse(challenge.expiresAt) - now.getTime());
    const s = Number.isNaN(ms) ? 0 : Math.floor(ms / 1000);
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

/** The ciphertext as the bytes of challenge.bin. */
export function ciphertextBytes(challenge: KemChallenge): Uint8Array {
    const binary = atob(challenge.ciphertext);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

/** The commands that make a key and its public half, before the challenge. */
export const KEM_KEYGEN_COMMANDS = [
    `openssl genpkey -algorithm ML-KEM-768 -out ${KEM_FILES.privateKey}`,
    `openssl pkey -in ${KEM_FILES.privateKey} -pubout -out ${KEM_FILES.publicKey}`,
];

/**
 * The commands that answer a challenge with OpenSSL 3.5 or later in a POSIX shell, from the two
 * downloaded files; the last line prints the proof after "= ". Checked against OpenSSL 3.5.5.
 */
export const KEM_ANSWER_COMMANDS = [
    `openssl pkeyutl -decap -inkey ${KEM_FILES.privateKey} -in ${KEM_FILES.challenge} -out ${KEM_FILES.secret}`,
    `openssl dgst -sha256 -mac HMAC -macopt hexkey:$(od -An -v -tx1 ${KEM_FILES.secret} | tr -d ' \\n') ${KEM_FILES.token}`,
    `rm ${KEM_FILES.secret}`,
];

/** The cyan notice at the top of the path (35 words). */
export const KEM_OWN_KEY_NOTICE =
    'Your private key stays with you: the CA encapsulates a secret to your public key and you answer with an HMAC under it. '
    + 'This challenge is specific to ModularCA; no standard defines one outside CMP.';

/** The body of `POST /api/v1/user/requests/kem`. */
export interface KemSubmission {
    token: string;
    subjectPublicKeyInfo: string;
    proof: string;
    certificateProfileId: string;
    signingProfileId: string;
    requestProfileId: string;
    subjectOverrides: Record<string, string>;
    sanOverrides?: { type: string; value: string }[];
}

/** The submission for a challenge answered with `proof`, the names and profiles the form holds. */
export function kemSubmission(
    challenge: KemChallenge, publicKey: string, proof: string,
    profiles: { certificateProfileId: string; signingProfileId: string; requestProfileId: string },
    subject: Record<string, string>, sans: { type: string; value: string }[],
): KemSubmission {
    return {
        token: challenge.token,
        subjectPublicKeyInfo: publicKey.trim(),
        proof,
        ...profiles,
        subjectOverrides: subject,
        sanOverrides: sans.length > 0 ? sans : undefined,
    };
}
