/*
 * The pure parts of the certificate report pages (Certificate Inventory, Compliance, Expiry
 * Calendar), kept free of React so tests/modularca.web.tests can cover them.
 */
import { compositeDescription, isCompositeMlDsa } from '@shared/compositeMlDsa';

/** The one bar color of a distribution chart on these pages. A distribution is not a status, so it is neutral. */
export const DISTRIBUTION_BAR = 'bg-ink-faint';

/** A certificate's key as the inventory names it: the algorithm, and a size only where the size is its strength. */
export interface KeyAlgorithmInfo {
    algorithm: string;
    /** Bits for RSA and DSA, the curve for ECDSA; null for a key named by its parameter set (ML-DSA-65, Ed25519, a composite). */
    keySize: string | null;
}

const EC_CURVES: Readonly<Record<string, string>> = { '256': 'P-256', '384': 'P-384', '521': 'P-521' };

/**
 * Names a key from the certificate list's `keyAlgorithm` and `keySize`. Only RSA, DSA and ECDSA
 * have a size worth counting; every other known algorithm is its own parameter set. "Unknown" is
 * said only when the list gave no algorithm at all.
 */
export function keyAlgorithmInfo(keyAlgorithm: string | null | undefined, keySize: string | null | undefined): KeyAlgorithmInfo {
    const algo = (keyAlgorithm ?? '').trim();
    const size = (keySize ?? '').trim();
    if (!algo) return { algorithm: 'Unknown', keySize: null };
    if (algo === 'RSA') return { algorithm: size ? `RSA-${size}` : 'RSA', keySize: size || null };
    if (algo === 'DSA') return { algorithm: size ? `DSA-${size}` : 'DSA', keySize: size ? `DSA ${size}` : null };
    if (algo === 'ECDSA') {
        const curve = EC_CURVES[size] ?? size;
        return { algorithm: curve ? `ECDSA-${curve}` : 'ECDSA', keySize: curve || null };
    }
    if (isCompositeMlDsa(algo)) return { algorithm: compositeDescription(algo), keySize: null };
    return { algorithm: algo, keySize: null };
}

/** Counts of `items` by `key`, largest first; an item whose key is null is not counted. */
export function distribution<T>(items: readonly T[], key: (item: T) => string | null): [string, number][] {
    const counts = new Map<string, number>();
    for (const item of items) {
        const k = key(item);
        if (k != null) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}

const monthYear = (d: Date) => d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });

/**
 * The caption above the Expiry Calendar's tiles: what they count. They count the certificates
 * that expire in the months shown, by their state today, so "Active 0" means none of the active
 * ones expires in that window, not that there are none.
 */
export function expiryWindowCaption(start: Date, end: Date, wholeRange: boolean): string {
    if (wholeRange) return 'Every certificate in scope, by its state today.';
    if (start.getFullYear() === end.getFullYear() && start.getMonth() === end.getMonth())
        return `Certificates that expire in ${monthYear(start)}, by their state today.`;
    return `Certificates that expire from ${monthYear(start)} through ${monthYear(end)}, by their state today.`;
}

/**
 * The hint under the average health score: what it measures. True to CertHealthScoreService: a
 * certificate starts at 100 and each factor that applies takes points off; A is from 90.
 */
export const HEALTH_SCORE_HINT = 'The average of each certificate\'s score: 100, less points for a weak key or signature, a long validity, a near or past expiry, open compliance findings and a few other checks. A is 90 or more.';

/** Where the health score's rules are written out: the Admin UI guide, under Certificate Inventory. */
export const HEALTH_SCORE_RULES_HREF = '/docs/ui/admin';

/** The line under the health scores that says how many certificates were left ungraded and why; empty when none. */
export function notGradedSentence(notGraded: number | null | undefined): string {
    if (!notGraded) return '';
    return notGraded === 1
        ? 'Not graded: 1 revoked certificate. It is left out of the average.'
        : `Not graded: ${notGraded.toLocaleString('en-US')} revoked certificates. They are left out of the average.`;
}

/** The sentence of the Compliance page's certificate line that gives the CA certificates their own place. */
export function caCertificatesSentence(ca: { total: number; active: number } | null | undefined): string {
    if (!ca || ca.total === 0) return 'No CA certificates in scope.';
    const noun = ca.total === 1 ? 'CA certificate' : 'CA certificates';
    return `${ca.total.toLocaleString('en-US')} ${noun} (${ca.active.toLocaleString('en-US')} active), counted apart. They are in the findings and the CSV export.`;
}
