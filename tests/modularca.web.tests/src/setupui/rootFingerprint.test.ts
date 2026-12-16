import { describe, expect, it } from 'vitest';
import { ROOT_FINGERPRINT_NOTE, rootFingerprintFrom } from '@setupui/pages/rootFingerprint';

const FINGERPRINT = Array.from({ length: 32 }, (_, i) => (i * 7 % 256).toString(16).padStart(2, '0').toUpperCase()).join(':');

describe('rootFingerprintFrom', () => {
    it('keeps a colon-separated SHA-256 fingerprint, in upper case', () => {
        expect(rootFingerprintFrom(FINGERPRINT)).toBe(FINGERPRINT);
        expect(rootFingerprintFrom(FINGERPRINT.toLowerCase())).toBe(FINGERPRINT);
    });

    it('refuses anything that could not be a SHA-256 fingerprint', () => {
        expect(rootFingerprintFrom(undefined)).toBeNull();
        expect(rootFingerprintFrom(null)).toBeNull();
        expect(rootFingerprintFrom('')).toBeNull();
        expect(rootFingerprintFrom(FINGERPRINT.replace(/:/g, ''))).toBeNull();
        expect(rootFingerprintFrom(FINGERPRINT.slice(3))).toBeNull();
        expect(rootFingerprintFrom(`${FINGERPRINT}:00`)).toBeNull();
        expect(rootFingerprintFrom(FINGERPRINT.replace(/^../, 'ZZ'))).toBeNull();
    });

    it('asks for the comparison before installing, in one short sentence', () => {
        expect(ROOT_FINGERPRINT_NOTE.split(/\s+/).length).toBeLessThanOrEqual(20);
        expect(ROOT_FINGERPRINT_NOTE).toMatch(/before you install/);
    });
});
