import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { requestSubmitBlocker, type RequestSubmitState } from '@adminui/pages/requestSubmit';

/** A request ready to submit by pasted CSR; each test takes away what it is about. */
const ready = (over: Partial<RequestSubmitState> = {}): RequestSubmitState => ({
    caChosen: true,
    requestProfileChosen: true,
    signingProfileChosen: true,
    certProfileChosen: true,
    requestProfileLacksCertProfile: false,
    tab: 'paste',
    hasCsr: true,
    keyChosen: false,
    kemChallenge: false,
    kemExpired: false,
    kemProof: false,
    hasValidationErrors: false,
    blockedUpnNames: 0,
    notBefore: '2026-06-15T09:30',
    notAfter: '2027-06-15T09:30',
    ...over,
});

describe('requestSubmitBlocker', () => {
    it('is null when nothing is missing', () => {
        expect(requestSubmitBlocker(ready())).toBeNull();
        expect(requestSubmitBlocker(ready({ tab: 'generate', hasCsr: false, keyChosen: true }))).toBeNull();
        expect(requestSubmitBlocker(ready({ tab: 'kem', hasCsr: false, kemChallenge: true, kemProof: true }))).toBeNull();
    });

    it('names the first thing missing in page order', () => {
        const nothing = ready({
            caChosen: false, requestProfileChosen: false, signingProfileChosen: false, certProfileChosen: false,
            hasCsr: false, hasValidationErrors: true, blockedUpnNames: 1, notAfter: '2026-06-15T09:00',
        });
        expect(requestSubmitBlocker(nothing)).toBe('Choose a certificate authority.');
        expect(requestSubmitBlocker({ ...nothing, caChosen: true })).toBe('Choose a request profile.');
        expect(requestSubmitBlocker({ ...nothing, caChosen: true, requestProfileChosen: true })).toBe('Choose a signing profile.');
        const profiles = { ...nothing, caChosen: true, requestProfileChosen: true, signingProfileChosen: true };
        expect(requestSubmitBlocker(profiles)).toBe('Choose a certificate profile.');
        expect(requestSubmitBlocker({ ...profiles, certProfileChosen: true })).toBe('Paste a CSR.');
        expect(requestSubmitBlocker({ ...profiles, certProfileChosen: true, hasCsr: true })).toBe('Fix the certificate fields marked in error.');
        expect(requestSubmitBlocker({ ...profiles, certProfileChosen: true, hasCsr: true, hasValidationErrors: false }))
            .toBe('Remove the UPN name, or paste or upload a CSR that carries it.');
        expect(requestSubmitBlocker({ ...profiles, certProfileChosen: true, hasCsr: true, hasValidationErrors: false, blockedUpnNames: 0 }))
            .toBe('Not After must be later than Not Before.');
    });

    it('says a request profile with no certificate profile for the CA cannot be used, ahead of asking for one', () => {
        expect(requestSubmitBlocker(ready({ certProfileChosen: false, requestProfileLacksCertProfile: true })))
            .toBe('The request profile allows no certificate profile this CA can issue under.');
    });

    it('asks for the key the chosen option needs', () => {
        expect(requestSubmitBlocker(ready({ tab: 'upload', hasCsr: false }))).toBe('Choose a CSR file.');
        expect(requestSubmitBlocker(ready({ tab: 'generate', hasCsr: true, keyChosen: false }))).toBe('Choose a key the profiles accept.');
        expect(requestSubmitBlocker(ready({ tab: 'kem' }))).toBe('Get a challenge for your ML-KEM key.');
        expect(requestSubmitBlocker(ready({ tab: 'kem', kemChallenge: true, kemExpired: true, kemProof: true }))).toBe('The challenge has expired. Get a new one.');
        expect(requestSubmitBlocker(ready({ tab: 'kem', kemChallenge: true }))).toBe('Paste the proof that answers the challenge.');
    });

    it('checks the validity window only when both ends are given and readable', () => {
        expect(requestSubmitBlocker(ready({ notAfter: '2026-06-15T09:30' }))).toBe('Not After must be later than Not Before.');
        expect(requestSubmitBlocker(ready({ notAfter: '' }))).toBeNull();
        expect(requestSubmitBlocker(ready({ notBefore: '' }))).toBeNull();
        expect(requestSubmitBlocker(ready({ notAfter: 'not-a-date' }))).toBeNull();
    });

    it('disables the button and writes the line from the same answer in the form', () => {
        const form = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/CertificateRequestForm.tsx'), 'utf8');
        expect(form).toContain('const canSubmit = !loading && submitBlocker === null;');
        expect(form).toContain('disabled={!canSubmit}');
        expect(form).toContain('{submitBlocker && !loading && (');
    });
});
