import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { requestSubmitBlock, requestSubmitBlocker, requestSubmitSummary, type RequestSubmitState } from '@adminui/pages/requestSubmit';
import { CA_NOT_ISSUING_NOTICE } from '@adminui/pages/requestCaPicker';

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
        // The request profile decides the certificate profiles allowed, so the certificate profile comes before the signing profile.
        expect(requestSubmitBlocker({ ...nothing, caChosen: true, requestProfileChosen: true })).toBe('Choose a certificate profile.');
        expect(requestSubmitBlocker({ ...nothing, caChosen: true, requestProfileChosen: true, certProfileChosen: true })).toBe('Choose a signing profile.');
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
            .toBe('The request profile allows no certificate profile this CA can issue under. Ask an administrator to set one.');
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

    it('names the field the missing thing belongs to, so the form can say it there', () => {
        expect(requestSubmitBlock(ready({ caChosen: false }))?.field).toBe('ca');
        expect(requestSubmitBlock(ready({ requestProfileChosen: false }))?.field).toBe('requestProfile');
        expect(requestSubmitBlock(ready({ certProfileChosen: false }))?.field).toBe('certProfile');
        expect(requestSubmitBlock(ready({ certProfileChosen: false, requestProfileLacksCertProfile: true }))?.field).toBe('certProfile');
        expect(requestSubmitBlock(ready({ signingProfileChosen: false }))?.field).toBe('signingProfile');
        expect(requestSubmitBlock(ready({ hasCsr: false }))?.field).toBe('key');
        expect(requestSubmitBlock(ready({ tab: 'kem' }))?.field).toBe('key');
        expect(requestSubmitBlock(ready({ hasValidationErrors: true }))?.field).toBe('fields');
        expect(requestSubmitBlock(ready({ blockedUpnNames: 2 }))?.field).toBe('fields');
        expect(requestSubmitBlock(ready({ notAfter: '2026-06-15T09:00' }))?.field).toBe('validity');
        expect(requestSubmitBlock(ready())).toBeNull();
    });

    it('sums it up beside the button with its step', () => {
        expect(requestSubmitSummary(requestSubmitBlock(ready({ requestProfileChosen: false }))!, 4)).toBe('Step 1: Choose a request profile.');
        expect(requestSubmitSummary(requestSubmitBlock(ready({ hasCsr: false }))!, 4)).toBe('Step 2: Paste a CSR.');
        expect(requestSubmitSummary(requestSubmitBlock(ready({ hasValidationErrors: true }))!, 4)).toBe('Step 3: Fix the certificate fields marked in error.');
        expect(requestSubmitSummary(requestSubmitBlock(ready({ notAfter: '2026-06-15T09:00' }))!, 3)).toBe('Step 3: Not After must be later than Not Before.');
        expect(requestSubmitSummary(requestSubmitBlock(ready({ notAfter: '2026-06-15T09:00' }))!, 4)).toBe('Step 4: Not After must be later than Not Before.');
    });

    it('disables the button and writes the line from the same answer in the form', () => {
        const form = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/CertificateRequestForm.tsx'), 'utf8');
        expect(form).toContain('const canSubmit = !loading && submitBlocker === null;');
        expect(form).toContain('disabled={!canSubmit}');
        expect(form).toContain('{submitBlocker && !loading && (');
        expect(form).toContain('const submitBlocker = submitBlock?.text ?? null;');
        // Beside each field, the same answer, only for the field it names.
        for (const field of ['ca', 'requestProfile', 'certProfile', 'signingProfile', 'key', 'validity']) expect(form, field).toContain(`{missingAt('${field}')}`);
        // A missing choice is a plain hint, as on the Enrollment form; amber is kept for a wrong value and for a CA that is not issuing.
        expect(form).toContain("? <FieldHint tone={field === 'ca' && chosenCa?.outOfService ? 'warn' : undefined}>{submitBlock.text}</FieldHint>");
        // The list marks such a CA, whether it is one of several or the only one.
        expect(form).toContain('>{requestCaLabel(ca, defaultCaId)}</option>');
        expect(form).toContain('{requestCaLabel(offeredCas[0])}');
    });

    it('offers no certificate profile the system keeps for its own certificates, which submission refuses', () => {
        const form = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/CertificateRequestForm.tsx'), 'utf8');
        expect(form).toContain('})), chosenCa).filter((p) => !p.isInfrastructure),');
        expect(form).not.toMatch(/Service profiles|SERVICE_PROFILES_GROUP/);
    });
});

describe('a chosen CA that is not issuing', () => {
    it('holds submission on the CA field with the notice, ahead of what follows', () => {
        const block = requestSubmitBlock(ready({ caNotIssuing: true, requestProfileChosen: false }));
        expect(block?.field).toBe('ca');
        expect(requestSubmitBlocker(ready({ caNotIssuing: true }))).toBe(CA_NOT_ISSUING_NOTICE);
        expect(requestSubmitBlocker(ready({ caNotIssuing: false }))).toBeNull();
    });

    it('says what the server says', () => {
        const rule = readFileSync(resolve(__dirname, '../../../../ModularCA.Core/Services/CaServiceRule.cs'), 'utf8');
        expect(rule).toContain(CA_NOT_ISSUING_NOTICE);
    });
});
