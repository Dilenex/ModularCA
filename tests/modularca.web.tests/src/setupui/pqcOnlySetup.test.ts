import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    PQC_ONLY_CLASSICAL_HELD_NOTICE, PQC_ONLY_MSAE_NOTE, PQC_ONLY_SCEP_NOTE, PQC_ONLY_SETUP_HINT, consoleKeyCase, consoleKeyNotice, pqcOnlySummary,
    rootKeyFamilyChoices, withPqcOnly,
} from '@setupui/pages/pqcOnlySetup';
import { rootKeyFamilyOptions, type KeyAlgorithm } from '@setupui/pages/rootKey';
import { ML_DSA_CONSOLE_KEY_WARNING, POST_QUANTUM_ENROLLMENT_WARNING } from '@shared/keyFamily';

/**
 * PQC Only on the setup wizard: the choice on the root CA step pre-selects ML-DSA-65 and offers
 * only post-quantum root keys, the Web TLS step says in one notice what the mode makes of the
 * console certificate's key, and the review shows the choice and sends it as pqcOnly. The server
 * refuses the same things (PqcOnlySetup); these are the wizard's half.
 */
const COMPOSITE = 'Composite ML-DSA';
const words = (text: string) => text.trim().split(/\s+/).length;
const root = (keyAlgorithm: KeyAlgorithm, keySize: string) =>
    ({ commonName: 'Example Root CA', keyAlgorithm, keySize, validityYears: 25, defaultKeyFamily: 'Classical' as const, pqcOnly: false });

describe('the PQC Only choice on the root step', () => {
    it('ticking pre-selects ML-DSA-65 and makes the default post-quantum, whatever was chosen', () => {
        for (const [keyAlgorithm, keySize] of [['ECDSA', '384'], ['RSA', '4096'], ['Ed25519', ''], ['SLH-DSA', '192s']] as [KeyAlgorithm, string][]) {
            expect(withPqcOnly(root(keyAlgorithm, keySize), true)).toMatchObject({
                keyAlgorithm: 'ML-DSA', keySize: '65', defaultKeyFamily: 'PostQuantum', pqcOnly: true,
            });
        }
    });

    it('clearing keeps the key and the default as they are', () => {
        const ticked = withPqcOnly(root('ECDSA', '384'), true);
        expect(withPqcOnly(ticked, false)).toMatchObject({ keyAlgorithm: 'ML-DSA', keySize: '65', defaultKeyFamily: 'PostQuantum', pqcOnly: false });
    });

    it('offers only ML-DSA, SLH-DSA and Composite ML-DSA for the root while it is on', () => {
        expect(rootKeyFamilyChoices('PostQuantum', true).map((o) => o.value)).toEqual(['ML-DSA', 'SLH-DSA', COMPOSITE]);
        expect(rootKeyFamilyChoices('PostQuantum', false)).toEqual(rootKeyFamilyOptions('PostQuantum'));
        expect(rootKeyFamilyChoices('Classical', false)).toEqual(rootKeyFamilyOptions('Classical'));
    });

    it('is explained in a few lines that name the one exception', () => {
        expect(PQC_ONLY_SETUP_HINT).toContain('RSA or ECDSA key is the one exception');
        expect(words(PQC_ONLY_SCEP_NOTE)).toBeLessThanOrEqual(20);
        expect(words(PQC_ONLY_MSAE_NOTE)).toBeLessThanOrEqual(20);
    });
});

describe('the consequences the wizard states', () => {
    const page = (name: string) => readFileSync(resolve(__dirname, `../../../../modularca.setupui/src/pages/${name}.tsx`), 'utf8');

    it('are each 20 to 40 words', () => {
        for (const text of [POST_QUANTUM_ENROLLMENT_WARNING, PQC_ONLY_CLASSICAL_HELD_NOTICE]) {
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
        }
    });

    it('name the protocols the server answers only over HTTPS, and no other', () => {
        const allowed = readFileSync(resolve(__dirname, '../../../../ModularCA.API/Middleware/HttpSchemeEnforcementMiddleware.cs'), 'utf8');
        for (const name of ['SCEP', 'EST', 'ACME', 'CMP', 'Windows autoenrollment']) expect(POST_QUANTUM_ENROLLMENT_WARNING).toContain(name);
        for (const path of ['"/scep', '"/est', '"/cmp', '"/msae', '"/.well-known/est']) expect(allowed).not.toContain(path);
        for (const name of ['OCSP', 'CRL', 'timestamp']) expect(POST_QUANTUM_ENROLLMENT_WARNING).not.toContain(name);
    });

    it('show in amber for a post-quantum root, Issuing CA or console key only, beside the browser warnings', () => {
        expect(page('RootCaConfig')).toMatch(/\{isPostQuantumRoot\(data\.keyAlgorithm\) && \(\s*<p id="rootEnrollmentWarning" role="note" className="text-xs text-warn/);
        expect(page('IssuingCaConfig')).toMatch(/issuingCaShowsConsoleWarning\([^)]*\) && \(\s*<p id="issuingEnrollmentWarning" role="note" className="text-xs text-warn/);
        const webTls = page('WebTlsCertificate');
        expect(webTls).toMatch(/\(data\.keyAlgorithm === 'ML-DSA' \|\| data\.keyAlgorithm === 'SLH-DSA'\) && \(\s*<p id="webTlsEnrollmentWarning" role="note" className="text-xs text-warn/);
        expect(webTls).toContain('{ML_DSA_CONSOLE_KEY_WARNING}');
        expect(webTls).toContain('{SLH_DSA_CONSOLE_KEY_WARNING}');
    });

    it('say in cyan, while PQC Only is ticked, that classical algorithms are listed but held', () => {
        expect(PQC_ONLY_CLASSICAL_HELD_NOTICE).toContain('cannot be used until the mode is turned off');
        expect(page('RootCaConfig')).toMatch(/\{data\.pqcOnly && \(\s*<p id="pqcOnlyClassicalHeld" role="note" className="text-xs text-info/);
    });
});

describe("the console certificate's key under PQC Only", () => {
    it('is inside the mode for ML-DSA and SLH-DSA, the exception for ECDSA and RSA, and refused for Ed25519', () => {
        expect(consoleKeyCase('ML-DSA')).toBe('inside');
        expect(consoleKeyCase('SLH-DSA')).toBe('inside');
        expect(consoleKeyCase('ECDSA')).toBe('exempt');
        expect(consoleKeyCase('RSA')).toBe('exempt');
        expect(consoleKeyCase('Ed25519')).toBe('refused');
    });

    it('is told in one notice of 20 to 40 words: cyan for a key setup issues, amber for one it refuses', () => {
        for (const family of ['ML-DSA', 'SLH-DSA', 'ECDSA', 'RSA', 'Ed25519']) {
            for (const below of [true, false]) {
                const notice = consoleKeyNotice(family, below);
                expect(words(notice.text), `${family}: ${notice.text}`).toBeGreaterThanOrEqual(20);
                expect(words(notice.text), `${family}: ${notice.text}`).toBeLessThanOrEqual(40);
                expect(notice.severity).toBe(family === 'Ed25519' ? 'warning' : 'notice');
            }
        }
        expect(consoleKeyNotice('ECDSA').text).toContain("the mode's one named exception");
        expect(consoleKeyNotice('ML-DSA').text).toContain('needs no exception');
        expect(consoleKeyNotice('ML-DSA', false).text).not.toContain('warning below');
        expect(consoleKeyNotice('Ed25519').text).toContain('setup refuses it');
    });

    it('makes no claim about browsers of its own', () => {
        for (const family of ['ML-DSA', 'SLH-DSA', 'ECDSA', 'RSA', 'Ed25519'])
            expect(consoleKeyNotice(family).text.toLowerCase()).not.toMatch(/browser|edge|firefox|chrome/);
    });
});

describe('the wizard pages', () => {
    const page = (name: string) => readFileSync(resolve(__dirname, `../../../../modularca.setupui/src/${name}`), 'utf8');

    it('start with PQC Only off, send it at the top of the request, and show it on the review', () => {
        expect(page('App.tsx')).toMatch(/defaultKeyFamily: 'Classical',\s+pqcOnly: false,/);
        const review = page('pages/Review.tsx');
        expect(review).toContain('pqcOnly: rootCa.pqcOnly,');
        expect(review).toContain('<SummaryRow label="PQC Only" value={pqcOnlySummary(rootCa.pqcOnly)} />');
        expect(pqcOnlySummary(true)).toBe('On for the whole instance from setup');
        expect(pqcOnlySummary(false)).toBe('Off');
    });

    it('show the notice above the browser warning on the Web TLS step, and keep that warning', () => {
        const step = page('pages/WebTlsCertificate.tsx');
        expect(step.indexOf('webTlsPqcOnlyNotice')).toBeGreaterThan(0);
        expect(step.indexOf('webTlsPqcOnlyNotice')).toBeLessThan(step.indexOf('{ML_DSA_CONSOLE_KEY_WARNING}'));
        expect(ML_DSA_CONSOLE_KEY_WARNING.length).toBeGreaterThan(0);
    });

    it('do not let the Web TLS step go on with a key PQC Only refuses, and turn SCEP and MSAE off with it', () => {
        const app = page('App.tsx');
        expect(app).toContain("!(data.rootCa.pqcOnly && consoleKeyCase(data.webTlsCertificate.keyAlgorithm) === 'refused')");
        expect(app).toContain('security: rootCa.pqcOnly ? { ...data.security, enableScep: false, enableMsae: false } : data.security,');
    });
});
