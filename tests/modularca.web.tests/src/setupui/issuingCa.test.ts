import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    ISSUING_CA_CREATE_LABEL, ISSUING_CA_PURPOSE, ISSUING_CA_SKIPPED_NOTICE, ISSUING_CA_SLH_DSA_WARNING, type IssuingCaData,
    caLabelFor, rootCaName, rootNameProblem, hasIssuingCaProblems, initialIssuingCa, issuingCaKeyChoices, issuingCaKeyFor, issuingCaName, issuingCaProblems,
    issuingCaRequest, issuingCaShowsConsoleWarning, issuingCaSizeWarning, refusalStep, rootCertificateUrl, scepKeyNotice,
    trustRootNotice, validityClampNotice, withOrganization, withRootKey,
} from '@setupui/pages/issuingCa';
import { ROOT_KEY_VARIANTS, qualifyPqcAlgorithm, type KeyAlgorithm } from '@setupui/pages/rootKey';
import { withPqcOnly } from '@setupui/pages/pqcOnlySetup';
import { COMPOSITE_FAMILY, isCompositeMlDsa } from '@shared/compositeMlDsa';
import { slhDsaVariant } from '@shared/slhDsa';
import { POST_QUANTUM_ROOT_CONSOLE_WARNING } from '@shared/keyFamily';

/**
 * The Issuing CA step of the setup wizard: an intermediate CA under the root that signs the
 * console's certificate. Its defaults are the server's (KeyFamilyDefaults.IssuingCaKey and
 * IssuingCaName), read here from IssuingCaDefaultsTests.cs so the two cannot drift; its checks are
 * the refusals BootstrapIssuingCa repeats; cleared, the request says only create: false.
 */

const repo = (path: string) => readFileSync(resolve(__dirname, '../../../..', path), 'utf8');
const page = (name: string) => repo(`modularca.setupui/src/${name}`);

const ECDSA_ROOT = { keyAlgorithm: 'ECDSA' as KeyAlgorithm, keySize: '384' };
const root = (over: Partial<{ commonName: string; pqcOnly: boolean }> = {}) => ({ commonName: 'Example CA R1', pqcOnly: false, ...over });
const issuing = (over: Partial<IssuingCaData> = {}): IssuingCaData => ({ ...initialIssuingCa(ECDSA_ROOT, 'Example'), ...over });

/** A root key in full, as the C# tests name it, as the wizard holds it: a family and a variant. */
function wizardRoot(name: string, size: number): { keyAlgorithm: KeyAlgorithm; keySize: string } {
    if (name === 'ECDSA' || name === 'RSA') return { keyAlgorithm: name, keySize: String(size) };
    if (name === 'Ed25519') return { keyAlgorithm: 'Ed25519', keySize: '' };
    if (name.startsWith('ML-DSA-')) return { keyAlgorithm: 'ML-DSA', keySize: name.slice('ML-DSA-'.length) };
    if (name.startsWith('SLH-DSA-')) return { keyAlgorithm: 'SLH-DSA', keySize: slhDsaVariant(name) };
    if (isCompositeMlDsa(name)) return { keyAlgorithm: COMPOSITE_FAMILY, keySize: name };
    throw new Error(`no wizard root for ${name}`);
}

/** The wizard's key as the server states it: the algorithm in full, and the size (0 where there is none). */
const asServer = (key: { keyAlgorithm: KeyAlgorithm; keySize: string }): [string, number] => [
    qualifyPqcAlgorithm(key.keyAlgorithm, key.keySize),
    key.keyAlgorithm === 'RSA' || key.keyAlgorithm === 'ECDSA' ? Number.parseInt(key.keySize, 10) : 0,
];

const csharpTests = repo('tests/ModularCA.Tests/Shared/IssuingCaDefaultsTests.cs');
/** The arguments of each InlineData row before the method: C# string literals unescaped (a comma inside one stays), other arguments as written. */
const rowsBefore = (method: string): string[][] => {
    const end = csharpTests.indexOf(`public void ${method}(`);
    const start = csharpTests.lastIndexOf('[Theory]', end);
    return [...csharpTests.slice(start, end).matchAll(/\[InlineData\((.*)\)\]/g)]
        .map((m) => [...m[1].matchAll(/"((?:[^"\\]|\\.)*)"|([^,\s][^,]*)/g)]
            .map((a) => (a[1] !== undefined ? a[1].replace(/\\(.)/g, '$1') : a[2].trim())));
};

describe('the key, as the server derives it from the root', () => {
    const rows = rowsBefore('The_key_follows_the_roots');

    it('reads every row of the C# table', () => {
        expect(rows.length).toBeGreaterThanOrEqual(16);
    });

    it.each(rows)('under %s %s is %s %s, as KeyFamilyDefaults.IssuingCaKey says', (rootName, rootSize, expected, expectedSize) => {
        const wizard = wizardRoot(rootName, Number(rootSize));
        expect(asServer(issuingCaKeyFor(wizard.keyAlgorithm, wizard.keySize))).toEqual([expected, Number(expectedSize)]);
    });

    it('is a key the step offers for every root the root step offers', () => {
        for (const family of Object.keys(ROOT_KEY_VARIANTS) as KeyAlgorithm[]) {
            for (const variant of ROOT_KEY_VARIANTS[family].length ? ROOT_KEY_VARIANTS[family] : ['']) {
                const key = issuingCaKeyFor(family, variant);
                if (ROOT_KEY_VARIANTS[key.keyAlgorithm].length) expect(ROOT_KEY_VARIANTS[key.keyAlgorithm], `${family} ${variant}`).toContain(key.keySize);
                else expect(key.keySize).toBe('');
            }
        }
    });

    it('keeps SCEP possible under an RSA root and keeps SLH-DSA out of every leaf', () => {
        expect(issuingCaKeyFor('RSA', '8192')).toEqual({ keyAlgorithm: 'RSA', keySize: '4096' });
        expect(issuingCaKeyFor('SLH-DSA', 'shake-256f')).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '87' });
        expect(issuingCaKeyFor('SLH-DSA', '192s')).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '65' });
    });

    it('follows the root step, PQC Only included, until the operator chooses one', () => {
        const start = issuing();
        expect(start).toMatchObject({ keyAlgorithm: 'ECDSA', keySize: '384', keyChosen: false });
        expect(withRootKey(start, { keyAlgorithm: 'RSA', keySize: '7680' })).toMatchObject({ keyAlgorithm: 'RSA', keySize: '4096' });
        const pqc = withPqcOnly({ ...ECDSA_ROOT, defaultKeyFamily: 'Classical' as const }, true);
        expect(withRootKey(start, pqc)).toMatchObject({ keyAlgorithm: 'ML-DSA', keySize: '65' });

        const chosen = { ...start, keyAlgorithm: 'ECDSA' as KeyAlgorithm, keySize: '256', keyChosen: true };
        expect(withRootKey(chosen, { keyAlgorithm: 'RSA', keySize: '4096' })).toBe(chosen);
        expect(withRootKey(chosen, pqc)).toBe(chosen);
    });
});

describe('the name', () => {
    it('is the server default for each organization in the C# table', () => {
        const rows = rowsBefore('The_name_follows_the_organizations');
        expect(rows.length).toBeGreaterThanOrEqual(17);
        for (const [organization, expected] of rows)
            expect(issuingCaName(organization === 'null' ? null : organization), String(organization)).toBe(expected);
    });

    it('falls back to a name the server takes when the organization\'s would be refused', () => {
        for (const organization of ['Müller GmbH', 'Space Systems', 'System Integrators', 'x'.repeat(52)]) {
            const named = withOrganization(initialIssuingCa(ECDSA_ROOT), '', organization);
            expect(named.commonName).toBe('ModularCA Issuing CA 1');
            expect(issuingCaProblems(named, root())).toEqual({});
        }
        expect(issuingCaName('x'.repeat(50))).toBe(`${'x'.repeat(50)} Issuing CA 1`);
    });

    it('drops the commas of an organization, so a generated name is one the server takes', () => {
        expect(issuingCaName('Example, Inc.')).toBe('Example Inc. Issuing CA 1');
        expect(issuingCaName('Example , Inc.')).toBe('Example Inc. Issuing CA 1');
        expect(rootCaName('Example, Inc.')).toBe('Example Inc. Root CA');
        expect(rootNameProblem(rootCaName('Example, Inc.'))).toBeNull();
        expect(rootNameProblem('Example, Inc. Root CA')).toMatch(/comma/);
        const named = withOrganization(initialIssuingCa(ECDSA_ROOT), '', 'Example, Inc.');
        expect(issuingCaProblems(named, { commonName: rootCaName('Example, Inc.'), pqcOnly: false })).toEqual({});
        expect(withOrganization(named, 'Example, Inc.', 'Other').commonName).toBe('Other Issuing CA 1');
    });

    it('follows the organization while it is the generated one, and an edit is kept', () => {
        let state = initialIssuingCa(ECDSA_ROOT);
        expect(state.commonName).toBe('');
        state = withOrganization(state, '', 'Exam');
        state = withOrganization(state, 'Exam', 'Example');
        expect(state.commonName).toBe('Example Issuing CA 1');
        // Cleared and typed again, it still follows.
        state = withOrganization(withOrganization(state, 'Example', ''), '', 'Contoso');
        expect(state.commonName).toBe('Contoso Issuing CA 1');

        const edited = { ...state, commonName: 'Contoso CA R1 S1' };
        expect(withOrganization(edited, 'Contoso', 'Fabrikam')).toBe(edited);
    });

    it('accepts the R1 S1 style under an R1 root', () => {
        expect(caLabelFor('Example CA R1 S1')).toBe('example-ca-r1-s1');
        expect(issuingCaProblems(issuing({ commonName: 'Example CA R1 S1' }), root())).toEqual({});
    });

    it('makes the label as bootstrap does', () => {
        expect(caLabelFor('  Example, Inc. Issuing CA 1 ')).toBe('example-inc-issuing-ca-1');
        expect(caLabelFor('A  B')).toBe('a--b');
        expect(caLabelFor('Café CA')).toBe('café-ca');
        expect(caLabelFor('!!!')).toBe('');
    });
});

describe('the checks, mirroring what setup refuses', () => {
    const nameProblem = (commonName: string, rootName = 'Example CA R1') =>
        issuingCaProblems(issuing({ commonName }), root({ commonName: rootName })).name;

    it('refuse an empty name, a comma and the root name or label', () => {
        expect(nameProblem('  ')).toBe('Enter a name for the Issuing CA.');
        expect(nameProblem('Example, Inc. Issuing CA 1')).toBe("A CA name can't contain a comma.");
        expect(nameProblem(' Example CA R1 ')).toContain("the root CA's name");
        expect(nameProblem('example ca r1')).toContain("the root CA's label");
        expect(nameProblem('Example-CA-R1!')).toContain("the root CA's label");
    });

    it("refuse the system CA's name and label, a reserved prefix, a label too long and one with other letters", () => {
        expect(nameProblem('ModularCA System Signing CA')).toContain('reserved');
        expect(nameProblem('System Signing CA')).toContain('reserved');
        expect(nameProblem('Org Issuing CA')).toContain('reserved prefix');
        expect(nameProblem('Space CA')).toContain('reserved prefix');
        expect(nameProblem('x'.repeat(64))).toContain('the limit is 63');
        expect(nameProblem('x'.repeat(63))).toBeUndefined();
        expect(nameProblem('Café CA')).toContain('a to z, 0 to 9');
        expect(nameProblem('!!!')).toContain('empty label');
    });

    it('refuse a classical key under PQC Only, and let a post-quantum one through', () => {
        const pqc = root({ pqcOnly: true });
        expect(issuingCaProblems(issuing(), pqc).key).toContain('post-quantum key for every CA');
        expect(issuingCaProblems(issuing({ keyAlgorithm: 'ML-DSA', keySize: '65' }), pqc).key).toBeUndefined();
        expect(issuingCaProblems(issuing({ keyAlgorithm: 'SLH-DSA', keySize: '128f' }), pqc).key).toBeUndefined();
        expect(issuingCaProblems(issuing({ keyAlgorithm: COMPOSITE_FAMILY, keySize: 'MLDSA65-ECDSA-P384-SHA512' }), pqc).key).toBeUndefined();
        expect(issuingCaProblems(issuing(), root()).key).toBeUndefined();
    });

    it('refuse a validity outside 1 to 50 years', () => {
        for (const years of [0, 51, Number.NaN, '' as unknown as number])
            expect(issuingCaProblems(issuing({ validityYears: years }), root()).validity, String(years)).toBe('Enter a validity from 1 to 50 years.');
        for (const years of [1, 10, 50]) expect(issuingCaProblems(issuing({ validityYears: years }), root()).validity).toBeUndefined();
    });

    it('judge nothing while the box is cleared, and keep what was typed', () => {
        const typed = issuing({ commonName: 'Example CA R1', validityYears: 0, create: false });
        expect(issuingCaProblems(typed, root({ pqcOnly: true }))).toEqual({});
        expect(hasIssuingCaProblems(issuingCaProblems(typed, root()))).toBe(false);
        const again = { ...typed, create: true };
        expect(again.commonName).toBe('Example CA R1');
        expect(hasIssuingCaProblems(issuingCaProblems(again, root()))).toBe(true);
    });

    it('send a refusal back to the step it is about', () => {
        expect(refusalStep("The Issuing CA's name 'X' is the root CA's name.")).toBe('issuingCa');
        expect(refusalStep('issuingCa.keyAlgorithm: PQC Only needs a post-quantum key.')).toBe('issuingCa');
        expect(refusalStep('The root CA key: RSA keys under 3072 bits are refused.')).toBe('rootCa');
        expect(refusalStep('The Root CA Common Name is taken by the system signing CA.')).toBe('rootCa');
        expect(refusalStep('Organization name is required.')).toBeNull();
    });
});

describe('the key selector', () => {
    it('lists the root step families, Ed25519 not called a root, and PQC Only narrows them', () => {
        const all = issuingCaKeyChoices('Classical', false, 'ECDSA');
        expect(all.map((o) => o.value)).toEqual(['ECDSA', 'RSA', 'Ed25519', 'ML-DSA', 'SLH-DSA', COMPOSITE_FAMILY]);
        expect(all.find((o) => o.value === 'Ed25519')?.label).not.toContain('root');
        expect(issuingCaKeyChoices('PostQuantum', true, 'ML-DSA').map((o) => o.value)).toEqual(['ML-DSA', 'SLH-DSA', COMPOSITE_FAMILY]);
    });

    it('keeps a key chosen before PQC Only was ticked in view, marked as refused', () => {
        expect(issuingCaKeyChoices('PostQuantum', true, 'ECDSA')[0]).toEqual({ value: 'ECDSA', label: 'ECDSA (refused under PQC Only)' });
    });
});

describe('the notices', () => {
    const words = (text: string) => text.trim().split(/\s+/).length;

    it('say what the owner approved and what the plan gives', () => {
        expect(ISSUING_CA_PURPOSE).toBe("This CA signs the certificate that protects this server's web console, so your root key isn't used for everyday signing.");
        expect(ISSUING_CA_CREATE_LABEL).toBe('Create an Issuing CA (recommended)');
        expect(ISSUING_CA_SKIPPED_NOTICE).toBe("Without an Issuing CA, the root signs the console's certificate and everything enrolled here. You can add an intermediate CA later in the console.");
        expect(ISSUING_CA_SLH_DSA_WARNING).toBe('Every certificate this CA issues carries an SLH-DSA signature of 8 to 50 KB. ML-DSA keeps certificates and connections much smaller.');
    });

    it('stay within 40 words and never call it a signing CA', () => {
        const all = [
            ISSUING_CA_PURPOSE, ISSUING_CA_SKIPPED_NOTICE, ISSUING_CA_SLH_DSA_WARNING,
            trustRootNotice('Example CA R1', true), scepKeyNotice(true, false, 'ECDSA', { create: true, keyAlgorithm: 'ECDSA' })!,
        ];
        for (const text of all) {
            expect(words(text), text).toBeLessThanOrEqual(40);
            expect(text.toLowerCase()).not.toContain('signing ca');
        }
    });

    it('warn of SLH-DSA sizes only for an SLH-DSA key, and of post-quantum consoles for either CA', () => {
        expect(issuingCaSizeWarning('SLH-DSA')).toBe(ISSUING_CA_SLH_DSA_WARNING);
        expect(issuingCaSizeWarning('ML-DSA')).toBeNull();
        expect(issuingCaShowsConsoleWarning('ECDSA', { create: true, keyAlgorithm: 'ML-DSA' })).toBe(true);
        expect(issuingCaShowsConsoleWarning('ML-DSA', { create: false, keyAlgorithm: 'ECDSA' })).toBe(true);
        expect(issuingCaShowsConsoleWarning('ECDSA', { create: false, keyAlgorithm: 'ML-DSA' })).toBe(false);
        expect(page('pages/IssuingCaConfig.tsx')).toContain('{POST_QUANTUM_ROOT_CONSOLE_WARNING}');
        expect(POST_QUANTUM_ROOT_CONSOLE_WARNING).toBeTruthy();
    });

    it('say the validity is shortened only when it would outlive the root', () => {
        expect(validityClampNotice(30, 25)).toBe('Shortened to end with the root, after 25 years.');
        expect(validityClampNotice(5, 1)).toBe('Shortened to end with the root, after 1 year.');
        expect(validityClampNotice(10, 10)).toBeNull();
        expect(validityClampNotice(10, 25)).toBeNull();
    });

    it('name the CA that serves SCEP: the Issuing CA, or the root while the box is cleared', () => {
        expect(scepKeyNotice(true, false, 'RSA', { create: true, keyAlgorithm: 'ECDSA' })).toBe("SCEP needs an RSA CA. With this Issuing CA's key, SCEP stays off.");
        expect(scepKeyNotice(true, false, 'ECDSA', { create: false, keyAlgorithm: 'RSA' })).toBe("SCEP needs an RSA CA. With this root CA's key, SCEP stays off.");
        expect(scepKeyNotice(true, false, 'ECDSA', { create: true, keyAlgorithm: 'RSA' })).toBeNull();
        expect(scepKeyNotice(false, false, 'ECDSA', { create: true, keyAlgorithm: 'ECDSA' })).toBeNull();
        expect(scepKeyNotice(true, true, 'ML-DSA', { create: true, keyAlgorithm: 'ML-DSA' })).toBeNull();
    });

    it('tell people to trust the root, and mention the Issuing CA only when there is one', () => {
        expect(trustRootNotice('Example CA R1', true)).toBe("Trust the root CA certificate, Example CA R1, on the computers that will use this server. The Issuing CA's certificate doesn't need to be installed.");
        expect(trustRootNotice('Example CA R1', false)).toBe('Trust the root CA certificate, Example CA R1, on the computers that will use this server.');
        expect(rootCertificateUrl('http://ca.example.com:8080', 8080, 'example-ca-r1')).toBe('http://ca.example.com:8080/ca/example-ca-r1');
        expect(rootCertificateUrl('http://ca.example.com:8080', 0, 'example-ca-r1')).toBeNull();
    });
});

describe('the request', () => {
    it('carries the step as typed, the key spelled as the root key is', () => {
        expect(issuingCaRequest(issuing({ commonName: ' Example CA R1 S1 ' }))).toEqual({
            create: true, commonName: 'Example CA R1 S1', keyAlgorithm: 'ECDSA', keySize: '384', validityYears: 10,
        });
        expect(issuingCaRequest(issuing({ keyAlgorithm: 'ML-DSA', keySize: '87', validityYears: 5 }))).toEqual({
            create: true, commonName: 'Example Issuing CA 1', keyAlgorithm: 'ML-DSA-87', keySize: '87', validityYears: 5,
        });
        expect(issuingCaRequest(issuing({ keyAlgorithm: 'Ed25519', keySize: '' }))).toMatchObject({ keyAlgorithm: 'Ed25519', keySize: null });
        expect(issuingCaRequest(issuing({ keyAlgorithm: COMPOSITE_FAMILY, keySize: 'MLDSA65-ECDSA-P384-SHA512' })))
            .toMatchObject({ keyAlgorithm: 'MLDSA65-ECDSA-P384-SHA512', keySize: null });
    });

    it('is only create: false while the box is cleared', () => {
        expect(issuingCaRequest(issuing({ create: false, commonName: 'Kept for later' }))).toEqual({ create: false });
    });
});

describe('the wizard pages', () => {
    it('put the step after the root and before the administrator, ten steps in all', () => {
        const app = page('App.tsx');
        expect(app).toContain("const indicatorLabels = ['Organization', 'Root CA', 'Issuing CA', 'Admin', 'Security', 'Network', 'Web TLS', 'Review'];");
        expect(app).toContain('const TOTAL_STEPS = 10;');
        expect(app).toContain('const STEP_ISSUING_CA = 4;');
        expect(app).toContain('issuingCa: withOrganization(prev.issuingCa, prev.organization.orgName, org.orgName),');
        expect(app).toContain('issuingCa: withRootKey(data.issuingCa, rootCa),');
        expect(app).toContain('case STEP_ISSUING_CA: return !hasIssuingCaProblems(issuingCaProblems(data.issuingCa, data.rootCa));');
    });

    it('send the section, say on success which certificate to trust, and offer the step a refusal is about', () => {
        const review = page('pages/Review.tsx');
        expect(review).toContain('issuingCa: issuingCaRequest(issuingCa),');
        expect(review).toContain('trustRootNotice(trustName, made?.issuingCaCreated ?? issuingCa.create)');
        expect(review).toContain('rootCertificateUrl(httpBaseUrl, network.httpPort,');
        expect(review).toContain('onEditStep(fixStep)');
    });

    it('no longer say the root signs where the Issuing CA does', () => {
        expect(page('pages/WebTlsCertificate.tsx')).toContain(`{issuingCa ? "the Issuing CA's" : "your root CA's"} signing profile`);
        expect(page('pages/SecurityFeatures.tsx')).toContain('This applies to {issuerPhrase(issuingCa)} created here.');
    });
});
