import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    TEXT, algorithmLabel, caLongLivedClassical, caTags, familyLabel, formatCount, formatDay, instanceKeyAlgorithm, instanceKeyRows, isoDay,
    longLivedClassical, policyRuleLabels, policySentence, protocolState, readinessQuery, referenceHeader, referenceSentence, sealedSecretsSentence,
    storedKeyRows, summaryFigures, tlsSessionSummary, tlsSessionsSentence, wholeDate, type ReadinessReport, type TlsSession,
} from '@adminui/pages/postQuantumReadinessModel';

const words = (text: string): number => text.trim().split(/\s+/).length;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const counts = (total = 0, within1Year = 0, oneToThreeYears = 0, beyond3Years = 0, afterReferenceDate: number | null = null) =>
    ({ total, within1Year, oneToThreeYears, beyond3Years, afterReferenceDate });

/** A whole-instance report, as the API writes one. */
function report(over: Partial<ReadinessReport['summary']> = {}): ReadinessReport {
    return {
        schemaVersion: 1,
        generatedAt: '2026-12-03T12:00:00Z',
        scope: { visibility: 'instance', caId: null, spaceId: null },
        summary: {
            casClassical: 3, casPostQuantum: 1, casComposite: 1, casUnknown: 1, liveCertificatesClassical: 1200, liveCertificatesPostQuantum: 2,
            liveCertificatesUnknown: 2, classicalCertificatesBeyond3Years: 3, storedKeysRsaWrapped: 1, ...over,
        },
        cas: { basis: '', total: 6, classical: 3, postQuantum: 1, composite: 1, unknown: 1, items: [] },
        certificates: {
            basis: '', oneYearFrom: '2027-12-03T12:00:00Z', threeYearsFrom: '2029-12-03T12:00:00Z', referenceDate: '2027-06-01T00:00:00Z',
            referenceSource: 'sunsetRule', all: counts(), classical: counts(), postQuantum: counts(), unknown: counts(), bySubjectKey: [], bySigningAlgorithm: [],
        },
        storedKeys: { basis: '', awaitingRewrap: 2, onCertificates: 1, onRequests: 1, rsaWrapped: 1, wrapNotKnown: 1 },
        instanceKeys: { basis: '', items: [], sealedSecrets: { basis: '', onRecord: 2, underSignerKeyAlone: null } },
        sshCas: { basis: '', total: 0, classical: 0, items: [] },
        protocols: { basis: '', items: [] },
        algorithmPolicy: { basis: '', enforced: true, rules: [], earliestClassicalSunset: '2027-06-01T00:00:00Z', certificatesOutlivingClassicalSunset: 2 },
    };
}

describe('the figures at the top of the readiness page', () => {
    it('are the four of the roadmap, with a composite counted as post-quantum and named beside it', () => {
        const figures = summaryFigures(report());
        expect(figures.map((f) => f.key)).toEqual(['cas', 'certificates', 'longLived', 'storedKeys']);
        expect(figures[0]).toMatchObject({ label: 'CAs: classical / post-quantum', value: '3 / 2', sub: 'post-quantum includes composite: 1; not read: 1', tone: 'neutral' });
        expect(figures[1]).toMatchObject({ label: 'Live certificates: classical / post-quantum', value: '1,200 / 2', sub: 'not known: 2', tone: 'neutral' });
        expect(figures[2]).toMatchObject({ label: 'Classical certificates beyond 3 years', value: '3', tone: 'warn' });
        expect(figures[3]).toMatchObject({ label: 'Stored keys still RSA-wrapped', value: '1', tone: 'warn' });
    });

    it('are amber only where there is something to act on, and never any other color', () => {
        const calm = summaryFigures(report({ classicalCertificatesBeyond3Years: 0, storedKeysRsaWrapped: 0, casComposite: 0, casUnknown: 0, liveCertificatesUnknown: 0 }));
        expect(calm.map((f) => f.tone)).toEqual(['neutral', 'neutral', 'neutral', 'neutral']);
        expect(calm[0].sub).toBe('');
        expect(calm[1].sub).toBe('');
        expect(new Set(summaryFigures(report()).map((f) => f.tone))).toEqual(new Set(['neutral', 'warn']));
    });

    it('leave the stored keys out of a scoped view, which is not told the number', () => {
        expect(summaryFigures(report({ storedKeysRsaWrapped: null })).map((f) => f.key)).toEqual(['cas', 'certificates', 'longLived']);
    });
});

describe('a family and an algorithm as the page names them', () => {
    it('names each family, and says "Not known" for one it has no word for', () => {
        expect((['classical', 'postQuantum', 'composite', 'symmetric', 'unknown'] as const).map(familyLabel))
            .toEqual(['Classical', 'Post-quantum', 'Composite', 'Symmetric', 'Not known']);
        expect(familyLabel(null)).toBe('Not known');
        expect(familyLabel('something-new' as never)).toBe('Not known');
    });

    it('names a composite by both halves, from the report or from the name alone', () => {
        expect(algorithmLabel('MLDSA65-ECDSA-P384-SHA512', { postQuantumHalf: 'ML-DSA-65', classicalHalf: 'ECDSA P-384' })).toBe('ML-DSA-65 with ECDSA P-384');
        expect(algorithmLabel('MLDSA65-RSA3072-PSS-SHA512')).toBe('ML-DSA-65 with RSA 3072 PSS');
        expect(algorithmLabel('RSA 4096', { postQuantumHalf: null, classicalHalf: null })).toBe('RSA 4096');
        expect(algorithmLabel('Not recorded')).toBe('Not recorded');
        expect(algorithmLabel(null)).toBe('—');
    });

    it('writes a date in UTC, so a sunset date reads as the day it names, and a count with separators', () => {
        expect(formatDay('2030-01-01T00:00:00Z')).toBe('Jan 1, 2030');
        expect(formatDay('2029-12-31T23:59:59Z')).toBe('Dec 31, 2029');
        expect(formatDay(null)).toBe('—');
        expect(formatDay('nonsense')).toBe('—');
        expect(isoDay('2030-01-01T00:00:00Z')).toBe('2030-01-01');
        expect(isoDay(null)).toBe('');
        expect(formatCount(1234567)).toBe('1,234,567');
        expect(formatCount(0)).toBe('0');
        expect(formatCount(null)).toBe('—');
    });
});

describe('what is amber on the readiness page', () => {
    it('is a classical row with certificates beyond three years, and no other row', () => {
        expect(longLivedClassical({ family: 'classical', beyond3Years: 1 })).toBe(true);
        expect(longLivedClassical({ family: 'classical', beyond3Years: 0 })).toBe(false);
        for (const family of ['postQuantum', 'composite', 'unknown', 'symmetric'] as const)
            expect(longLivedClassical({ family, beyond3Years: 9 })).toBe(false);
    });

    it('is a classical CA whose certificate runs three years or more, and no other CA', () => {
        const three = '2029-12-03T12:00:00Z';
        expect(caLongLivedClassical({ family: 'classical', notAfter: '2049-01-01T00:00:00Z' }, three)).toBe(true);
        expect(caLongLivedClassical({ family: 'classical', notAfter: three }, three)).toBe(true);
        expect(caLongLivedClassical({ family: 'classical', notAfter: '2028-01-01T00:00:00Z' }, three)).toBe(false);
        expect(caLongLivedClassical({ family: 'classical', notAfter: null }, three)).toBe(false);
        expect(caLongLivedClassical({ family: 'composite', notAfter: '2049-01-01T00:00:00Z' }, three)).toBe(false);
        expect(caLongLivedClassical({ family: 'postQuantum', notAfter: '2049-01-01T00:00:00Z' }, three)).toBe(false);
    });

    it('is never red, and uses no color class but the warning one', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page).not.toMatch(/text-crit|bg-crit|border-crit/);
        expect(page).not.toMatch(/text-ok|bg-ok|bg-series|bg-info|text-info/);
        expect(page).not.toContain('dark:hover:text-gray-900');
        expect(source('pages/postQuantumReadinessModel.ts')).not.toMatch(/crit|'error'/);
    });
});

describe('the rows of the readiness tables', () => {
    it('tag a CA with what it is', () => {
        expect(caTags({ kind: 'root', isSystemSigning: true, enabled: true })).toEqual(['Root', 'System signing']);
        expect(caTags({ kind: 'intermediate', isSystemSigning: false, enabled: false })).toEqual(['Intermediate', 'Disabled']);
        expect(caTags({ kind: null, isSystemSigning: false, enabled: true })).toEqual([]);
    });

    it('say what a protocol is on this instance, with its count where one is given', () => {
        expect(protocolState({ state: 'enabled', count: 2, countOf: 'CAs that enable it' })).toBe('Enabled. CAs that enable it: 2');
        expect(protocolState({ state: 'enabled', count: 1234, countOf: 'Passkeys registered' })).toBe('Enabled. Passkeys registered: 1,234');
        expect(protocolState({ state: 'enabled', count: null, countOf: null })).toBe('Enabled');
        expect(protocolState({ state: 'disabled', count: 0, countOf: 'CAs that enable it' })).toBe('Disabled');
        // Switched off for the instance while a CA still has it on.
        expect(protocolState({ state: 'disabled', count: 1, countOf: 'CAs that enable it' })).toBe('Disabled. CAs that enable it: 1');
        expect(protocolState({ state: 'notMeasured', count: null, countOf: null })).toBe('Not measured by this report');
        expect(protocolState({ state: 'notVisible', count: 0, countOf: 'CA and SSH CA keys on a token' })).toBe('Not shown in this scope');
    });

    it('say what each kind of TLS connection negotiated, and never call an unknown group classical', () => {
        const session = (kind: string, over: Partial<TlsSession> = {}): TlsSession => ({
            kind, state: 'awaiting', protocol: null, cipherSuite: null, keyExchangeGroup: null, keyExchangeGroupNote: null, classification: null,
            observedAt: null, detail: null, ...over,
        });
        const observed = (kind: string, over: Partial<TlsSession> = {}): TlsSession => session(kind, {
            state: 'observed', protocol: 'TLS 1.3', cipherSuite: 'TLS_AES_256_GCM_SHA384', keyExchangeGroupNote: 'not exposed by the platform API',
            classification: 'notKnown', observedAt: '2026-12-04T10:00:00Z', ...over,
        });
        const sessions = [
            observed('console'), session('signer', { state: 'notInUse' }), observed('database'),
            session('smtp'), session('ldap', { state: 'notObservable' }), session('outboundHttp'),
        ];

        expect(protocolState({ state: 'measured', count: null, countOf: null, tlsSessions: sessions }))
            .toBe('Console: TLS 1.3, group not exposed. Signer: not in use. Database: TLS 1.3 (from the server\'s view), group not exposed.');
        expect(tlsSessionSummary(observed('signer', { keyExchangeGroup: 'X25519MLKEM768', keyExchangeGroupNote: null, classification: 'postQuantumHybrid' })))
            .toBe('TLS 1.3, X25519MLKEM768 (post-quantum hybrid)');
        expect(tlsSessionSummary(observed('console', { keyExchangeGroup: 'secp384r1', keyExchangeGroupNote: null, classification: 'classical' })))
            .toBe('TLS 1.3, secp384r1 (classical)');
        expect(tlsSessionSummary(observed('console', { keyExchangeGroup: '0x4242', keyExchangeGroupNote: 'a group number this version does not know' })))
            .toBe('TLS 1.3, 0x4242');
        expect(tlsSessionSummary(observed('console', { protocol: 'TLS 1.2', classification: 'classical' }))).toBe('TLS 1.2, classical');
        expect(tlsSessionSummary(session('database', { state: 'noTls' }))).toBe('no TLS');
        expect(tlsSessionSummary(session('ldap', { state: 'notObservable' }))).toBe('cannot be observed');
        // A kind outside the row's three is named once it has connected.
        expect(tlsSessionsSentence([session('console'), session('signer'), session('database', { state: 'noTls' }), observed('smtp'), session('ldap', { state: 'notObservable' })]))
            .toBe('Console: no connection yet. Signer: no connection yet. Database: no TLS. Mail server: TLS 1.3, group not exposed.');
        expect(protocolState({ state: 'notMeasured', count: null, countOf: null, tlsSessions: [session('console'), session('signer', { state: 'notInUse' }), session('database')] }))
            .toBe('Nothing measured yet. Console: no connection yet. Signer: not in use. Database: no connection yet.');
        expect(protocolState({ state: 'measured', count: null, countOf: null, tlsSessions: null })).toBe('Measured');
    });

    it('name the instance\'s keys, and say when an algorithm follows by rule or was not read', () => {
        const rows = instanceKeyRows([
            { key: 'systemSigningKey', algorithm: 'ECDSA P-384', family: 'classical', signedByAlgorithm: null, signedByFamily: null, notAfter: null, inUse: true, source: 'certificate', restsOnIt: 'x' },
            { key: 'somethingNew', algorithm: null, family: 'unknown', signedByAlgorithm: null, signedByFamily: null, notAfter: null, inUse: false, source: 'certificate', restsOnIt: 'y' },
        ]);
        expect(rows.map((r) => r.name)).toEqual(['System signing key', 'somethingNew']);
        expect(instanceKeyAlgorithm({ algorithm: 'ECDSA P-384', source: 'rule', inUse: true })).toBe('ECDSA P-384 (by rule)');
        expect(instanceKeyAlgorithm({ algorithm: 'ECDSA P-256', source: 'construction', inUse: false })).toBe('ECDSA P-256');
        expect(instanceKeyAlgorithm({ algorithm: null, source: 'certificate', inUse: false })).toBe('Not read');
    });

    it('lay the stored keys out as rows, with only the RSA-wrapped count able to be amber', () => {
        const rows = storedKeyRows({ basis: '', awaitingRewrap: 5, onCertificates: 3, onRequests: 2, rsaWrapped: 4, wrapNotKnown: 1 });
        expect(rows.map((r) => [r.label, r.count, r.warn])).toEqual([
            ['Awaiting the re-wrap', 5, false], ['Of those, on certificates', 3, false], ['Of those, on requests', 2, false],
            ['Still wrapped with RSA-OAEP', 4, true], ['Wrapping CA not on record', 1, false],
        ]);
        expect(storedKeyRows({ basis: '', awaitingRewrap: 0, onCertificates: 0, onRequests: 0, rsaWrapped: 0, wrapNotKnown: 0 }).some((r) => r.warn)).toBe(false);
    });

    it('label a policy rule, with "Now" for a forbidden algorithm', () => {
        expect(policyRuleLabels({ kind: 'forbidden', date: null, inEffect: true })).toEqual({ rule: 'Forbidden', date: 'Now', inEffect: 'Yes' });
        expect(policyRuleLabels({ kind: 'sunset', date: '2030-01-01T00:00:00Z', inEffect: false })).toEqual({ rule: 'Sunset', date: 'Jan 1, 2030', inEffect: 'No' });
    });
});

describe('the date the readiness page counts against', () => {
    it('adds a whole date to the scope query and nothing else', () => {
        expect(readinessQuery('', '')).toBe('');
        expect(readinessQuery('', '2030-01-01')).toBe('?outlives=2030-01-01');
        expect(readinessQuery('?caId=abc', '2030-01-01')).toBe('?caId=abc&outlives=2030-01-01');
        expect(readinessQuery('?spaceId=abc', '')).toBe('?spaceId=abc');
        expect(readinessQuery('?caId=abc', '2030-01')).toBe('?caId=abc');
        expect(readinessQuery('', '2030-01-01&caId=other')).toBe('');
    });

    it('asks nothing for the years a date box passes through while 2030 is typed', () => {
        expect(['0002-01-01', '0020-01-01', '0203-01-01', '2030-01-01'].map(wholeDate)).toEqual(['', '', '', '2030-01-01']);
        expect(wholeDate('')).toBe('');
        expect(readinessQuery('?caId=abc', '0203-01-01')).toBe('?caId=abc');
    });

    it('heads its column with the date, and has no such column without one', () => {
        expect(referenceHeader('2027-06-01T00:00:00Z')).toBe('Valid after Jun 1, 2027');
        expect(referenceHeader(null)).toBeNull();
    });

    it('says where the date came from', () => {
        expect(referenceSentence({ referenceDate: '2027-06-01T00:00:00Z', referenceSource: 'sunsetRule' }))
            .toBe('Counting certificates still valid after Jun 1, 2027, the earliest sunset date of a classical algorithm.');
        expect(referenceSentence({ referenceDate: '2035-01-01T00:00:00Z', referenceSource: 'request' }))
            .toBe('Counting certificates still valid after Jan 1, 2035, the date entered.');
        expect(referenceSentence({ referenceDate: null, referenceSource: 'none' }))
            .toBe('No date to count against: enter one, or set a sunset rule for a classical algorithm in Settings.');
    });
});

describe('the sentences under the readiness tables', () => {
    it('say how many classical certificates outlive their sunset, or that no rule names a classical algorithm', () => {
        expect(policySentence(report().algorithmPolicy))
            .toBe('Classical certificates that outlive their sunset: 2. The earliest sunset of a classical algorithm is Jun 1, 2027.');
        expect(policySentence({ ...report().algorithmPolicy, earliestClassicalSunset: null, certificatesOutlivingClassicalSunset: null }))
            .toBe('No sunset rule names a classical algorithm.');
        expect(policySentence({ ...report().algorithmPolicy, enforced: false }))
            .toBe('Classical certificates that outlive their sunset: 2. The earliest sunset of a classical algorithm is Jun 1, 2027. The certificate policy is switched off, so none of this is enforced at issuance.');
    });

    it('say how many sealed secrets rest on the system signing key, and the second number only when it is known', () => {
        expect(sealedSecretsSentence({ basis: '', onRecord: 6, underSignerKeyAlone: null }))
            .toBe('Sealed secrets on record: 6 (secret settings and CMP shared secrets). How many still rest on the system signing key alone was not read.');
        expect(sealedSecretsSentence({ basis: '', onRecord: 6, underSignerKeyAlone: 2 }))
            .toBe('Sealed secrets on record: 6 (secret settings and CMP shared secrets). Still sealed under a key derived from the system signing key alone: 2.');
    });
});

describe('the length and the wording of what the readiness page itself says', () => {
    const sections = [TEXT.cas, TEXT.bySubjectKey, TEXT.bySigningAlgorithm, TEXT.policy, TEXT.storedKeys, TEXT.instanceKeys, TEXT.ssh, TEXT.protocols];

    it('keeps the scoped notice between 20 and 40 words, and informational', () => {
        expect(words(TEXT.scopedNotice)).toBeGreaterThanOrEqual(20);
        expect(words(TEXT.scopedNotice)).toBeLessThanOrEqual(40);
        expect(source('pages/PostQuantumReadiness.tsx')).toContain('<InlineNotice notice={TEXT.scopedNotice} severity="info" />');
    });

    it('gives every table a title, one plain statement of what it counts and an empty state', () => {
        for (const section of sections) {
            expect(section.title.length).toBeGreaterThan(0);
            expect(words(section.says)).toBeLessThanOrEqual(30);
            expect(section.says.endsWith('.')).toBe(true);
            expect(section.empty.length).toBeGreaterThan(0);
        }
        expect(words(TEXT.intro)).toBeLessThanOrEqual(40);
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page.split('<DataTable<').length - 1).toBe(sections.length);
        expect(page.split('<Section title={TEXT.').length - 1).toBe(sections.length);
    });

    it('is spelled the American way', () => {
        const text = [TEXT.intro, TEXT.scopedNotice, TEXT.dateHint, ...sections.flatMap((s) => [s.title, s.says, s.empty]), source('pages/postQuantumReadinessModel.ts')].join(' ');
        expect(text).not.toMatch(/colour|behaviour|licence|enrolment|authoris|organis|recognis|favour|honour/i);
    });
});

describe('the place of the readiness page in the console', () => {
    it('sits beside Compliance, under the gate its API enforces, and is found by a search for what people call it', () => {
        // nav.ts reads the browser's address when it loads, so it is read here as text.
        const lines = source('nav.ts').split(/\r?\n/).map((l) => l.trim());
        const at = lines.findIndex((l) => l.startsWith("{ name: 'Post-Quantum Readiness',"));
        expect(lines[at]).toMatch(/^\{ name: 'Post-Quantum Readiness', path: '\/intel\/post-quantum', icon: '.', gate: CERT_VIEW, keywords: \[.*'pqc'.*'quantum'.*'classical'.*\] \},$/u);
        expect(lines[at - 1]).toMatch(/^\{ name: 'Compliance', path: '\/intel\/compliance',/);
        expect(lines.slice(0, at).reverse().find((l) => l.startsWith('title:'))).toBe("title: 'Certificates',");
    });

    it('has a route under the same gate and a tab title', () => {
        expect(source('App.tsx')).toContain('<Route path="/intel/post-quantum" element={<ProtectedRoute {...CERT_VIEW}><PostQuantumReadiness /></ProtectedRoute>} />');
        expect(source('components/TitleManager.tsx')).toContain("['/intel/post-quantum', 'Post-Quantum Readiness'],");
        expect(TEXT.title).toBe('Post-Quantum Readiness');
    });
});
