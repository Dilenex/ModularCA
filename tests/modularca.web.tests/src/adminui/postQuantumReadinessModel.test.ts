import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
    TEXT, algorithmLabel, caLongLivedClassical, caTags, familyLabel, formatCount, formatDay, instanceKeyAlgorithm, instanceKeyRows, isoDay,
    longLivedClassical, policyRuleLabels, policySentence, protocolState, readinessQuery, referenceHeader, dateHintLine, sealedSecretsSentence,
    NO_VALUE, countedLine, instanceWide, pageIntro,
    storedKeyRows, summaryFigures, tlsSessionSummary, tlsSessionsSentence, wholeDate, type ReadinessReport, type TlsSession,
    keySignerRows, nextSteps, sectionLines, PQ_ANCHORS, type KeySignerCounts,
    pqcOnlyBeforeModeText, pqcOnlyBreachNotices, pqcOnlyBreachRows, pqcOnlyBreachScanSentence, pqcOnlyC14, pqcOnlyConsoleCertificateText,
    pqcOnlyScopeName, pqcOnlyScopeState, pqcOnlyStoppedReason, pqcOnlyStoppedRows, type PqcOnlyGroup, type PqcOnlyScope,
} from '@adminui/pages/postQuantumReadinessModel';
import { PQC_ONLY_N11 } from '@adminui/pages/pqcOnly';

const words = (text: string): number => text.trim().split(/\s+/).length;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const counts = (total = 0, within1Year = 0, oneToThreeYears = 0, beyond3Years = 0, afterReferenceDate: number | null = null) =>
    ({ total, within1Year, oneToThreeYears, beyond3Years, afterReferenceDate });

/** A whole-instance report, as the API writes one. */
function report(over: Partial<ReadinessReport['summary']> = {}): ReadinessReport {
    return {
        schemaVersion: 3,
        generatedAt: '2026-12-03T12:00:00Z',
        scope: { visibility: 'instance', caId: null, spaceId: null },
        summary: {
            casClassical: 3, casPostQuantum: 1, casComposite: 1, casUnknown: 1, liveCertificatesClassical: 1200, liveCertificatesPostQuantum: 2,
            liveCertificatesUnknown: 2, classicalCertificatesBeyond3Years: 3, storedKeysRsaWrapped: 1, ...over,
        },
        cas: { basis: '', total: 6, classical: 3, postQuantum: 1, composite: 1, unknown: 1, items: [] },
        certificates: {
            basis: '', oneYearFrom: '2027-12-03T12:00:00Z', threeYearsFrom: '2029-12-03T12:00:00Z', referenceDate: '2027-06-01T00:00:00Z',
            referenceSource: 'sunsetRule', all: counts(), classical: counts(), postQuantum: counts(), unknown: counts(), bySubjectKey: [], bySigningAlgorithm: [], byKeyAndSigner: [],
        },
        storedKeys: { basis: '', awaitingRewrap: 2, onCertificates: 1, onRequests: 1, rsaWrapped: 1, wrapNotKnown: 1 },
        instanceKeys: { basis: '', items: [], sealedSecrets: { basis: '', onRecord: 2, underSignerKeyAlone: null } },
        sshCas: { basis: '', total: 0, classical: 0, items: [] },
        protocols: { basis: '', items: [] },
        algorithmPolicy: { basis: '', enforced: true, rules: [], earliestClassicalSunset: '2027-06-01T00:00:00Z', certificatesOutlivingClassicalSunset: 2 },
    };
}

describe('the figures at the top of the readiness page', () => {
    it('are four, with a composite counted as post-quantum and named beside it', () => {
        const figures = summaryFigures(report());
        expect(figures.map((f) => f.key)).toEqual(['cas', 'certificates', 'longLived', 'storedKeys']);
        expect(figures[0]).toMatchObject({ label: 'CAs', value: '3 classical · 2 post-quantum', sub: 'post-quantum includes composite: 1; not read: 1', tone: 'neutral' });
        expect(figures[1]).toMatchObject({ label: 'Live certificates', value: '1,200 classical · 2 post-quantum', sub: 'not known: 2', tone: 'neutral' });
        // Each count carries its own word, so the figure reads without the order of a title.
        expect(figures[1].parts).toEqual([{ count: '1,200', label: 'classical' }, { count: '2', label: 'post-quantum' }]);
        expect(figures[2].parts).toBeUndefined();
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
        expect(algorithmLabel(null)).toBe('-');
    });

    it('writes a date in UTC, so a sunset date reads as the day it names, and a count with separators', () => {
        expect(formatDay('2030-01-01T00:00:00Z')).toBe('Jan 1, 2030');
        expect(formatDay('2029-12-31T23:59:59Z')).toBe('Dec 31, 2029');
        expect(formatDay(null)).toBe('-');
        expect(formatDay('nonsense')).toBe('-');
        expect(isoDay('2030-01-01T00:00:00Z')).toBe('2030-01-01');
        expect(isoDay(null)).toBe('');
        expect(formatCount(1234567)).toBe('1,234,567');
        expect(formatCount(0)).toBe('0');
        expect(formatCount(null)).toBe('-');
    });

    it('marks an empty value with the console\'s "-", never a long dash', () => {
        expect(NO_VALUE).toBe('-');
        expect(source('pages/PostQuantumReadiness.tsx')).not.toContain('—');
        expect(source('pages/postQuantumReadinessModel.ts')).not.toContain('—');
    });
});

describe('when the readiness report was counted', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('is the reader\'s local time as the console writes a time, without seconds', () => {
        process.env.TZ = 'America/Denver';
        expect(countedLine('2026-12-19T00:40:31Z'))
            .toBe('Counted Dec 18, 2026, 05:40 PM. A report is kept for up to one minute, so a change may take that long to show.');
        process.env.TZ = 'UTC';
        expect(countedLine('2026-12-19T00:40:31Z')).toMatch(/^Counted Dec 19, 2026, 12:40 AM\./);
        expect(countedLine('nonsense')).toMatch(/^Counted -\./);
    });

    it('leaves a whole sunset or reference day in UTC, so it names the same day wherever the reader is', () => {
        process.env.TZ = 'America/Denver';
        expect(formatDay('2030-01-01T00:00:00Z')).toBe('Jan 1, 2030');
        expect(source('pages/PostQuantumReadiness.tsx')).toContain('{countedLine(report.generatedAt)}');
        expect(source('pages/PostQuantumReadiness.tsx')).not.toContain('toLocaleString');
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

    it('is red only where a certificate breaks PQC Only, and uses no other color class but the warning one', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page.match(/text-crit|bg-crit|border-crit/g)).toEqual(['text-crit']);
        expect(page.match(/severity="error"/g)).toEqual(['severity="error"']);
        expect(page).toContain("sc.breaches > 0 ? 'text-crit font-semibold'");
        expect(page).not.toMatch(/text-ok|bg-ok|bg-series|bg-info|text-info/);
        expect(page).not.toContain('dark:hover:text-gray-900');
        expect(source('pages/postQuantumReadinessModel.ts')).not.toMatch(/text-crit|bg-crit|'error'/);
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
            ['Waiting to be re-encrypted', 5, false], ['Of those, on certificates', 3, false], ['Of those, on requests', 2, false],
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

    it('has one hint line, which says what the date does and where the date counted comes from', () => {
        expect(dateHintLine({ referenceDate: '2027-06-01T00:00:00Z', referenceSource: 'sunsetRule' }))
            .toBe('Left empty, it is Jun 1, 2027, the earliest sunset date of a classical algorithm.');
        expect(dateHintLine({ referenceDate: '2035-01-01T00:00:00Z', referenceSource: 'request' }))
            .toBe('Adds a column of the live certificates still valid after this date.');
        expect(dateHintLine({ referenceDate: null, referenceSource: 'none' }))
            .toBe('For a deadline, such as the day classical keys must be gone: adds a column of the live certificates still valid after it.');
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
    const sections = [TEXT.cas, TEXT.certificates, TEXT.policy, TEXT.storedKeys, TEXT.instanceKeys, TEXT.ssh, TEXT.protocols];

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
        expect(words(TEXT.introScoped)).toBeLessThanOrEqual(40);
        const page = source('pages/PostQuantumReadiness.tsx');
        // The PQC Only section adds one section with three tables of its own.
        expect(page.split('<DataTable<').length - 1).toBe(sections.length + 3);
        // Classical by Design folds to a line of its own instead of a Section; PQC Only is one.
        expect(page.match(/<Section (id=\{[^}]+\} )?title=\{TEXT\./g)!.length).toBe(sections.length);
    });

    it('is spelled the American way', () => {
        const text = [TEXT.intro, TEXT.introScoped, TEXT.scopedNotice, ...Object.values(TEXT.nextSteps), ...sections.flatMap((s) => [s.title, s.says, s.empty]), source('pages/postQuantumReadinessModel.ts')].join(' ');
        expect(text).not.toMatch(/colour|behaviour|licence|enrolment|authoris|organis|recognis|favour|honour/i);
    });
});

describe('the intro of the readiness page', () => {
    it('says "this instance" only when the page shows all of it', () => {
        const whole = { visibility: 'instance' as const, caId: null, spaceId: null };
        expect(instanceWide(false, whole)).toBe(true);
        expect(instanceWide(false, null)).toBe(true);
        expect(instanceWide(true, whole)).toBe(false);
        expect(instanceWide(false, { ...whole, caId: 'c' })).toBe(false);
        expect(instanceWide(false, { ...whole, spaceId: 's' })).toBe(false);
        expect(instanceWide(false, { ...whole, visibility: 'scoped' })).toBe(false);
        expect(pageIntro(true)).toMatch(/^What on this instance rests on/);
        expect(pageIntro(false)).toMatch(/^What in this scope rests on/);
    });

    it('opens Classical by Design from the verdict', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(TEXT.nextSteps.doneNote).toBe('What cannot move yet, and why, is under');
        expect(page).toContain('onClick={onShowProtocols}');
        expect(page).toContain('id={PQ_ANCHORS.protocols}');
        expect(PQ_ANCHORS.protocols).toBe('pq-classical-by-design');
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

/** A scope of the PQC Only group. */
function scope(over: Partial<PqcOnlyScope> = {}): PqcOnlyScope {
    return {
        spaceId: 'b', name: 'Lab', on: true, since: '2026-12-04T12:00:00Z', source: 'space', stoppedCaCount: 0, stoppedCas: [],
        classicalBeforeMode: 0, classicalBeforeModeLastExpiry: null, breaches: 0, breachItems: [], ...over,
    };
}

function group(scopes: PqcOnlyScope[]): PqcOnlyGroup {
    return {
        basis: '', anyOn: scopes.some((s) => s.on), scopes,
        consoleCertificate: { certificateId: 'c', serialNumber: '01', subject: 'CN=console.example.test', key: 'ECDSA P-256', caName: 'Lab Issuing', notAfter: '2027-03-01T12:00:00Z', issuedInMode: true },
        breachScan: { basis: '', enabled: true, lastRunAt: '2026-12-05T12:00:00Z' },
    };
}

describe('the PQC Only group of the readiness page', () => {
    it('says N13 and N11 as notices of 20 to 40 words, and C14 in red', () => {
        for (const text of [TEXT.pqcOnly.n13, TEXT.pqcOnly.n11, pqcOnlyC14(3, scope()), pqcOnlyC14(1, scope({ spaceId: null }))]) {
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
        }
        expect(TEXT.pqcOnly.n11).toBe(PQC_ONLY_N11);
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page).toContain('<InlineNotice notice={TEXT.pqcOnly.n13} severity="info" />');
        // One notice to the PQC Only card: N11 is said there as a plain sentence beside the console certificate.
        expect(page).not.toContain('<InlineNotice notice={TEXT.pqcOnly.n11}');
        expect(page).toContain('{TEXT.pqcOnly.n11} {pqcOnlyConsoleCertificateText(report.pqcOnly.consoleCertificate)}</p>');
        expect(page.split('<InlineNotice notice={TEXT.pqcOnly.').length - 1).toBe(1);
        expect(page).toContain('<InlineNotice notice={n.text} severity="error" />');
    });

    it('words C14 as the design does, for one certificate and for many', () => {
        expect(pqcOnlyC14(3, scope())).toBe("3 certificates issued in space 'Lab' since PQC Only was turned on are not post-quantum. This should not happen: report it, and revoke them unless you know why they exist.");
        expect(pqcOnlyC14(1, scope({ spaceId: null }))).toBe('1 certificate issued in the instance since PQC Only was turned on is not post-quantum. This should not happen: report it, and revoke it unless you know why it exists.');
    });

    it('raises C14 only for a scope in the mode with breaches', () => {
        const notices = pqcOnlyBreachNotices(group([scope({ spaceId: null, on: false, breaches: 2 }), scope({ breaches: 2 }), scope({ spaceId: 'c', breaches: 0 })]));
        expect(notices.map((n) => n.key)).toEqual(['b']);
        expect(pqcOnlyBreachNotices(undefined)).toEqual([]);
    });

    it('names each scope and its state', () => {
        expect(pqcOnlyScopeName(scope({ spaceId: null, name: 'instance' }))).toBe('Instance');
        expect(pqcOnlyScopeState(scope())).toBe('On since Dec 4, 2026');
        expect(pqcOnlyScopeState(scope({ source: 'instance' }))).toBe('On since Dec 4, 2026 (instance)');
        expect(pqcOnlyScopeState(scope({ spaceId: null, source: 'instance' }))).toBe('On since Dec 4, 2026');
        expect(pqcOnlyScopeState(scope({ on: false, since: null }))).toBe('Off');
        expect(pqcOnlyBeforeModeText(scope({ classicalBeforeMode: 1200, classicalBeforeModeLastExpiry: '2028-01-02T12:00:00Z' }))).toBe('1,200, the last expiring Jan 2, 2028');
        expect(pqcOnlyBeforeModeText(scope())).toBe('None');
        expect(pqcOnlyBeforeModeText(scope({ on: false }))).toBe('-');
    });

    it('lists the stopped CAs and the breaches of the scopes in the mode with their scope', () => {
        const stopped = { caId: 'x', name: 'Old Root', stopped: 'classicalKey' as const, key: 'RSA 4096', classicalAbove: null, enabled: true,
            notAfter: '2030-01-01T00:00:00Z', liveCertificates: 4, lastExpiry: '2027-01-01T00:00:00Z', ocspResponderNotAfter: null };
        const breach = { certificateId: 'k', serialNumber: '0A', subject: 'CN=x', detectedAt: '2026-12-05T02:00:00Z', description: 'Issued ...' };
        const g = group([scope({ stoppedCas: [stopped], breachItems: [breach], breaches: 1 }), scope({ spaceId: 'off', on: false, stoppedCas: [stopped] })]);
        expect(pqcOnlyStoppedRows(g).map((r) => r.scope)).toEqual(['Lab']);
        expect(pqcOnlyBreachRows(g).map((r) => r.key)).toEqual(['b-k']);
        expect(pqcOnlyStoppedReason(stopped)).toBe('Classical key');
        expect(pqcOnlyStoppedReason({ stopped: 'classicalChain', classicalAbove: 'CN=Old Root' })).toBe('Under a classical CA (CN=Old Root)');
    });

    it('says where the breaches come from and shows the console certificate', () => {
        expect(pqcOnlyBreachScanSentence({ basis: '', enabled: true, lastRunAt: '2026-12-05T12:00:00Z' })).toBe('Breaches are found by the compliance scan, last run Dec 5, 2026.');
        expect(pqcOnlyBreachScanSentence({ basis: '', enabled: true, lastRunAt: null })).toBe('Breaches are found by the compliance scan, which has not run yet.');
        expect(pqcOnlyBreachScanSentence({ basis: '', enabled: false, lastRunAt: null })).toContain('switched off');
        expect(pqcOnlyConsoleCertificateText(group([]).consoleCertificate!)).toBe('CN=console.example.test: ECDSA P-256 from Lab Issuing, expires Mar 1, 2027.');
    });
});

/** A report with nothing left to move: no classical CA or certificate, nothing waiting, nothing unread. */
function calm(over: Partial<ReadinessReport> = {}): ReadinessReport {
    const r = report({ casClassical: 0, casComposite: 0, casUnknown: 0, liveCertificatesClassical: 0, liveCertificatesUnknown: 0, classicalCertificatesBeyond3Years: 0, storedKeysRsaWrapped: 0 });
    return {
        ...r,
        storedKeys: { basis: '', awaitingRewrap: 0, onCertificates: 0, onRequests: 0, rsaWrapped: 0, wrapNotKnown: 0 },
        instanceKeys: { basis: '', items: [], sealedSecrets: { basis: '', onRecord: 2, underSignerKeyAlone: 0 } },
        ...over,
    };
}

const ca = (id: string, name: string, family: 'classical' | 'postQuantum' = 'classical') => ({
    id, name, label: null, spaceId: null, kind: 'root' as const, isSystemSigning: false, enabled: true, keyAlgorithm: 'RSA 4096', family,
    postQuantumHalf: null, classicalHalf: null, signedByAlgorithm: 'RSA 4096', signedByFamily: family, notAfter: null, liveCertificates: 0, keyStorage: 'File',
});

describe('the next steps at the top of the readiness page', () => {
    it('says nothing is left to move only when nothing is, and says so for a scope', () => {
        expect(nextSteps(calm())).toEqual({ headline: 'Nothing left to move', done: true, steps: [] });
        expect(nextSteps(calm({ scope: { visibility: 'scoped', caId: null, spaceId: null }, storedKeys: null, instanceKeys: null })))
            .toEqual({ headline: 'Nothing left to move in this scope', done: true, steps: [] });
    });

    it('never says nothing is left while the report is loading or did not load', () => {
        expect(nextSteps(null)).toMatchObject({ headline: 'Reading the report...', done: false, steps: [] });
        expect(nextSteps(null, true)).toMatchObject({ headline: 'Not known: the report did not load', done: false, steps: [] });
    });

    it('names a classical CA to re-key and links to its page, or lists several', () => {
        const one = nextSteps(calm({ summary: { ...calm().summary, casClassical: 1 }, cas: { ...calm().cas, items: [ca('a b', 'Old Root'), ca('p', 'New Root', 'postQuantum')] } }));
        expect(one.done).toBe(false);
        expect(one.steps).toEqual([{ key: 'cas', tone: 'warning', text: '1 classical CA: re-key it to a post-quantum key', to: '/authorities/manage/a%20b', linkText: 'Old Root' }]);
        const two = nextSteps(calm({ summary: { ...calm().summary, casClassical: 2 }, cas: { ...calm().cas, items: [ca('a', 'Root A'), ca('b', 'Root B')] } }));
        expect(two.steps[0]).toMatchObject({ text: '2 classical CAs: re-key them to a post-quantum key', to: '/authorities/manage', linkText: 'Certificate Authorities' });
        expect(two.steps[0].links).toEqual([{ text: 'Root A', to: '/authorities/manage/a' }, { text: 'Root B', to: '/authorities/manage/b' }]);
    });

    it('puts a breach of PQC Only first, in red, and never says nothing is left beside it', () => {
        const r = calm({
            summary: { ...calm().summary, liveCertificatesClassical: 3 },
            pqcOnly: group([scope({ breaches: 2 }), scope({ spaceId: 'off', on: false, breaches: 5 })]),
        });
        const next = nextSteps(r);
        expect(next.done).toBe(false);
        expect(next.steps.map((s) => [s.key, s.tone])).toEqual([['breaches', 'critical'], ['certificates', 'warning']]);
        expect(next.steps[0]).toMatchObject({ text: '2 certificates break PQC Only: revoke them', to: '/intel/compliance' });
    });

    it('says breaches are not looked for while PQC Only is on and the scan is off or has never run', () => {
        const off = group([scope()]);
        off.breachScan = { basis: '', enabled: false, lastRunAt: null };
        expect(nextSteps(calm({ pqcOnly: off })).steps).toEqual([
            { key: 'scan-off', tone: 'warning', text: 'The compliance scan is off, so breaches of PQC Only are not looked for: turn it on', to: '/settings?tab=Certificates', linkText: 'Compliance Scan in Settings' },
        ]);
        const never = group([scope()]);
        never.breachScan = { basis: '', enabled: true, lastRunAt: null };
        expect(nextSteps(calm({ pqcOnly: never })).steps.map((s) => [s.key, s.tone])).toEqual([['scan-never', 'unknown']]);
        // With the mode off everywhere there is nothing a breach could break.
        const modeOff = group([scope({ on: false, since: null })]);
        modeOff.breachScan = { basis: '', enabled: false, lastRunAt: null };
        expect(nextSteps(calm({ pqcOnly: modeOff })).done).toBe(true);
        expect(nextSteps(calm({ pqcOnly: group([scope()]) })).done).toBe(true);
    });

    it('lists stored keys and sealed secrets that wait, and what could not be read', () => {
        const r = calm({
            summary: { ...calm().summary, casUnknown: 1, liveCertificatesUnknown: 2 },
            storedKeys: { basis: '', awaitingRewrap: 3, onCertificates: 2, onRequests: 1, rsaWrapped: 3, wrapNotKnown: 0 },
            instanceKeys: {
                basis: '', sealedSecrets: { basis: '', onRecord: 4, underSignerKeyAlone: null },
                items: [{ key: 'systemSigningKey', algorithm: null, family: 'unknown', signedByAlgorithm: null, signedByFamily: null, notAfter: null, inUse: true, source: 'certificate', restsOnIt: '' },
                    { key: 'webTlsKey', algorithm: null, family: 'unknown', signedByAlgorithm: null, signedByFamily: null, notAfter: null, inUse: false, source: 'certificate', restsOnIt: '' }],
            },
        });
        const next = nextSteps(r);
        expect(next.done).toBe(false);
        expect(next.steps.map((s) => [s.key, s.tone])).toEqual([
            ['stored-keys', 'warning'], ['cas-unknown', 'unknown'], ['certificates-unknown', 'unknown'], ['instance-key-systemSigningKey', 'unknown'], ['sealed-unknown', 'unknown'],
        ]);
        expect(next.steps[0]).toMatchObject({ text: '3 stored keys are waiting to be re-encrypted: the next start of the node does it while the signer is unlocked', to: '/audit?actionType=StoredKeyRewrapRun' });
        expect(next.steps[3]).toMatchObject({ text: 'The system signing key could not be read', to: `#${PQ_ANCHORS.instanceKeys}` });
        const sealed = nextSteps(calm({ instanceKeys: { basis: '', items: [], sealedSecrets: { basis: '', onRecord: 4, underSignerKeyAlone: 1 } } }));
        expect(sealed.steps).toEqual([expect.objectContaining({ key: 'sealed-secrets', tone: 'warning', to: '/audit?actionType=SealedSecretResealRun' })]);
    });

    it('keeps each step short, plainly worded and American', () => {
        const r = calm({
            summary: { ...calm().summary, casClassical: 2, casUnknown: 1, liveCertificatesClassical: 1200, liveCertificatesUnknown: 1 },
            storedKeys: { basis: '', awaitingRewrap: 1, onCertificates: 1, onRequests: 0, rsaWrapped: 1, wrapNotKnown: 0 },
            pqcOnly: group([scope({ breaches: 1 })]),
        });
        const steps = nextSteps(r).steps;
        expect(steps.length).toBeGreaterThan(4);
        for (const step of steps) {
            expect(words(step.text), step.text).toBeLessThanOrEqual(30);
            expect(step.text).not.toMatch(/colour|behaviour|licence|enrolment|authoris|organis|roadmap/i);
        }
        expect(steps.find((s) => s.key === 'certificates')!.text).toBe("1,200 live certificates are classical: reissue them under a post-quantum CA with Bulk Reissue, on each CA's page");
    });
});

describe('the sections that shrink to one line', () => {
    it('shrink when they have nothing to report, and stay whole otherwise', () => {
        const quiet = calm({ cas: { ...calm().cas, items: [] }, pqcOnly: group([scope({ on: false, since: null })]) });
        expect(sectionLines(quiet)).toEqual({
            pqcOnly: 'off for the instance and every space in view', cas: 'none in this scope', certificates: 'none in this scope',
            policy: 'no forbidden algorithm and no sunset rule', storedKeys: 'none waiting to be re-encrypted', ssh: 'none in this scope',
        });
        const busy = report();
        busy.cas.items = [ca('a', 'Root')];
        busy.certificates.all = counts(4, 1, 1, 2);
        busy.algorithmPolicy.rules = [{ kind: 'forbidden', algorithm: 'SHA1WithRSA', family: 'classical', date: null, inEffect: true, liveCertificatesAfter: null }];
        busy.sshCas.items = [{ keyType: 'ssh-ed25519', algorithm: 'Ed25519', family: 'classical', count: 1, enabled: 1 }];
        busy.pqcOnly = group([scope()]);
        expect(sectionLines(busy)).toEqual({ pqcOnly: null, cas: null, certificates: null, policy: null, storedKeys: null, ssh: null });
        // A scoped view has no stored keys to speak of, so it has no line for them either.
        expect(sectionLines(calm({ storedKeys: null })).storedKeys).toBeNull();
    });

    it('shows one certificate table, by key and the key that signed it', () => {
        const row: KeySignerCounts = { ...counts(3, 0, 1, 2), algorithm: 'ML-DSA-65', family: 'postQuantum', postQuantumHalf: null, classicalHalf: null,
            signedByAlgorithm: 'RSA 4096', signedByFamily: 'classical', signedByPostQuantumHalf: null, signedByClassicalHalf: null, exposure: 'classical' };
        expect(keySignerRows({ byKeyAndSigner: [row] })).toEqual([row]);
        expect(keySignerRows({})).toEqual([]);
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page).toContain("header: 'Signed With'");
        expect(page).not.toContain('by-key');
        expect(page).not.toContain('by-signer');
        // The date box sits on the certificate table's header, with one label and one hint line.
        const section = page.slice(page.indexOf('title={TEXT.certificates.title} says={TEXT.certificates.says}'));
        expect(section.indexOf('headerControls=')).toBeGreaterThan(-1);
        expect(section.indexOf('headerControls=')).toBeLessThan(section.indexOf('id="pq-outlives"'));
        expect(page.match(/htmlFor="pq-outlives"/g)).toHaveLength(1);
        expect(page.match(/<FieldHint/g)).toHaveLength(1);
        expect(page).toContain('{dateHintLine(report.certificates)}');
        expect(page).not.toContain('referenceSentence');
    });

    it('lists the stopped CAs and the breaches only when there are some, and leaves out an empty SSH section', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        expect(page).toContain('{pqcOnlyStoppedRows(report.pqcOnly).length > 0 && (');
        expect(page).toContain('{pqcOnlyBreachRows(report.pqcOnly).length > 0 && (');
        expect(page).not.toContain('none.</span>');
        expect(page).toContain("['ssh', !lines.ssh && (");
        expect(page).not.toContain('title={TEXT.ssh.title} text={lines.ssh}');
    });

    it('shows each table\'s title once, packs the tables left and keeps the counts close', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        // A section's title is a heading above its table, not a card around the table's own frame.
        expect(page).not.toContain('<div className="p-4">{children}</div>');
        // The table's frame fits its columns itself, and the date field is a header control, not "+ New".
        expect(page).not.toContain('TABLE_FRAME');
        expect(page).toContain('headerControls={(');
        expect(page).not.toContain('toolbarAction');
        // Every column of a section's table keeps its width but the main one (the card's title),
        // which takes the room the frame has past the others, so the last column ends at its edge.
        const columns = page.split(/\r?\n/).filter((l) => /\{ key: '[^']+', header: /.test(l));
        expect(columns.length).toBeGreaterThan(30);
        for (const line of columns) {
            if (line.includes('flex: true')) expect(line, line).toContain("card: 'title'");
            else expect(line, line).toContain('grow: false');
        }
        expect(columns.filter((l) => l.includes('flex: true'))).toHaveLength((page.match(/<DataTable</g) ?? []).length);
    });

    it('names no internal plan item, and words the key columns as agreed', () => {
        const page = source('pages/PostQuantumReadiness.tsx');
        const model = source('pages/postQuantumReadinessModel.ts');
        for (const text of [page, model]) {
            expect(text).not.toMatch(/roadmap/i);
            expect(text).not.toMatch(/\bQ\d+\.\d+/);
        }
        // What a key protects is a paragraph, in the row's details rather than a column of its own.
        expect(page).not.toContain("header: 'What It Protects'");
        expect(page).toMatch(/renderExpanded=\{\(k\) => \([\s\S]*?What it protects[\s\S]*?\{k\.restsOnIt\}/);
        expect(storedKeyRows({ basis: '', awaitingRewrap: 1, onCertificates: 1, onRequests: 0, rsaWrapped: 0, wrapNotKnown: 0 })[0].label).toBe('Waiting to be re-encrypted');
    });
});
