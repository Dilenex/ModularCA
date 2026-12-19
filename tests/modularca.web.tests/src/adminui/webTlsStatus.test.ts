import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    ROOT_SIGNED_NOTE, certificateFileName, colonised, expiryBadge, issuerLine, issuerNote, keyDisplay, keyLine, keySizeLabel, renewalSummary, signingProfileOptions,
    subjectFields, windowText, type WebTlsRenewalState,
} from '@adminui/pages/webTlsStatus';

/**
 * The current-certificate card of the Web TLS page and the signing profile list of its reissue
 * form. The renewal sentences follow the server's reading of the scheduled renewal job
 * (TlsRenewalJob.Outlook), one per state it reports.
 */
const words = (text: string): number => text.trim().split(/\s+/).length;
const page = (path: string): string => readFileSync(resolve(__dirname, '../../../..', path), 'utf8');
const fmt = (iso: string | null | undefined) => (iso ? `<${iso}>` : '-');

describe('the expiry badge', () => {
    it('shows whole days, rounded down', () => {
        expect(expiryBadge(394.9, false).label).toBe('394 days');
        expect(expiryBadge(1.99, false).label).toBe('1 day');
        expect(expiryBadge(0.4, false).label).toBe('0 days');
    });

    it('is red at 7 days or fewer and amber at 30 or fewer, on the whole number it shows', () => {
        expect(expiryBadge(7, false).tone).toBe('crit');
        expect(expiryBadge(7.9, false)).toEqual({ label: '7 days', tone: 'crit' });
        expect(expiryBadge(8, false).tone).toBe('warn');
        expect(expiryBadge(30, false).tone).toBe('warn');
        expect(expiryBadge(30.9, false)).toEqual({ label: '30 days', tone: 'warn' });
        expect(expiryBadge(31, false).tone).toBe('ok');
        expect(expiryBadge(0, false).tone).toBe('crit');
    });

    it('says EXPIRED in red once the certificate has expired', () => {
        expect(expiryBadge(-1, true)).toEqual({ label: 'EXPIRED', tone: 'crit' });
        expect(expiryBadge(5, true)).toEqual({ label: 'EXPIRED', tone: 'crit' });
    });
});

describe('what the size of a key is called', () => {
    it('is a parameter set for ML-DSA, a curve for ECDSA and a key size for RSA', () => {
        expect(keySizeLabel('ML-DSA')).toBe('Parameter set');
        expect(keySizeLabel('ML-DSA-65')).toBe('Parameter set');
        expect(keySizeLabel('ECDSA')).toBe('Curve');
        expect(keySizeLabel('RSA')).toBe('Key Size');
        expect(keySizeLabel(null)).toBe('Key Size');
    });

    it('is shown on the card in the vocabulary of the key', () => {
        expect(keyDisplay('ML-DSA-65', '0')).toEqual({ algorithm: 'ML-DSA', sizeLabel: 'Parameter set', size: 'ML-DSA-65' });
        expect(keyDisplay('ECDSA', 'P-384')).toEqual({ algorithm: 'ECDSA', sizeLabel: 'Curve', size: 'P-384' });
        expect(keyDisplay('ECDSA', '256')).toEqual({ algorithm: 'ECDSA', sizeLabel: 'Curve', size: 'P-256' });
        expect(keyDisplay('RSA', '3072')).toEqual({ algorithm: 'RSA', sizeLabel: 'Key Size', size: '3072 bits' });
        expect(keyDisplay('RSA', null)).toEqual({ algorithm: 'RSA', sizeLabel: 'Key Size', size: '-' });
        expect(keyDisplay(null, '256')).toBeNull();
        expect(keyDisplay('', null)).toBeNull();
    });
});

describe('the subject on the card', () => {
    it('lists the common name always and the other fields only when they are set', () => {
        expect(subjectFields({ commonName: 'console.test', organization: 'Acme', organizationalUnit: '', locality: null, state: '  ', country: 'US' }))
            .toEqual([
                { label: 'Common Name (CN)', value: 'console.test' },
                { label: 'Organization (O)', value: 'Acme' },
                { label: 'Country (C)', value: 'US' },
            ]);
        expect(subjectFields({})).toEqual([{ label: 'Common Name (CN)', value: '-' }]);
    });
});

describe('the signing profile list of the reissue form', () => {
    const profiles = [{ id: 'AAAA', name: 'Web TLS Root' }, { id: 'bbbb', name: 'Issuing CA' }, { id: 'cccc', name: null }];

    it('lists the current profile once, first and marked, with its own id', () => {
        const options = signingProfileOptions(profiles, 'aaaa', 'Web TLS Root');
        expect(options).toEqual([
            { value: 'aaaa', label: 'Web TLS Root (current)' },
            { value: 'bbbb', label: 'Issuing CA' },
            { value: 'cccc', label: 'cccc' },
        ]);
        expect(options.filter((o) => o.label.startsWith('Web TLS Root'))).toHaveLength(1);
    });

    it('still offers the current profile when the list does not hold it or the server names none', () => {
        expect(signingProfileOptions(profiles, 'dddd', 'Elsewhere')[0]).toEqual({ value: 'dddd', label: 'Elsewhere (current)' });
        expect(signingProfileOptions([], null, null)).toEqual([{ value: '', label: 'Unknown profile (current)' }]);
        expect(signingProfileOptions(profiles, 'bbbb', null)[0]).toEqual({ value: 'bbbb', label: 'Issuing CA (current)' });
    });

    it('is the list the page renders, with no separate "Current" entry', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain('signingProfileOptions(signingProfiles, status?.signingProfileId, status?.signingProfileName)');
        expect(source).not.toContain('<option value="">Current (');
    });
});

describe('the renewal line', () => {
    const base = { renewalWindow: 'P30D', renewalCheckSchedule: '0 5 * * *', httpsMode: 'SelfIssued' };

    it('gives the date from which the certificate renews and the check expected to renew it', () => {
        const r = renewalSummary({ ...base, renewalState: 'Scheduled', renewalDueAt: 'due', renewalNextCheckAt: 'next' }, fmt);
        expect(r).toEqual({
            tone: 'muted',
            text: 'Renews automatically on or after <due>, 30 days before it expires, at the first scheduled check (expected <next>).',
        });
    });

    it('says when the certificate is inside its window and what a failed renewal looks like', () => {
        const r = renewalSummary({ ...base, renewalState: 'Due', renewalDueAt: 'due', renewalNextCheckAt: 'next' }, fmt)!;
        expect(r.tone).toBe('info');
        expect(r.text).toBe('In its renewal window since <due>. The next scheduled check (expected <next>) renews it. If this certificate is still in service after that, the renewal failed and administrators were notified.');
    });

    it('says plainly when the mode means the certificate is not renewed', () => {
        const r = renewalSummary({ ...base, httpsMode: 'Custom', renewalState: 'NotSelfIssued' }, fmt)!;
        expect(r.tone).toBe('muted');
        expect(r.text).toBe('Not renewed automatically. The scheduled renewal renews only a certificate this CA issues for the console (HTTPS mode SelfIssued), and the mode is Custom.');
    });

    it('warns in amber when a renewal the mode allows cannot happen', () => {
        const expected: Record<string, string> = {
            NoRecord: 'Not renewed automatically. The scheduled renewal needs a database record of this certificate that names its signing profile, finds none, and skips it with a warning in the log.',
            ScheduleOff: 'Not renewed automatically. The Web TLS renewal check schedule is empty, which turns the scheduled check off.',
            ScheduleInvalid: 'Not renewed automatically. The Web TLS renewal check schedule "0 5 * * *" is not a valid cron expression, so the scheduled check never runs.',
            WindowInvalid: 'Not renewed automatically. The renewal window "P30D" is not an ISO 8601 duration such as P30D, so every scheduled check fails.',
        };
        for (const [state, text] of Object.entries(expected)) {
            expect(renewalSummary({ ...base, renewalState: state as WebTlsRenewalState }, fmt)).toEqual({ tone: 'warn', text });
        }
    });

    it('keeps every sentence to the length of a console notice, and says nothing for a server that does not report it', () => {
        const states: WebTlsRenewalState[] = ['Scheduled', 'Due', 'NotSelfIssued', 'NoRecord', 'ScheduleOff', 'ScheduleInvalid', 'WindowInvalid'];
        for (const state of states) {
            const r = renewalSummary({ ...base, renewalState: state, renewalDueAt: '2027-01-03T05:00:00Z', renewalNextCheckAt: '2027-01-03T05:00:00Z' }, () => 'Jan 3, 2027, 05:00 AM')!;
            expect(words(r.text), r.text).toBeGreaterThanOrEqual(15);
            expect(words(r.text), r.text).toBeLessThanOrEqual(40);
        }
        expect(renewalSummary({ ...base }, fmt)).toBeNull();
        expect(renewalSummary({ ...base, renewalState: null }, fmt)).toBeNull();
    });

    it('writes a window of days as words and any other as written', () => {
        expect(windowText('P30D')).toBe('30 days');
        expect(windowText('P1D')).toBe('1 day');
        expect(windowText('P1M')).toBe('P1M');
        expect(windowText(null)).toBe('');
    });
});

describe('the fingerprint and the downloads', () => {
    it('groups the fingerprint in pairs as openssl prints it', () => {
        expect(colonised('AB12CD')).toBe('AB:12:CD');
    });

    it('names the files after the common name', () => {
        expect(certificateFileName('console.test')).toBe('console.test');
        expect(certificateFileName('my console/1')).toBe('my_console_1');
        expect(certificateFileName(null)).toBe('web-tls');
    });

    it('downloads through the certificate endpoints of Leaf Certificates and links to the certificate there', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain('`/api/v1/admin/certificates/${status.serialNumber}/${path}`');
        expect(source).toContain('to={`/certificates/${status.serialNumber}`}');
    });
});

describe('the reissue form', () => {
    it('says once, before the form opens and again at the confirmation, that the current certificate is revoked', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source.match(/as Superseded/g)).toHaveLength(2);
        expect(source).not.toContain('The previous certificate is automatically revoked as Superseded.');
        expect(source).toContain('{breakBetweenPairs(colonised(status.sha256Fingerprint))}');
    });

    it('stays closed until Reissue… is clicked, and Cancel closes it', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain('const [open, setOpen] = useState(false);');
        expect(source).toContain('{!open ? (');
        expect(source).toContain('Reissue…');
        expect(source).toContain('onClick={cancel}');
        // The card fills its place on the card layout, and the form inside it lays out by the card's width.
        expect(source).toContain("const cardClass = '@container bg-raised border border-line rounded-lg';");
        expect(source).toContain('className={`${cardClass} p-6 space-y-4`}');
    });
});

describe('the key on one line', () => {
    it('names an ML-DSA key once, by its parameter set', () => {
        expect(keyLine('ML-DSA-65', '0')).toBe('ML-DSA-65');
        expect(keyLine('ML-DSA-87', null)).toBe('ML-DSA-87');
    });

    it('names the family and the size of a classical key', () => {
        expect(keyLine('ECDSA', 'P-384')).toBe('ECDSA P-384');
        expect(keyLine('ECDSA', '256')).toBe('ECDSA P-256');
        expect(keyLine('RSA', '3072')).toBe('RSA 3072 bits');
        expect(keyLine('RSA', null)).toBe('RSA');
        expect(keyLine(null, '256')).toBeNull();
    });

    it('is the one key line of the card', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain('<Field label="Key">');
        expect(source).not.toContain('label="Key Algorithm">{key');
    });
});

describe('the issuer line', () => {
    it('links to the CA of this instance that issued the certificate', () => {
        expect(issuerLine({ issuerName: 'Issuing CA', issuerCaId: 'c1/x', issuerIsRoot: false })).toEqual({ name: 'Issuing CA', to: '/authorities/manage/c1%2Fx' });
    });

    it('names an issuer that is no CA of this instance without a link', () => {
        expect(issuerLine({ issuerName: 'Public CA', issuerCaId: null })).toEqual({ name: 'Public CA', to: null });
        expect(issuerLine({})).toEqual({ name: '-', to: null });
    });

    it('notes a root that signs the certificate directly, and nothing else', () => {
        expect(issuerNote({ issuerCaId: 'c1', issuerIsRoot: true })).toBe(ROOT_SIGNED_NOTE);
        expect(issuerNote({ issuerCaId: 'c1', issuerIsRoot: false })).toBeNull();
        expect(issuerNote({ issuerCaId: null, issuerIsRoot: true })).toBeNull();
        expect(words(ROOT_SIGNED_NOTE)).toBeGreaterThanOrEqual(20);
        expect(words(ROOT_SIGNED_NOTE)).toBeLessThanOrEqual(40);
        expect(ROOT_SIGNED_NOTE).toMatch(/intermediate CA is the usual choice/);
    });

    it('is shown on the card, the note as information', () => {
        const source = page('modularca.adminui/src/pages/WebTlsManagement.tsx');
        expect(source).toContain('<Field label="Issuer">');
        expect(source).toContain('{rootNote && <InlineNotice severity="info" notice={rootNote} />}');
    });
});
