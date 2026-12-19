import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { crlDeltaText, crlFindings, crlLastRun, crlNextRunText, crlRowName, crlSchedulePath, crlTableDate, disableMessage, intervalPreset, overlapText, toTimeSpan } from '@adminui/pages/crlStatus';
import { listDate } from '@adminui/pages/listDisplay';
import { publicBaseUrlProblem, publicBaseUrlWarning } from '@adminui/pages/serviceUrlRules';
import { CRL_COLUMN_SIZES } from '@adminui/pages/distributionLayout';

const now = new Date('2026-12-16T12:00:00Z');
const row = (over: Record<string, unknown> = {}): any => ({
    caId: 'ca-1', caName: 'Root', caEnabled: true, crlServed: true, caCertificateId: 'cert-1', keyGeneration: null,
    scheduleId: 's-1', scheduleEnabled: true, fullScheduleCount: 1, hasDelta: false,
    crlNumber: 7, thisUpdate: '2026-12-16T06:00:00Z', nextUpdate: '2026-12-16T18:00:00Z', ...over,
});

describe('a CA\'s CRL', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('is named by its CA, and by its key when an earlier key still publishes after a re-key', () => {
        expect(crlRowName(row())).toBe('Root');
        expect(crlRowName(row({ keyGeneration: 1 }))).toBe('Root (key 1)');
    });

    it('needs nothing while its schedule is on and its CRL is current', () => {
        expect(crlFindings([row()], now)).toEqual([]);
    });

    it('is amber once its run is more than 10 minutes late, while the old CRL is still valid', () => {
        process.env.TZ = 'UTC';
        expect(crlFindings([row({ nextRunUtc: '2026-12-16T11:55:00Z' })], now)).toEqual([]);
        expect(crlFindings([row({ nextRunUtc: '2026-12-16T11:30:00Z' })], now).map((f) => [f.tone, f.text])).toEqual([
            ['warn', 'The CRL of Root was due Dec 16, 2026, 11:30 AM and is not signed yet; the current one runs out Dec 16, 2026, 06:00 PM'],
        ]);
    });

    it('is red once the published CRL has expired, whatever the schedule, and red comes first', () => {
        process.env.TZ = 'UTC';
        const findings = crlFindings([
            row({ caName: 'Off', caCertificateId: 'a', scheduleEnabled: false }),
            row({ caName: 'Failing', caCertificateId: 'b', nextUpdate: '2026-12-16T11:00:00Z' }),
        ], now);
        expect(findings.map((f) => [f.tone, f.text])).toEqual([
            ['crit', 'The CRL of Failing expired Dec 16, 2026, 11:00 AM'],
            ['warn', 'The CRL schedule of Off is off; its CRL runs out Dec 16, 2026, 06:00 PM'],
        ]);
    });

    it('says when the dialog turns a schedule off which CA, when its CRL runs out, and that revocations stop', () => {
        process.env.TZ = 'UTC';
        const text = disableMessage('Issuing CA', '2026-12-16T18:00:00Z', now);
        expect(text).toContain('No new CRL is signed for Issuing CA');
        expect(text).toContain('revocations stop reaching its CRL');
        expect(text).toContain('stays valid until Dec 16, 2026, 06:00 PM');
        expect(disableMessage('Issuing CA', '2026-12-16T10:00:00Z', now)).toContain('already ran out');
        expect(disableMessage('Issuing CA', null, now)).toContain('It has no published CRL.');
        expect(text.split(/\s+/).length).toBeLessThanOrEqual(45);
    });
});

describe('a schedule\'s interval and overlap', () => {
    it('names the intervals it knows and calls the rest custom', () => {
        expect(intervalPreset('0 */6 * * *')).toBe('0 */6 * * *');
        expect(intervalPreset(' 0  0 * * * ')).toBe('0 0 * * *');
        expect(intervalPreset('15 3 * * 1')).toBe('custom');
        expect(intervalPreset('')).toBe('custom');
    });

    it('reads the overlap in words, and parses what is typed', () => {
        expect(overlapText('01:00:00')).toBe('1 hour');
        expect(overlapText('01:30:00')).toBe('1 hour 30 minutes');
        expect(overlapText('1.00:00:00')).toBe('1 day');
        expect(overlapText('00:00:00')).toBe('None');
        expect(overlapText(null)).toBe('None');
        expect(overlapText('soon')).toBe('soon');
        expect(toTimeSpan('1h30m')).toBe('01:30:00');
        expect(toTimeSpan('45')).toBe('00:45:00');
        expect(toTimeSpan('')).toBe('00:00:00');
        expect(toTimeSpan('a while')).toBeNull();
    });
});

describe('a public base URL', () => {
    it('is refused as the server refuses it', () => {
        expect(publicBaseUrlProblem('')).toBeNull();
        expect(publicBaseUrlProblem('http://pki.example.com/pki')).toBeNull();
        expect(publicBaseUrlProblem('pki.example.com')).toMatch(/absolute URL/);
        expect(publicBaseUrlProblem('ftp://pki.example.com')).toMatch(/http:\/\/ or https:\/\//);
        expect(publicBaseUrlProblem('http://user@pki.example.com')).toMatch(/user name/);
        expect(publicBaseUrlProblem('http://pki.example.com?x=1')).toMatch(/query/);
        expect(publicBaseUrlProblem('http://pki.example.com#x')).toMatch(/fragment/);
    });

    it('is warned of when empty or https, and empty is fine where it inherits', () => {
        expect(publicBaseUrlWarning('')).toMatch(/no CRL, OCSP or CA certificate address/);
        expect(publicBaseUrlWarning('', 'inherit')).toBeNull();
        expect(publicBaseUrlWarning('https://pki.example.com')).toMatch(/^Use http/);
        expect(publicBaseUrlWarning('http://pki.example.com')).toBeNull();
    });
});

describe('the CRL tab of CA Distribution', () => {
    const page = readFileSync(fileURLToPath(new URL('../../../../modularca.adminui/src/pages/Distribution.tsx', import.meta.url)), 'utf8');

    it('says when a schedule runs next as a time, and its interval in a column of its own', () => {
        const at = '2026-12-16T12:30:00Z';
        expect(crlNextRunText(row({ nextRunUtc: at }), now)).toBe(listDate(at, now));
        expect(crlNextRunText(row({ nextRunUtc: at, scheduleEnabled: false }), now)).toBe('-');
        expect(crlNextRunText(row({ scheduleId: null, scheduleEnabled: null }), now)).toBe('-');
        expect(crlNextRunText(row({ nextRunUtc: at }), now)).not.toMatch(/^Every/);
        expect(page).toContain("key: 'interval', header: 'Interval'");
    });

    it('opens the side panel first, with the full page of a schedule only where there is one, and can be searched', () => {
        expect(crlSchedulePath(row())).toBe('/distribution/crl/s-1');
        expect(crlSchedulePath(row({ scheduleId: null }))).toBeNull();
        expect(page).toContain('renderDrawer={(r) => <CrlDrawer row={r} now={now} />}');
        expect(page).toContain('detailPath={crlSchedulePath}');
        const crlTable = page.slice(page.indexOf('tableId="distribution-crls"'), page.indexOf('<ConfirmModal', page.indexOf('tableId="distribution-crls"')));
        expect(crlTable).not.toContain('onRowClick=');
        expect(crlTable).toContain('findable');
    });

    it('shows a date of today as its time alone, with the whole value in the title, and other days in full', () => {
        const zone = process.env.TZ;
        process.env.TZ = 'UTC';
        try {
            expect(crlTableDate('2026-12-16T17:00:00Z', now)).toEqual({ text: '05:00 PM', title: 'Dec 16, 2026, 05:00 PM' });
            expect(crlTableDate('2026-12-17T17:00:00Z', now)).toEqual({ text: 'Dec 17, 2026, 05:00 PM' });
            expect(crlTableDate(null, now)).toEqual({ text: '-' });
        } finally {
            if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
        }
    });

    it('says in the side panel what the row lacks: the delta CRL and the last run', () => {
        const zone = process.env.TZ;
        process.env.TZ = 'UTC';
        try {
            expect(crlDeltaText(row({ deltaCrlNumber: 12, deltaNextUpdate: '2026-12-16T13:00:00Z' }), now)).toBe('No. 12, valid until Dec 16, 2026, 01:00 PM');
            expect(crlDeltaText(row(), now)).toBeNull();
            expect(crlLastRun(row(), now)).toBeNull();
            expect(crlLastRun(row({ lastRunUtc: '2026-12-16T11:00:00Z', lastRunResult: 'success' }), now)).toEqual({ text: 'Succeeded Dec 16, 2026, 11:00 AM', error: undefined, tone: 'ok' });
            expect(crlLastRun(row({ lastRunUtc: '2026-12-16T11:00:00Z', lastRunResult: 'failed', lastRunError: 'No key.' }), now)).toEqual({ text: 'Failed Dec 16, 2026, 11:00 AM', error: 'No key.', tone: 'crit' });
            // The server sends the error text only to a caller who manages the CA; the rest see that it failed.
            expect(crlLastRun(row({ lastRunUtc: '2026-12-16T11:00:00Z', lastRunResult: 'failed', lastRunError: null }), now)).toEqual({ text: 'Failed Dec 16, 2026, 11:00 AM', error: undefined, tone: 'crit' });
        } finally {
            if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
        }
    });

    it('offers Delta once one is published, packs left, and gives the schedule a switch going through the bulk request', () => {
        expect(page).toContain('row.deltaCrlNumber != null && <a href={`${API_BASE}/crl/${serial}/delta`}');
        expect(page).toContain("header: 'CRL no.'");
        // The table's frame fits its columns itself; the tab carries no width of its own.
        expect(page).not.toContain('max-w-[80rem]');
        const columns = page.slice(page.indexOf('const columns: DataTableColumn<CaCrlRow>[]'), page.indexOf('const bulkActions'));
        expect(columns.match(/\.\.\.CRL_COLUMN_SIZES\./g)).toHaveLength(9);
        expect(Object.values(CRL_COLUMN_SIZES).every((c) => c.grow === false)).toBe(true);
        expect(page).toContain("{ label: 'Turn On',");
        expect(page).toContain("{ label: 'Turn Off',");
        expect(page).toContain('if (!on) { setConfirmDisable([row]); return; }');
        expect(page).toContain('await setEnabled([row], true);');
        expect(page).toContain('mayChange(r)');
        expect(page).toContain('<CopyValue text={row.distributionPointUrl}');
    });
});
