import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    ACCEPT_REASON_MAX, FINDING_STATES, FINDING_TYPES, acceptBody, acceptError, acceptanceLines, emptyFindingsText, findingTypeLabel,
    findingsQuery, inScopeSentence, lastScanLine, linkParts, rowAction,
} from '@adminui/pages/complianceView';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8');
const words = (text: string) => text.trim().split(/\s+/).length;

describe('the Compliance findings list', () => {
    it('offers Open, Accepted and Closed, in that order, and asks the server for one state', () => {
        expect(FINDING_STATES.map((s) => s.key)).toEqual(['open', 'accepted', 'closed']);
        expect(findingsQuery({ state: 'open', severity: '', type: '', page: 1, pageSize: 25, sort: '' }))
            .toBe('state=open&page=1&pageSize=25');
        expect(findingsQuery({ state: 'accepted', severity: 'Critical', type: 'WeakKey', page: 3, pageSize: 50, sort: '-detectedAt' }))
            .toBe('state=accepted&severity=Critical&type=WeakKey&page=3&pageSize=50&sort=-detectedAt');
    });

    it('names every finding type the scan raises, and shows an unknown one as it came', () => {
        const server = source('ModularCA.Core/Services/SchedulerJobs/ComplianceScanJob.cs');
        for (const declared of server.matchAll(/internal const string \w+Type = "(\w+)";/g))
            expect(FINDING_TYPES.map((t) => t.type)).toContain(declared[1]);
        expect(FINDING_TYPES.map((t) => t.type)).toContain('PqcOnlyBreach');
        expect(findingTypeLabel('ExpiringWithoutRenewal')).toBe('Expiring, no renewal');
        expect(findingTypeLabel('RetiredCheck')).toBe('RetiredCheck');
    });

    it('names the review flag a revocation raises, with the type the server writes', () => {
        const server = source('ModularCA.Core/Services/RenewalFlags.cs');
        const declared = server.match(/public const string FindingType = "(\w+)";/)?.[1];
        expect(declared).toBe('RenewedFromRevoked');
        expect(findingTypeLabel(declared!)).toBe('Renewed from a revoked certificate');
        const sameKey = server.match(/public const string SameKeyType = "(\w+)";/)?.[1];
        expect(sameKey).toBe('SharesCompromisedKey');
        expect(findingTypeLabel(sameKey!)).toBe('Shares a compromised key');
    });

    it('offers Accept on an open finding, Reopen on an accepted one and nothing on a closed one', () => {
        expect(rowAction('open')).toBe('accept');
        expect(rowAction('accepted')).toBe('reopen');
        expect(rowAction('closed')).toBeNull();
    });

    it('says who accepted a finding, when, until when and why', () => {
        expect(acceptanceLines({ acceptedAt: null, acceptedByUsername: null, acceptReason: null, acceptedUntil: null })).toEqual([]);
        const lines = acceptanceLines({ acceptedAt: '2026-12-16T12:00:00Z', acceptedByUsername: 'operator', acceptReason: 'Lab only', acceptedUntil: null });
        expect(lines.map((l) => l.label)).toEqual(['Accepted by', 'Accepted on', 'Until', 'Reason']);
        expect(lines[0].value).toBe('operator');
        expect(lines[2].value).toBe('No end date');
        expect(lines[3].value).toBe('Lab only');
        expect(acceptanceLines({ acceptedAt: '2026-12-16T12:00:00Z', acceptedByUsername: 'operator', acceptReason: 'x', acceptedUntil: '2027-03-01T12:00:00Z' })[2].value)
            .toBe('Mar 1, 2027');
    });
});

describe('the last-scan line', () => {
    it('is an amber notice when the scan is off, a cyan one when it has not run, amber when it failed, and a plain line otherwise', () => {
        expect(lastScanLine({ enabled: false, lastRunAt: null, lastResult: null }).severity).toBe('warning');
        expect(lastScanLine({ enabled: false, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'success' }).severity).toBe('warning');
        expect(lastScanLine({ enabled: true, lastRunAt: null, lastResult: null }).severity).toBe('info');
        expect(lastScanLine({ enabled: true, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'failed' }).severity).toBe('warning');
        const ok = lastScanLine({ enabled: true, lastRunAt: '2026-12-15T12:00:00Z', lastResult: 'success' });
        expect(ok.severity).toBeNull();
        expect(ok.text).toMatch(/^Last compliance scan: Dec 15, 2026, .*, completed\. Its schedule is on Schedules\.$/);
        expect(lastScanLine({ enabled: true, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'cancelled' }).text).toContain(', cancelled.');
        expect(lastScanLine(null).text).toBe('');
    });

    it('keeps each notice to 20-40 words and names Schedules, which the page links', () => {
        for (const scan of [
            { enabled: false, lastRunAt: null, lastResult: null },
            { enabled: false, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'success' },
            { enabled: true, lastRunAt: null, lastResult: null },
            { enabled: true, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'failed' },
        ]) {
            const line = lastScanLine(scan);
            expect(words(line.text), line.text).toBeGreaterThanOrEqual(20);
            expect(words(line.text), line.text).toBeLessThanOrEqual(40);
            expect(linkParts(line.text, 'Schedules')[1]).toBe('Schedules');
        }
        const page = source('modularca.adminui/src/pages/Compliance.tsx');
        expect(page).toContain('word="Schedules" to="/schedules/jobs/Compliance"');
    });

    it('never lets no findings look the same when the scan is off or has not run', () => {
        const ran = { enabled: true, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'success' };
        const off = { enabled: false, lastRunAt: '2026-12-15T03:00:00Z', lastResult: 'success' };
        const never = { enabled: true, lastRunAt: null, lastResult: null };
        expect(emptyFindingsText('open', ran, false)).toBe('No open findings.');
        expect(emptyFindingsText('accepted', ran, true)).toBe('No accepted findings match these filters.');
        const texts = [emptyFindingsText('open', ran, false), emptyFindingsText('open', off, false), emptyFindingsText('open', never, false)];
        expect(new Set(texts).size).toBe(3);
        expect(emptyFindingsText('open', off, false)).toContain('switched off');
        expect(emptyFindingsText('open', never, false)).toContain('has not run yet');
    });

    it('splits a sentence around the word it links', () => {
        expect(linkParts('Turn it on under Schedules.', 'Schedules')).toEqual(['Turn it on under ', 'Schedules', '.']);
        expect(linkParts('No link here.', 'Schedules')).toEqual(['No link here.', '', '']);
    });
});

describe('the accept dialog', () => {
    it('needs a reason of at most 500 characters and an end date not in the past', () => {
        expect(acceptError('', '', '2026-12-16')).toMatch(/reason/);
        expect(acceptError('   ', '', '2026-12-16')).toMatch(/reason/);
        expect(acceptError('x'.repeat(ACCEPT_REASON_MAX + 1), '', '2026-12-16')).toMatch(/at most 500/);
        expect(acceptError('x'.repeat(ACCEPT_REASON_MAX), '', '2026-12-16')).toBeNull();
        expect(acceptError('Kept', '2026-12-15', '2026-12-16')).toMatch(/past/);
        expect(acceptError('Kept', '2026-12-16', '2026-12-16')).toBeNull();
        expect(acceptError('Kept', '2027-01-31', '2026-12-16')).toBeNull();
    });

    it('sends the reason trimmed and the end date as the end of that local day, or none', () => {
        expect(acceptBody('  Kept  ', '')).toEqual({ reason: 'Kept' });
        const body = acceptBody('Kept', '2027-01-31');
        expect(body.reason).toBe('Kept');
        expect(body.until).toBe(new Date(2027, 0, 31, 23, 59, 59).toISOString());
    });
});

describe('the line under the findings', () => {
    it('counts the certificates in scope, end-entity and CA apart, and points to Certificate Inventory', () => {
        const text = inScopeSentence({
            inventory: { total: 1200, active: 1000, expired: 150, revoked: 50 },
            caCertificates: { total: 2, active: 2, expired: 0, revoked: 0 },
        });
        expect(text).toBe('In scope: 1,200 end-entity certificates, 1,000 active, 150 expired and 50 revoked. '
            + '2 CA certificates (2 active), counted apart. They are in the findings and the CSV export. Certificate Inventory has the details.');
        expect(linkParts(text, 'Certificate Inventory')[1]).toBe('Certificate Inventory');
        expect(inScopeSentence(null)).toBe('');
    });
});

describe('the Compliance page', () => {
    const page = source('modularca.adminui/src/pages/Compliance.tsx');

    it('shows the findings first: the last scan, the tiles, the states and filters, the table, then the certificate line', () => {
        // The states and filters are the table's `above` row, so they are written inside its tag.
        const order = ['lastScanLine(summary?.scan)', 'label="Critical"', 'label="Accepted"', '<DataTable<ComplianceFinding>', 'above={(', 'FINDING_STATES.map', 'tableId="compliance-findings"', 'inScopeSentence(summary)'];
        const at = order.map((marker) => page.indexOf(marker));
        expect(at.every((i) => i >= 0)).toBe(true);
        expect([...at].sort((a, b) => a - b)).toEqual(at);
    });

    it('pages on the server with the usual DataTable props and keeps the CSV export', () => {
        for (const prop of ['onSortChange=', 'onPageChange={setPage}', 'pageSizeOptions={PAGE_SIZES}', 'totalCount={totalCount}', 'onPageSizeChange='])
            expect(page).toContain(prop);
        expect(page).toContain("'/api/v1/admin/compliance/export/csv'");
        expect(page).toContain('Export Report (CSV)');
        expect(page).not.toContain('/resolve');
    });

    it('offers Accept and Reopen only to whoever passes the operator gate the server applies', () => {
        expect(page).toContain('allows(SYSTEM_OPERATOR)');
        expect(page).toContain('/accept`');
        expect(page).toContain('/reopen`');
    });
});
