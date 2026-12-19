import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { pagerHasPages, rowCountLabel } from '@shared/tableFind';
import { DATE_TIME_WIDTH, tableFitWidth, tableFits, type TrackColumn } from '@shared/tableTracks';
import { consoleDateTime } from '@shared/consoleDate';
import { shortSerial } from '@shared/serial';

const repo = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8');
const table = repo('shared/common/src/components/DataTable.tsx');

describe('the count of a filtered list', () => {
    it('reads "3 of 4" when the page says how many rows there are before its filters', () => {
        expect(rowCountLabel(true, 3, 3, undefined, 4)).toBe('(3 of 4)');
        expect(rowCountLabel(true, 20, 20, 140, 900)).toBe('(140 of 900)');
        expect(rowCountLabel(false, 1, 1, undefined, 4)).toBe('1 of 4 rows');
    });

    it('stays a plain count when nothing is filtered out', () => {
        expect(rowCountLabel(true, 4, 4, undefined, 4)).toBe('(4)');
        expect(rowCountLabel(true, 4, 4)).toBe('(4)');
    });

    it('counts against the loaded rows while the find box narrows them', () => {
        expect(rowCountLabel(true, 2, 3, undefined, 10)).toBe('(2 of 3)');
    });

    it('is wired to the table title', () => {
        expect(table).toContain('rowCountLabel(!!title, rows.length, loadedRows.length, totalCount, unfilteredCount)');
    });
});

describe('the pager', () => {
    it('has buttons only when there is another page', () => {
        expect(pagerHasPages(1, 1, 7, 20)).toBe(false);
        expect(pagerHasPages(1, 3, 20, 20)).toBe(true);
        expect(pagerHasPages(3, 3, 5, 20)).toBe(true);
        expect(pagerHasPages(1, undefined, 7, 20)).toBe(false);
        expect(pagerHasPages(1, undefined, 20, 20)).toBe(true);
        expect(pagerHasPages(2, undefined, 0, 20)).toBe(true);
    });

    it('sits at the left, right after the row count', () => {
        const pager = table.slice(table.indexOf('{/* pager (server mode)'), table.indexOf('{/* read-only detail drawer'));
        expect(pager).not.toContain('justify-between');
        expect(pager.indexOf('page ${page} of ${totalPages}')).toBeLessThan(pager.indexOf('pagerHasPages('));
        expect(pager.indexOf('pagerHasPages(')).toBeLessThan(pager.indexOf('>First</button>'));
    });
});

describe('a table frame that fits its columns', () => {
    const columns: TrackColumn[] = [{ defaultWidth: 200 }, { defaultWidth: 100 }, { defaultWidth: 160, dateTime: true }, { defaultWidth: 200, grow: false }];

    it('fits by default when no column is flexible, and spans when one is or when told to', () => {
        expect(tableFits(columns)).toBe(true);
        expect(tableFits([...columns, { flex: true }])).toBe(false);
        expect(tableFits(columns, false)).toBe(false);
        expect(tableFits([{ flex: true }], true)).toBe(true);
    });

    it('is as wide as its columns at their widest while there is room', () => {
        // 200 grows to 320; 100 stays; a date column is DATE_TIME_WIDTH and does not grow; grow: false stays.
        expect(tableFitWidth(columns)).toBe(320 + 100 + DATE_TIME_WIDTH + 200);
        expect(tableFitWidth(columns, (c) => (c === columns[0] ? 250 : undefined), 68)).toBe(68 + 250 + 100 + DATE_TIME_WIDTH + 200);
    });

    it('is the table\'s own behavior, from md up, and the page wrappers that faked it are gone', () => {
        expect(table).toContain("${fits ? 'md:w-fit max-w-full' : ''}");
        expect(table).toContain('minWidth: `min(${fitFloor}px, 100%)`');
        expect(repo('modularca.adminui/src/pages/Distribution.tsx')).not.toContain('max-w-[80rem]');
        expect(repo('modularca.adminui/src/pages/EnrollmentManagement.tsx')).not.toContain('w-fit');
        expect(repo('modularca.adminui/src/pages/PostQuantumReadiness.tsx')).not.toContain('w-fit');
    });
});

describe('the header slots and the server find box', () => {
    it('renders header controls before the table tools and keeps "+ New" in toolbarAction', () => {
        expect(table).toMatch(/data-tour="table-tools"[^>]*>\s*\{headerControls\}/);
        const pq = repo('modularca.adminui/src/pages/PostQuantumReadiness.tsx');
        expect(pq).toContain('headerControls={(');
        expect(pq).toContain('id="pq-outlives"');
    });

    it('offers the table\'s own find box to a page that filters on the server', () => {
        expect(table).toContain('const findable = !!findableProp && !serverFind;');
        expect(table).toContain('onChange={(e) => onSearchChange!(e.target.value)}');
        for (const page of ['EnrollmentManagement.tsx', 'AcmeManagement.tsx']) {
            const source = repo(`modularca.adminui/src/pages/${page}`);
            expect(source, page).toContain('onSearchChange={setTyped}');
            expect(source, page).toContain('const search = useDebouncedValue(typed);');
            expect(source, page).not.toMatch(/<label htmlFor="(enroll|acme-account)-search"/);
        }
    });
});

describe('no table shows its title twice', () => {
    it('Backup History, a user\'s requests and SSH login names are titled on the table alone', () => {
        const backup = repo('modularca.adminui/src/pages/BackupRestore.tsx');
        expect(backup).toContain('title="Backup History"');
        expect(backup).not.toContain('<h3 className="text-sm font-semibold text-ink">Backup History</h3>');
        const user = repo('modularca.adminui/src/pages/UserDetail.tsx');
        expect(user).toContain('title="X.509 certificates and requests"');
        expect(user).not.toContain('<DetailSection title="X.509 certificates and requests">');
        const ssh = repo('modularca.adminui/src/components/SshLoginNameGrants.tsx');
        expect(ssh).toMatch(/tableId="user-ssh-login-names"\s+title="SSH login names"/);
        expect(ssh).toMatch(/tableId="group-ssh-login-names"\s+title="SSH login names"/);
        expect(ssh).toMatch(/tableId="user-ssh-certificates"\s+title="Live SSH certificates"/);
        expect(ssh).not.toContain('<DetailSection title="SSH login names">\n            <div');
        expect(ssh).not.toContain('<DetailSection title="Live SSH certificates">');
    });
});

describe('date-and-time columns', () => {
    it('are wide enough for the whole value on the pages that list such dates', () => {
        const pages: Record<string, number> = {
            'modularca.adminui/src/components/ApiKeysPanel.tsx': 3,
            'modularca.adminui/src/pages/AcmeManagement.tsx': 4,
            'modularca.adminui/src/pages/Distribution.tsx': 3,
            'modularca.adminui/src/pages/Schedules.tsx': 4,
            'modularca.adminui/src/pages/Certificates.tsx': 2,
            'modularca.adminui/src/pages/CertInventory.tsx': 2,
        };
        for (const [file, count] of Object.entries(pages)) expect(repo(file).split('dateTime: true').length - 1, file).toBe(count);
    });
});

describe('forms', () => {
    it('reads a date-and-time field back as the console writes dates', () => {
        expect(consoleDateTime('2026-12-18T17:37')).toBe('Dec 18, 2026, 05:37 PM');
        expect(consoleDateTime('')).toBe('');
        expect(consoleDateTime('not a date')).toBe('');
        const form = repo('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).not.toMatch(/<input\s+id="request-not-(before|after)"/);
        expect(form.split('<DateTimeInput').length - 1).toBe(2);
    });

    it('puts a checkbox option\'s note on hover, and the key-usage asterisk note there', () => {
        const row = repo('shared/common/src/components/CheckboxList.tsx');
        expect(row).toContain('title={o.disabled ? (o.disabledReason ?? o.title) : o.title}');
        const profile = repo('modularca.adminui/src/pages/profiles/CertProfileForm.tsx');
        expect(profile).toContain('{ ...o, label: `${o.label}*`, title: keyUsageKeyNote(o.value) }');
    });
});

describe('one short serial for every list', () => {
    it('lives in the shared serial helper only', () => {
        expect(shortSerial('02C06A1B2C3D4E5F60718293A4B5C6D7')).toBe('02C06A1B…C6D7');
        expect(repo('modularca.adminui/src/pages/inventorySummary.ts')).not.toContain('function shortSerial');
        expect(repo('modularca.adminui/src/pages/certListDisplay.ts')).not.toContain('function shortSerial');
    });
});

describe('the Leaf Certificates heading', () => {
    it('carries its subtitle through TourHeading', () => {
        const page = repo('modularca.adminui/src/pages/Certificates.tsx');
        expect(page).toContain('subtitle={active === \'X.509\' && <>CA certificates are not listed here.');
        expect(repo('modularca.adminui/src/components/tour/WalkthroughButton.tsx')).toContain('<div className="text-sm text-ink-muted mt-1">{subtitle}</div>');
    });
});
