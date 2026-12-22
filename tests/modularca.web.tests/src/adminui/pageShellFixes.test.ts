import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ACCOUNT_SECURITY_PATH, accountTabFrom } from '@shared-auth/pages/accountTab';

/**
 * Fixes from the 2026-12-19 page review that live in the shared shell and shared parts: the old
 * security path opens the Security tab, tab rows are as wide as their tabs and never scroll up
 * and down, the Walkthrough button follows the title, Users and My Account lay out as every page
 * does, a certificate that matches nothing gets a page, Backup & Restore shows one warning, and
 * what an instance key protects moves to the row's details.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const block = (css: string, head: string): string => {
    const start = css.indexOf(head);
    return css.slice(start, css.indexOf('\n}', start));
};

describe('My Account and the old security path', () => {
    it('opens the tab the address names, and General otherwise', () => {
        expect(accountTabFrom('?tab=security')).toBe('security');
        expect(accountTabFrom('?tab=Badges')).toBe('badges');
        expect(accountTabFrom('')).toBe('general');
        expect(accountTabFrom('?tab=nothing')).toBe('general');
        expect(accountTabFrom(new URLSearchParams(ACCOUNT_SECURITY_PATH.split('?')[1]))).toBe('security');
    });

    it('sends /security to the Security tab on both sides of the console', () => {
        const app = read('modularca.adminui/src/App.tsx');
        expect(app.match(/<Route path="\/security" element=\{<Navigate to=\{ACCOUNT_SECURITY_PATH\} replace \/>\} \/>/g)).toHaveLength(2);
        expect(app).not.toContain('<Route path="/security" element={<Navigate to="/account" replace />} />');
    });

    it('packs left, with its tabs in a tab row', () => {
        const page = read('shared/authenticated/src/pages/AccountDetail.tsx');
        expect(page).not.toContain('mx-auto');
        expect(page).toContain('<div className="tab-strip" role="tablist" aria-label="Account">');
        expect(page).toContain('accountTabFrom(params)');
    });
});

describe('tab rows', () => {
    it('are only as wide as their tabs and never scroll up and down', () => {
        const strip = block(read('shared/common/src/theme/ledger.css'), '@utility tab-strip');
        expect(strip).toContain('width: fit-content;');
        expect(strip).toContain('max-width: 100%;');
        expect(strip).toContain('overflow-y: hidden;');
    });

    it('hold no tab that reaches below the line, which would make the row scroll', () => {
        for (const page of ['modularca.adminui/src/pages/ProfileManagement.tsx', 'modularca.adminui/src/pages/Users.tsx', 'shared/authenticated/src/pages/AccountDetail.tsx']) {
            expect(read(page), page).not.toContain('-mb-px');
        }
    });

    it('sit under the title on Users, as on every other page', () => {
        const page = read('modularca.adminui/src/pages/Users.tsx');
        expect(page).toContain('<h1 className="text-xl font-semibold text-ink">Users</h1>\n            <div className="tab-strip" role="tablist" aria-label="Accounts to show">');
        expect(page).toMatch(/<DataTable<UserEntityDto>\s+width="full"\s+above=\{\(\s+<FilterBar>/);
    });
});

describe('the Walkthrough button', () => {
    it('follows the title instead of the right edge of the page', () => {
        const heading = read('modularca.adminui/src/components/tour/WalkthroughButton.tsx');
        const tourHeading = heading.slice(heading.indexOf('export const TourHeading'));
        expect(tourHeading).not.toContain('justify-between');
        expect(tourHeading).toMatch(/<h1 className="text-xl font-semibold text-ink">\{title\}<\/h1>\s+\{\(children \|\| tourId\) &&/);
    });

    it('sits in the title row of a detail page, after the status, not in the action bar', () => {
        const shell = read('modularca.adminui/src/components/DetailPage.tsx');
        expect(shell).toMatch(/\{status\}\s+\{tour\}/);
        const ca = read('modularca.adminui/src/pages/CaDetail.tsx');
        expect(ca).toContain('tour={<WalkthroughButton tourId="admin-ca-detail" />}');
    });

    it('is placed by the shared heading on My Certificates too', () => {
        const page = read('modularca.adminui/src/pages/self/MyCertificates.tsx');
        expect(page).toContain(`<TourHeading title="My Certificates" tourId={active === 'X.509' ? 'self-certificates' : null} />`);
    });
});

describe('a certificate address that matches nothing', () => {
    it('gets the detail page shell with a title and the way back', () => {
        const page = read('modularca.adminui/src/pages/CertificateDetail.tsx');
        expect(page).toContain("title={error ? 'Certificate not loaded' : 'Certificate not found'}");
        expect(page).toContain("breadcrumbs={[{ label: 'Leaf Certificates', to: '/certificates' }, { label: displaySerial(serial) }]}");
    });
});

describe('Backup & Restore', () => {
    it('shows one standing warning, and the advice on the backup key as help text', () => {
        const page = read('modularca.adminui/src/pages/BackupRestore.tsx');
        const status = page.slice(page.indexOf('const BackupStatusSection'), page.indexOf('/* ─── Backup History Section'));
        expect(status.match(/severity: 'warning'/g)).toHaveLength(1);
        expect(page).toContain('<p className="text-ink-muted text-sm mt-1">{RESTORE_NEEDS_HELP}</p>');
    });
});

describe('the CRL table of CA Distribution', () => {
    it('is wide enough for a long CA name and the Entries header', () => {
        const page = read('modularca.adminui/src/pages/Distribution.tsx');
        const layout = read('modularca.adminui/src/pages/distributionLayout.ts');
        expect(page).toContain("{ key: 'ca', header: 'CA', ...CRL_COLUMN_SIZES.ca,");
        expect(page).toContain("{ key: 'entries', header: 'Entries', ...CRL_COLUMN_SIZES.entries,");
        expect(layout).toContain('ca: { defaultWidth: 250,');
        expect(layout).toContain('entries: { defaultWidth: 90,');
    });
});
