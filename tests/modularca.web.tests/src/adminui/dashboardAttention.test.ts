import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { dashboardHealthItems, emptyAttention } from '@adminui/pages/dashboardAttention';
import type { AttentionItem } from '@adminui/pages/systemHealthModel';
import { groupTileParts, groupTileText } from '@adminui/pages/groupScope';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const item = (key: string, card: AttentionItem['card'], to = '/health#x', tone: AttentionItem['tone'] = 'warn'): AttentionItem =>
    ({ key, card, tone, text: key, to, linkText: 'Open' });

/**
 * The Dashboard's "Needs attention": never empty while System Health lists something, for who may
 * open System Health; never claiming more than it checked; and no certificate listed twice.
 */
describe('what the Dashboard takes from System Health', () => {
    const items = [
        item('protocol-a-EST-x', 'protocols', '/authorities/protocols', 'crit'),
        item('journal', 'checks'),
        item('ca-key-/authorities/manage/a-Expiring', 'baseline', '/authorities/manage/a'),
        item('ca-key-/authorities/manage/b-Expiring', 'baseline', '/authorities/manage/b'),
        item('keystore-expiring', 'checks', '/authorities/manage'),
        item('certificates-expiring', 'certificates', '/certificates?expiring=1'),
        item('unknown-certificates', 'certificates', '/health#certificate-statistics', 'unknown'),
        item('unknown-backups', 'backups', '/health#backups', 'unknown'),
    ];

    it('keeps everything the Dashboard does not list itself, in order', () => {
        expect(dashboardHealthItems(items, { journal: false, cas: [] }).map((i) => i.key)).toEqual([
            'protocol-a-EST-x', 'journal', 'ca-key-/authorities/manage/a-Expiring', 'ca-key-/authorities/manage/b-Expiring', 'keystore-expiring', 'unknown-certificates', 'unknown-backups',
        ]);
    });

    it('lists a certificate, the journal or a CA once when the Dashboard already has an entry for it', () => {
        expect(dashboardHealthItems(items, { journal: true, cas: [{ to: '/authorities/manage/a', title: 'ca-key-/authorities/manage/a-Expiring' }] }).map((i) => i.key)).toEqual([
            'protocol-a-EST-x', 'ca-key-/authorities/manage/b-Expiring', 'unknown-certificates', 'unknown-backups',
        ]);
    });

    it("keeps a CA's second notice, and a count of CA certificates its entries cannot account for", () => {
        const second = { ...item('ca-key-/authorities/manage/a-WeakKey', 'baseline', '/authorities/manage/a'), text: 'A: Weak key' };
        const counted = { ...item('keystore-expired', 'checks'), count: 2 };
        const cas = [{ to: '/authorities/manage/a', title: 'A: Certificate expiring' }];
        expect(dashboardHealthItems([second, counted], { journal: false, cas })).toHaveLength(2);
        expect(dashboardHealthItems([counted], { journal: false, cas: [...cas, { to: '/authorities/manage/b', title: 'B: Certificate expired' }] })).toHaveLength(0);
    });

    it('says what an empty list checked, and a failed read is a line, not an empty list', () => {
        expect(emptyAttention('unchecked').title).toBe('No certificate needs attention');
        expect(emptyAttention('unchecked').detail).not.toContain('System Health');
        expect(emptyAttention('clear').title).toBe('Nothing needs attention');
        expect(emptyAttention('elsewhere').title).not.toBe('Nothing needs attention');
        expect(emptyAttention('elsewhere').detail).toContain('System Health lists something outside it.');
        expect(emptyAttention('clear').detail).toContain('System Health finds nothing to act on.');
        expect(dashboardHealthItems([item('unknown-health', 'checks', '/health#health-checks', 'unknown')], { journal: false, cas: [] })).toHaveLength(1);
    });

    it('reads System Health through the same hook as System Health, after its own counts, for a system administrator only', () => {
        const dashboard = source('pages/Dashboard.tsx');
        const health = source('pages/SystemHealth.tsx');
        expect(health).toContain('useHealthInputs({ enabled: true, refreshMs: 30000 })');
        expect(dashboard).toContain('useHealthInputs({ enabled: canSeeHealth && painted, toast: false })');
        expect(dashboard).toContain('allows(SYSTEM_ADMIN)');
        expect(dashboard).toContain("if (!certStatsLoading) setPainted(true);");
        expect(dashboard).toContain('Checking System Health...');
        expect(dashboard).not.toContain('>Nothing needs attention<');
        // The System Health card has a line with System Health's own headline, linking to it.
        expect(dashboard).toContain('HEADLINE_DOT[systemHeadline.tone]');
        expect(dashboard).toContain('<Link to="/health"');
    });
});

describe('the rest of the Dashboard', () => {
    it('counts groups in parts that add up to the total', () => {
        const parts = groupTileParts([
            { isSystemGroup: true }, { isSystemGroup: true, spaceId: null },
            { certificateAuthorityId: 'ca1', spaceId: 's1', isAutoGenerated: true }, { caId: 'ca2', spaceId: 's1' } as any,
            { spaceId: 's1', isAutoGenerated: true }, { spaceId: 's2' },
            { spaceId: null },
        ]);
        expect(parts).toEqual({ total: 7, system: 2, ca: 2, space: 2, instance: 1 });
        expect(parts.system + parts.ca + parts.space + parts.instance).toBe(parts.total);
        expect(groupTileText(parts)).toBe('2 system · 2 CA · 2 space · 1 instance');
        expect(groupTileText(groupTileParts([{ isSystemGroup: true }, { certificateAuthorityId: 'x' }]))).toBe('1 system · 1 CA');
    });

    it('shows plain action names and leaves routine rows out of Recent Activity, and common names in Recent Certificates', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('/api/v1/admin/audit?pageSize=25&excludeRoutine=true');
        expect(dashboard).toContain('collapseRepeatedRuns<any>(data.items || [])');
        expect(dashboard).toContain('actionPlainName(log.actionType)');
        expect(dashboard).not.toContain('<span className="text-ink-muted">{log.actionType}</span>');
        expect(dashboard).toContain('{dnDisplayName(cert.subjectDN)}');
        expect(dashboard).not.toContain('<span className="truncate">{cert.subjectDN}</span>');
    });
});
