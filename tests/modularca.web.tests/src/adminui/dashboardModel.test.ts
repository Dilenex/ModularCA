import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY, balanceColumns, collapseSystemRuns, countsLine, dashboardCards, databaseLine, multipleAdministratorsDismissal,
    multipleAdministratorsNotice, readMultipleAdministratorsDismissal, showMultipleAdministratorsNotice, overviewCas, startHere, withoutServiceCertificates, type StartHereRights,
} from '@adminui/pages/dashboardModel';
import { dashboardHealthItems } from '@adminui/pages/dashboardAttention';
import type { AttentionItem } from '@adminui/pages/systemHealthModel';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

/**
 * The Dashboard's own decisions: the database line from a real check, the system signing CA and a
 * CA's service certificates left out of its lists, the counts on one line, and "Start here" only
 * while the scope is nearly empty, offering only what the caller may do.
 */
describe('the database line', () => {
    it("comes from the readiness answer's database check, and is left out without one", () => {
        expect(databaseLine({ checks: { database: { status: 'Healthy' } } })).toMatchObject({ tone: 'ok', detail: 'Connected' });
        expect(databaseLine({ checks: { database: { status: 'degraded' } } })?.tone).toBe('warn');
        expect(databaseLine({ checks: { database: { status: 'unhealthy' } } })).toMatchObject({ tone: 'crit', detail: 'Does not answer' });
        expect(databaseLine(null)).toBeNull();
        expect(databaseLine({ checks: {} })).toBeNull();
    });

    it('is never claimed by the page itself', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).not.toContain("detail: 'Connected'");
        expect(dashboard).toContain('databaseLine(readyBody)');
    });
});

describe('what the lists leave out', () => {
    it('leaves the system signing CA out of CA Overview', () => {
        const cas = [{ label: 'system-signing-ca', name: 'System' }, { label: 'root', name: 'Root' }, { label: null, name: 'Unlabeled' }];
        expect(overviewCas(cas).map((c) => c.name)).toEqual(['Root', 'Unlabeled']);
    });

    it("leaves a CA's OCSP, TSA and CMP certificates out of Recent Certificates", () => {
        const certs = [{ id: 1, caServiceUse: { role: 'ocsp' } }, { id: 2, caServiceUse: null }, { id: 3 }];
        expect(withoutServiceCertificates(certs).map((c) => c.id)).toEqual([2, 3]);
    });
});

describe('the counts', () => {
    it('shows Expiring, Expired and Pending Requests as tiles first, then the rest as uncolored tiles', () => {
        expect(countsLine({ total: 10, active: 8, revoked: 1, groups: 4 }).map((c) => `${c.label} ${c.value}`)).toEqual(['Certificates 10', 'Active 8', 'Revoked 1', 'Groups 4']);
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('Pending Requests');
        expect(dashboard).not.toContain('Pending CSRs');
        expect(dashboard).not.toContain('text-ok`}>{stat(summary?.active)}');
        expect(dashboard).not.toContain('Signing Profiles');
        expect(dashboard).not.toContain('Certificate Profiles');
        expect(dashboard).toContain('<Link key={c.key} to={c.to} className={statLinkClass}>');
        expect(dashboard).not.toContain('<p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-ink-muted">');
    });

    it('shows each count only to a viewer who may open the page it leads to, and each is a link', () => {
        const line = countsLine({ total: 10, active: 8, revoked: 1, groups: 4 });
        expect(line.map((c) => [c.key, c.gate.requires])).toEqual([
            ['total', 'cert.view'], ['active', 'cert.view'], ['revoked', 'cert.view'], ['groups', 'group.manage'],
        ]);
        expect(line.every((c) => c.to.startsWith('/'))).toBe(true);
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('.filter((c) => allows(c.gate))');
        expect(dashboard).toContain('{canSeeCertCounts && (<>');
        expect(dashboard).toContain('{canSeeRequests && (');
        // No request is made for a count that is not shown.
        expect(dashboard).toContain("if (!canSeeGroups) { setGroupsLoading(false); return; }");
        expect(dashboard).toContain("if (!canSeeRequests) { setPendingLoading(false); return; }");
    });

    it('leaves Recent Activity out for a viewer who may not read the audit log, and the columns close up', () => {
        expect(dashboardCards({ cas: 3, casShown: 8, certificates: 10, pendingRequests: 2, activity: false }).map((c) => c.key)).toEqual(['cas', 'certificates', 'requests']);
        expect(balanceColumns(dashboardCards({ cas: 3, casShown: 8, certificates: 10, pendingRequests: 0, activity: false })).flat().sort()).toEqual(['cas', 'certificates']);
        expect(source('pages/Dashboard.tsx')).toContain('activity: canOpenAudit,');
    });

    it('says expiring and expired once, in the tiles, and not again in the health strip', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('(database ? [database] : []).map(');
        expect(dashboard).not.toContain('[database, ...health]');
    });
});

describe('Recent Activity', () => {
    const row = (id: number, over: object = {}) => ({ id, actionType: 'KeystoreLoaded', actorUserId: null, actorUsername: 'system-bootstrap', success: true, targetEntityType: 'Keystore', targetEntityId: null, ...over });

    it('shows a run of identical system events as one row with a count', () => {
        const rows = collapseSystemRuns([row(1), row(2), row(3), row(4, { actionType: 'UserLogin', actorUserId: 'u1', actorUsername: 'alice' }), row(5)]);
        expect(rows.map((r) => [r.id, r.repeatCount])).toEqual([[1, 3], [4, 1], [5, 1]]);
    });

    it('never folds rows an account wrote, or system rows that differ', () => {
        const alice = { actionType: 'UserLogin', actorUserId: 'u1', actorUsername: 'alice' };
        expect(collapseSystemRuns([row(1, alice), row(2, alice)]).map((r) => r.repeatCount)).toEqual([1, 1]);
        expect(collapseSystemRuns([row(1), row(2, { success: false }), row(3, { targetEntityId: 'x' })]).map((r) => r.repeatCount)).toEqual([1, 1, 1]);
        expect(collapseSystemRuns([])).toEqual([]);
    });

    it('shows the count beside the row and in its detail; the audit log is untouched', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('{log.repeatCount > 1 &&');
        expect(dashboard).toContain('label="Repeated"');
    });
});

describe('the two columns of cards', () => {
    it('lists Pending Certificate Requests only while there are some', () => {
        expect(dashboardCards({ cas: 3, casShown: 8, certificates: 10, pendingRequests: 0 }).map((c) => c.key)).toEqual(['cas', 'certificates', 'activity']);
        expect(dashboardCards({ cas: 3, casShown: 8, certificates: 10, pendingRequests: 2 }).map((c) => c.key)).toContain('requests');
        expect(source('pages/Dashboard.tsx')).toContain("pendingRequests: pendingError ? 0 : pendingCount");
    });

    it('balances the columns so they end near each other', () => {
        const height = (keys: string[], cards: { key: string; height: number }[]) => keys.reduce((sum, k) => sum + cards.find((c) => c.key === k)!.height, 0);
        for (const facts of [
            { cas: 1, casShown: 8, certificates: 0, pendingRequests: 0 },
            { cas: 3, casShown: 8, certificates: 10, pendingRequests: 0 },
            { cas: 12, casShown: 8, certificates: 10, pendingRequests: 5 },
            { cas: 2, casShown: 8, certificates: 3, pendingRequests: 1 },
        ]) {
            const cards = dashboardCards(facts);
            const [left, right] = balanceColumns(cards);
            expect([...left, ...right].sort()).toEqual(cards.map((c) => c.key).sort());
            const tallest = Math.max(...cards.map((c) => c.height));
            // The difference is never more than the tallest card: no column ends a card early.
            expect(Math.abs(height(left, cards) - height(right, cards))).toBeLessThanOrEqual(tallest);
        }
        // Few CAs: Recent Activity alone on one side, CA Overview and Recent Certificates on the other.
        expect(balanceColumns(dashboardCards({ cas: 3, casShown: 8, certificates: 10, pendingRequests: 0 }))).toEqual([['activity'], ['cas', 'certificates']]);
    });

    it('keeps each column in the cards\' own order', () => {
        const [left, right] = balanceColumns([{ key: 'a', height: 100 }, { key: 'b', height: 300 }, { key: 'c', height: 150 }, { key: 'd', height: 140 }]);
        expect(left).toEqual(['b']);
        expect(right).toEqual(['a', 'c', 'd']);
    });
});

describe('Start here', () => {
    const all: StartHereRights = { createCa: true, requestCertificate: true, manageProtocols: true, manageUsers: true };
    const none: StartHereRights = { createCa: false, requestCertificate: false, manageProtocols: false, manageUsers: false };

    it('shows only while the scope has no CA or no certificate yet, and not while either is loading', () => {
        expect(startHere({ cas: 2, certificates: 5 }, all)).toEqual([]);
        expect(startHere({ cas: null, certificates: 0 }, all)).toEqual([]);
        expect(startHere({ cas: 0, certificates: null }, all)).toEqual([]);
        expect(startHere({ cas: 0, certificates: 0 }, all).map((s) => s.key)).toEqual(['ca', 'users']);
        expect(startHere({ cas: 1, certificates: 0 }, all).map((s) => s.key)).toEqual(['request', 'protocols', 'users']);
    });

    it('offers only what the caller may do', () => {
        expect(startHere({ cas: 0, certificates: 0 }, none)).toEqual([]);
        expect(startHere({ cas: 1, certificates: 0 }, { ...none, requestCertificate: true }).map((s) => s.to)).toEqual(['/certificates/request']);
    });
});

describe('Needs attention', () => {
    it('keeps a protocol that is on but cannot run, as System Health reports it', () => {
        const protocol: AttentionItem = { key: 'protocol-ca1-EST-x', card: 'protocols', tone: 'warn', text: 'EST on Root refuses every client', to: '/authorities/protocols', linkText: 'Protocol Configuration' };
        expect(dashboardHealthItems([protocol], { journal: false, cas: [] })).toEqual([protocol]);
    });
});

describe('the walkthrough', () => {
    it('is not offered beside the crash course card', () => {
        expect(source('pages/Dashboard.tsx')).toContain("tourId={crashCourseOffered ? null : 'admin-dashboard'}");
    });
});

describe('more than one administrator', () => {
    const base = { systemSuperCount: 1, selfApprovalAllowed: false, keyCeremonyRequired: true, outgrown: false };

    it('is said in cyan only once privileged-account changes need another administrator\'s approval', () => {
        expect(multipleAdministratorsNotice(null)).toBeNull();
        expect(multipleAdministratorsNotice({ ...base, privilegedAdministrators: 1, userQuorum: 1, moreThanOneAdministrator: false })).toBeNull();
        // A server before this field says nothing about it.
        expect(multipleAdministratorsNotice(base)).toBeNull();
        const notice = multipleAdministratorsNotice({ ...base, privilegedAdministrators: 2, userQuorum: 1, moreThanOneAdministrator: true })!;
        expect(notice.detail).toContain("needs another eligible administrator's approval");
        expect(notice.detail).toContain('is refused when no eligible approver other than the account being changed exists');
        // No unconditional outcome: whether a ceremony opens depends on who the change is about.
        expect(notice.detail).not.toMatch(/now start a ceremony|starts a ceremony|will start|always/i);
        const words = `${notice.title} ${notice.detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('leads to Ceremonies from the Dashboard, and can be dismissed', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('showMultipleAdministratorsNotice(administrators, adminDismissal) ? multipleAdministratorsNotice(administrators) : null');
        expect(dashboard).toContain('<Link to={CEREMONIES_PATH} className={actionButton}>Ceremonies</Link>');
        expect(dashboard).toContain('<button type="button" onClick={dismissMultipleAdmins} className={actionButton}>Dismiss</button>');
        expect(dashboard).toContain('`/api/v1/me/preferences/${encodeURIComponent(MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY)}`');
        expect(dashboard).toContain('bg-info-soft border border-info/40');
    });

    it('is dismissed per account at the count it was dismissed at, and shown again when the count changes', () => {
        const at = (n: number) => ({ ...base, privilegedAdministrators: n, userQuorum: 1, moreThanOneAdministrator: n >= 2 });
        // Shown at 2.
        expect(showMultipleAdministratorsNotice(at(2), null)).toBe(true);
        // Dismissed at 2: stays hidden at 2, also once read back from the account's preferences.
        const dismissal = multipleAdministratorsDismissal(2, new Date('2026-12-18T10:00:00Z'));
        expect(dismissal).toEqual({ count: 2, at: '2026-12-18T10:00:00.000Z' });
        const stored = readMultipleAdministratorsDismissal({ [MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY]: dismissal, 'table:users': {} });
        expect(stored).toEqual(dismissal);
        expect(showMultipleAdministratorsNotice(at(2), stored)).toBe(false);
        // Shown again at 3: an administrator was added.
        expect(showMultipleAdministratorsNotice(at(3), stored)).toBe(true);
        // Hidden at 1, dismissed or not.
        expect(showMultipleAdministratorsNotice(at(1), null)).toBe(false);
        expect(showMultipleAdministratorsNotice(at(1), stored)).toBe(false);
        // Not while the account's preferences are being read, so a dismissed notice never flashes.
        expect(showMultipleAdministratorsNotice(at(2), undefined)).toBe(false);
        expect(readMultipleAdministratorsDismissal({})).toBeNull();
        expect(readMultipleAdministratorsDismissal({ [MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY]: { at: 'x' } })).toBeNull();
    });
});
