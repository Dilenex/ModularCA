import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY, collapseRepeatedRuns, countsLine, databaseLine, multipleAdministratorsDismissal,
    multipleAdministratorsNotice, outgrownNotice, administratorsReadFailed, administratorsReadUsable, OUTGROWN_CHECK_FAILED, OUTGROWN_GENERIC, SELF_APPROVAL_SETTINGS_PATH, SPACES_POLICY_PATH, readMultipleAdministratorsDismissal, showMultipleAdministratorsNotice, overviewCas, startHere, withoutServiceCertificates, type StartHereRights,
} from '@adminui/pages/dashboardModel';
import { dashboardHealthItems } from '@adminui/pages/dashboardAttention';
import { INSTANCE_CEREMONY_SETTINGS_PATH, spaceCeremonySettingsPath } from '@adminui/pages/ceremonyRefusal';
import { TILE_IDS, dashboardCards } from '@adminui/pages/dashboardLayout';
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
        expect(dashboard).toContain('id: `tile-${c.key}` as TileId, node: (');
        expect(dashboard).toContain('<Link to={c.to} className={statLinkClass}>');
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
        expect(dashboard).toContain('if (canSeeCertCounts) tiles.push(');
        expect(dashboard).toContain('if (canSeeRequests) tiles.push({');
        // No request is made for a count that is not shown.
        expect(dashboard).toContain("if (!canSeeGroups) { setGroupsLoading(false); return; }");
        expect(dashboard).toContain("if (!canSeeRequests) { setPendingLoading(false); return; }");
    });

    it('leaves Recent Activity out for a viewer who may not read the audit log', () => {
        expect(dashboardCards({ tops: [], tiles: [], activity: false, requests: true }).map((c) => c.id)).toEqual(['attention', 'cas', 'certificates', 'requests']);
        expect(source('pages/Dashboard.tsx')).toContain('activity: canOpenAudit,');
    });

    it('says expiring and expired once, in the tiles, and not again in the health strip', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('(database ? [database] : []).map(');
        expect(dashboard).not.toContain('[database, ...health]');
    });
});

describe('Recent Activity', () => {
    const row = (id: number, over: object = {}) => ({ id, actionType: 'KeystoreLoaded', actorUserId: null, actorUsername: 'system-bootstrap', success: true, targetEntityType: 'Keystore', targetEntityId: 'ca.keystore', ...over });

    it('shows a run of rows by one actor with one action as one row with a count, whatever each names', () => {
        // The rows written at a start name a keystore each: the target used to keep them apart.
        const rows = collapseRepeatedRuns([row(1), row(2, { targetEntityId: 'ssh-ca.keystore' }), row(3, { targetEntityId: 'system.keystore' }),
            row(4, { actionType: 'UserLogin', actorUserId: 'u1', actorUsername: 'alice' }), row(5)]);
        expect(rows.map((r) => [r.id, r.repeatCount])).toEqual([[1, 3], [4, 1], [5, 1]]);
    });

    it('folds an account\'s own run too, and keeps apart another actor, another action and a failure', () => {
        const alice = { actionType: 'CertificateRevoked', actorUserId: 'u1', actorUsername: 'alice' };
        expect(collapseRepeatedRuns([row(1, alice), row(2, { ...alice, targetEntityId: 'x' })]).map((r) => r.repeatCount)).toEqual([2]);
        expect(collapseRepeatedRuns([row(1, alice), row(2, { ...alice, actorUserId: 'u2', actorUsername: 'bob' })]).map((r) => r.repeatCount)).toEqual([1, 1]);
        expect(collapseRepeatedRuns([row(1), row(2, { success: false }), row(3, { actionType: 'KeystoreUnlocked' }), row(4, { actorUsername: 'system-signer' })]).map((r) => r.repeatCount)).toEqual([1, 1, 1, 1]);
        // Only a run: the same event again after another is a row of its own.
        expect(collapseRepeatedRuns([row(1), row(2, alice), row(3)]).map((r) => r.repeatCount)).toEqual([1, 1, 1]);
        expect(collapseRepeatedRuns([])).toEqual([]);
    });

    it('shows the count beside the row and in its detail; the audit log is untouched', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('{log.repeatCount > 1 &&');
        expect(dashboard).toContain('label="Repeated"');
    });
});

describe('the cards', () => {
    it('lists Pending Certificate Requests only while there are some', () => {
        expect(dashboardCards({ tops: [], tiles: [...TILE_IDS], activity: true, requests: false }).map((c) => c.id)).not.toContain('requests');
        expect(dashboardCards({ tops: [], tiles: [...TILE_IDS], activity: true, requests: true }).map((c) => c.id)).toContain('requests');
        expect(source('pages/Dashboard.tsx')).toContain('requests: !pendingLoading && !pendingError && pendingCount > 0,');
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

describe('still set up for one administrator', () => {
    const base = {
        systemSuperCount: 2, selfApprovalAllowed: false, keyCeremonyRequired: true, outgrown: true,
        selfApprovalOutgrown: false, ceremoniesOutgrown: false, instanceCeremoniesOff: false, spacesWithCeremoniesOff: [],
    };
    const first = { id: '11111111-1111-1111-1111-111111111111', name: 'First', caCount: 2 };
    const second = { id: '22222222-2222-2222-2222-222222222222', name: 'Branch', caCount: 0 };
    const opener = 'More than one person can now manage CAs on this instance, but it is still set up for one:';
    const words = (text: string) => text.split(/\s+/).length;
    const space = (i: number) => ({ id: `0000000${i}-0000-0000-0000-000000000000`, name: `S${i}`, caCount: 0 });

    it('is not shown unless the server says outgrown', () => {
        expect(outgrownNotice(null)).toBeNull();
        expect(outgrownNotice({ ...base, outgrown: false, selfApprovalAllowed: true, spacesWithCeremoniesOff: [first] })).toBeNull();
    });

    it('names the first space in quotes and links to its own page when only the space is off', () => {
        const n = outgrownNotice({ ...base, ceremoniesOutgrown: true, spacesWithCeremoniesOff: [first] })!;
        expect(n.text).toBe(`${opener} key ceremonies are off for space “First”.`);
        expect(n.links).toEqual([{ key: `space:${first.id}`, label: 'Space “First”', to: spaceCeremonySettingsPath(first.id) }]);
    });

    it('treats a success without a boolean outgrown as a failed read', () => {
        expect(administratorsReadUsable({ ...base })).toBe(true);
        expect(administratorsReadUsable({ ...base, outgrown: false })).toBe(true);
        expect(administratorsReadUsable(null)).toBe(false);
        expect(administratorsReadUsable('')).toBe(false);
        expect(administratorsReadUsable({})).toBe(false);
        expect(administratorsReadUsable({ outgrown: 'true' })).toBe(false);
        expect(administratorsReadUsable('<html></html>')).toBe(false);
    });

    it('never says the second person administers the instance, who may be a space administrator', () => {
        const n = outgrownNotice({ ...base, systemSuperCount: 1, privilegedAdministrators: 1, caManagerCount: 2, ceremoniesOutgrown: true, spacesWithCeremoniesOff: [first] })!;
        expect(n.text).toBe(`${opener} key ceremonies are off for space “First”.`);
        expect(n.text).not.toMatch(/administers this instance/);
        expect(OUTGROWN_GENERIC).not.toMatch(/administers this instance/);
    });

    it('does not claim a number of super-administrators, which may not be the reason', () => {
        const n = outgrownNotice({ ...base, systemSuperCount: 1, ceremoniesOutgrown: true, instanceCeremoniesOff: true, keyCeremonyRequired: false })!;
        expect(n.text).toBe(`${opener} key ceremonies are off for the instance.`);
        expect(n.text).not.toMatch(/super-administrators,/);
    });

    it('links the instance switch to the Instance card of Spaces Policy, and self-approval to Settings', () => {
        const n = outgrownNotice({ ...base, selfApprovalAllowed: true, selfApprovalOutgrown: true, ceremoniesOutgrown: true, keyCeremonyRequired: false, instanceCeremoniesOff: true, spacesWithCeremoniesOff: [first] })!;
        expect(n.text).toBe(`${opener} system super-administrators may approve their own certificate requests, and key ceremonies are off for the instance and space “First”.`);
        expect(n.links.map((l) => l.to)).toEqual([SELF_APPROVAL_SETTINGS_PATH, INSTANCE_CEREMONY_SETTINGS_PATH, spaceCeremonySettingsPath(first.id)]);
    });

    it('leaves self-approval out when only the ceremony half applies', () => {
        const n = outgrownNotice({ ...base, systemSuperCount: 1, selfApprovalAllowed: true, selfApprovalOutgrown: false, ceremoniesOutgrown: true, spacesWithCeremoniesOff: [first] })!;
        expect(n.text).not.toContain('approve their own');
        expect(n.links.some((l) => l.key === 'self-approval')).toBe(false);
    });

    it('counts several spaces in the sentence and lists each as a link, an empty space too', () => {
        const n = outgrownNotice({ ...base, ceremoniesOutgrown: true, instanceCeremoniesOff: true, keyCeremonyRequired: false, spacesWithCeremoniesOff: [second, first] })!;
        expect(n.text).toContain('key ceremonies are off for the instance and 2 spaces.');
        expect(n.links.map((l) => l.label)).toEqual(['Instance key ceremonies on Spaces Policy', 'Space “Branch”', 'Space “First”']);
    });

    it('links the first five spaces and the rest as one link to Spaces Policy', () => {
        const spaces = [1, 2, 3, 4, 5, 6, 7].map(space);
        const n = outgrownNotice({ ...base, ceremoniesOutgrown: true, spacesWithCeremoniesOff: spaces })!;
        expect(n.text).toContain('key ceremonies are off for 7 spaces.');
        expect(n.links.map((l) => l.label)).toEqual(['Space “S1”', 'Space “S2”', 'Space “S3”', 'Space “S4”', 'Space “S5”', 'and 2 more on Spaces Policy']);
        expect(n.links[5].to).toBe(SPACES_POLICY_PATH);
    });

    it('names self-approval alone when only it is left', () => {
        const n = outgrownNotice({ ...base, selfApprovalAllowed: true, selfApprovalOutgrown: true })!;
        expect(n.text).toBe(`${opener} system super-administrators may approve their own certificate requests.`);
        expect(n.links).toEqual([{ key: 'self-approval', label: 'Self-approval in Settings', to: SELF_APPROVAL_SETTINGS_PATH }]);
    });

    it('does not link the instance when its switch is on, even while a space is off', () => {
        const n = outgrownNotice({ ...base, ceremoniesOutgrown: true, spacesWithCeremoniesOff: [first] })!;
        expect(n.links.some((l) => l.to === INSTANCE_CEREMONY_SETTINGS_PATH)).toBe(false);
    });

    it('falls back to a generic sentence when the server says outgrown and names nothing', () => {
        const n = outgrownNotice(base)!;
        expect(n.text).toBe(OUTGROWN_GENERIC);
        expect(n.links.map((l) => l.to)).toEqual([SELF_APPROVAL_SETTINGS_PATH, SPACES_POLICY_PATH]);
        // A new reason the console does not know of reads the same way.
        expect(outgrownNotice({ ...base, selfApprovalOutgrown: undefined, ceremoniesOutgrown: undefined, keyCeremonyRequired: true, instanceCeremoniesOff: undefined, spacesWithCeremoniesOff: undefined })!.text).toBe(OUTGROWN_GENERIC);
    });

    it('reads an older server that reports only the instance switch as before', () => {
        const n = outgrownNotice({ systemSuperCount: 2, selfApprovalAllowed: false, keyCeremonyRequired: false, outgrown: true })!;
        expect(n.text).toBe(`${opener} key ceremonies are off for the instance.`);
        expect(n.links.map((l) => l.to)).toEqual([INSTANCE_CEREMONY_SETTINGS_PATH]);
    });

    it('says a failed read, and nothing for a viewer the server refuses', () => {
        expect(administratorsReadFailed({ status: 403 })).toBe(false);
        expect(administratorsReadFailed({ status: 500 })).toBe(true);
        expect(administratorsReadFailed({ status: 404 })).toBe(true);
        expect(administratorsReadFailed(new TypeError('Failed to fetch'))).toBe(true);
        expect(administratorsReadFailed(null)).toBe(true);
    });

    it('stays within 20 to 40 words in each state', () => {
        const states = [
            { ...base, selfApprovalAllowed: true, selfApprovalOutgrown: true },
            { ...base, ceremoniesOutgrown: true, instanceCeremoniesOff: true, keyCeremonyRequired: false },
            { ...base, ceremoniesOutgrown: true, spacesWithCeremoniesOff: [first] },
            { ...base, selfApprovalAllowed: true, selfApprovalOutgrown: true, ceremoniesOutgrown: true, instanceCeremoniesOff: true, keyCeremonyRequired: false, spacesWithCeremoniesOff: [first, second] },
            { ...base, selfApprovalAllowed: true, selfApprovalOutgrown: true, ceremoniesOutgrown: true, instanceCeremoniesOff: true, keyCeremonyRequired: false, spacesWithCeremoniesOff: [first] },
            base,
        ];
        for (const s of states) {
            const n = words(outgrownNotice(s)!.text);
            expect(n).toBeGreaterThanOrEqual(20);
            expect(n).toBeLessThanOrEqual(40);
        }
        expect(words(OUTGROWN_CHECK_FAILED)).toBeGreaterThanOrEqual(20);
        expect(words(OUTGROWN_CHECK_FAILED)).toBeLessThanOrEqual(40);
    });

    it('is the amber static card on the Dashboard, built from the model, with the failed check in its place', () => {
        const dashboard = source('pages/Dashboard.tsx');
        expect(dashboard).toContain('const outgrown = outgrownNotice(administrators);');
        expect(dashboard).toContain("if (outgrown || administratorsFailed) tops.push('outgrown');");
        expect(dashboard).toContain('setAdministratorsFailed(administratorsReadFailed(err))');
        expect(dashboard).toContain('setAdministratorsFailed(!administratorsReadUsable(a))');
        expect(dashboard).toContain('{OUTGROWN_CHECK_FAILED}');
        expect(dashboard).toContain('bg-warn-soft border border-warn/40');
        expect(dashboard).toContain('outgrown.links.map((l) => (');
    });
});
