import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
    PRECEDENCE_LINE, PRECEDENCE_STEPS, SELF_LOCKOUT_CODE, appliesTo, cidrSummary, enforcementBanner, evaluationText, isLockoutRefusal, lockedSurfaces,
    lockoutFromRefusal, lockoutMessage, ruleStatus, scopeLabel, sendWithLockoutAck, stepText, testTargets, type EvaluationAnswer, type LockoutAnswer,
} from '@adminui/pages/ipAccessLists';

/**
 * The words and decisions of the IP Access Lists page, called directly. The page itself needs a
 * browser, which this project does not have.
 */

const words = (text: string): number => text.trim().split(/\s+/).length;
const refusal = (lockout?: LockoutAnswer) => ({ problem: { status: 409, code: SELF_LOCKOUT_CODE, raw: { lockout } } });

describe('the address list in a few words', () => {
    it('shows the first three entries and how many more', () => {
        const summary = cidrSummary(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1/128']);
        expect(summary).toEqual({ kind: 'list', shown: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], more: 2, text: '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 +2 more' });
        expect(cidrSummary(['10.0.0.0/8', 'fd00::/8']).text).toBe('10.0.0.0/8, fd00::/8');
    });

    it('says Any address only when both every-address ranges are there', () => {
        expect(cidrSummary(['0.0.0.0/0', '::/0']).text).toBe('Any address');
        expect(cidrSummary([' ::/0', '10.0.0.0/8', '0.0.0.0/0 ']).kind).toBe('any');
        expect(cidrSummary(['0.0.0.0/0']).kind).toBe('list');
        expect(cidrSummary(['::/0']).kind).toBe('list');
    });

    it('says Blocks everyone for an empty list', () => {
        expect(cidrSummary([])).toEqual({ kind: 'none', text: 'Blocks everyone' });
        expect(cidrSummary(null).kind).toBe('none');
        expect(cidrSummary(['  ']).kind).toBe('none');
    });
});

describe('the enforcement banner', () => {
    it('is green while enforcing and amber while the master switch is off', () => {
        expect(enforcementBanner(true).severity).toBe('success');
        expect(enforcementBanner(true).title).toBe('Enforcing');
        expect(enforcementBanner(false).severity).toBe('warning');
        expect(enforcementBanner(false).title).toBe('Not enforcing: the master switch is off');
        expect(enforcementBanner(false).detail).toMatch(/every address reaches every endpoint/);
    });

    it('is 20 to 40 words, title included', () => {
        for (const on of [true, false]) {
            const { title, detail } = enforcementBanner(on);
            expect(words(`${title} ${detail}`)).toBeGreaterThanOrEqual(20);
            expect(words(`${title} ${detail}`)).toBeLessThanOrEqual(40);
        }
    });
});

describe('the status of a rule', () => {
    it('reads as protection only while the master switch is on', () => {
        expect(ruleStatus(true, true)).toEqual({ label: 'Enabled', tone: 'ok' });
        expect(ruleStatus(true, false)).toEqual({ label: 'Enabled, not enforced', tone: 'neutral' });
        expect(ruleStatus(false, true)).toEqual({ label: 'Disabled', tone: 'neutral' });
        expect(ruleStatus(false, false).label).toBe('Disabled');
    });
});

describe('what a rule applies to', () => {
    it('names the area, and the protocol with its reach for a protocol rule', () => {
        expect(appliesTo({ scope: 'Admin' })).toBe('Admin console and API');
        expect(appliesTo({ scope: 'Auth' })).toBe('Sign-in');
        expect(appliesTo({ scope: 'System' })).toBe('Everything else');
        expect(appliesTo({ scope: 'Public' })).toBe('Public portal');
        expect(appliesTo({ scope: 'Protocol', protocol: 'OCSP', certificateAuthorityId: null })).toBe('OCSP on every CA');
        expect(appliesTo({ scope: 'Protocol', protocol: 'ACME', certificateAuthorityId: 'a' })).toBe('ACME on one CA');
        expect(appliesTo({ scope: 'Ca', certificateAuthorityId: 'a' })).toBe('Every protocol of one CA');
        expect(scopeLabel('Unknown')).toBe('Unknown');
    });

    it('is described under the title in one sentence, with the full order, the System fallback included, in a list', () => {
        expect(PRECEDENCE_LINE).toMatch(/most specific enabled rule for a request decides alone/);
        expect(PRECEDENCE_LINE).toMatch(/no enabled rule covers is let in/);
        expect(PRECEDENCE_LINE.split(/[.;]\s/).length).toBeLessThanOrEqual(2);
        expect(PRECEDENCE_STEPS).toEqual([
            'This protocol on this CA.',
            'Any protocol on this CA.',
            'This protocol on every CA.',
            'The area of the path.',
            'Everything else, for protocol, metrics and integration paths only.',
        ]);
    });
});

describe('the lock-out warning', () => {
    const lockout = (surfaces: Array<[string, boolean, boolean]>, address: string | null = '203.0.113.7'): LockoutAnswer => ({
        locksOut: true, address, surfaces: surfaces.map(([surface, deniedBefore, deniedAfter]) => ({ surface, deniedBefore, deniedAfter })),
    });

    it('names the address and the surfaces newly refused', () => {
        expect(lockedSurfaces(lockout([['admin', false, true], ['auth', false, false]]))).toBe('the admin console');
        expect(lockedSurfaces(lockout([['admin', false, false], ['auth', false, true]]))).toBe('sign-in');
        expect(lockedSurfaces(lockout([['admin', false, true], ['auth', false, true]]))).toBe('the admin console and sign-in');
        // A surface refused before the change is not counted as this change's doing.
        expect(lockedSurfaces(lockout([['admin', false, true], ['auth', true, true]]))).toBe('the admin console');
        const message = lockoutMessage(lockout([['admin', false, true]]));
        expect(message).toContain('203.0.113.7');
        expect(message).toContain('the admin console');
        expect(lockoutMessage(lockout([['auth', false, true]], null))).toMatch(/^This change would refuse your own address on sign-in\./);
    });

    it('is 20 to 40 words', () => {
        for (const l of [lockout([['admin', false, true], ['auth', false, true]], '2001:db8::7'), lockout([['auth', false, true]], null)]) {
            expect(words(lockoutMessage(l))).toBeGreaterThanOrEqual(20);
            expect(words(lockoutMessage(l))).toBeLessThanOrEqual(40);
        }
    });

    it('recognizes the server refusal by its status and code only', () => {
        expect(isLockoutRefusal(refusal())).toBe(true);
        expect(isLockoutRefusal({ problem: { status: 409, code: 'OTHER' } })).toBe(false);
        expect(isLockoutRefusal({ problem: { status: 400, code: SELF_LOCKOUT_CODE } })).toBe(false);
        expect(isLockoutRefusal(new Error('x'))).toBe(false);
        expect(isLockoutRefusal(null)).toBe(false);
        expect(lockoutFromRefusal(refusal(lockout([['admin', false, true]])))!.address).toBe('203.0.113.7');
        expect(lockoutFromRefusal(refusal())).toEqual({ locksOut: true });
        expect(lockoutFromRefusal(new Error('x'))).toBeNull();
    });
});

describe('a write the server may refuse as a self-lock-out', () => {
    it('is sent once when the server accepts it', async () => {
        const send = vi.fn(async (ack: boolean) => (ack ? 'acked' : 'plain'));
        const confirm = vi.fn(async () => true);
        expect(await sendWithLockoutAck(send, confirm)).toEqual({ sent: true, value: 'plain' });
        expect(send.mock.calls).toEqual([[false]]);
        expect(confirm).not.toHaveBeenCalled();
    });

    it('is sent again acknowledged after Save anyway', async () => {
        const send = vi.fn(async (ack: boolean) => { if (!ack) throw refusal({ locksOut: true, address: '10.0.0.1' }); return 'saved'; });
        const confirm = vi.fn(async () => true);
        expect(await sendWithLockoutAck(send, confirm)).toEqual({ sent: true, value: 'saved' });
        expect(send.mock.calls).toEqual([[false], [true]]);
        expect(confirm).toHaveBeenCalledWith({ locksOut: true, address: '10.0.0.1' });
    });

    it('is dropped when the operator keeps the old state', async () => {
        const send = vi.fn(async (ack: boolean) => { if (!ack) throw refusal(); return 'saved'; });
        expect(await sendWithLockoutAck(send, async () => false)).toEqual({ sent: false });
        expect(send).toHaveBeenCalledTimes(1);
    });

    it('carries the acknowledgement from the first request when confirmed from a preview', async () => {
        const send = vi.fn(async (ack: boolean) => ack);
        expect(await sendWithLockoutAck(send, async () => false, true)).toEqual({ sent: true, value: true });
        expect(send.mock.calls).toEqual([[true]]);
    });

    it('throws any other failure', async () => {
        const boom = { problem: { status: 400, code: undefined } };
        await expect(sendWithLockoutAck(async () => { throw boom; }, async () => true)).rejects.toBe(boom);
    });
});

describe('the test box', () => {
    const answer = (over: Partial<EvaluationAnswer>): EvaluationAnswer => ({
        address: '203.0.113.7', path: '/admin/', enforcing: true, exempt: false, snapshotLoaded: true, decision: 'Deny', allowed: false,
        rule: { scope: 'Admin', matched: true, ruleName: 'Admin Endpoints' }, steps: [{ scope: 'Admin', matched: true, ruleName: 'Admin Endpoints' }], ...over,
    });

    it('says which rule decided and why', () => {
        expect(evaluationText(answer({}))).toEqual({
            allowed: false, headline: 'Refused (403)', reason: 'Rule "Admin Endpoints" decides and the address is not in its list.',
        });
        expect(evaluationText(answer({ decision: 'Allow', allowed: true })).reason).toBe('Rule "Admin Endpoints" decides and the address is in its list.');
    });

    it('says when no rule matched and the default lets the request in', () => {
        const text = evaluationText(answer({ decision: 'NotCovered', allowed: true, rule: null, steps: [{ scope: 'Setup', matched: false }] }));
        expect(text.headline).toBe('Allowed');
        expect(text.reason).toBe('No enabled rule covers this path, so the default lets it in.');
    });

    it('puts the master switch and exempt paths ahead of the rules', () => {
        expect(evaluationText(answer({ enforcing: false, allowed: true })).reason).toMatch(/^The master switch is off, so every address is let in\. With it on, rule "Admin Endpoints" decides/);
        expect(evaluationText(answer({ exempt: true, allowed: true })).reason).toMatch(/^An exempt path covers this path/);
        expect(evaluationText(answer({ rule: { scope: 'Admin', matched: true, ruleName: null } })).reason).toMatch(/outside your scope/);
    });

    it('describes each step of the walk', () => {
        const name = (id: string | null | undefined) => (id === 'c1' ? 'root-ca' : '?');
        expect(stepText({ scope: 'Protocol', protocol: 'OCSP', certificateAuthorityId: 'c1', matched: false }, name)).toBe('OCSP on CA root-ca: no enabled rule');
        expect(stepText({ scope: 'Protocol', protocol: 'OCSP', matched: true, ruleName: 'OCSP Public' }, name)).toBe('OCSP on every CA: rule "OCSP Public"');
        expect(stepText({ scope: 'Ca', certificateAuthorityId: 'c1', matched: true, ruleName: null }, name)).toBe('every protocol of CA root-ca: a rule outside your scope');
        expect(stepText({ scope: 'System', matched: false }, name)).toBe('Everything else: no enabled rule');
    });

    it('offers a path for each area the matcher knows, and the protocols of each CA', () => {
        const targets = testTargets(['root-ca']);
        const paths = targets.map((t) => t.path);
        for (const p of ['/admin/', '/api/v1/auth/login', '/setup/', '/public/', '/crl/', '/ocsp', '/metrics', '/acme/root-ca/directory', '/.well-known/est/root-ca/cacerts']) {
            expect(paths).toContain(p);
        }
        expect(new Set(paths).size).toBe(paths.length);
        for (const p of paths) expect(p.startsWith('/')).toBe(true);
    });
});

describe('the page source', () => {
    const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Whitelists.tsx'), 'utf8');

    it('expands a row in place rather than through a drawer that repeats the row', () => {
        expect(page).toMatch(/renderExpanded=\{renderExpanded\}/);
        expect(page).not.toMatch(/recordTableProps/);
    });

    it('sends the writes without the global toast, so a lock-out refusal reaches the Save anyway dialog', () => {
        const writes = page.match(/apiPostWithMfa(<any>)?\([^;]*?\{ toast: false \}/gs) ?? [];
        expect(writes.length).toBe(3);
    });
});
