import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
    BUILT_IN_BADGE, DEFAULT_RULE_NAME, OPEN_TO_EVERY_ADDRESS, PRECEDENCE_LINE, PRECEDENCE_STEPS, SELF_LOCKOUT_CODE, appliesTo, cidrSummary, enforcementState,
    evaluationText, inOpenArea, isLockoutRefusal, lockedSurfaces, lockoutFromRefusal, lockoutMessage, openAreas, protocolLabel, rulePaths, ruleStatus, scopeLabel,
    sendWithLockoutAck, stepText, testTargets, warnsOpen, type AreaRule, type EvaluationAnswer, type LockoutAnswer,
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
        expect(summary).toEqual({
            kind: 'list', shown: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], more: 2, rest: ['127.0.0.0/8', '::1/128'],
            text: '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 +2 more',
        });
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

describe('an area open to every address', () => {
    const any = ['0.0.0.0/0', '::/0'];

    it('is warned about for the admin console, the setup wizard and Everything else', () => {
        expect(OPEN_TO_EVERY_ADDRESS).toBe('Open to every address');
        for (const scope of ['Admin', 'Setup', 'System']) expect(warnsOpen({ scope, isEnabled: true, cidrs: any })).toBe(true);
    });

    it('stays neutral for the rules meant to be public', () => {
        for (const scope of ['Auth', 'Public', 'Protocol', 'Api', 'ShortUrl', 'Ca']) expect(warnsOpen({ scope, isEnabled: true, cidrs: any })).toBe(false);
    });

    it('is not warned about while disabled or when the list is narrower', () => {
        expect(warnsOpen({ scope: 'Admin', isEnabled: false, cidrs: any })).toBe(false);
        expect(warnsOpen({ scope: 'Admin', isEnabled: true, cidrs: ['0.0.0.0/0'] })).toBe(false);
        expect(warnsOpen({ scope: 'Admin', isEnabled: true, cidrs: ['10.0.0.0/8'] })).toBe(false);
        expect(warnsOpen({ scope: 'Admin', isEnabled: true, cidrs: [] })).toBe(false);
    });

    const internal = ['10.0.0.0/8'];
    const rule = (scope: string, isEnabled: boolean, cidrs: string[], extra: Partial<AreaRule> = {}): AreaRule => ({ scope, isEnabled, cidrs, ...extra });

    it('finds the areas every address reaches as the matcher decides it', () => {
        expect([...openAreas([rule('System', true, internal), rule('Admin', true, internal), rule('Setup', true, internal)])]).toEqual([]);
        expect([...openAreas([rule('System', true, any), rule('Admin', true, internal)])]).toEqual(['Setup', 'System']);
        expect([...openAreas([rule('System', false, internal), rule('Admin', true, internal)])]).toEqual(['Setup', 'System']);
        expect([...openAreas([rule('System', true, internal), rule('Admin', false, internal)])]).toEqual([]);
        expect([...openAreas([rule('System', true, internal), rule('Admin', true, any)])]).toEqual(['Admin']);
        expect([...openAreas([rule('System', true, internal), rule('Admin', true, any, { protocol: 'OCSP' })])]).toEqual([]);
    });

    it('marks a row of an open area whose Addresses cell does not already say so', () => {
        const admin = rule('Admin', false, internal);
        const rules = [rule('System', false, internal), admin, rule('Setup', true, internal)];
        const open = openAreas(rules);
        expect(inOpenArea(admin, open)).toBe(true);
        expect(inOpenArea(rules[2], open)).toBe(false);
        expect(inOpenArea(rule('Admin', true, any), openAreas([rule('Admin', true, any)]))).toBe(false);
        expect(inOpenArea(rule('Auth', false, internal), open)).toBe(false);
    });
});

describe('the enforcement state', () => {
    it('is one quiet line while enforcing and an amber notice while the master switch is off', () => {
        const on = enforcementState(true);
        expect(on).toEqual({ kind: 'quiet', text: 'Enforcing: each request is checked against the enabled rules below.' });
        const off = enforcementState(false);
        expect(off.kind).toBe('warning');
        if (off.kind !== 'warning') return;
        expect(off.title).toBe('Not enforcing: the master switch is off');
        expect(off.detail).toMatch(/every address reaches every endpoint/);
        expect(words(`${off.title} ${off.detail}`)).toBeGreaterThanOrEqual(20);
        expect(words(`${off.title} ${off.detail}`)).toBeLessThanOrEqual(40);
    });
});

describe("the owner's wording for built-in rules", () => {
    it('names the catch-all Default and badges seeded rules Built-in', () => {
        expect(DEFAULT_RULE_NAME).toBe('Default');
        expect(BUILT_IN_BADGE).toBe('Built-in');
    });
});

describe('the paths a rule covers', () => {
    it('lists an area\'s paths', () => {
        expect(rulePaths({ scope: 'Admin' })).toEqual(['/admin/', '/api/v1/admin/', '/docs/']);
        expect(rulePaths({ scope: 'Auth' })).toEqual(['/auth/', '/api/v1/auth/']);
        expect(rulePaths({ scope: 'System' })[0]).toMatch(/^Every path no other area covers/);
        expect(rulePaths({ scope: 'Unknown' })).toEqual([]);
    });

    it("lists a protocol's paths, those naming a CA for a rule on one CA", () => {
        expect(rulePaths({ scope: 'Protocol', protocol: 'CA' })).toEqual(['/ca/{label}', '/api/v1/public/ca/{label}']);
        expect(rulePaths({ scope: 'Protocol', protocol: 'OCSP' })).toEqual(['/ocsp', '/api/v1/public/ocsp']);
        expect(rulePaths({ scope: 'Protocol', protocol: 'OCSP', certificateAuthorityId: 'a' })).toEqual(['/ocsp/ca/{label}', '/api/v1/public/ocsp/ca/{label}']);
        expect(rulePaths({ scope: 'Protocol', protocol: 'EST' })).toEqual(['/.well-known/est/{label}/', '/est/{label}/', '/api/v1/est/{label}/']);
        expect(rulePaths({ scope: 'Ca', certificateAuthorityId: 'a' })).toContain('/acme/{label}/');
        expect(rulePaths({ scope: 'Ca', certificateAuthorityId: 'a' })).toContain('/tsa/ca/{label}');
        expect(rulePaths({ scope: 'Ca', certificateAuthorityId: 'a' })).not.toContain('/crl/{label}');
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
        expect(appliesTo({ scope: 'Protocol', protocol: 'OCSP', certificateAuthorityId: null })).toBe('OCSP, every CA');
        expect(appliesTo({ scope: 'Protocol', protocol: 'ACME', certificateAuthorityId: 'a' })).toBe('ACME, one CA');
        expect(appliesTo({ scope: 'Protocol', protocol: 'CA', certificateAuthorityId: null })).toBe('CA certificate downloads, every CA');
        expect(appliesTo({ scope: 'Protocol', protocol: 'CRL', certificateAuthorityId: null })).toBe('CRL downloads, every CA');
        expect(protocolLabel('tsa')).toBe('Timestamping (TSA)');
        expect(appliesTo({ scope: 'Ca', certificateAuthorityId: 'a' })).toBe('Every protocol of one CA');
        expect(scopeLabel('Unknown')).toBe('Unknown');
    });

    it('is described under the title in one sentence, with the full order, the System fallback included, in a list', () => {
        expect(PRECEDENCE_LINE).toMatch(/most specific enabled rule for a request decides alone/);
        expect(PRECEDENCE_LINE).toMatch(/no enabled rule covers, the Default rule included, is let in/);
        expect(PRECEDENCE_LINE.split(/[.;]\s/).length).toBeLessThanOrEqual(2);
        expect(PRECEDENCE_STEPS).toEqual([
            'This protocol on this CA.',
            'Any protocol on this CA.',
            'This protocol on every CA.',
            'The area of the path.',
            'The Default rule (Everything else), for every path.',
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
        expect(text.reason).toBe('No enabled rule covers this path, the Default rule included, so it is let in.');
    });

    it('puts the master switch and exempt paths ahead of the rules', () => {
        expect(evaluationText(answer({ enforcing: false, allowed: true })).reason).toMatch(/^The master switch is off, so every address is let in\. With it on, rule "Admin Endpoints" decides/);
        expect(evaluationText(answer({ exempt: true, allowed: true })).reason).toMatch(/^An exempt path covers this path/);
        expect(evaluationText(answer({ rule: { scope: 'Admin', matched: true, ruleName: null } })).reason).toMatch(/outside your scope/);
    });

    it('describes each step of the walk', () => {
        const name = (id: string | null | undefined) => (id === 'c1' ? 'root-ca' : '?');
        expect(stepText({ scope: 'Protocol', protocol: 'OCSP', certificateAuthorityId: 'c1', matched: false }, name)).toBe('OCSP, CA root-ca: no enabled rule');
        expect(stepText({ scope: 'Protocol', protocol: 'OCSP', matched: true, ruleName: 'OCSP Public' }, name)).toBe('OCSP, every CA: rule "OCSP Public"');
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

    it('says a disabled rule hands its area to the Default rule, not that the area opens', () => {
        expect(page).toMatch(/for an area with no other rule, that is the Default rule/);
        expect(page).not.toMatch(/is let in from anywhere/);
        expect(page).toMatch(/openWarn=\{warnsOpen\(wl\)\}/);
    });

    it('sends the writes without the global toast, so a lock-out refusal reaches the Save anyway dialog', () => {
        const writes = page.match(/apiPostWithMfa(<any>)?\([^;]*?\{ toast: false \}/gs) ?? [];
        expect(writes.length).toBe(3);
    });
});
