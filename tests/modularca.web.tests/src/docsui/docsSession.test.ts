import { describe, expect, it, vi } from 'vitest';
import { createDocsSession, RENEW_BEFORE_MS } from '@docsui/docsSession';

/**
 * The docs shell's view of the documentation ticket: it is asked for once, shared by concurrent
 * callers, renewed before it runs out so a content load never goes out with a dead cookie, and a
 * renewal that carries different audiences is passed on.
 */
function setup(audiences: string[] = ['requester']) {
    let clock = Date.parse('2026-11-17T09:00:00Z');
    let answer = audiences;
    const request = vi.fn(async () => ({ audiences: answer, expiresAt: new Date(clock + 15 * 60_000).toISOString() }));
    const session = createDocsSession({ request, now: () => clock });
    return { session, request, tick: (ms: number) => { clock += ms; }, answerWith: (a: string[]) => { answer = a; } };
}

describe('docs ticket session', () => {
    it('asks the server once and then reuses the ticket', async () => {
        const t = setup();
        expect(t.session.current()).toBeNull();
        const first = await t.session.ensure();
        await t.session.ensure();
        expect(t.request).toHaveBeenCalledTimes(1);
        expect(first.audiences).toEqual(['requester']);
        expect(t.session.current()).toBe(first);
    });

    it('shares one request between concurrent callers', async () => {
        const t = setup();
        await Promise.all([t.session.ensure(), t.session.ensure(), t.session.renew()]);
        expect(t.request).toHaveBeenCalledTimes(1);
    });

    it('renews a ticket that is about to run out, and not before', async () => {
        const t = setup();
        await t.session.ensure();
        t.tick(15 * 60_000 - RENEW_BEFORE_MS - 1);
        await t.session.ensure();
        expect(t.request).toHaveBeenCalledTimes(1);
        t.tick(2);
        await t.session.ensure();
        expect(t.request).toHaveBeenCalledTimes(2);
    });

    it('tells its listeners when a renewal carries other audiences', async () => {
        const t = setup(['operator', 'requester']);
        const seen: string[][] = [];
        const unsubscribe = t.session.subscribe((ticket) => seen.push(ticket.audiences));
        await t.session.ensure();
        t.answerWith(['requester']);
        await t.session.renew();
        unsubscribe();
        await t.session.renew();
        expect(seen).toEqual([['operator', 'requester'], ['requester']]);
    });

    it('rejects, and keeps no ticket, when the server refuses', async () => {
        const request = vi.fn(async (): Promise<{ audiences: string[]; expiresAt: string }> => { throw new Error('403'); });
        const session = createDocsSession({ request });
        await expect(session.ensure()).rejects.toThrow('403');
        expect(session.current()).toBeNull();
        // The failure is not remembered: the next call asks again.
        await expect(session.ensure()).rejects.toThrow('403');
        expect(request).toHaveBeenCalledTimes(2);
    });

    it('does not take an answer of another shape for a ticket', async () => {
        const session = createDocsSession({ request: async () => ({ audiences: 'administrator' as unknown as string[], expiresAt: 'soon' }) });
        await expect(session.ensure()).rejects.toThrow();
        expect(session.current()).toBeNull();
    });
});
