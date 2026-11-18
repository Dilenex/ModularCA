/**
 * The documentation ticket, as the shell sees it.
 *
 * The content files under `/docs/content/` are loaded by the browser itself (dynamic imports),
 * which carry no Authorization header. `POST /api/v1/me/docs-session`, sent with the session's
 * Bearer token, sets a short-lived HttpOnly cookie the browser then sends with those loads. The
 * cookie is invisible to this script; what comes back in the body is the account's audiences and
 * the expiry, which is all the app needs: the audiences decide what the navigation lists, and the
 * expiry says when to ask again. The server decides what is actually served.
 */

/** What the server answered: the audiences the ticket carries, and when it stops being honored. */
export interface DocsTicketInfo {
    audiences: string[];
    /** Milliseconds since the epoch. */
    expiresAt: number;
}

export interface DocsSessionDeps {
    /** Asks the server for a ticket. Rejects when it cannot be had. */
    request(): Promise<{ audiences: string[]; expiresAt: string }>;
    now?(): number;
}

/** A ticket this close to its expiry is renewed before the next content load. */
export const RENEW_BEFORE_MS = 60 * 1000;

export function createDocsSession(deps: DocsSessionDeps) {
    const now = deps.now ?? Date.now;
    let ticket: DocsTicketInfo | null = null;
    let pending: Promise<DocsTicketInfo> | null = null;
    const listeners = new Set<(ticket: DocsTicketInfo) => void>();

    /** Asks for a new ticket. Concurrent callers share one request. */
    function renew(): Promise<DocsTicketInfo> {
        pending ??= deps.request()
            .then((answer) => {
                const expiresAt = Date.parse(answer.expiresAt);
                if (!Array.isArray(answer.audiences) || Number.isNaN(expiresAt)) {
                    throw new Error('The server did not answer with a documentation ticket.');
                }
                ticket = { audiences: answer.audiences.filter((a) => typeof a === 'string'), expiresAt };
                for (const listener of listeners) listener(ticket);
                return ticket;
            })
            .finally(() => { pending = null; });
        return pending;
    }

    /** Resolves once the browser holds a ticket that is good for at least {@link RENEW_BEFORE_MS}. */
    function ensure(): Promise<DocsTicketInfo> {
        if (ticket && ticket.expiresAt - now() > RENEW_BEFORE_MS) return Promise.resolve(ticket);
        return renew();
    }

    /** The last ticket the server answered with, or null before the first. */
    function current(): DocsTicketInfo | null {
        return ticket;
    }

    /** Calls `listener` whenever a new ticket arrives; returns the unsubscribe. */
    function subscribe(listener: (ticket: DocsTicketInfo) => void): () => void {
        listeners.add(listener);
        return () => { listeners.delete(listener); };
    }

    return { renew, ensure, current, subscribe };
}

export type DocsSession = ReturnType<typeof createDocsSession>;
