import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import ErrorBoundary from './components/ErrorBoundary';
import { ThemeProvider } from '@shared/context/ThemeContext';
import DocsSourceNotice from './components/DocsSourceNotice';
import { createVersionReader } from './runningVersion';
import { createAuthClient } from '@shared-auth/api/createClient';
import IdleWarning from '@shared-auth/components/IdleWarning';
import { isApiError } from '@shared-auth/api/problem';
import { createSessionGate, type VerifyResult } from './sessionGate';
import { createDocsSession } from './docsSession';

/**
 * The shell. This file and everything it imports statically is served to anyone, signed in or
 * not, so it holds NO documentation: no page text, no API reference data, no navigation labels.
 * It checks the session, asks the server for a documentation ticket, and only then loads the
 * reader (`./content/reader`), which like every page is a content file the server serves to a
 * valid ticket alone. The build fails if documentation text ends up in the shell
 * (`build/check-content-split.mjs`).
 */

function loginUrl(): string {
    return `/login?returnUrl=${encodeURIComponent(window.location.pathname + window.location.search)}`;
}

const authClient = createAuthClient({ basename: '/docs', loginPath: loginUrl, mfaSetupPath: '/mfa-setup' });

/**
 * The dev server serves every source file to the developer running it, so there is nothing to
 * gate and no API behind it: a dev session reads as all four audiences, or as the comma-separated
 * list in VITE_DOCS_AUDIENCES to see the docs as another account would. `import.meta.env.DEV` is
 * a build-time constant; none of this is in a production bundle.
 */
const DEV_AUDIENCES: string[] | null = import.meta.env.DEV
    ? String(import.meta.env.VITE_DOCS_AUDIENCES ?? 'administrator,operator,auditor,requester')
        .split(',').map((a) => a.trim()).filter(Boolean)
    : null;

const docsSession = createDocsSession({
    request: () => DEV_AUDIENCES
        ? Promise.resolve({ audiences: DEV_AUDIENCES, expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString() })
        : authClient.apiPost<{ audiences: string[]; expiresAt: string }>('/api/v1/me/docs-session', undefined, { toast: false }),
});

/** Why the last check failed, for the message: the server was not reached, or it refused. */
let lastFailure: 'unreachable' | 'refused' = 'unreachable';

/**
 * Server-verified gate, and the ticket in one request: asking for the documentation ticket proves
 * the session and sets the cookie the content files need. A 401 is handled by the shared client
 * (refresh, then sign-out and redirect), as is an account that still has to set up its second
 * factor (redirect to the setup page); anything else is retryable and leaves the stored session
 * alone.
 */
async function verifySession(): Promise<VerifyResult> {
    if (!DEV_AUDIENCES && !authClient.getToken()) {
        window.location.href = loginUrl();
        return 'redirecting';
    }
    try {
        await docsSession.renew();
        return 'ok';
    } catch (e) {
        if (!DEV_AUDIENCES && !authClient.getToken()) return 'redirecting';
        if (e instanceof Error && e.message === 'MFA setup required') return 'redirecting';
        lastFailure = isApiError(e) && e.status === 403 ? 'refused' : 'unreachable';
        return 'error';
    }
}

const sessionGate = createSessionGate({
    hasToken: () => !!DEV_AUDIENCES || !!authClient.getToken(),
    verify: verifySession,
    redirectToLogin: () => { window.location.href = loginUrl(); },
});

/** The session's read of the running version (runningVersion.ts). */
const versionReader = createVersionReader(() => authClient.apiGet<unknown>('/api/v1/version', { toast: false }));

/** Before a content load: a ticket good for it, or a new one when a load has just failed. */
function ensureTicket(force?: boolean): Promise<void> {
    return (force ? docsSession.renew() : docsSession.ensure()).then(() => undefined);
}

/** The reader: layout, navigation and routes. A gated content file, loaded once a ticket is held. */
const Reader = lazy(() => import('./content/reader'));

function Centered({ children }: { children: React.ReactNode }) {
    return (
        <div className="flex h-screen items-center justify-center bg-ground text-sm text-ink-muted">
            {children}
        </div>
    );
}

function Shell() {
    const [authState, setAuthState] = useState<'checking' | 'ok' | 'error'>('checking');
    const [authAttempt, setAuthAttempt] = useState(0);
    const [audiences, setAudiences] = useState<string[]>([]);

    useEffect(() => {
        let cancelled = false;
        setAuthState('checking');
        sessionGate.verify().then((result) => {
            if (cancelled || result === 'redirecting') return;
            setAuthState(result);
        });
        return () => { cancelled = true; };
    }, [authAttempt]);

    useEffect(() => sessionGate.watch(window, document), []);

    // The running version, read once the session is verified (the shell's files carry none), and
    // read again on a navigation or a renewed ticket while no read has answered with one.
    useEffect(() => {
        if (authState !== 'ok' || DEV_AUDIENCES) return;
        versionReader.read();
        return docsSession.subscribe(() => versionReader.read());
    }, [authState]);
    const onNavigate = useCallback(() => {
        sessionGate.onNavigate();
        if (!DEV_AUDIENCES) versionReader.read();
    }, []);

    // A renewed ticket can carry different audiences (a role was granted or taken away).
    useEffect(() => {
        const apply = (ticket: { audiences: string[] }) => setAudiences((previous) =>
            previous.length === ticket.audiences.length && previous.every((a, i) => a === ticket.audiences[i])
                ? previous
                : ticket.audiences);
        const held = docsSession.current();
        if (held) apply(held);
        return docsSession.subscribe(apply);
    }, []);

    if (authState !== 'ok') {
        return (
            <Centered>
                {authState === 'checking' ? 'Checking your session...' : (
                    <div className="text-center">
                        <p className="mb-3">
                            {lastFailure === 'refused'
                                ? 'The server did not open the documentation for this session.'
                                : 'Could not reach the server to verify your session.'}
                        </p>
                        <button
                            onClick={() => setAuthAttempt((n) => n + 1)}
                            className="px-3 py-1.5 rounded-md bg-accent text-on-accent hover:bg-accent-hover"
                        >
                            Retry
                        </button>
                    </div>
                )}
            </Centered>
        );
    }

    return (
        <Suspense fallback={<Centered>Loading...</Centered>}>
            <Reader
                audiences={audiences}
                ensureTicket={ensureTicket}
                onNavigate={onNavigate}
                /* AGPL section 13 source offer — see SourceNotice. Served same-origin with the
                   rest of the product, so docs readers are remote users of it too. The reader
                   places it inside the content column, under the page. It names the version
                   only once the shell has read it after the session check. */
                footer={<DocsSourceNotice />}
            />
        </Suspense>
    );
}

export default function App() {
    return (
        <ErrorBoundary>
            <ThemeProvider>
                {!DEV_AUDIENCES && <IdleWarning client={authClient} />}
                <Shell />
            </ThemeProvider>
        </ErrorBoundary>
    );
}
