import { useEffect, useState } from 'react';
import { apiGet } from './api/client';
import { useAuth } from './context/AuthContext';
import { VERSION_RECHECK_MS, readServerVersion, serverChangedSince, type ServerVersion } from './consoleVersion';

export type { ServerVersion } from './consoleVersion';

/** The version read for the signed-in account, kept for its session (until another account signs in). */
let session: { userId: string; read: Promise<ServerVersion | null> } | null = null;
/** The first version this page read, which its code belongs to as far as the console can tell. */
let first: ServerVersion | null = null;
/** The latest version read, and when. */
let latest: { version: ServerVersion; at: number } | null = null;

async function read(): Promise<ServerVersion | null> {
    try {
        const version = readServerVersion(await apiGet<unknown>('/api/v1/version', { toast: false }));
        if (version) {
            first ??= version;
            latest = { version, at: Date.now() };
        }
        return version;
    } catch {
        return null;
    }
}

/**
 * The server's version for the signed-in account, read once from `/api/v1/version` (which needs a
 * signed-in caller) and kept for the session; a failed read is tried again at the next call.
 */
export function sessionServerVersion(userId: string): Promise<ServerVersion | null> {
    if (session?.userId !== userId) {
        const entry = { userId, read: read() };
        session = entry;
        entry.read.then((v) => { if (!v && session === entry) session = null; });
    }
    return session.read;
}

/**
 * The server's version as the console shows it, null while no account is signed in or before
 * the read answers; whether the server changed since this page first read it (looked at again
 * when the page comes back into view, at most every {@link VERSION_RECHECK_MS}); and that first
 * version.
 */
export function useServerVersion(): { version: ServerVersion | null; changed: boolean; first: ServerVersion | null } {
    const { user } = useAuth();
    const userId = user?.id ?? null;
    const [version, setVersion] = useState<ServerVersion | null>(null);

    useEffect(() => {
        if (!userId) { setVersion(null); return; }
        let cancelled = false;
        sessionServerVersion(userId).then((v) => { if (!cancelled) setVersion(latest?.version ?? v); });
        const recheck = () => {
            if (document.visibilityState !== 'visible' || (latest && Date.now() - latest.at < VERSION_RECHECK_MS)) return;
            read().then((v) => { if (!cancelled && v) setVersion(v); });
        };
        document.addEventListener('visibilitychange', recheck);
        return () => { cancelled = true; document.removeEventListener('visibilitychange', recheck); };
    }, [userId]);

    return { version, changed: serverChangedSince(first, version), first };
}
