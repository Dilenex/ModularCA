/*
 * The running version as the documentation shows it. The docs' files are served to anyone, signed
 * in or not, so they carry no version or commit (the owner's decision, 2026-12-18): the shell reads
 * both from /api/v1/version once the reader's session is verified, and a page shows them only
 * then, nothing before. No JSX, so the web tests cover it.
 */
import { DEFAULT_LICENSE, UPSTREAM_SOURCE_URL, noticesUrlForCommit, sourceUrlForCommit } from '@shared/components/sourceUrls';

/** What /api/v1/version answers a signed-in caller, as far as the docs read it. */
export interface RunningVersion {
    version: string;
    /** The short commit, or null when the server does not know it. */
    commit: string | null;
}

/** The answer of /api/v1/version, or null when it holds no version. */
export function readRunningVersion(body: unknown): RunningVersion | null {
    const b = body as { version?: unknown; commit?: unknown } | null;
    if (typeof b?.version !== 'string' || !b.version.trim()) return null;
    const commit = typeof b.commit === 'string' && b.commit.trim() && b.commit.trim() !== 'unknown' ? b.commit.trim() : null;
    return { version: b.version.trim(), commit };
}

/** The git ref a link into the source names: the running commit when known, else the default branch. */
export function sourceRef(running: RunningVersion | null): string {
    return running?.commit ?? 'HEAD';
}

/** The footer's source offer: with no version read, the license and the links on the default branch. */
export function docsFooter(running: RunningVersion | null, info: { sourceCodeUrl?: unknown; license?: unknown } | null) {
    const url = typeof info?.sourceCodeUrl === 'string' && info.sourceCodeUrl ? info.sourceCodeUrl : UPSTREAM_SOURCE_URL;
    const license = typeof info?.license === 'string' && info.license ? info.license : DEFAULT_LICENSE;
    return {
        version: running ? `v${running.version}` : null,
        sourceHref: sourceUrlForCommit(url, running?.commit ?? ''),
        noticesHref: noticesUrlForCommit(url, running?.commit ?? ''),
        license,
    };
}

let current: RunningVersion | null = null;
const listeners = new Set<(v: RunningVersion | null) => void>();

/** The version read for this session, or null before it is read or when it cannot be. */
export function runningVersion(): RunningVersion | null {
    return current;
}

/** Sets the version read for this session; every subscriber hears of it. */
export function setRunningVersion(v: RunningVersion | null): void {
    current = v;
    for (const listener of listeners) listener(v);
}

/** Calls `listener` whenever the version changes; returns the unsubscribe. */
export function subscribeRunningVersion(listener: (v: RunningVersion | null) => void): () => void {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
}

/**
 * Reads the running version for the session, and reads it again when an earlier read came back
 * with nothing: a read that raced a token refresh, or failed once, would otherwise leave every page
 * versionless until a reload. `read` does nothing while a read is under way or once a version is
 * held, so the shell calls it after the session check, on every navigation and on every renewed
 * docs ticket, and each page and the footer show the version as soon as one read succeeds.
 */
export function createVersionReader(fetchVersion: () => Promise<unknown>, set: (v: RunningVersion | null) => void = setRunningVersion, get: () => RunningVersion | null = runningVersion) {
    let inFlight = false;
    return {
        read(): void {
            if (inFlight || get()) return;
            inFlight = true;
            fetchVersion()
                .then((body) => { const v = readRunningVersion(body); if (v) set(v); })
                .catch(() => { /* read again on the next navigation or ticket */ })
                .finally(() => { inFlight = false; });
        },
    };
}
