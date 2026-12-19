/*
 * The console's version, read from the server after sign-in: the console's built files carry no
 * version or commit (the owner's decision, 2026-12-18), since they are served to anyone. What the
 * footer shows before and after the read, and when the server has changed under an open page. No
 * React and no requests here, so the web tests cover it; version.ts reads and keeps the version.
 */
import { DEFAULT_LICENSE, UPSTREAM_SOURCE_URL, noticesUrlForCommit, sourceUrlForCommit } from '@shared/components/sourceUrls';

/** What `GET /api/v1/version` answers a signed-in caller. */
export interface ServerVersion {
    version: string;
    commit: string;
    buildTime: string | null;
}

/** The answer of `/api/v1/version`, or null when it holds no version. */
export function readServerVersion(body: unknown): ServerVersion | null {
    const b = body as { version?: unknown; commit?: unknown; buildTime?: unknown } | null;
    if (typeof b?.version !== 'string' || !b.version.trim()) return null;
    return {
        version: b.version.trim(),
        commit: typeof b.commit === 'string' && b.commit.trim() ? b.commit.trim() : 'unknown',
        buildTime: typeof b.buildTime === 'string' && b.buildTime ? b.buildTime : null,
    };
}

/** The source offer in the console's footer. */
export interface ConsoleFooter {
    /** "v0.4.7", or null until the version is read: the notice then names no version at all. */
    version: string | null;
    /** The short commit, or null when it is not known or not read yet. */
    commit: string | null;
    sourceHref: string;
    noticesHref: string;
    license: string;
}

/**
 * The footer's source offer from the version read after sign-in (null before it answers or when it
 * fails) and `/api/v1/public/info` (null before it answers): with no version yet, the license and
 * the repository and notices on its default branch, as the public pages show them; with one, the
 * version, and the links pinned to its commit.
 */
export function consoleFooter(server: ServerVersion | null, info: { sourceCodeUrl?: unknown; license?: unknown } | null): ConsoleFooter {
    const url = typeof info?.sourceCodeUrl === 'string' && info.sourceCodeUrl ? info.sourceCodeUrl : UPSTREAM_SOURCE_URL;
    const license = typeof info?.license === 'string' && info.license ? info.license : DEFAULT_LICENSE;
    const commit = server && server.commit !== 'unknown' ? server.commit : null;
    return {
        version: server ? `v${server.version}` : null,
        commit,
        sourceHref: sourceUrlForCommit(url, commit ?? ''),
        noticesHref: noticesUrlForCommit(url, commit ?? ''),
        license,
    };
}

/**
 * Whether the server now runs another version than the first one this page read: it was updated
 * while the page stayed open, and the console's code is the earlier version's until a reload.
 */
export function serverChangedSince(first: ServerVersion | null, now: ServerVersion | null): boolean {
    return !!first && !!now && (first.version !== now.version || first.commit !== now.commit);
}

/** The shortest time between two reads of the version made to see whether the server changed. */
export const VERSION_RECHECK_MS = 10 * 60 * 1000;
