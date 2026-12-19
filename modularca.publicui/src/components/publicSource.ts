/**
 * The source offer the public pages show to visitors who have not signed in: the license and
 * links to the source repository and the third-party notices, with no version and no commit (the
 * owner's decision; the signed-in consoles name both). No JSX, so the web tests can cover it.
 */
import { DEFAULT_LICENSE, UPSTREAM_SOURCE_URL, noticesUrlForCommit, sourceUrlForCommit } from '@shared/components/sourceUrls';

/** What the public footer links to, and the license it names. */
export interface PublicSourceLinks {
    sourceHref: string;
    noticesHref: string;
    license: string;
}

/**
 * The footer's links from what `/api/v1/public/info` answers (null before it does or when it
 * fails): the configured repository address as it is, and the notices on its default branch,
 * neither pinned to a commit. The upstream repository and license stand in for a missing value.
 */
export function publicSourceLinks(info: { sourceCodeUrl?: unknown; license?: unknown } | null): PublicSourceLinks {
    const url = typeof info?.sourceCodeUrl === 'string' && info.sourceCodeUrl ? info.sourceCodeUrl : UPSTREAM_SOURCE_URL;
    const license = typeof info?.license === 'string' && info.license ? info.license : DEFAULT_LICENSE;
    return { sourceHref: sourceUrlForCommit(url, ''), noticesHref: noticesUrlForCommit(url, ''), license };
}
