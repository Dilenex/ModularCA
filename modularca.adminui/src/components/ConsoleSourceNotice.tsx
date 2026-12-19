import React, { useEffect, useMemo, useState } from 'react';
import { SourceNotice } from '@shared/components/SourceNotice';
import { consoleFooter, type ServerVersion } from '../consoleVersion';

/**
 * The AGPL section 13 source offer in the console's footer. Once the version read after sign-in
 * answers, the shared notice with that version and commit; before then (or if the read fails),
 * the same links and license with no version at all, never a placeholder. Reads the repository
 * address and license once from the anonymous `/api/v1/public/info`.
 */
export const ConsoleSourceNotice: React.FC<{ server: ServerVersion | null }> = ({ server }) => {
    const [info, setInfo] = useState<{ sourceCodeUrl?: unknown; license?: unknown } | null>(null);

    useEffect(() => {
        let cancelled = false;
        fetch('/api/v1/public/info', { credentials: 'same-origin' })
            .then((r) => (r.ok ? r.json() : null))
            .then((body) => { if (!cancelled && body) setInfo(body); })
            .catch(() => { /* the fallback links stand */ });
        return () => { cancelled = true; };
    }, []);

    const footer = consoleFooter(server, info);
    const sourceInfo = useMemo(() => ({ sourceCodeUrl: typeof info?.sourceCodeUrl === 'string' ? info.sourceCodeUrl : '', license: footer.license }), [info, footer.license]);
    if (server && footer.version)
        return <SourceNotice version={server.version} commit={server.commit} info={sourceInfo} />;
    return (
        <div className="text-xs text-ink-muted">
            <span>ModularCA</span>
            <span aria-hidden="true"> · </span>
            <a href={footer.sourceHref} target="_blank" rel="noopener noreferrer" className="underline hover:text-ink">Source code</a>
            <span aria-hidden="true"> · </span>
            <span>{footer.license}</span>
            <span aria-hidden="true"> · </span>
            <a href={footer.noticesHref} target="_blank" rel="noopener noreferrer" className="underline hover:text-ink">Third-party notices</a>
        </div>
    );
};
