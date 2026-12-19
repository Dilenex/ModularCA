import React, { useEffect, useMemo, useState } from 'react';
import { SourceNotice } from '@shared/components/SourceNotice';
import { docsFooter } from '../runningVersion';
import { useRunningVersion } from '../useRunningVersion';

/**
 * The AGPL section 13 source offer under every documentation page. Once the shell has read the
 * running version (after the session is verified), the shared notice with that version and
 * commit; before then, or when it cannot be read, the same links and license with no version.
 * Reads the repository address and license from the anonymous `/api/v1/public/info`.
 */
const DocsSourceNotice: React.FC = () => {
    const running = useRunningVersion();
    const [info, setInfo] = useState<{ sourceCodeUrl?: unknown; license?: unknown } | null>(null);

    useEffect(() => {
        let cancelled = false;
        fetch('/api/v1/public/info', { credentials: 'same-origin' })
            .then((r) => (r.ok ? r.json() : null))
            .then((body) => { if (!cancelled && body) setInfo(body); })
            .catch(() => { /* the fallback links stand */ });
        return () => { cancelled = true; };
    }, []);

    const footer = docsFooter(running, info);
    const sourceInfo = useMemo(() => ({ sourceCodeUrl: typeof info?.sourceCodeUrl === 'string' ? info.sourceCodeUrl : '', license: footer.license }), [info, footer.license]);
    if (running && footer.version)
        return <SourceNotice version={running.version} commit={running.commit ?? 'unknown'} info={sourceInfo} />;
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

export default DocsSourceNotice;
