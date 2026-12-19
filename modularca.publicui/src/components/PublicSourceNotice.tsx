import React, { useEffect, useState } from 'react';
import { publicSourceLinks } from './publicSource';

/**
 * The AGPL section 13 source offer on the public pages: "Source code · AGPL-3.0-only ·
 * Third-party notices", without the running version or commit, which these pages do not tell a
 * visitor who has not signed in. Reads the repository address and license from the anonymous
 * `/api/v1/public/info`; a failed read falls back to the upstream values rather than a blank footer.
 */
const PublicSourceNotice: React.FC = () => {
    const [info, setInfo] = useState<{ sourceCodeUrl?: unknown; license?: unknown } | null>(null);

    useEffect(() => {
        let cancelled = false;
        fetch('/api/v1/public/info', { credentials: 'same-origin' })
            .then((r) => (r.ok ? r.json() : null))
            .then((body) => { if (!cancelled && body) setInfo(body); })
            .catch(() => { /* the fallback links below stand */ });
        return () => { cancelled = true; };
    }, []);

    const links = publicSourceLinks(info);
    return (
        <div className="text-xs text-ink-muted">
            <a href={links.sourceHref} target="_blank" rel="noopener noreferrer" className="underline hover:text-ink">
                Source code
            </a>
            <span aria-hidden="true"> · </span>
            <span>{links.license}</span>
            <span aria-hidden="true"> · </span>
            <a href={links.noticesHref} target="_blank" rel="noopener noreferrer" className="underline hover:text-ink">
                Third-party notices
            </a>
        </div>
    );
};

export default PublicSourceNotice;
