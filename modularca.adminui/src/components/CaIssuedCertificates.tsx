import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { CertificateLifecycleSummaryModel } from '@shared/generated';
import { apiGet } from '../api/client';
import { issuedCounts, issuedListPath, issuedSummaryPath, issuedTotalText } from '../pages/caIssued';

/**
 * The end-entity certificates a CA issued, counted by state, each count a link to Leaf
 * Certificates filtered to the CA. Reads again when `refresh` changes.
 */
const CaIssuedCertificates: React.FC<{ caId: string; refresh?: unknown }> = ({ caId, refresh }) => {
    const [summary, setSummary] = useState<CertificateLifecycleSummaryModel | null>(null);
    const [failed, setFailed] = useState(false);

    useEffect(() => {
        let active = true;
        setFailed(false);
        apiGet<CertificateLifecycleSummaryModel>(issuedSummaryPath(caId))
            .then((s) => { if (active) setSummary(s); })
            .catch(() => { if (active) { setSummary(null); setFailed(true); } });
        return () => { active = false; };
    }, [caId, refresh]);

    if (failed) return <p className="text-xs text-ink-muted">The certificates this CA issued could not be counted.</p>;
    if (!summary) return <p className="text-xs text-ink-muted">Counting…</p>;
    return (
        <div className="space-y-2">
            <p className="text-sm text-ink">
                {issuedTotalText(summary.total)}{' '}
                <Link to={issuedListPath(caId)} className="text-accent-ink hover:underline">Open in Leaf Certificates</Link>
            </p>
            {/* Four small numbers side by side, packed left, not spread across the card. */}
            <dl className="flex flex-wrap gap-x-10 gap-y-2">
                {issuedCounts(summary, caId).map((c) => (
                    <div key={c.key}>
                        <dt className="label-caps">{c.label}</dt>
                        <dd className="text-sm"><Link to={c.to} className="text-accent-ink hover:underline">{c.count.toLocaleString('en-US')}</Link></dd>
                    </div>
                ))}
            </dl>
        </div>
    );
};

export default CaIssuedCertificates;
