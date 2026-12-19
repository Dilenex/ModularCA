import React from 'react';
import { Link } from 'react-router-dom';
import { usePublicCas } from '../hooks/usePublicCas';
import CopyAddress from '../components/CopyAddress';
import { caDisplayName, caEntryLink, firstAddress, offersDeltaCrl, refreshText, revokedText, rootsFirst } from './publicCa';

function formatDateTime(d: string | null | undefined) {
    if (!d) return '-';
    return new Date(d).toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' });
}

/**
 * Each CA's current CRL: its number, when it was issued, until when it is valid and how often a
 * new one is published, how many certificates it lists, the downloads and the addresses clients
 * check. The CA's name links to its entry on CA Certificates, which holds its subject and serial.
 */
const CrlDownload: React.FC = () => {
    const { cas: list, loading, error } = usePublicCas();
    const cas = rootsFirst(list);
    const anyAddress = cas.some((ca) => firstAddress(ca.cdpUrls));

    return (
        <div className="space-y-6">
            <div>
                <h1 className="text-xl font-semibold text-ink">CRL Downloads</h1>
                <p className="text-sm text-ink-muted mt-1">
                    Download Certificate Revocation Lists (CRLs) to verify whether certificates have been revoked.
                </p>
                {!loading && !error && cas.length > 0 && (
                    <p className="text-xs text-ink-muted mt-1">
                        {anyAddress
                            ? 'Certificates carry the addresses each entry shows, and most applications check them on their own: download a CRL here for a client that cannot.'
                            : 'Certificates from these CAs carry no CRL address: download a CRL here and install it where a client needs one.'}
                    </p>
                )}
            </div>

            {loading && <p className="text-sm text-ink-muted">Loading...</p>}
            {error && <p className="text-sm text-crit">{error}</p>}

            <div className="space-y-3">
                {cas.map((ca) => {
                    const id = ca.serialNumber;
                    const cdp = firstAddress(ca.cdpUrls);
                    const ocsp = firstAddress(ca.ocspUrls);
                    const published = ca.crlNumber != null;
                    const refresh = refreshText(ca.crlIntervalMinutes);
                    const revoked = revokedText(ca.crlEntryCount);
                    return (
                        <div key={id} className="bg-raised border border-line rounded-lg p-4 sm:p-5 space-y-3">
                            <div className="flex flex-wrap items-start justify-between gap-3">
                                <h3 className="min-w-0 text-sm font-semibold [overflow-wrap:anywhere]">
                                    <Link to={caEntryLink(ca)} className="text-accent-ink underline underline-offset-2 hover:text-accent-hover">
                                        {caDisplayName(ca)}
                                    </Link>
                                </h3>
                                {published && (
                                    <div className="flex flex-wrap gap-2">
                                        {/* No `download` attr: let the server's Content-Disposition
                                            supply the CN-based filename, matching the cert downloads. */}
                                        <a
                                            href={`/crl/${id}`}
                                            className="tap-target px-3 py-1.5 text-xs font-medium rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors"
                                        >
                                            Download full CRL (DER)
                                        </a>
                                        {offersDeltaCrl(ca) && (
                                            <a
                                                href={`/crl/${id}/delta`}
                                                className="tap-target px-3 py-1.5 text-xs font-medium rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors"
                                            >
                                                Download delta CRL (DER)
                                            </a>
                                        )}
                                    </div>
                                )}
                            </div>

                            {published ? (
                                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-xs">
                                    <div>
                                        <dt className="text-ink-muted">CRL number</dt>
                                        <dd className="text-ink font-mono">{ca.crlNumber}</dd>
                                    </div>
                                    <div>
                                        <dt className="text-ink-muted">Issued</dt>
                                        <dd className="text-ink">{formatDateTime(ca.crlThisUpdate)}</dd>
                                    </div>
                                    <div>
                                        <dt className="text-ink-muted">Valid until</dt>
                                        <dd>
                                            <span className={ca.crlStale ? 'text-warn font-medium' : 'text-ink'}>{formatDateTime(ca.crlNextUpdate)}</span>
                                            {refresh && <span className="text-ink-muted"> &middot; {refresh}</span>}
                                        </dd>
                                    </div>
                                    {revoked && (
                                        <div>
                                            <dt className="text-ink-muted">Entries</dt>
                                            <dd className="text-ink">{revoked}</dd>
                                        </div>
                                    )}
                                </dl>
                            ) : (
                                <p className="text-xs text-ink-muted">This CA has not published a CRL yet.</p>
                            )}

                            {ca.crlStale && (
                                <p className="text-xs text-warn bg-warn-soft border border-warn/40 rounded px-3 py-2">
                                    This CRL is past its valid-until time. Clients may treat it as expired and refuse certificates from this CA until a new one is published.
                                </p>
                            )}

                            {(cdp || ocsp) && (
                                <div className="space-y-2 border-t border-line pt-3">
                                    {cdp && <CopyAddress label="CRL distribution point" url={cdp} />}
                                    {ocsp && <CopyAddress label="OCSP responder" url={ocsp} />}
                                </div>
                            )}
                        </div>
                    );
                })}
            </div>

            {!loading && !error && cas.length === 0 && (
                <p className="text-sm text-ink-muted text-center py-8">No CAs available.</p>
            )}
        </div>
    );
};

export default CrlDownload;
