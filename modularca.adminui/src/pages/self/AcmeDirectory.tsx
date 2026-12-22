import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { copyText } from '@shared/clipboard';
import { InlineNotice } from '@shared/components/InlineNotice';
import { DetailField } from '@shared/components/cards/DetailField';
import { useToast } from '@shared/context/ToastContext';
import { apiGet } from '../../api/client';
import { FieldHint } from '@shared/components/forms';
import { CardLayout } from '@shared/components/CardLayout';
import { acmeClientWarning, type AcmeCa } from './selfAcme';
import { selfAcmeCards } from './selfServiceLayout';

/** The directory's own answer: endpoint name to URL, plus an optional `meta` object. */
type AcmeDirectoryDocument = Record<string, unknown>;

const cardClass = 'bg-raised border border-line rounded-lg p-4 space-y-3';
const preClass = 'text-xs text-ink bg-sunken rounded p-3 overflow-x-auto';

/**
 * Self-service ACME page: the CAs the signed-in person can see that serve ACME, the directory
 * URL of the chosen one, whether it requires external account binding, the endpoints its
 * directory advertises, and client examples. The list, the URL and the binding requirement come
 * from `/api/v1/user/acme`; the public pages no longer show any of this. The requirement there
 * is the one the CA's directory announces in its `meta` and new-account enforces. Where PQC Only
 * applies to the CA, an amber warning over the client examples says their orders are refused.
 * The three parts are cards on the Synergy layout, under the heading.
 */
const AcmeDirectory: React.FC = () => {
    const { showToast } = useToast();
    const [cas, setCas] = useState<AcmeCa[]>([]);
    const [selectedLabel, setSelectedLabel] = useState('');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [directory, setDirectory] = useState<AcmeDirectoryDocument | null>(null);
    const [directoryLoading, setDirectoryLoading] = useState(false);
    const [directoryFailed, setDirectoryFailed] = useState(false);

    useEffect(() => {
        apiGet<AcmeCa[]>('/api/v1/user/acme')
            .then((data) => {
                const list = Array.isArray(data) ? data : [];
                setCas(list);
                const first = list.find((ca) => ca.isDefault) ?? list[0];
                if (first) setSelectedLabel(first.label);
            })
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, []);

    // The endpoints are read from the directory itself, so the page shows what a client will get.
    // A response for a CA already left is dropped.
    useEffect(() => {
        setDirectory(null);
        setDirectoryFailed(false);
        if (!selectedLabel) return;
        let cancelled = false;
        setDirectoryLoading(true);
        apiGet<AcmeDirectoryDocument>(`/api/v1/acme/${encodeURIComponent(selectedLabel)}/directory`)
            .then((d) => { if (!cancelled) setDirectory(d && typeof d === 'object' ? d : null); })
            .catch(() => { if (!cancelled) setDirectoryFailed(true); })
            .finally(() => { if (!cancelled) setDirectoryLoading(false); });
        return () => { cancelled = true; };
    }, [selectedLabel]);

    const selected = cas.find((ca) => ca.label === selectedLabel) ?? null;
    const directoryUrl = selected?.directoryUrl ?? '';
    const endpoints = directory
        ? Object.entries(directory).filter(([key, value]) => key !== 'meta' && typeof value === 'string')
        : [];
    const meta = directory && typeof directory.meta === 'object' && directory.meta !== null
        ? Object.entries(directory.meta as Record<string, unknown>).filter(([, value]) => value !== null && value !== undefined)
        : [];

    const copyUrl = async () => {
        if (await copyText(directoryUrl)) showToast('success', 'Directory URL copied');
        else showToast('error', 'Could not copy');
    };

    const clientWarning = acmeClientWarning(selected);
    const nodes: Record<string, React.ReactNode> = selected ? {
        directory: (
                <div className={cardClass}>
                    {cas.length > 1 && (
                        <div>
                            <label htmlFor="acme-ca" className="block text-xs font-medium text-ink-muted mb-1">Certificate Authority</label>
                            <select
                                id="acme-ca"
                                value={selectedLabel}
                                onChange={(e) => setSelectedLabel(e.target.value)}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink"
                            >
                                {cas.map((ca) => (
                                    <option key={ca.label} value={ca.label}>
                                        {ca.name} ({ca.label}){ca.isDefault ? ', default' : ''}
                                    </option>
                                ))}
                            </select>
                        </div>
                    )}
                    {cas.length === 1 && <DetailField label="Certificate Authority" value={`${selected.name} (${selected.label})`} />}

                    <div className="bg-ground border border-line rounded p-3 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-ink">Directory URL</span>
                            <button
                                type="button"
                                onClick={copyUrl}
                                className="px-2 py-0.5 text-[11px] bg-sunken text-ink rounded hover:bg-hover transition-colors"
                            >
                                Copy
                            </button>
                        </div>
                        <code className="block data-mono text-ink break-all select-all">{directoryUrl}</code>
                    </div>

                    {selected.eabRequired && (
                        <InlineNotice
                            severity="info"
                            notice={{
                                title: 'This CA requires external account binding',
                                detail: 'An ACME client must register with an EAB key ID and HMAC key that an administrator issues. Without them the CA refuses to create the account.',
                            }}
                        />
                    )}
                </div>
        ),
        endpoints: (
                <div className={cardClass}>
                    <h2 className="text-sm font-semibold text-ink">Endpoints</h2>
                    {directoryLoading && <p className="text-sm text-ink-muted">Loading directory...</p>}
                    {directoryFailed && (
                        <p className="text-sm text-ink-muted">
                            The directory could not be read just now. The directory URL above is still the one to give your client.
                        </p>
                    )}
                    {endpoints.length > 0 && (
                        <div>
                            {endpoints.map(([key, value]) => (
                                <DetailField key={key} label={key} value={String(value)} mono />
                            ))}
                        </div>
                    )}
                    {meta.length > 0 && (
                        <div className="pt-3 border-t border-line">
                            <h3 className="text-xs font-semibold text-ink-muted mb-1">Metadata</h3>
                            {meta.map(([key, value]) => (
                                <DetailField
                                    key={key}
                                    label={key}
                                    value={typeof value === 'object' ? JSON.stringify(value) : String(value)}
                                    mono
                                />
                            ))}
                        </div>
                    )}
                </div>
        ),
        clients: (
                <div className={cardClass}>
                    <h2 className="text-sm font-semibold text-ink">Client Configuration</h2>
                    {clientWarning && <FieldHint tone="warn">{clientWarning}</FieldHint>}

                    <div>
                        <h3 className="text-xs font-semibold text-ink-muted mb-1">certbot</h3>
                        <pre className={preClass}>
{`certbot certonly \\
  --server ${directoryUrl} \\
  --standalone \\
  -d example.com`}
                        </pre>
                    </div>

                    <div>
                        <h3 className="text-xs font-semibold text-ink-muted mb-1">acme.sh</h3>
                        <pre className={preClass}>
{`acme.sh --issue \\
  --server ${directoryUrl} \\
  --standalone \\
  -d example.com`}
                        </pre>
                    </div>

                    <div>
                        <h3 className="text-xs font-semibold text-ink-muted mb-1">win-acme</h3>
                        <pre className={preClass}>
{`wacs.exe --baseuri ${directoryUrl}`}
                        </pre>
                    </div>

                    <p className="text-xs text-ink-muted pt-3 border-t border-line">
                        The client must trust the certificate this server presents. If it is issued by a CA of this instance,
                        install the root CA certificate it chains to from{' '}
                        <Link to="/authorities" className="text-accent-ink hover:underline">Trusted CAs</Link>{' '}
                        in the client's trust store first. Intermediate CA certificates are for building chains and do not need to be installed.
                    </p>
                </div>
        ),
    } : {};

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={(<>
            <div>
                <h1 className="text-xl font-semibold text-ink">ACME</h1>
                <p className="text-sm text-ink-muted mt-1">
                    Point an ACME client at a CA's directory URL to obtain and renew certificates automatically.
                </p>
            </div>

            {loading && <p className="text-sm text-ink-muted">Loading...</p>}
            {error && <InlineNotice notice={error} />}

            {!loading && !error && cas.length === 0 && (
                <InlineNotice
                    severity="info"
                    notice={{
                        title: 'No CA offers ACME to you',
                        detail: 'ACME is switched off on this instance, or no certificate authority you can see has it enabled.',
                        remediation: 'Ask an administrator to enable ACME for a CA you may request certificates from.',
                    }}
                />
            )}

            </>)} cards={selfAcmeCards(!!selected).map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

export default AcmeDirectory;
