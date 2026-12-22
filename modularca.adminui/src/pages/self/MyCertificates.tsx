import { TourHeading } from '../../components/tour/WalkthroughButton';
import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { useNavigate } from 'react-router-dom';
import { apiPost, apiBlob, apiPostWithMfa, apiGetAllPages } from '../../api/client';
import { useStepUp } from '../../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { algorithmDisplay, compositeDescription } from '@shared/compositeMlDsa';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StepUpOps } from '@shared/generated';
import { inputClassNarrow as inputClass } from '@shared/components/forms';
import { RevocationReasonHint } from '../CertificateDetail';
import { capitalize, expiryPhrase, expiryState, lifecycleTone, toneBannerClass, toneTextClass } from '../certLifecycle';
import { KindTabStrip, useKindTabs } from '../../components/KindTabs';
import { useAuth } from '../../context/AuthContext';
import { canUseSshTab } from '../../authz';
import { SELF_REQUEST_PATH, SELF_SSH_REQUEST_PATH } from '../sshPlaces';
import { MySshCertificatesTab } from './MySshCertificates';
import { RequesterOnly } from '../../components/RequesterOnly';
import { actionButton, actionButtonDanger } from '@shared/components/actionButtons';
import { NewButton } from '@shared/components/NewButton';
import { CardLayout } from '@shared/components/CardLayout';
import type { CardSpec } from '@shared/cardLayout';
import { MY_CERT_COLUMN_SIZES, myCertificatesBlockSets, myX509Cards } from './selfServiceLayout';

/** "Replaced by <serial>", "Replaced" or "Not replaced". */
function replacementText(cert: any): string {
    if (!cert.replaced) return 'Not replaced';
    return cert.replacedBySerial ? `Replaced by ${displaySerial(cert.replacedBySerial)}` : 'Replaced';
}

// Revocation reasons a user may select when self-revoking an owned certificate. Must stay in
// sync with UserCertificateController.SelfRevokeAllowedReasons on the backend — CA-level reasons
// and the administrative hold state are intentionally excluded.
const SELF_REVOKE_REASONS: { value: string; label: string }[] = [
    { value: 'Unspecified', label: 'Unspecified' },
    { value: 'KeyCompromise', label: 'Key compromise' },
    { value: 'Superseded', label: 'Superseded (replaced)' },
    { value: 'AffiliationChanged', label: 'Affiliation changed' },
    { value: 'CessationOfOperation', label: 'Cessation of operation' },
    { value: 'PrivilegeWithdrawn', label: 'Privilege withdrawn' },
];

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

// On hold: revoked with reason CertificateHold. An administrator can release it, and its owner can
// still revoke it permanently (the server allows a hold to become a permanent revocation).
function isOnHold(cert: any): boolean {
    return !!cert.revoked && cert.revocationReason === 'CertificateHold';
}

function certStatus(cert: any): 'active' | 'revoked' | 'expired' {
    if (cert.revoked) return 'revoked';
    if (new Date(cert.notAfter) < new Date()) return 'expired';
    return 'active';
}

function statusBadgeType(s: string): 'active' | 'disabled' | 'pending' {
    if (s === 'active') return 'active';
    if (s === 'revoked') return 'disabled';
    return 'pending';
}

/**
 * The X.509 tab of My Certificates: the reader's certificates, with download, renewal and
 * revocation, as one table card under the page's heading and tabs (`header`), with the create
 * button in the table's header (`newAction`).
 */
const MyX509Certificates: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][]; newAction: React.ReactNode }> = ({ header, blockSets, newAction }) => {
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [certificates, setCertificates] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'revoked' | 'expired'>('all');
    // "Mine" is what the page is named for: certificates issued from the caller's requests or
    // shared with the caller by name. The wider list is every certificate the caller's roles let
    // it view, which for an operator is every certificate of its CAs.
    const [ownership, setOwnership] = useState<'mine' | 'viewable'>('mine');

    // PFX export modal state
    const [pfxTarget, setPfxTarget] = useState<any | null>(null);
    const [pfxPassword, setPfxPassword] = useState('');
    const [pfxLoading, setPfxLoading] = useState(false);

    // Revocation modal state
    const [revokeTarget, setRevokeTarget] = useState<any | null>(null);
    const [revokeReason, setRevokeReason] = useState('Unspecified');
    const [revokeLoading, setRevokeLoading] = useState(false);

    // Renewal modal state
    const [renewTarget, setRenewTarget] = useState<any | null>(null);
    const [renewLoading, setRenewLoading] = useState(false);

    useEffect(() => {
        // Every page, not just the first: the endpoint pages at 25 by default and the table
        // below does its own client-side paging, so a plain apiGet capped the whole view at 25.
        setLoading(true);
        apiGetAllPages<any>(ownership === 'mine' ? '/api/v1/user/certificates?mine=true' : '/api/v1/user/certificates')
            .then(({ items }) => setCertificates(items))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, [ownership]);

    const downloadBlob = (data: BlobPart, filename: string, mimeType: string) => {
        const blob = new Blob([data], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
    };

    const getCertName = (cert: any) => {
        const cn = (cert.subjectDN || '').match(/CN=([^,]+)/)?.[1] || cert.serialNumber || 'cert';
        return cn.replace(/[^a-zA-Z0-9._-]/g, '_');
    };

    const handleDownloadPem = async (cert: any) => {
        try {
            const resp = await apiBlob(`/api/v1/user/certificates/${cert.serialNumber}/file`, {
                headers: { Accept: 'application/x-pem-file' },
            });
            const pem = await resp.text();
            downloadBlob(pem, `${getCertName(cert)}.pem`, 'application/x-pem-file');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };

    const handleDownloadDer = async (cert: any) => {
        try {
            const resp = await apiBlob(`/api/v1/user/certificates/${cert.serialNumber}/file`, {
                headers: { Accept: 'application/pkix-cert' },
            });
            const blob = await resp.blob();
            downloadBlob(blob, `${getCertName(cert)}.cer`, 'application/pkix-cert');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };

    const handleDownloadChain = async (cert: any) => {
        try {
            const resp = await apiBlob(`/api/v1/user/certificates/${cert.serialNumber}/chain`);
            const chainPem = await resp.text();
            downloadBlob(chainPem, `${getCertName(cert)}-fullchain.pem`, 'application/x-pem-file');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };

    const handleExportPfx = (cert: any) => {
        setPfxTarget(cert);
        setPfxPassword('');
    };

    const handlePfxConfirm = async () => {
        if (!pfxTarget) return;
        setPfxLoading(true);
        try {
            const doExport = async (extraHeaders: Record<string, string> = {}) => {
                return apiBlob(`/api/v1/user/certificates/${pfxTarget.serialNumber}/export`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', ...extraHeaders },
                    body: JSON.stringify({ password: pfxPassword }),
                });
            };

            let resp: Response;
            try {
                resp = await doExport();
            } catch (err: any) {
                // Handle step-up MFA requirement
                if (err.requiresStepUp) {
                    const mfaToken = await requireStepUp(StepUpOps.ExportCert, pfxTarget.serialNumber);
                    resp = await doExport({ 'X-MFA-Token': mfaToken });
                } else {
                    throw err;
                }
            }

            const blob = await resp!.blob();
            downloadBlob(blob, `${getCertName(pfxTarget)}.pfx`, 'application/x-pkcs12');
            setPfxTarget(null);
        } catch (err: any) { showToast('error', err.message || 'PFX export failed'); }
        finally { setPfxLoading(false); }
    };

    const handleRevoke = (cert: any) => {
        setRevokeTarget(cert);
        setRevokeReason('Unspecified');
    };

    const handleRevokeConfirm = async () => {
        if (!revokeTarget) return;
        const serial = revokeTarget.serialNumber;
        setRevokeLoading(true);
        try {
            await apiPostWithMfa(
                `/api/v1/user/certificates/${serial}/revoke`,
                { reason: revokeReason },
                requireStepUp,
                StepUpOps.RevokeSelfCert,
                serial,
            );

            // Reflect the new state locally without a full refetch.
            setCertificates((prev) => prev.map((c) =>
                c.serialNumber === serial
                    ? { ...c, revoked: true, revocationReason: revokeReason }
                    : c));
            showToast('success', 'Certificate revoked.');
            setRevokeTarget(null);
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') {
                // User backed out of the MFA prompt — leave the modal open, no error toast.
                return;
            }
            showToast('error', err.message || 'Revocation failed');
        } finally {
            setRevokeLoading(false);
        }
    };

    const handleRenew = (cert: any) => {
        setRenewTarget(cert);
    };

    const handleRenewConfirm = async () => {
        if (!renewTarget) return;
        const serial = renewTarget.serialNumber;
        setRenewLoading(true);
        try {
            await apiPost(`/api/v1/user/certificates/${serial}/renew`, {});
            showToast('success', 'Renewal request submitted.');
            setRenewTarget(null);
            // Take the user to My Requests so they can track the new request.
            navigate('/requests');
        } catch (err: any) {
            showToast('error', err.message || 'Renewal failed');
        } finally {
            setRenewLoading(false);
        }
    };

    const filtered = certificates.filter(cert => {
        if (statusFilter === 'all') return true;
        return certStatus(cert) === statusFilter;
    });


    const columns: DataTableColumn<any>[] = [
        {
            key: 'status', header: 'Status', card: 'status', ...MY_CERT_COLUMN_SIZES.status, truncate: false,
            exportValue: (c) => certStatus(c),
            render: (c) => {
                const s = certStatus(c);
                return <StatusBadge status={statusBadgeType(s)} label={s.charAt(0).toUpperCase() + s.slice(1)} />;
            },
        },
        {
            key: 'subject', header: 'Subject', card: 'title', ...MY_CERT_COLUMN_SIZES.subject,
            exportValue: (c) => c.subjectDN || c.serialNumber,
            render: (c) => <span className="text-sm text-ink truncate">{c.subjectDN || c.serialNumber}</span>,
        },
        {
            key: 'algorithm', header: 'Algorithm', card: 'fact', ...MY_CERT_COLUMN_SIZES.algorithm,
            exportValue: (c) => algorithmDisplay(c.keyAlgorithm, c.keySize),
            render: (c) => <span className="text-xs text-ink-muted" title={c.keyAlgorithm || undefined}>{compositeDescription(c.keyAlgorithm || '') || '-'} {c.keySize || ''}</span>,
        },
        {
            key: 'expires', header: 'Expires', card: 'fact', ...MY_CERT_COLUMN_SIZES.expires, truncate: false,
            exportValue: (c) => formatDate(c.notAfter),
            render: (c) => {
                const now = new Date();
                const state = expiryState(c, now);
                return (
                    <span className="flex flex-col min-w-0">
                        <span className="text-xs text-ink-muted whitespace-nowrap">{formatDate(c.notAfter)}</span>
                        {(state === 'expired' || state === 'expiring') && (
                            <span className="text-xs truncate">
                                <span className={toneTextClass(lifecycleTone(c, !!c.replaced, now))}>{capitalize(expiryPhrase(c.notAfter, now))}</span>
                                <span className="text-ink-muted"> · {replacementText(c)}</span>
                            </span>
                        )}
                    </span>
                );
            },
        },
    ];

    const renderExpanded = (cert: any) => {
        const serial = cert.serialNumber;
        const status = certStatus(cert);
        // The API reports this as a boolean and never sends key material to the browser. The
        // old check looked for `encryptedPrivateKey` in the response, which no read path
        // populates, so Export PFX was hidden for every certificate -- including ones the CA
        // holds an exportable key for.
        const hasPrivateKey = cert.hasPrivateKey === true;
        return (
            <div className="space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <DetailField label="Serial Number" value={displaySerial(serial)} mono />
                    <DetailField label="Subject" value={cert.subjectDN} />
                    <DetailField label="Issuer" value={cert.issuer} />
                    <DetailField label="Not Before" value={formatDate(cert.notBefore)} />
                    <DetailField label="Not After" value={formatDate(cert.notAfter)} />
                    <DetailField label="Algorithm" value={algorithmDisplay(cert.keyAlgorithm, cert.keySize) || '-'} />
                    <DetailField label="Signature" value={cert.signatureAlgorithm || '-'} />
                </div>

                {cert.subjectAlternativeNames?.length > 0 && (
                    <div>
                        <span className="text-xs font-semibold text-ink-muted">SANs</span>
                        <div className="flex flex-wrap gap-1 mt-1">
                            {cert.subjectAlternativeNames.map((san: string, i: number) => (
                                <span key={i} className="px-2 py-0.5 text-xs bg-sunken text-ink rounded">{san}</span>
                            ))}
                        </div>
                    </div>
                )}

                {(expiryState(cert) === 'expired' || expiryState(cert) === 'expiring') && (
                    <div className={`border rounded p-2 text-xs ${toneBannerClass(lifecycleTone(cert, !!cert.replaced))}`}>
                        <span className={`font-semibold ${toneTextClass(lifecycleTone(cert, !!cert.replaced))}`}>{capitalize(expiryPhrase(cert.notAfter))}</span>
                        <span className="text-ink"> · {replacementText(cert)}</span>
                        {!cert.replaced && !cert.retiredAt && <span className="text-ink-muted">. Use Renew to request a replacement, or renew it the way you obtained it.</span>}
                        {!cert.replaced && cert.retiredAt && <span className="text-ink-muted">. An administrator retired it, so it is not renewed; request a new certificate instead.</span>}
                    </div>
                )}

                {status === 'revoked' && (
                    <div className="bg-crit-soft border border-crit/40 rounded p-2">
                        <span className="text-xs text-crit">Revoked{cert.revocationReason ? `: ${cert.revocationReason}` : ''}</span>
                    </div>
                )}

                {/* Action buttons */}
                <div className="flex flex-wrap gap-2 pt-2 border-t border-line">
                    <button onClick={() => handleDownloadPem(cert)} className={actionButton}>PEM</button>
                    <button onClick={() => handleDownloadDer(cert)} className={actionButton}>DER</button>
                    <button onClick={() => handleDownloadChain(cert)} className={actionButton}>Full Chain</button>
                    {hasPrivateKey && (
                        <button onClick={() => handleExportPfx(cert)} className={actionButton}>Export PFX</button>
                    )}
                    {status !== 'revoked' && !cert.retiredAt && (
                        <button onClick={() => handleRenew(cert)} className={actionButton}>Renew</button>
                    )}
                    {(status === 'active' || isOnHold(cert)) && (
                        <button onClick={() => handleRevoke(cert)} className={`${actionButtonDanger} ml-auto`}>
                            {isOnHold(cert) ? 'Revoke permanently' : 'Revoke'}
                        </button>
                    )}
                </div>
            </div>
        );
    };

    return (
        <>
            {/* One table card (selfServiceLayout.ts), its filter row inside it; the heading and tabs move with it. */}
            <CardLayout header={header} blockSets={blockSets} cards={myX509Cards().map((c) => ({ ...c, content: (
            <div data-tour="my-certificates-table">
            <DataTable<any>
                width="full"
                toolbarAction={newAction}
                above={(
                    <div data-tour="my-certificates-filters" className="flex flex-wrap items-center gap-2">
                        <select value={ownership} onChange={(e) => setOwnership(e.target.value as 'mine' | 'viewable')} className={inputClass}
                            aria-label="Which certificates to list">
                            <option value="mine">My certificates</option>
                            <option value="viewable">Every certificate I can view</option>
                        </select>
                        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as any)} className={inputClass}
                            aria-label="Status">
                            <option value="all">Any status</option>
                            <option value="active">Active</option>
                            <option value="expired">Expired</option>
                            <option value="revoked">Revoked</option>
                        </select>
                    </div>
                )}
                tableId="my-certificates"
                title="Certificates"
                rows={filtered}
                unfilteredCount={certificates.length}
                rowKey={(c) => c.serialNumber}
                loading={loading}
                error={error}
                empty="No certificates match this filter."
                columns={columns}
                exportFileName="my-certificates"
                renderExpanded={renderExpanded}
            />
            </div>
            ) }))} />

            {/* PFX Export Modal */}
            {pfxTarget && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !pfxLoading && setPfxTarget(null)}>
                    <div className="dialog-panel bg-raised border border-line rounded-xl shadow-2xl p-6 w-full max-w-sm mx-4 space-y-4" onClick={(e) => e.stopPropagation()}>
                        <h3 className="text-lg font-bold text-ink">Export PFX</h3>
                        <p className="text-sm text-ink-muted">Enter a password to protect the PFX file:</p>
                        <input type="password" value={pfxPassword} onChange={e => setPfxPassword(e.target.value)}
                            autoComplete="new-password" placeholder="PFX password" autoFocus
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent" />
                        <div className="flex justify-end gap-3">
                            <button onClick={() => setPfxTarget(null)} disabled={pfxLoading}
                                className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">
                                Cancel
                            </button>
                            <button onClick={handlePfxConfirm} disabled={!pfxPassword || pfxLoading}
                                className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 transition-colors">
                                {pfxLoading ? 'Exporting...' : 'Export'}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {/* Revocation Modal */}
            {revokeTarget && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !revokeLoading && setRevokeTarget(null)}>
                    <div className="dialog-panel bg-raised border border-line rounded-xl shadow-2xl p-6 w-full max-w-sm mx-4 space-y-4" onClick={(e) => e.stopPropagation()}>
                        <h3 className="text-lg font-bold text-ink">Revoke Certificate</h3>
                        <div className="bg-crit-soft border border-crit/40 rounded p-3">
                            <p className="text-xs text-crit">
                                Revocation is <span className="font-semibold">permanent</span> and cannot be undone. The
                                CA publishes it right away; a system that cached an earlier CRL keeps trusting the
                                certificate until it fetches the new one.
                            </p>
                        </div>
                        <div className="text-sm text-ink-muted break-words">
                            <span className="font-semibold text-ink">Subject:</span> {revokeTarget.subjectDN || revokeTarget.serialNumber}
                        </div>
                        <div>
                            <label className="block text-xs font-semibold text-ink-muted mb-1">Reason</label>
                            <select value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} disabled={revokeLoading}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent">
                                {SELF_REVOKE_REASONS.map((r) => (
                                    <option key={r.value} value={r.value}>{r.label}</option>
                                ))}
                            </select>
                            <RevocationReasonHint reason={revokeReason} />
                        </div>
                        <div className="flex justify-end gap-3">
                            <button onClick={() => setRevokeTarget(null)} disabled={revokeLoading}
                                className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">
                                Cancel
                            </button>
                            <button onClick={handleRevokeConfirm} disabled={revokeLoading}
                                className="px-4 py-2 text-sm bg-crit text-on-accent rounded hover:bg-crit-hover disabled:opacity-40 transition-colors">
                                {revokeLoading ? 'Revoking...' : 'Revoke'}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {/* Renewal Modal */}
            {renewTarget && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !renewLoading && setRenewTarget(null)}>
                    <div className="dialog-panel bg-raised border border-line rounded-xl shadow-2xl p-6 w-full max-w-sm mx-4 space-y-4" onClick={(e) => e.stopPropagation()}>
                        <h3 className="text-lg font-bold text-ink">Renew Certificate</h3>
                        <p className="text-sm text-ink-muted">
                            This submits a new certificate request reusing the same subject, SANs, and profile as the
                            existing certificate. Depending on the profile, it may require administrator approval before
                            a new certificate is issued. The existing certificate is left unchanged.
                        </p>
                        <div className="text-sm text-ink-muted break-words">
                            <span className="font-semibold text-ink">Subject:</span> {renewTarget.subjectDN || renewTarget.serialNumber}
                        </div>
                        <div className="flex justify-end gap-3">
                            <button onClick={() => setRenewTarget(null)} disabled={renewLoading}
                                className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">
                                Cancel
                            </button>
                            <button onClick={handleRenewConfirm} disabled={renewLoading}
                                className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 transition-colors">
                                {renewLoading ? 'Submitting...' : 'Submit Renewal'}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </>
    );
};

/**
 * The self-service My Certificates page: the reader's X.509 certificates, and for a reader who
 * may request from an SSH CA an SSH tab with their SSH certificates, each one table card on the
 * Synergy layout. "+ New" in the table's header opens the request form of the tab in view, as on
 * My Requests. A reader with no SSH tab sees no tab strip.
 */
const MyCertificates: React.FC = () => {
    const navigate = useNavigate();
    const { capabilities } = useAuth();
    const { tabs, active, setActive } = useKindTabs({ x509: true, ssh: canUseSshTab(capabilities, 'selfCertificates') });
    const blockSets = myCertificatesBlockSets({ x509: tabs.includes('X.509'), ssh: tabs.includes('SSH') });
    const header = (<>
        <TourHeading title="My Certificates" tourId={active === 'X.509' ? 'self-certificates' : null} />
        <KindTabStrip tabs={tabs} active={active} onChange={setActive} />
    </>);
    const newAction = (
        <span data-tour="my-certificates-request-new" className="inline-flex">
            <NewButton what={active === 'SSH' ? 'SSH certificate request' : 'certificate request'}
                onClick={() => navigate(active === 'SSH' ? SELF_SSH_REQUEST_PATH : SELF_REQUEST_PATH)} />
        </span>
    );
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {active === 'X.509' && <MyX509Certificates header={header} blockSets={blockSets} newAction={newAction} />}
            {active === 'SSH' && <MySshCertificatesTab header={header} blockSets={blockSets} newAction={newAction} />}
            {active === null && header}
        </div>
    );
};

/** The page, for an account that holds a requester role anywhere; any other account reads a notice (RequesterOnly). */
const MyCertificatesPage: React.FC = () => <RequesterOnly title="My Certificates"><MyCertificates /></RequesterOnly>;

export default MyCertificatesPage;
