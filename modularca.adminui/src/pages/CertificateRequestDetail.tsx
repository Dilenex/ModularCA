import React, { useEffect, useState, useCallback } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link, useParams, useNavigate } from 'react-router-dom';
import { apiGet, apiPost, apiPostWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { algorithmDisplay } from '@shared/compositeMlDsa';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { certificateRequestCards } from './detailPageLayout';
import ConfirmModal from '../components/ConfirmModal';
import { HeldKeyDownload } from '../components/HeldKeyDownload';
import { FieldHint } from '@shared/components/forms';
import {
    type ApprovalRecord, csrId, csrStatus, csrStatusLabel, decisionBadgeStatus,
    canCancel,
} from './CertificateRequests';
import { NO_APPROVAL_DETAIL_NOTICE, awaitsIssue, mayDecide, mayIssue as mayIssueRequest, mayIssueOrCancel } from './requestQueue';
import { useAuth } from '../context/AuthContext';
import { useScope } from '../context/ScopeContext';
import { CA_MANAGE } from '../gates';
import type { ValidityCeilingPreflight } from '@shared/generated';
import { describeValidUntilLimit, toDateInputValue, validityCeilingUrl, validUntilLimit, validUntilNotAfter } from './validUntil';
import { actionButtonDanger } from '@shared/components/actionButtons';
import { StepUpOps } from '@shared/generated';
import { periodText } from '@shared/periodText';
import { serialFromPem } from '@shared/serial';
import { useStepUp } from '../components/StepUpMfaContext';
import { issueBody, issueReport, replacedCertificateLine, replacesCertificate } from './replacedCertificate';
import { RevokeReplacedChoice } from '../components/RevokeReplacedChoice';
import { NamesToIssue } from '../components/NamesToIssue';
import { namesUnreadable, sansToIssueText, showsNamesToIssue, subjectToIssue } from './requestNames';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** How a request's approval stands (GET /api/v1/admin/requests/{id}/approval-outlook). */
interface ApprovalOutlook {
    requiredCount: number;
    approvalCount: number;
    othersWhoCanApprove: number;
    requesterMaySelfApprove: boolean;
    canComplete: boolean;
    selfApproved: boolean;
}

/** A profile named, and linked to its page for who may open Profiles, or its id while the name is unknown. */
const ProfileLink: React.FC<{ kind: 'request' | 'cert' | 'signing'; id: string; name?: string; linked: boolean }> = ({ kind, id, name, linked }) => (
    linked
        ? <Link to={`/profiles/${kind}/${id}`} className={`text-accent-ink hover:underline ${name ? '' : 'data-mono break-all'}`}>{name || id}</Link>
        : <span className={name ? '' : 'data-mono break-all'}>{name || id}</span>
);

const REJECT_REASONS = ['Policy violation', 'Invalid subject', 'Weak key', 'Duplicate request', 'Unauthorized requestor', 'Incorrect profile', 'Other'];
const CANCEL_REASONS = ['No longer needed', 'Superseded by new request', 'Incorrect parameters', 'Requestor withdrew', 'Other'];

/// <summary>
/// Detail page for a single certificate request (CSR). Shows status / approval progress / history,
/// and carries the workflow actions (approve, reject, cancel, issue) in the action bar. Read-only —
/// the request itself isn't edited, only acted upon.
/// </summary>
const CertificateRequestDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { capabilities } = useAuth();
    const { allows } = useScope();

    const [csr, setCsr] = useState<any | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
    const [approvalsLoading, setApprovalsLoading] = useState(false);
    const [outlook, setOutlook] = useState<ApprovalOutlook | null>(null);

    const [approveComment, setApproveComment] = useState('');
    const [busy, setBusy] = useState<null | 'approve' | 'issue' | 'reject' | 'cancel'>(null);

    const [rejectOpen, setRejectOpen] = useState(false);
    const [rejectReason, setRejectReason] = useState('');
    const [rejectCustom, setRejectCustom] = useState('');
    const [cancelOpen, setCancelOpen] = useState(false);
    const [cancelReason, setCancelReason] = useState('');
    const [cancelCustom, setCancelCustom] = useState('');

    // Issue confirmation, with the same optional "valid until" the bulk path offers. The server's
    // validity pre-flight supplies the picker's ceiling, in the operator's local days (see
    // validUntil.ts); the server still refuses anything past it and enforces the minimum.
    const [issueOpen, setIssueOpen] = useState(false);
    const [issueValidUntil, setIssueValidUntil] = useState('');
    // For a request that replaces a certificate: whether issuing it revokes that certificate.
    const [revokeReplaced, setRevokeReplaced] = useState(true);
    const [certProfile, setCertProfile] = useState<any | null>(null);
    const [ceiling, setCeiling] = useState<ValidityCeilingPreflight | null>(null);
    const today = toDateInputValue(new Date());
    const issueLimit = validUntilLimit(ceiling);

    const loadApprovals = useCallback((cid: string) => {
        setApprovalsLoading(true);
        apiGet<ApprovalRecord[]>(`/api/v1/admin/requests/${cid}/approvals`)
            .then((data) => setApprovals(Array.isArray(data) ? data : []))
            .catch(() => setApprovals([]))
            .finally(() => setApprovalsLoading(false));
    }, []);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<any[]>('/api/v1/admin/requests')
            .then((data) => {
                if (cancelled) return;
                const found = (Array.isArray(data) ? data : []).find((c: any) => csrId(c) === id) || null;
                setCsr(found);
                setLoading(false);
                if (found) {
                    const s = (found.status || '').toLowerCase();
                    if (['pendingapproval', 'partiallyapproved', 'approved', 'rejected', 'issued'].includes(s) || found.issuedCertificateId) loadApprovals(id!);
                    if (s === 'pendingapproval' || s === 'partiallyapproved') {
                        apiGet<ApprovalOutlook>(`/api/v1/admin/requests/${id}/approval-outlook`)
                            .then((o) => { if (!cancelled) setOutlook(o); })
                            .catch(() => { if (!cancelled) setOutlook(null); });
                    } else {
                        setOutlook(null);
                    }
                }
            })
            .catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load request')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [id, refresh, loadApprovals]);

    // The request's cert profile, for the validity picker's ceiling and to name it in the confirm.
    useEffect(() => {
        const cpId = csr?.certificateProfileId || csr?.certProfileId;
        if (!cpId) { setCertProfile(null); return; }
        let cancelled = false;
        apiGet<any>('/api/v1/admin/cert-profiles')
            .then((d) => {
                if (cancelled) return;
                const list = Array.isArray(d) ? d : (d.items || d.profiles || []);
                setCertProfile(list.find((p: any) => (p.id || p.certProfileId) === cpId) || null);
            })
            .catch(() => { if (!cancelled) setCertProfile(null); });
        return () => { cancelled = true; };
    }, [csr?.certificateProfileId, csr?.certProfileId]);

    // The validity ceiling issuing this request would meet, for the "valid until" picker. Unknown on
    // failure, which leaves the picker unbounded; the server decides either way.
    const ceilingUrl = validityCeilingUrl(csr);
    useEffect(() => {
        setCeiling(null);
        if (!ceilingUrl) return;
        let cancelled = false;
        apiGet<ValidityCeilingPreflight>(ceilingUrl, { toast: false })
            .then((p) => { if (!cancelled) setCeiling(p); })
            .catch(() => { if (!cancelled) setCeiling(null); });
        return () => { cancelled = true; };
    }, [ceilingUrl]);

    // Names for the request and signing profiles the request was made under.
    const [profileNames, setProfileNames] = useState<Record<string, string>>({});
    useEffect(() => {
        if (!csr?.signingProfileId && !csr?.requestProfileId) return;
        let cancelled = false;
        const named = (d: any) => (Array.isArray(d) ? d : (d?.items || []))
            .map((p: any) => [p.id || p.signingProfileId, p.name] as [string, string]).filter(([pid, name]: [string, string]) => pid && name);
        Promise.all([
            apiGet<any>('/api/v1/admin/signing-profiles').catch(() => []),
            apiGet<any>('/api/v1/admin/request-profiles').catch(() => []),
        ]).then(([signing, request]) => {
            if (!cancelled) setProfileNames(Object.fromEntries([...named(signing), ...named(request)]));
        });
        return () => { cancelled = true; };
    }, [csr?.signingProfileId, csr?.requestProfileId]);

    const handleApprove = async () => {
        if (!csr) return;
        setBusy('approve');
        try {
            const result = await apiPostWithMfa<{ message: string; status: string; approvalCount: number; requiredCount: number; selfApproved?: boolean }>(`/api/v1/admin/requests/${id}/approve`, { comment: approveComment }, requireStepUp, StepUpOps.ApproveRequest, id);
            showToast('success', result.message || `Approval recorded (${result.approvalCount}/${result.requiredCount})`);
            setApproveComment('');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to record approval');
        } finally {
            setBusy(null);
        }
    };

    const handleIssue = async () => {
        if (!csr) return;
        setBusy('issue');
        try {
            // Omit NotBefore/NotAfter so validity coalesces from the effective cert profile
            // (ValidityPeriodMax/Min, clamped to the issuing CA) rather than a fixed window; an
            // explicit "valid until" from the confirm shortens it the same way the bulk path does:
            // the end of the chosen local day, or the ceiling when that falls earlier on it.
            const notAfter = validUntilNotAfter(issueValidUntil, ceiling);
            const result = await apiPost<any>('/api/v1/admin/certificates/issue', issueBody(id!, notAfter, csr, revokeReplaced));
            const report = issueReport(subjectToIssue(csr), result);
            showToast(report.severity, report.notice, report.duration);
            setIssueOpen(false);
            // The response carries the PEM, not the serial; read the serial out of it and land on
            // the new certificate rather than the bare list.
            const serial = (typeof result?.serialNumber === 'string' && result.serialNumber) || serialFromPem(result?.pem);
            navigate(serial ? `/certificates/${serial}` : '/certificates/requests');
        } catch (err: any) {
            showToast('error', err.message || 'Failed to issue certificate');
        } finally {
            setBusy(null);
        }
    };

    const handleReject = async () => {
        const reason = rejectReason === 'Other' ? rejectCustom.trim() : rejectReason;
        if (!reason) return;
        setBusy('reject');
        try {
            await apiPostWithMfa(`/api/v1/admin/requests/${id}/reject`, { reason }, requireStepUp, StepUpOps.RejectRequest, id);
            showToast('success', `Request rejected: ${subjectToIssue(csr)}`);
            navigate('/certificates/requests');
        } catch (err: any) {
            showToast('error', err.message || 'Failed to reject request');
        } finally {
            setBusy(null);
            setRejectOpen(false);
        }
    };

    const handleCancel = async () => {
        const reason = cancelReason === 'Other' ? cancelCustom.trim() : cancelReason;
        if (!reason) return;
        setBusy('cancel');
        try {
            await apiPost(`/api/v1/admin/requests/${id}/cancel`, { reason });
            showToast('success', `Request canceled: ${subjectToIssue(csr)}`);
            navigate('/certificates/requests');
        } catch (err: any) {
            showToast('error', err.message || 'Failed to cancel request');
        } finally {
            setBusy(null);
            setCancelOpen(false);
        }
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <InlineNotice notice={error} />;
    if (!csr) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Certificate request not found.</p>
            <button onClick={() => navigate('/certificates/requests')} className="px-3 py-1.5 text-sm bg-sunken rounded">Back to Certificate Requests</button>
        </div>
    );

    const s = (csr.status || '').toLowerCase();
    const busyAny = busy !== null;
    const mayApprove = mayDecide(capabilities, csr);
    const mayIssue = mayIssueRequest(capabilities, csr);
    const mayCancel = canCancel(csr) && mayIssueOrCancel(capabilities, csr);
    const profilesLinked = allows(CA_MANAGE);
    const requiredCount: number | undefined = outlook?.requiredCount ?? csr.requiredCount ?? undefined;
    const isSelfApproval = (a: ApprovalRecord) =>
        a.decision?.toLowerCase() === 'approved' && !!a.approverId && a.approverId === csr.requestorUserId;
    // The names it will be issued under, overrides applied, wherever the request is named.
    const title = subjectToIssue(csr) || 'Certificate Request';
    const namesShown = showsNamesToIssue(csr);

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Certificate Requests', to: '/certificates/requests' }, { label: title }]}
            title={title}
            status={<StatusBadge status={csrStatus(csr)} label={csrStatusLabel(csr)} />}
            backTo="/certificates/requests"
            modeToggle={false}
            actions={
                <div className="flex items-center gap-2 flex-wrap">
                    {mayCancel && <button onClick={() => { setCancelReason(''); setCancelCustom(''); setCancelOpen(true); }} disabled={busyAny} className={actionButtonDanger}>Cancel Request</button>}
                </div>
            }
        >
            {() => ({
                notices: (<>
                {s === 'rejected' && (
                    <div className="bg-crit-soft border border-crit/40 rounded px-3 py-2 flex items-center gap-2">
                        <span className="text-xs font-semibold text-crit">REJECTED</span>
                        {csr.rejectionReason && <span className="text-xs text-crit">— {csr.rejectionReason}</span>}
                    </div>
                )}
                {(s === 'pendingapproval' || s === 'partiallyapproved') && (
                    <div className="bg-warn-soft border border-warn/40 rounded px-3 py-3">
                        <div className="flex items-center justify-between mb-2">
                            <span className="text-xs font-semibold text-warn">Approval Progress</span>
                            <span className="text-xs font-bold text-warn">{csr.approvalCount ?? 0} / {requiredCount ?? '?'}</span>
                        </div>
                        <div className="w-full bg-sunken rounded-full h-2">
                            <div className="bg-warn h-2 rounded-full transition-all duration-300" style={{ width: requiredCount ? `${Math.min(100, ((csr.approvalCount ?? 0) / requiredCount) * 100)}%` : '0%' }} />
                        </div>
                        {outlook?.requesterMaySelfApprove && (
                            <p className="text-xs text-ink-muted mt-2">
                                Self-approval allowed: {csr.requestorUsername ? <span className="font-medium text-ink">{csr.requestorUsername}</span> : 'the requester'} may approve this request alone, which completes it (Settings › Allow System Super Self-Approval).
                            </p>
                        )}
                        {outlook && !outlook.canComplete && (
                            <p className="text-xs text-crit mt-2">
                                Nobody can complete this approval. It needs {Math.max(0, outlook.requiredCount - outlook.approvalCount)} more, and {outlook.othersWhoCanApprove === 1 ? '1 other account' : `${outlook.othersWhoCanApprove} other accounts`} can approve requests on this CA. Reject it, or give another account cert.approve on the CA and profile.use on its profiles.
                            </p>
                        )}
                    </div>
                )}
                {s === 'approved' && (
                    <div className="bg-ok-soft border border-ok/40 rounded px-3 py-2">
                        <span className="text-xs font-semibold text-ok">FULLY APPROVED</span>
                        <span className="text-xs text-ok ml-2">— Ready for certificate issuance</span>
                    </div>
                )}
                {s === 'pending' && awaitsIssue(csr) && (
                    <div className="bg-info-soft border border-info/40 rounded px-3 py-2">
                        <span className="text-xs text-info">{NO_APPROVAL_DETAIL_NOTICE}</span>
                    </div>
                )}
                {namesShown && (
                    <div className="bg-raised border border-line rounded px-3 py-3">
                        <NamesToIssue request={csr} />
                    </div>
                )}
                </>),
                cards: detailCards(certificateRequestCards({ privateKey: !!(csr.keyHeld || csr.heldKeyDeliveredAt) }), {
                request: (
                <DetailSection title="Request">
                    <DetailField label={namesShown ? 'Subject to be issued' : 'Subject'} value={namesUnreadable(csr) ? 'Cannot be read' : subjectToIssue(csr)} />
                    <DetailField label="Status" value={csrStatusLabel(csr)} />
                    <DetailField label="Key Algorithm" value={algorithmDisplay(csr.keyAlgorithm)} />
                    <DetailField label="Key Size" value={csr.keySize} />
                    <DetailField label="Signature Algorithm" value={csr.signatureAlgorithm} />
                    <DetailField label={namesShown ? 'SANs to be issued' : 'SANs'} value={namesUnreadable(csr) ? 'Cannot be read' : sansToIssueText(csr)} />
                    <DetailField label="Submitted" value={formatDate(csr.submittedAt)} />
                    {csr.requestorUsername && <DetailField label="Requested by" value={csr.requestorUsername} />}
                    {csr.renewalOfCertificateId && !replacesCertificate(csr) && <DetailField label="Renews certificate" value={csr.renewalOfCertificateId} mono />}
                    {replacesCertificate(csr) && <DetailField label="Replaces certificate" value={replacedCertificateLine(csr)} />}
                    <DetailField label="Certificate Authority" value={csr.certificateAuthorityName} />
                    {csr.requestProfileId && <DetailField label="Request Profile" value={<ProfileLink kind="request" id={csr.requestProfileId} name={profileNames[csr.requestProfileId]} linked={profilesLinked} />} />}
                    {(csr.certificateProfileId || csr.certProfileId) && <DetailField label="Certificate Profile" value={<ProfileLink kind="cert" id={csr.certificateProfileId || csr.certProfileId} name={certProfile?.name} linked={profilesLinked} />} />}
                    {csr.signingProfileId && <DetailField label="Signing Profile" value={<ProfileLink kind="signing" id={csr.signingProfileId} name={profileNames[csr.signingProfileId]} linked={profilesLinked} />} />}
                    <DetailField label="Request ID" value={csrId(csr)} mono />
                </DetailSection>
                ),
                // The key the CA generated for this request, if any: held until the certificate
                // is issued and downloaded as one .pfx, then deleted.
                privateKey: (csr.keyHeld || csr.heldKeyDeliveredAt) && (
                    <DetailSection title="Private Key">
                        {csr.keyHeld && !csr.issuedCertificateId && (
                            <p className="text-xs text-warn">
                                The CA holds the private key it generated for this request until the certificate is issued; the .pfx download appears here then.
                            </p>
                        )}
                        <HeldKeyDownload
                            endpoint={`/api/v1/admin/requests/${encodeURIComponent(csrId(csr))}/pkcs12`}
                            cmsEndpoint={`/api/v1/admin/requests/${encodeURIComponent(csrId(csr))}/key-cms`}
                            recipientsEndpoint="/api/v1/admin/requests/kem-recipients"
                            requestId={csrId(csr)}
                            fileName={(subjectToIssue(csr) || 'certificate').replace(/^CN=/i, '').split(',')[0]}
                            keyHeld={!!csr.keyHeld}
                            deliveredAt={csr.heldKeyDeliveredAt}
                            issued={!!csr.issuedCertificateId}
                            onDelivered={() => setRefresh((r) => r + 1)}
                        />
                    </DetailSection>
                ),
                history: (
                <DetailSection title="Action History">
                    {/* Workflow actions live here: approve (+comment) / reject while it waits for approval, issue once it waits only to be issued. */}
                    {(mayApprove || mayIssue) && (
                        <div className="max-w-xl mb-4 pb-4 border-b border-line space-y-2">
                            {mayApprove && (<>
                                {namesShown && <div className="pb-2"><NamesToIssue request={csr} /></div>}
                                <label className="block text-xs font-semibold text-ink-muted">Approval comment (optional)</label>
                                <input type="text" value={approveComment} onChange={(e) => setApproveComment(e.target.value)} placeholder="Add a comment..." className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint focus:outline-none focus:border-ok" />
                                <div className="flex gap-2 flex-wrap">
                                    <button onClick={handleApprove} disabled={busyAny} className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">{busy === 'approve' ? 'Approving…' : 'Approve'}</button>
                                    <button onClick={() => { setRejectReason(''); setRejectCustom(''); setRejectOpen(true); }} disabled={busyAny} className="px-4 py-2 text-sm bg-crit-soft text-crit border border-crit/40 rounded hover:bg-crit/15 disabled:opacity-50 transition-colors">Reject</button>
                                </div>
                            </>)}
                            {mayIssue && (
                                <button onClick={() => { setIssueValidUntil(''); setRevokeReplaced(true); setIssueOpen(true); }} disabled={busyAny} className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">{busy === 'issue' ? 'Issuing…' : 'Issue Certificate'}</button>
                            )}
                        </div>
                    )}
                    {approvalsLoading && <div className="text-xs text-ink-muted text-center py-2">Loading actions…</div>}
                    {!approvalsLoading && approvals.length === 0 && <div className="text-xs text-ink-muted">No approval or rejection actions recorded yet.</div>}
                    {!approvalsLoading && approvals.map((a) => (
                        <div key={a.id} className="bg-sunken border border-line rounded px-3 py-2 flex items-start gap-3 mb-2 last:mb-0">
                            <div className="flex-1 min-w-0">
                                <div className="flex items-center gap-2 mb-0.5">
                                    <span className="text-xs font-medium text-ink">{a.approverUsername}</span>
                                    <StatusBadge status={decisionBadgeStatus(a.decision)} label={isSelfApproval(a) ? 'Self-approved' : a.decision} />
                                </div>
                                {a.comment && <div className="text-xs text-ink-muted mt-1">{a.comment}</div>}
                            </div>
                            <span className="text-xs text-ink-muted whitespace-nowrap flex-shrink-0">{formatDate(a.timestamp)}</span>
                        </div>
                    ))}
                </DetailSection>
                ),
                }),
                dialogs: (<>
                {/* Issue confirmation — what will be signed, and the same optional valid-until as the bulk path */}
                <ConfirmModal
                    isOpen={issueOpen}
                    title="Issue Certificate"
                    confirmLabel="Issue"
                    confirmClass="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors disabled:opacity-50"
                    loading={busy === 'issue'}
                    onConfirm={handleIssue}
                    onCancel={() => setIssueOpen(false)}
                    message={(
                        <div className="space-y-3 text-left">
                            <p className="text-xs">This signs the request and publishes a certificate immediately; it can only be undone by revoking it.</p>
                            <div className="text-xs space-y-0.5">
                                <NamesToIssue request={csr} />
                                {csr.keyAlgorithm && <div><span className="font-semibold text-ink">Key:</span> {algorithmDisplay(csr.keyAlgorithm, csr.keySize)}</div>}
                                {certProfile && <div><span className="font-semibold text-ink">Profile:</span> {certProfile.name}{certProfile.validityPeriodMax ? ` (max validity ${periodText(certProfile.validityPeriodMax)})` : ''}</div>}
                            </div>
                            <RevokeReplacedChoice request={csr} checked={revokeReplaced} onChange={setRevokeReplaced} disabled={busy === 'issue'} />
                            <div>
                                <label htmlFor="issue-valid-until" className="block text-xs font-semibold text-ink-muted mb-1">Valid until (optional)</label>
                                <input id="issue-valid-until" type="date" value={issueValidUntil} min={today} max={issueLimit?.maxDate}
                                    onChange={(e) => setIssueValidUntil(e.target.value)} disabled={busy === 'issue'}
                                    className="w-full px-2 py-1 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent disabled:opacity-50" />
                                <FieldHint>Blank gives the validity the request asked for, or else the certificate profile's default validity. {issueLimit ? `${describeValidUntilLimit(issueLimit)} ` : ''}The server checks the dates again at issuance and rejects anything below the profile minimum.</FieldHint>
                            </div>
                        </div>
                    )}
                />

                {/* Reject modal */}
                {rejectOpen && (
                    <div className="fixed inset-0 bg-scrim flex items-center justify-center z-[60]" onClick={() => busy !== 'reject' && setRejectOpen(false)}>
                        <div className="dialog-panel bg-raised border border-line rounded-lg shadow-2xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-5 py-4 border-b border-line"><h3 className="text-sm font-semibold text-ink">Reject Certificate Request</h3></div>
                            <div className="px-5 py-4 space-y-4">
                                <div className="text-xs text-ink-muted">Rejecting request for <span className="text-ink font-medium">{subjectToIssue(csr)}</span></div>
                                <div>
                                    <label className="block text-xs font-semibold text-ink-muted mb-1">Reason *</label>
                                    <select value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent">
                                        <option value="">Select a reason...</option>
                                        {REJECT_REASONS.map((r) => <option key={r} value={r}>{r}</option>)}
                                    </select>
                                </div>
                                {rejectReason === 'Other' && (
                                    <div>
                                        <label className="block text-xs font-semibold text-ink-muted mb-1">Custom reason</label>
                                        <textarea value={rejectCustom} onChange={(e) => setRejectCustom(e.target.value)} rows={2} placeholder="Enter rejection reason..." className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink resize-none focus:outline-none focus:border-accent" />
                                    </div>
                                )}
                            </div>
                            <div className="px-5 py-4 border-t border-line flex gap-2 justify-end">
                                <button onClick={() => setRejectOpen(false)} disabled={busy === 'reject'} className="px-4 py-2 text-xs bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                                <button onClick={handleReject} disabled={busy === 'reject' || !(rejectReason === 'Other' ? rejectCustom.trim() : rejectReason)} className="px-4 py-2 text-xs bg-crit text-on-accent rounded hover:bg-crit-hover transition-colors disabled:opacity-50">{busy === 'reject' ? 'Rejecting…' : 'Reject Request'}</button>
                            </div>
                        </div>
                    </div>
                )}

                {/* Cancel modal */}
                {cancelOpen && (
                    <div className="fixed inset-0 bg-scrim flex items-center justify-center z-[60]" onClick={() => busy !== 'cancel' && setCancelOpen(false)}>
                        <div className="dialog-panel bg-raised border border-line rounded-lg shadow-2xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-5 py-4 border-b border-line"><h3 className="text-sm font-semibold text-ink">Cancel Certificate Request</h3></div>
                            <div className="px-5 py-4 space-y-4">
                                <div className="text-xs text-ink-muted">Canceling request for <span className="text-ink font-medium">{subjectToIssue(csr)}</span></div>
                                <div>
                                    <label className="block text-xs font-semibold text-ink-muted mb-1">Reason *</label>
                                    <select value={cancelReason} onChange={(e) => setCancelReason(e.target.value)} className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent">
                                        <option value="">Select a reason...</option>
                                        {CANCEL_REASONS.map((r) => <option key={r} value={r}>{r}</option>)}
                                    </select>
                                </div>
                                {cancelReason === 'Other' && (
                                    <div>
                                        <label className="block text-xs font-semibold text-ink-muted mb-1">Custom reason</label>
                                        <textarea value={cancelCustom} onChange={(e) => setCancelCustom(e.target.value)} rows={2} placeholder="Enter cancellation reason..." className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink resize-none focus:outline-none focus:border-accent" />
                                    </div>
                                )}
                            </div>
                            <div className="px-5 py-4 border-t border-line flex gap-2 justify-end">
                                <button onClick={() => setCancelOpen(false)} disabled={busy === 'cancel'} className="px-4 py-2 text-xs bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Back</button>
                                <button onClick={handleCancel} disabled={busy === 'cancel' || !(cancelReason === 'Other' ? cancelCustom.trim() : cancelReason)} className="px-4 py-2 text-xs bg-warn text-on-accent rounded hover:bg-warn-hover transition-colors disabled:opacity-50">{busy === 'cancel' ? 'Cancelling…' : 'Cancel Request'}</button>
                            </div>
                        </div>
                    </div>
                )}
                </>),
            })}
        </DetailPage>
    );
};

export default CertificateRequestDetail;
