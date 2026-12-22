import React, { useEffect, useState, useCallback } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link, useParams } from 'react-router-dom';
import { apiGet, apiPost, apiDelete, apiPostWithMfa, apiDeleteWithMfa, apiBlob } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { ThumbprintFields } from '../components/ThumbprintFields';
import { COMPOSITE_EXPERIMENTAL_LABEL, algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import CertificateReissueModal from '../components/CertificateReissueModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { certificateCards } from './detailPageLayout';
import { StepUpOps } from '@shared/generated';
import { FieldHint } from '@shared/components/forms';
import { type CeremonyRefusal, readCeremonyRefusal } from './ceremonyRefusal';
import { CeremonyRefusalNotice } from '../components/CeremonyRefusalNotice';
import { caServiceReissueLink, caServiceRoleLabel } from './caDetailTabs';
import { localDay } from './listDisplay';
import { certificateTabTitle, useRecordTitle } from '../hooks/useRecordTitle';
import { ReplacementFailedError, ServiceRevocationSection, useReplaceBeforeRevoke } from '../components/ServiceCertificateRevocation';
import { REPLACEMENT_FAILED, mayChangeRevocation, replacedAndRevokedText } from './serviceCertRevocation';
import { mayActOnCertificate } from './certPermissions';
import { useAuth } from '../context/AuthContext';
import { useScope } from '../context/ScopeContext';
import { pendingReissuePath, pendingReissueText } from './pendingReissue';
import { CA_MANAGE } from '../gates';
import { CLEAR_REASON_MAX, FLAG_BADGE_LABEL, clearBody, renewalFlagNotice, renewedOnRevokeText, sameKeyOnRevokeText, type RenewalFlag, type RenewedOnRevoke } from './renewalFlag';
import { canReissue, capitalize, channelNote, expiryHandling, expiryHandlingNote, expiryLevel, expiryPhrase, expiryState, isRestoredFromJournal, lifecycleTone, neverWarns, RESTORED_FROM_JOURNAL_NOTICE, toneBannerClass, toneTextClass } from './certLifecycle';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
/** A key or signature algorithm for a detail field: a Composite ML-DSA name with both halves and the experimental label. */
function algorithmField(algorithm: string | null | undefined, keySize?: string | number | null): React.ReactNode {
    const text = algorithmDisplay(algorithm, keySize);
    if (!text || !isCompositeMlDsa(algorithm)) return text;
    return <span className="inline-flex flex-wrap items-center gap-2">{text}<Tag label={COMPOSITE_EXPERIMENTAL_LABEL} /></span>;
}
function certStatus(cert: any): 'active' | 'revoked' | 'expired' {
    if (cert.revoked) return 'revoked';
    if (new Date(cert.notAfter) < new Date()) return 'expired';
    return 'active';
}
function parseSans(raw: any): string[] | null {
    if (!raw) return null;
    if (Array.isArray(raw)) return raw;
    try { const parsed = JSON.parse(raw); if (Array.isArray(parsed)) return parsed; } catch { /* not JSON */ }
    return null;
}
function getCertName(cert: any) {
    const cn = (cert.subjectDN || '').match(/CN=([^,]+)/)?.[1] || cert.serialNumber || 'cert';
    return cn.replace(/[^a-zA-Z0-9._-]/g, '_');
}
function downloadBlob(data: BlobPart, filename: string, mimeType: string) {
    const blob = new Blob([data], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
}

export const REVOCATION_REASONS: { value: string; label: string }[] = [
    { value: 'Unspecified', label: 'Unspecified' },
    { value: 'KeyCompromise', label: 'Key Compromise' },
    { value: 'CACompromise', label: 'CA Compromise' },
    { value: 'AffiliationChanged', label: 'Affiliation Changed' },
    { value: 'Superseded', label: 'Superseded' },
    { value: 'CessationOfOperation', label: 'Cessation of Operation' },
    { value: 'CertificateHold', label: 'Certificate Hold' },
    { value: 'PrivilegeWithdrawn', label: 'Privilege Withdrawn' },
];

/**
 * What each RFC 5280 revocation reason means to the operator choosing it. Every reason picker in
 * the console (this page, the bulk modal, the dashboard quick revoke, the user portal) shows the
 * sentence for the selected value, because only Certificate Hold can ever be undone.
 */
export const REVOCATION_REASON_HELP: Record<string, string> = {
    Unspecified: 'No reason recorded. Permanent, and it cannot be changed later.',
    KeyCompromise: 'The private key may have leaked. Permanent, and some clients hard-fail on it.',
    CACompromise: 'The issuing CA\'s own key is suspected compromised; use it only for CA certificates, and expect every certificate under that CA to be distrusted. Permanent.',
    AffiliationChanged: 'The subject\'s name or organization is no longer accurate, but the key itself is not suspected. Permanent.',
    Superseded: 'Replaced by a new certificate; the normal choice after a reissue. Permanent.',
    CessationOfOperation: 'The service or device this certificate identified has been decommissioned and will not return. Permanent.',
    CertificateHold: 'The only reversible reason. The hold can be lifted from the certificate\'s page.',
    PrivilegeWithdrawn: 'The subject no longer holds the role or privilege the certificate asserted; the key is not suspected. Permanent.',
};

/** Helper text for a revocation-reason select; amber unless the reversible Certificate Hold is chosen. */
export const RevocationReasonHint: React.FC<{ reason: string; id?: string }> = ({ reason, id }) => (
    <FieldHint id={id} tone={reason === 'CertificateHold' ? 'muted' : 'warn'}>
        {REVOCATION_REASON_HELP[reason] || 'Permanent once published to the CRL and OCSP.'}
    </FieldHint>
);

/// <summary>
/// Read-only detail page for a single certificate (fetched by serial). Shows identity, validity,
/// thumbprints, SANs and on-demand extensions; revoke / reissue / downloads live in the action bar.
/// </summary>
const CertificateDetail: React.FC = () => {
    const { serial } = useParams<{ serial: string }>();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    // A CA's own certificates are its business: revoking one, or replacing a service certificate on the CA's page, needs ca.manage.
    const managesCas = useScope().allows(CA_MANAGE);
    // Every action on the certificate asks for cert.revoke on the CA that issued it (certPermissions.ts).
    const { capabilities } = useAuth();
    const [holdBusy, setHoldBusy] = useState(false);   // declared with the other hooks, above the early returns

    const [cert, setCert] = useState<any | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    const [ext, setExt] = useState<any | null>(null);
    const [extLoading, setExtLoading] = useState(false);
    const [extError, setExtError] = useState<NoticeInput | null>(null);

    const [revokeOpen, setRevokeOpen] = useState(false);
    const [revokeReason, setRevokeReason] = useState('Unspecified');
    const [revokeLoading, setRevokeLoading] = useState(false);
    const [revokeError, setRevokeError] = useState<NoticeInput | null>(null);
    // Revoking a CA was refused because nobody else could approve its ceremony.
    const [revokeRefusal, setRevokeRefusal] = useState<CeremonyRefusal | null>(null);
    // For a CA's OCSP responder, TSA or CMP signer: the warning, and a replacement issued before the revocation.
    const serviceRevocation = useReplaceBeforeRevoke(cert?.caServiceUse, revokeReason, revokeOpen ? serial : null);
    // For a CA certificate: every certificate of that CA over the same key, which the revocation reaches.
    const [revokeScope, setRevokeScope] = useState<any[] | null>(null);
    // The live certificates renewed from this one, which a permanent revocation flags for review.
    const [renewedOnRevoke, setRenewedOnRevoke] = useState<RenewedOnRevoke | null>(null);
    // The other live certificates over this one's key, which a revocation for its compromise flags.
    const [sameKeyOnRevoke, setSameKeyOnRevoke] = useState<RenewedOnRevoke | null>(null);
    // Releasing a hold on a CA certificate asks first, with the list of certificates it releases.
    const [liftOpen, setLiftOpen] = useState(false);
    useEffect(() => {
        if ((!revokeOpen && !liftOpen) || !serial) return;
        let cancelled = false;
        setRevokeScope(null);
        setRenewedOnRevoke(null);
        setSameKeyOnRevoke(null);
        apiGet<any>(`/api/v1/admin/certificates/serial/${serial}/revocation-scope`, { toast: false })
            .then((scope) => {
                if (cancelled) return;
                setRevokeScope(Array.isArray(scope?.certificates) ? scope.certificates : null);
                setRenewedOnRevoke(scope?.renewed ?? null);
                setSameKeyOnRevoke(scope?.sameKey ?? null);
            })
            .catch(() => { if (!cancelled) { setRevokeScope(null); setRenewedOnRevoke(null); setSameKeyOnRevoke(null); } });
        return () => { cancelled = true; };
    }, [revokeOpen, liftOpen, serial]);

    // Clearing the review flag a revocation raised: of a certificate this one was renewed from, or of one over its key.
    const [clearFlagOpen, setClearFlagOpen] = useState(false);
    const [clearFlagReason, setClearFlagReason] = useState('');
    const [clearFlagBusy, setClearFlagBusy] = useState(false);
    const [clearFlagError, setClearFlagError] = useState<NoticeInput | null>(null);

    const [reissueOpen, setReissueOpen] = useState(false);

    // Retire (no renewal from this certificate) and dismiss (no expiry warning); either can be undone.
    const [retireOpen, setRetireOpen] = useState(false);
    const [retireReason, setRetireReason] = useState('');
    const [handlingBusy, setHandlingBusy] = useState(false);
    const [handlingError, setHandlingError] = useState<NoticeInput | null>(null);

    // Per-certificate ACL (supplementary grants on top of RBAC).
    const [acl, setAcl] = useState<{ entries: any[]; requestorUserId: string | null; rbac?: any } | null>(null);
    const [aclLoading, setAclLoading] = useState(false);
    const [allUsers, setAllUsers] = useState<any[]>([]);
    const [addUserId, setAddUserId] = useState('');
    const [addLevel, setAddLevel] = useState<'View' | 'Manage'>('View');
    const [aclBusy, setAclBusy] = useState(false);

    const [loadedSerial, setLoadedSerial] = useState<string | undefined>();
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/certificates/${serial}`, { toast: false })
            .then((data) => { if (!cancelled) { setCert(data); setLoadedSerial(serial); setLoading(false); } })
            .catch((err) => {
                if (cancelled) return;
                setCert(null);
                setLoadedSerial(undefined);
                if (err?.status !== 404) setError(errorNotice(err, 'Failed to load certificate'));
                setLoading(false);
            });
        return () => { cancelled = true; };
    }, [serial, refresh]);

    const loadAcl = useCallback(() => {
        setAclLoading(true);
        apiGet<any>(`/api/v1/admin/manage/cert-permissions/serial/${serial}`)
            .then((d) => setAcl({ entries: d.entries || [], requestorUserId: d.requestorUserId || null, rbac: d.rbac || null }))
            .catch(() => setAcl({ entries: [], requestorUserId: null, rbac: null }))
            .finally(() => setAclLoading(false));
    }, [serial]);

    // The access list and the extensions are asked for once the certificate is there, so a wrong
    // serial is reported once.
    const found = !!serial && loadedSerial === serial;
    useEffect(() => {
        if (!found) return;
        loadAcl();
        apiGet<any>('/api/v1/admin/users', { toast: false }).then((d) => setAllUsers(Array.isArray(d) ? d : (d.items || d.users || []))).catch(() => {});
    }, [loadAcl, found]);

    // ACL changes are step-up gated (granting Manage confers revoke/reissue rights).
    const setAccess = async (userId: string, level: 'View' | 'Manage') => {
        setAclBusy(true);
        try {
            await apiPostWithMfa(`/api/v1/admin/manage/cert-permissions/serial/${serial}/set`, { userId, accessLevel: level }, requireStepUp, StepUpOps.UpdateCertAcl, serial!);
            loadAcl();
        } catch (err: any) { if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to set access'); }
        finally { setAclBusy(false); }
    };
    const revokeAccess = async (userId: string) => {
        setAclBusy(true);
        try {
            await apiPostWithMfa(`/api/v1/admin/manage/cert-permissions/serial/${serial}/revoke-user`, { userId }, requireStepUp, StepUpOps.UpdateCertAcl, serial!);
            loadAcl();
        } catch (err: any) { if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to remove access'); }
        finally { setAclBusy(false); }
    };
    const addAccess = async () => {
        if (!addUserId) return;
        await setAccess(addUserId, addLevel);
        setAddUserId(''); setAddLevel('View');
    };

    useEffect(() => {
        if (!found) return;
        let cancelled = false;
        setExt(null); setExtError(null); setExtLoading(true);
        apiGet<any>(`/api/v1/admin/certificates/${serial}/extensions`)
            .then((data) => { if (!cancelled) setExt(data); })
            .catch((err) => { if (!cancelled) setExtError(errorNotice(err, 'Failed to load extensions')); })
            .finally(() => { if (!cancelled) setExtLoading(false); });
        return () => { cancelled = true; };
    }, [serial, found]);

    const handleDownloadPem = async () => {
        try {
            const resp = await apiBlob(`/api/v1/admin/certificates/${serial}/file`, { headers: { Accept: 'application/x-pem-file' } });
            downloadBlob(await resp.text(), `${getCertName(cert)}.pem`, 'application/x-pem-file');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };
    const handleDownloadDer = async () => {
        try {
            const resp = await apiBlob(`/api/v1/admin/certificates/${serial}/file`, { headers: { Accept: 'application/pkix-cert' } });
            downloadBlob(await resp.blob(), `${getCertName(cert)}.crt`, 'application/pkix-cert');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };
    const handleDownloadChain = async () => {
        try {
            const resp = await apiBlob(`/api/v1/admin/certificates/${serial}/chain`);
            downloadBlob(await resp.text(), `${getCertName(cert)}-fullchain.pem`, 'application/x-pem-file');
        } catch (err: any) { showToast('error', err.message || 'Download failed'); }
    };
    const handleCopySerial = () => navigator.clipboard.writeText(displaySerial(cert?.serialNumber)).then(() => showToast('success', 'Serial copied')).catch(() => {});

    const changeExpiryHandling = async (call: () => Promise<unknown>, done: string) => {
        setHandlingBusy(true); setHandlingError(null);
        try {
            await call();
            showToast('success', done);
            setRetireOpen(false);
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setHandlingError(errorNotice(err, 'The change was not saved'));
        } finally {
            setHandlingBusy(false);
        }
    };
    // Retire and undo stop or restart every renewal path, so they ask for step-up; dismiss and restore do not.
    const retire = () => changeExpiryHandling(
        () => apiPostWithMfa(`/api/v1/admin/certificates/${serial}/retire`, { reason: retireReason.trim() || null },
            requireStepUp, StepUpOps.RetireCert, serial!),
        'Certificate retired. It is no longer renewed and raises no expiry warning.');
    const undoRetire = () => changeExpiryHandling(
        () => apiDeleteWithMfa(`/api/v1/admin/certificates/${serial}/retire`, requireStepUp, StepUpOps.UndoRetireCert, serial!),
        'Retirement undone. The certificate can be renewed again.');
    const dismissWarning = () => changeExpiryHandling(
        () => apiPost(`/api/v1/admin/certificates/${serial}/expiry-warning/dismiss`, {}), 'Expiry warning dismissed.');
    const restoreWarning = () => changeExpiryHandling(
        () => apiDelete(`/api/v1/admin/certificates/${serial}/expiry-warning/dismiss`), 'Expiry warning restored.');

    const handleRevokeConfirm = async () => {
        if (!cert) return;
        setRevokeLoading(true); setRevokeError(null); setRevokeRefusal(null);
        try {
            // The revoke endpoints key off the BODY (serialNumber), not the route param — the page is
            // loaded by serial, so revoke by serial. CA certs use the revoke-ca step-up op.
            const op = cert.isCA ? 'revoke-ca' : 'revoke-cert';
            const replaced = await serviceRevocation.run(() =>
                apiPostWithMfa(`/api/v1/admin/certificates/serial/${serial}/revoke`, { serialNumber: serial, reason: revokeReason }, requireStepUp, op, serial!));
            setRevokeOpen(false);
            if (replaced !== null) showToast('success', replacedAndRevokedText(displaySerial(replaced)));
            setRefresh((r) => r + 1);
        } catch (err: any) {
            const refusal = readCeremonyRefusal(err);
            if (err instanceof ReplacementFailedError) setRevokeError({ ...errorNotice(err.refusal, REPLACEMENT_FAILED), title: REPLACEMENT_FAILED });
            else if (refusal) setRevokeRefusal(refusal);
            else if (err.message !== 'Step-up MFA cancelled') setRevokeError(errorNotice(err, 'Revocation failed'));
        } finally {
            setRevokeLoading(false);
        }
    };

    const clearFlag = async () => {
        const body = clearBody(clearFlagReason);
        if ('error' in body) { setClearFlagError({ title: body.error }); return; }
        setClearFlagBusy(true); setClearFlagError(null);
        try {
            await apiPost(`/api/v1/admin/certificates/${serial}/renewal-flag/clear`, body);
            showToast('success', 'Flag cleared. The reason is kept with it and in the audit log.');
            setClearFlagOpen(false);
            setRefresh((r) => r + 1);
        } catch (err: any) {
            setClearFlagError(errorNotice(err, 'The flag was not cleared'));
        } finally {
            setClearFlagBusy(false);
        }
    };

    const closeRevoke = () => {
        setRevokeOpen(false);
        if (serviceRevocation.replacedSerial !== null) setRefresh((r) => r + 1);
    };

    useRecordTitle(certificateTabTitle(cert));

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    // A certificate that could not be loaded, or that matches nothing, still gets the page's
    // shell: a title, the trail back to Leaf Certificates and the Back button.
    if (error || !cert) return (
        <DetailPage
            breadcrumbs={[{ label: 'Leaf Certificates', to: '/certificates' }, { label: displaySerial(serial) }]}
            title={error ? 'Certificate not loaded' : 'Certificate not found'}
            backTo="/certificates"
        >
            {() => ({
                notices: error
                    ? <InlineNotice notice={error} />
                    : <p className="text-sm text-ink-muted max-w-3xl [overflow-wrap:anywhere]">No certificate with serial {displaySerial(serial)} was found, or you do not have access to it.</p>,
                cards: certificateCards({ found: false }).map((c) => ({ ...c, content: null })),
            })}
        </DetailPage>
    );

    const status = certStatus(cert);
    // Certificate Hold (RFC 5280 reason 6) is the only reversible revocation; the server exposes
    // the reversal and this is the only place in the console that can offer it.
    const isOnHold = status === 'revoked' && /hold/i.test(String(cert?.revocationReason ?? ''));
    const serviceLink = cert.caServiceUse && managesCas ? caServiceReissueLink(cert.caServiceUse) : null;
    // Reissue, retire, dismiss and the rest are offered only to who holds cert.revoke on its CA.
    const mayAct = mayActOnCertificate(capabilities, cert);
    const reissuedHere = !cert.caServiceUse && mayAct;
    // Revoking, holding or releasing a CA's own certificate needs ca.manage too, as the server asks.
    const mayRevokeHere = mayAct && mayChangeRevocation(cert, managesCas);
    const liftHold = async () => {
        if (!cert?.certificateId) return;
        setHoldBusy(true);
        try {
            await apiPostWithMfa(`/api/v1/admin/certificates/${cert.certificateId}/unhold`, {}, requireStepUp, StepUpOps.UnholdCert, cert.certificateId);
            showToast('success', 'Hold lifted. The certificate is valid again from the next CRL and OCSP update.');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Could not lift the hold');
        } finally {
            setHoldBusy(false);
        }
    };
    const lifecycle = expiryState(cert);
    const handling = expiryHandling(cert);
    const handlingNote = expiryHandlingNote(cert);
    const lifecycleToneValue = lifecycleTone(cert, !!cert.replaced || handling !== null);
    const sans = parseSans(cert.subjectAlternativeNames);
    const cn = (cert.subjectDN || '').match(/CN=([^,]+)/)?.[1] || cert.serialNumber;
    const renewalFlag: RenewalFlag | null = cert.renewalFlag ?? null;
    const flagNotice = renewalFlag ? renewalFlagNotice(renewalFlag) : null;
    const renewedText = renewedOnRevokeText(renewedOnRevoke, revokeReason);
    const sameKeyText = sameKeyOnRevokeText(sameKeyOnRevoke, revokeReason);
    const reissueTarget = {
        id: cert.certificateId, serialNumber: cert.serialNumber, subjectDN: cert.subjectDN,
        sans: (parseSans(cert.subjectAlternativeNames) ?? parseSans(cert.subjectAlternativeNamesJson)) ?? undefined,
        notBefore: cert.notBefore, notAfter: cert.notAfter,
    };

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Leaf Certificates', to: '/certificates' }, { label: cn }]}
            title={cn}
            status={<span className="inline-flex items-center gap-1.5">
                {status === 'expired' && cert.replaced ? <StatusBadge status="disabled" label="expired" /> : <StatusBadge status={status} />}
                {renewalFlag && <StatusBadge status="held" label={FLAG_BADGE_LABEL} />}
            </span>}
            subtitle={<span className="font-mono">{displaySerial(cert.serialNumber)}</span>}
            backTo="/certificates"
            actions={
                <div className="flex items-center gap-2 flex-wrap">
                    <button onClick={handleDownloadPem} className={actionButton}>PEM</button>
                    <button onClick={handleDownloadDer} className={actionButton}>DER</button>
                    <button onClick={handleDownloadChain} className={actionButton}>Full Chain</button>
                    <button onClick={handleCopySerial} className={actionButton}>Copy Serial</button>
                    {/* Reissue builds a fresh request from the old subject, so an expired certificate can be replaced too; a revoked one only while it is merely on hold. */}
                    {/* A CA's OCSP responder, TSA or CMP signer is reissued on the CA's page, which points the CA at the new one; the server refuses it here. */}
                    {(status === 'active' || status === 'expired' || isOnHold) && !cert.retiredAt && (serviceLink
                        ? <Link to={serviceLink.to} title={serviceLink.title} className={actionButton}>{serviceLink.label}</Link>
                        : reissuedHere && <button onClick={() => setReissueOpen(true)} title={status === 'expired' ? 'Request a replacement with the same subject and names' : undefined} className={actionButton}>Reissue</button>)}
                    {status !== 'revoked' && !cert.isCA && !cert.retiredAt && mayAct && <button onClick={() => { setRetireReason(''); setHandlingError(null); setRetireOpen(true); }}
                        title="Stop renewals from this certificate and its expiry warning; it stays valid until it expires" className={actionButton}>Retire</button>}
                    {/* A held certificate can be revoked permanently in place (RFC 5280 5.3.1), without lifting the hold first. */}
                    {(status === 'active' || isOnHold) && mayRevokeHere && <button onClick={() => { setRevokeReason('Unspecified'); setRevokeError(null); setRevokeOpen(true); }} className={actionButtonDanger}>{isOnHold ? 'Revoke permanently' : 'Revoke'}</button>}
                </div>
            }
        >
            {() => ({
                notices: (<>
                {cert.caServiceUse && (
                    <InlineNotice severity="info" notice={{
                        title: `This is the ${caServiceRoleLabel(cert.caServiceUse.role)} certificate of ${cert.caServiceUse.caName}`,
                        detail: cert.caServiceUse.currentKey
                            ? "Reissue it on that CA's page, Services tab. The ordinary reissue would revoke it and leave the CA pointing at a revoked certificate, so it is not offered here."
                            : "A key of that CA still uses it to answer for what the key issued. It is not reissued on its own; the CA page's Keys & Renewal tab shows the key.",
                    }} />
                )}
                {status === 'revoked' && (
                    <div className="px-3 py-2 bg-crit-soft border border-crit/40 rounded-md flex items-center gap-2 flex-wrap">
                        <span className="inline-block px-2 py-0.5 text-xs font-semibold bg-crit text-on-accent rounded">REVOKED</span>
                        {cert.revocationReason && <span className="text-sm text-crit">Reason: {cert.revocationReason}</span>}
                        {cert.replacedBySerial && (
                            <span className="text-sm text-ink">Replaced by <Link to={`/certificates/${cert.replacedBySerial}`} className="font-mono text-accent-ink hover:underline">{displaySerial(cert.replacedBySerial)}</Link></span>
                        )}
                        {cert.revokedAt && <span className="text-xs text-crit ml-auto">{formatDate(cert.revokedAt)}</span>}
                        {isOnHold && mayRevokeHere && (
                            <button onClick={() => (cert.isCA ? setLiftOpen(true) : liftHold())} disabled={holdBusy} className="px-2.5 py-1 text-xs rounded border border-crit text-crit hover:bg-crit-soft disabled:opacity-50">
                                {holdBusy ? 'Lifting…' : 'Lift hold'}
                            </button>
                        )}
                    </div>
                )}
                {cert.pendingReissue && (
                    <p role="status" className="px-3 py-2 bg-info-soft border border-info/40 rounded-md text-sm text-info break-words">
                        {pendingReissueText(cert.pendingReissue)}{' '}
                        <Link to={pendingReissuePath(cert.pendingReissue)} className="whitespace-nowrap text-accent-ink hover:underline">View the request</Link>
                    </p>
                )}
                {renewalFlag && flagNotice && (
                    <div className="rounded border border-warn/40 bg-warn-soft px-3 py-2.5 space-y-1.5">
                        <div className="flex items-center gap-x-3 gap-y-1 flex-wrap">
                            <span className="text-sm font-semibold text-warn">{flagNotice.title}</span>
                            {renewalFlag.revokedSerialNumber && (
                                <Link to={`/certificates/${renewalFlag.revokedSerialNumber}`} className="text-sm text-accent-ink hover:underline">
                                    Revoked certificate <span className="font-mono">{displaySerial(renewalFlag.revokedSerialNumber)}</span>
                                </Link>
                            )}
                            {renewalFlag.revokedAt && <span className="text-xs text-ink-muted">{formatDate(renewalFlag.revokedAt)}</span>}
                            {(status === 'active' || isOnHold) && mayRevokeHere && (
                                <div className="ml-auto flex items-center gap-2">
                                    <button onClick={() => { setClearFlagReason(''); setClearFlagError(null); setClearFlagOpen(true); }} className={actionButton}>Clear flag</button>
                                    <button onClick={() => { setRevokeReason('Unspecified'); setRevokeError(null); setRevokeOpen(true); }} className={actionButton}>Revoke…</button>
                                </div>
                            )}
                        </div>
                        <p className="text-xs text-ink">{flagNotice.detail}</p>
                    </div>
                )}
                {(lifecycle === 'expired' || lifecycle === 'expiring') && (
                    <div className={`px-3 py-2.5 border rounded-md space-y-1.5 ${toneBannerClass(lifecycleToneValue)}`}>
                        <div className="flex items-center gap-x-3 gap-y-1 flex-wrap">
                            <span className={`text-sm font-semibold ${toneTextClass(lifecycleToneValue)}`}>{capitalize(expiryPhrase(cert.notAfter))}</span>
                            {lifecycle === 'expiring' && <span className="text-xs text-ink-muted">{expiryLevel(cert) === 'alert' ? 'Expiry alert' : 'Expiry warning'}</span>}
                            <span className="text-xs text-ink-muted">{formatDate(cert.notAfter)}</span>
                            <span className="text-sm text-ink">
                                {cert.replaced
                                    ? (cert.replacedBySerial
                                        ? <>Replaced by <Link to={`/certificates/${cert.replacedBySerial}`} className="font-mono text-accent-ink hover:underline">{displaySerial(cert.replacedBySerial)}</Link></>
                                        : 'Replaced')
                                    : 'Not replaced'}
                            </span>
                            {!cert.replaced && handling === null && (mayAct || serviceLink) && (
                                <div className="ml-auto flex items-center gap-2">
                                    {mayAct && <button onClick={dismissWarning} disabled={handlingBusy} title="Silence this warning; the certificate can still be renewed" className={actionButton}>Dismiss warning</button>}
                                    {canReissue(cert) && (serviceLink
                                        ? <Link to={serviceLink.to} title={serviceLink.title} className={actionButtonPrimary}>{serviceLink.label}</Link>
                                        : reissuedHere && <button onClick={() => setReissueOpen(true)} className={actionButtonPrimary}>Reissue</button>)}
                                </div>
                            )}
                        </div>
                        {!cert.replaced && handling === null && (
                            <p className="text-xs text-ink-muted">
                                {channelNote(cert.issuanceChannel)}{mayAct && ' If it is not coming back, retire it; if it renews some other way, dismiss the warning.'}
                            </p>
                        )}
                    </div>
                )}
                {handlingNote && (
                    <div className="px-3 py-2 bg-sunken border border-line rounded-md flex items-center gap-x-3 gap-y-1 flex-wrap">
                        <span className="text-sm text-ink">{handlingNote}</span>
                        <span className="text-xs text-ink-muted">{formatDate(handling === 'retired' ? cert.retiredAt : cert.expiryWarningDismissedAt)}</span>
                        {mayAct && (
                            <button onClick={handling === 'retired' ? undoRetire : restoreWarning} disabled={handlingBusy} className={`ml-auto ${actionButton}`}>
                                {handling === 'retired' ? 'Undo retire' : 'Restore warning'}
                            </button>
                        )}
                    </div>
                )}
                {handlingError && !retireOpen && <InlineNotice notice={handlingError} variant="line" />}
                {isOnHold && (
                    <p className="text-xs text-ink-muted -mt-1">Certificate Hold is the one revocation reason that can be reversed. Lifting it returns the certificate to good standing on the next CRL and OCSP answer; Revoke permanently replaces the hold with a permanent reason.</p>
                )}

                {isRestoredFromJournal(cert) && <InlineNotice severity="info" notice={RESTORED_FROM_JOURNAL_NOTICE} />}
                </>),
                cards: detailCards(certificateCards({ found: true }), {
                certificate: (
                <DetailSection title="Certificate">
                    <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                        <div>
                            <DetailField label="Subject" value={cert.subjectDN} />
                            <DetailField label="Issuer" value={cert.issuer} />
                            {sans && sans.length > 0
                                ? <DetailField label="SANs" value={sans.join(', ')} />
                                : <DetailField label="SANs" value={cert.subjectAlternativeNames?.join?.(', ') || '-'} />}
                            <DetailField label="Serial" value={displaySerial(cert.serialNumber)} mono />
                            {isRestoredFromJournal(cert) && (
                                <DetailField label="Restored" value={`From the signer’s journal on ${formatDate(cert.journalRestoredAt)}${cert.journalRestoredSeq != null ? ` (record ${cert.journalRestoredSeq})` : ''}${cert.journalRestoreNote ? `. ${cert.journalRestoreNote}` : ''}`} />
                            )}
                            {cert.adoptedAt && (
                                <DetailField label="Adopted" value={`From outside, requester unknown. Adopted ${formatDate(cert.adoptedAt)}${cert.adoptedBy ? ` by ${cert.adoptedBy}` : ''}${cert.adoptionNote ? `: ${cert.adoptionNote}` : ''}`} />
                            )}
                        </div>
                        <div>
                            <DetailField label="Not Before" value={formatDate(cert.notBefore)} />
                            <DetailField label="Not After" value={formatDate(cert.notAfter)} />
                            {cert.expiryWarningAt && (neverWarns(cert)
                                ? <DetailField label="Expiry Warning" value="No expiry warning (profile)" />
                                : <>
                                    <DetailField label="Expiry Warning" value={`Warns from ${formatDate(cert.expiryWarningAt)}`} />
                                    {cert.expiryAlertAt && <DetailField label="Expiry Alert" value={`Alert from ${formatDate(cert.expiryAlertAt)}`} />}
                                </>)}
                            <DetailField label="Key Algorithm" value={algorithmField(cert.keyAlgorithm, cert.keySize)} />
                            <DetailField label="Signature Algorithm" value={algorithmField(cert.signatureAlgorithm)} />
                        </div>
                    </div>
                    <ThumbprintFields thumbprints={cert.thumbprints} />
                </DetailSection>
                ),
                extensions: (
                <DetailSection title="Extensions">
                    {extLoading && <div className="text-xs text-ink-muted">Loading extensions...</div>}
                    {extError && <InlineNotice notice={extError} />}
                    {ext && (<>
                        {ext.basicConstraints && <DetailField label="Basic Constraints" value={`CA: ${ext.basicConstraints.isCA ? 'Yes' : 'No'}${ext.basicConstraints.pathLength != null ? `, Path Length: ${ext.basicConstraints.pathLength}` : ''}`} />}
                        {ext.keyUsage?.length > 0 && <DetailField label="Key Usage" value={ext.keyUsage.join(', ')} />}
                        {ext.extendedKeyUsage?.length > 0 && <DetailField label="Extended Key Usage" value={ext.extendedKeyUsage.join(', ')} />}
                        {ext.subjectKeyIdentifier && <DetailField label="Subject Key ID" value={ext.subjectKeyIdentifier} mono />}
                        {ext.authorityKeyIdentifier && <DetailField label="Authority Key ID" value={ext.authorityKeyIdentifier} mono />}
                        {ext.authorityInformationAccess?.ocspUrls?.map((url: string, i: number) => <DetailField key={`ocsp-${i}`} label="OCSP" value={<a href={url} target="_blank" rel="noopener noreferrer" className="text-accent-ink hover:underline underline break-all">{url}</a>} />)}
                        {ext.authorityInformationAccess?.caIssuerUrls?.map((url: string, i: number) => <DetailField key={`caissuer-${i}`} label="CA Issuer" value={<a href={url} target="_blank" rel="noopener noreferrer" className="text-accent-ink hover:underline underline break-all">{url}</a>} />)}
                        {ext.crlDistributionPoints?.map((url: string, i: number) => <DetailField key={`cdp-${i}`} label="CRL Distribution Point" value={<a href={url} target="_blank" rel="noopener noreferrer" className="text-accent-ink hover:underline underline break-all">{url}</a>} />)}
                        {ext.certificatePolicies?.length > 0 && <DetailField label="Certificate Policies" value={ext.certificatePolicies.join(', ')} mono />}
                    </>)}
                </DetailSection>
                ),
                acl: (
                <DetailSection title="Access Control (ACL)">
                    <p className="text-[11px] text-ink-muted mb-3">
                        Per-certificate grants for individual users. Anyone with CA-wide access (or the original requestor) can already view/manage this certificate and isn't listed here. <strong>Manage</strong> allows revoke/reissue; <strong>View</strong> is read-only.
                    </p>
                    {aclLoading && <div className="text-xs text-ink-muted">Loading access…</div>}
                    {!aclLoading && acl && (<>
                        {acl.entries.length === 0 ? (
                            <div className="text-xs text-ink-muted mb-3">No explicit ACL entries.</div>
                        ) : (
                            <div className="divide-y divide-line mb-3 border border-line rounded">
                                {acl.entries.map((e: any) => (
                                    <div key={e.userId} className="flex items-center gap-2 px-3 py-2 text-sm">
                                        <div className="flex-1 min-w-0">
                                            <span className="text-ink">{e.username || e.userId}</span>
                                            {e.email && <span className="text-xs text-ink-muted ml-2">{e.email}</span>}
                                            {e.userId === acl.requestorUserId && <span className="text-[10px] text-ink-muted ml-2">(requestor)</span>}
                                        </div>
                                        <select value={e.accessLevel} disabled={aclBusy} onChange={(ev) => setAccess(e.userId, ev.target.value as 'View' | 'Manage')}
                                            className="px-2 py-1 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                            <option value="View">View</option>
                                            <option value="Manage">Manage</option>
                                        </select>
                                        <button onClick={() => revokeAccess(e.userId)} disabled={aclBusy}
                                            className="px-2 py-1 text-[10px] bg-crit-soft text-crit border border-crit/40 rounded hover:bg-crit/15 disabled:opacity-50 transition-colors">Remove</button>
                                    </div>
                                ))}
                            </div>
                        )}
                        <div className="flex items-center gap-2">
                            <select value={addUserId} onChange={(e) => setAddUserId(e.target.value)} disabled={aclBusy}
                                className="flex-1 px-2 py-1.5 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                <option value="">Grant access to a user…</option>
                                {allUsers.filter((u) => !acl.entries.some((e: any) => e.userId === u.id)).map((u) => (
                                    <option key={u.id} value={u.id}>{u.username}{u.email ? ` (${u.email})` : ''}</option>
                                ))}
                            </select>
                            <select value={addLevel} onChange={(e) => setAddLevel(e.target.value as 'View' | 'Manage')} disabled={aclBusy}
                                className="px-2 py-1.5 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                <option value="View">View</option>
                                <option value="Manage">Manage</option>
                            </select>
                            <button onClick={addAccess} disabled={aclBusy || !addUserId} className={actionButtonPrimary}>Add</button>
                        </div>

                        {/* Read-only RBAC hint — who can already access via CA-scoped group capabilities. */}
                        <div className="mt-4 pt-3 border-t border-line">
                            <div className="text-[11px] font-semibold text-ink-muted mb-1">Also accessible via RBAC{acl.rbac?.caLabel ? ` — CA: ${acl.rbac.caLabel}` : ''}</div>
                            {acl.rbac?.groups?.length ? (<>
                                <p className="text-[10px] text-ink-muted mb-2">Members of these groups can already view/manage this certificate through CA-scoped capabilities — adjust on the Groups / Roles pages, not here. Direct per-user role grants aren't shown.</p>
                                <div className="flex flex-wrap gap-1.5">
                                    {acl.rbac.groups.map((g: any) => (
                                        <span key={g.groupId} title={`${g.memberCount} member${g.memberCount === 1 ? '' : 's'}`}
                                            className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] rounded border ${g.level === 'Manage' ? 'bg-warn-soft text-warn border-warn/40' : 'bg-info-soft text-info border-info/40'}`}>
                                            {g.displayName || g.name}
                                            <span className="opacity-70">· {g.level}</span>
                                            <span className="opacity-50">· {g.memberCount}</span>
                                        </span>
                                    ))}
                                </div>
                            </>) : (
                                <p className="text-[10px] text-ink-muted">No groups grant RBAC access on this certificate's CA scope — only the ACL above and the original requestor apply.</p>
                            )}
                        </div>
                    </>)}
                </DetailSection>
                ),
                }),
                dialogs: (<>
                {/* Revoke modal */}
                {revokeOpen && (
                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !revokeLoading && closeRevoke()}>
                        <div className="dialog-panel bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-6 py-4 border-b border-line"><h2 className="text-lg font-semibold text-ink">Revoke Certificate</h2></div>
                            <div className="px-6 py-4 space-y-4">
                                <div className="space-y-1"><div className="text-xs text-ink-muted">Serial Number</div><div className="data-mono text-ink break-all">{displaySerial(cert.serialNumber)}</div></div>
                                <div className="space-y-1"><div className="text-xs text-ink-muted">Subject</div><div className="text-sm text-ink break-all">{cert.subjectDN}</div></div>
                                <div className="space-y-1">
                                    <label htmlFor="revoke-reason" className="block text-xs text-ink-muted">Revocation Reason</label>
                                    <select id="revoke-reason" value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} disabled={revokeLoading} className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                        {REVOCATION_REASONS.filter((r) => !isOnHold || r.value !== 'CertificateHold').map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                                    </select>
                                    <RevocationReasonHint reason={revokeReason} />
                                </div>
                                <ServiceRevocationSection state={serviceRevocation} disabled={revokeLoading} />
                                {cert.isCA && revokeScope && revokeScope.length > 1 && (
                                    <div className="rounded border border-warn/40 bg-warn-soft p-3 space-y-1">
                                        <p className="text-xs text-warn">
                                            {revokeReason === 'CertificateHold' ? (
                                                <><strong>This puts {revokeScope.length} certificates on hold.</strong> This CA has more than one certificate over the same key,
                                                and a hold on the CA holds every one of them, with one date. Releasing the hold releases them together:</>
                                            ) : (
                                                <><strong>This revokes {revokeScope.length} certificates.</strong> This CA has more than one certificate over the same key,
                                                and a key that is no longer trusted is not trusted under any of them. All are revoked together, with this reason and one date:</>
                                            )}
                                        </p>
                                        <ul className="text-xs text-ink space-y-0.5">
                                            {revokeScope.map((c) => (
                                                <li key={c.serialNumber} className="data-mono break-all">
                                                    {displaySerial(c.serialNumber)}
                                                    <span className="font-sans text-ink-muted"> {c.isCurrent ? '(current' : '(earlier'}, valid until {localDay(c.notAfter)}{c.revoked ? ', already revoked' : c.onHold ? ', on hold' : ''})</span>
                                                </li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                                {renewedText && renewedOnRevoke && (
                                    <div className="rounded border border-warn/40 bg-warn-soft p-3 space-y-1">
                                        <p className="text-xs text-warn">{renewedText}</p>
                                        {renewedOnRevoke.certificates.length > 0 && (
                                            <ul className="text-xs text-ink space-y-0.5">
                                                {renewedOnRevoke.certificates.slice(0, 5).map((c) => (
                                                    <li key={c.certificateId} className="data-mono break-all">
                                                        {displaySerial(c.serialNumber)}
                                                        <span className="font-sans text-ink-muted"> (valid until {localDay(c.notAfter)})</span>
                                                    </li>
                                                ))}
                                                {renewedOnRevoke.certificates.length > 5 && <li className="text-ink-muted">and {renewedOnRevoke.count - 5} more</li>}
                                            </ul>
                                        )}
                                    </div>
                                )}
                                {sameKeyText && sameKeyOnRevoke && (
                                    <div className="rounded border border-warn/40 bg-warn-soft p-3 space-y-1">
                                        <p className="text-xs text-warn">{sameKeyText}</p>
                                        {sameKeyOnRevoke.certificates.length > 0 && (
                                            <ul className="text-xs text-ink space-y-0.5">
                                                {sameKeyOnRevoke.certificates.slice(0, 5).map((c) => (
                                                    <li key={c.certificateId} className="data-mono break-all">
                                                        {displaySerial(c.serialNumber)}
                                                        <span className="font-sans text-ink-muted"> (valid until {localDay(c.notAfter)})</span>
                                                    </li>
                                                ))}
                                                {sameKeyOnRevoke.certificates.length > 5 && <li className="text-ink-muted">and {sameKeyOnRevoke.count - 5} more</li>}
                                            </ul>
                                        )}
                                    </div>
                                )}
                                {revokeRefusal && <CeremonyRefusalNotice refusal={revokeRefusal} />}
                                {revokeError && <InlineNotice notice={revokeError} />}
                            </div>
                            <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                                <button onClick={closeRevoke} disabled={revokeLoading} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                                <button onClick={handleRevokeConfirm} disabled={revokeLoading} className="px-4 py-2 text-sm bg-crit text-on-accent rounded hover:bg-crit-hover transition-colors disabled:opacity-50">
                                    {revokeLoading ? 'Revoking...' : serviceRevocation.offered && serviceRevocation.replaceFirst && serviceRevocation.replacedSerial === null ? 'Replace and revoke' : 'Revoke'}
                                </button>
                            </div>
                        </div>
                    </div>
                )}

                {/* Release-hold modal, for a CA certificate: the release reaches every certificate of the CA over the key */}
                {liftOpen && (
                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !holdBusy && setLiftOpen(false)}>
                        <div className="dialog-panel bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-6 py-4 border-b border-line"><h2 className="text-lg font-semibold text-ink">Release Hold</h2></div>
                            <div className="px-6 py-4 space-y-3">
                                <p className="text-sm text-ink">Release the hold on this CA certificate? It is valid again from the next CRL and OCSP update.</p>
                                {revokeScope && revokeScope.filter((c) => c.onHold).length > 1 && (
                                    <div className="rounded border border-warn/40 bg-warn-soft p-3 space-y-1">
                                        <p className="text-xs text-warn">
                                            <strong>This releases {revokeScope.filter((c) => c.onHold).length} certificates.</strong> A hold on a CA holds every
                                            certificate it has over the same key, and the release releases them together. One that is revoked for good stays revoked.
                                        </p>
                                        <ul className="text-xs text-ink space-y-0.5">
                                            {revokeScope.map((c) => (
                                                <li key={c.serialNumber} className="data-mono break-all">
                                                    {displaySerial(c.serialNumber)}
                                                    <span className="font-sans text-ink-muted"> {c.isCurrent ? '(current' : '(earlier'}, valid until {localDay(c.notAfter)}{c.revoked ? ', revoked: stays revoked' : c.onHold ? ', on hold: released' : ', not on hold'})</span>
                                                </li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                            </div>
                            <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                                <button onClick={() => setLiftOpen(false)} disabled={holdBusy} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                                <button onClick={async () => { await liftHold(); setLiftOpen(false); }} disabled={holdBusy} className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors disabled:opacity-50">{holdBusy ? 'Releasing...' : 'Release hold'}</button>
                            </div>
                        </div>
                    </div>
                )}

                {/* Clear-flag modal */}
                {clearFlagOpen && (
                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !clearFlagBusy && setClearFlagOpen(false)}>
                        <div role="dialog" aria-labelledby="clear-flag-title" className="dialog-panel bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-6 py-4 border-b border-line"><h2 id="clear-flag-title" className="text-lg font-semibold text-ink">Clear Review Flag</h2></div>
                            <div className="px-6 py-4 space-y-4">
                                <div className="space-y-1"><div className="text-xs text-ink-muted">Subject</div><div className="text-sm text-ink break-all">{cert.subjectDN}</div></div>
                                {renewalFlag && <p className="text-sm text-ink">{renewalFlag.description}</p>}
                                <p className="text-sm text-ink">
                                    Clearing says you checked this certificate and it stays in use. It is not revoked, and its renewals no longer carry the flag.
                                </p>
                                <div className="space-y-1">
                                    <label htmlFor="clear-flag-reason" className="block text-xs text-ink-muted">Reason</label>
                                    <input id="clear-flag-reason" type="text" maxLength={CLEAR_REASON_MAX} value={clearFlagReason} onChange={(e) => setClearFlagReason(e.target.value)} disabled={clearFlagBusy}
                                        placeholder="e.g., new key on a rebuilt host; old host wiped" className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-50" />
                                </div>
                                {clearFlagError && <InlineNotice notice={clearFlagError} />}
                            </div>
                            <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                                <button onClick={() => setClearFlagOpen(false)} disabled={clearFlagBusy} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                                <button onClick={clearFlag} disabled={clearFlagBusy || !clearFlagReason.trim()} className={actionButtonPrimary}>{clearFlagBusy ? 'Clearing…' : 'Clear flag'}</button>
                            </div>
                        </div>
                    </div>
                )}

                {/* Retire modal */}
                {retireOpen && (
                    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim" onClick={() => !handlingBusy && setRetireOpen(false)}>
                        <div role="dialog" aria-labelledby="retire-title" className="dialog-panel bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                            <div className="px-6 py-4 border-b border-line"><h2 id="retire-title" className="text-lg font-semibold text-ink">Retire Certificate</h2></div>
                            <div className="px-6 py-4 space-y-4">
                                <div className="space-y-1"><div className="text-xs text-ink-muted">Subject</div><div className="text-sm text-ink break-all">{cert.subjectDN}</div></div>
                                <p className="text-sm text-ink">
                                    The certificate stays valid until it expires and is not revoked. It raises no expiry warning, and nothing renews or reissues it:
                                    not the console, not auto-renewal, not its client. Its subject needs a new enrollment. You can undo this.
                                </p>
                                <div className="space-y-1">
                                    <label htmlFor="retire-reason" className="block text-xs text-ink-muted">Reason (optional)</label>
                                    <input id="retire-reason" type="text" maxLength={500} value={retireReason} onChange={(e) => setRetireReason(e.target.value)} disabled={handlingBusy}
                                        placeholder="e.g., host decommissioned" className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-50" />
                                </div>
                                {handlingError && <InlineNotice notice={handlingError} />}
                            </div>
                            <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                                <button onClick={() => setRetireOpen(false)} disabled={handlingBusy} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                                <button onClick={retire} disabled={handlingBusy} className={actionButtonPrimary}>{handlingBusy ? 'Retiring…' : 'Retire'}</button>
                            </div>
                        </div>
                    </div>
                )}

                <CertificateReissueModal open={reissueOpen} onClose={() => setReissueOpen(false)} onSuccess={(msg, severity) => { showToast(severity ?? 'success', msg); setRefresh((r) => r + 1); }} cert={reissueTarget} />
                </>),
            })}
        </DetailPage>
    );
};

export default CertificateDetail;
