import { WalkthroughButton } from '../components/tour/WalkthroughButton';
import React, { useEffect, useRef, useState } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { apiGet, apiPostWithMfa } from '../api/client';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { isInPqcOnly, pqcChainVerdict, pqcOnlyW7 } from './pqcOnly';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { useStepUp } from '../components/StepUpMfaContext';
import { Capabilities, StepUpOps } from '@shared/generated';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { COMPOSITE_EXPERIMENTAL_LABEL, algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';
import { DetailPage, DetailSection } from '../components/DetailPage';
import { ocspStatus } from './ocspReadiness';
import { advisoriesOf, openEnrollmentNotice } from './protocolAdvisories';
import { keyAdvisoriesOf } from './tighterDefaults';
import { advisoryNoticeSeverity, advisoryTitle, cryptoperiodRows } from './caLifecycle';
import { parentCaDisplay } from './caParentDisplay';
import InfrastructureProfiles from '../components/InfrastructureProfiles';
import RevokedSerialsPanel from '../components/RevokedSerialsPanel';
import MissingFromCrlPanel from '../components/MissingFromCrlPanel';
import CaCertificateRenewal from '../components/CaCertificateRenewal';
import CaKeysPanel from '../components/CaKeysPanel';
import BulkReissuePanel from '../components/BulkReissuePanel';
import { TEXT as BULK_REISSUE_TEXT } from './bulkReissue';
import { useAuth } from '../context/AuthContext';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function caTypeBadge(ca: any): { status: 'active' | 'pending' | 'disabled'; label: string } {
    const t = (ca.type || ca.caType || '').toLowerCase();
    if (t.includes('root')) return { status: 'active', label: 'Root' };
    if (t.includes('intermediate')) return { status: 'pending', label: 'Intermediate' };
    return { status: 'disabled', label: 'Issuing' };
}

export const caKey = (ca: any): string => ca.id || ca.certificateId || ca.serialNumber || ca.name;

function flattenCas(cas: any[]): any[] {
    const result: any[] = [];
    for (const ca of cas) {
        result.push(ca);
        if (ca.children && ca.children.length > 0) result.push(...flattenCas(ca.children));
    }
    return result;
}

/// <summary>
/// Read-only detail page for a single certificate authority: CA info, certificate details, protocol
/// configurations, service URLs and OCSP responder. CAs aren't edited in place (creation lives on the
/// CA Management page), so this page is View-only. Its actions are the reissue of the CA's
/// infrastructure certificates, the bulk reissue of the certificates it issued (for a caller with
/// ca.manage on the CA) and, for a caller with cert.revoke on the CA, revoking a serial or
/// adopting a certificate the CA does not hold. After a panel's action the CA is read again in
/// place: only the first read of a CA replaces the page with "Loading…", so a panel keeps what
/// it is showing (a ceremony opened, a report) through the reload.
/// </summary>
const CaDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();

    const { requireStepUp } = useStepUp();
    const { can } = useAuth();

    const [ca, setCa] = useState<any | null>(null);
    const { state: pqcOnly } = usePqcOnlyState();
    // Every CA the hierarchy feed returned to this viewer: the parent is named and linked from it.
    const [visibleCas, setVisibleCas] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [error, setError] = useState<NoticeInput | null>(null);
    // Raised after a renewal or a key action, so the page shows the CA's new certificate and keys.
    const [reload, setReload] = useState(0);
    // The CA id the page last read; another id is a first read, which shows "Loading…".
    const loadedFor = useRef<string | undefined>(undefined);

    // Infrastructure certificate reissue. OCSP defaults on because a broken responder is the
    // reason to be here; TSA defaults off because reissuing it is rarer and not free.
    const [reissueOcsp, setReissueOcsp] = useState(true);
    const [reissueTsa, setReissueTsa] = useState(false);
    // Off by default like the TSA: most CAs never serve signature-protected CMP, and a signer that
    // exists is a signer that has to be rotated.
    const [reissueCmp, setReissueCmp] = useState(false);
    const [revokeSuperseded, setRevokeSuperseded] = useState(true);
    const [reissuing, setReissuing] = useState(false);
    const [reissueResult, setReissueResult] = useState<any | null>(null);
    const [reissueError, setReissueError] = useState<NoticeInput | null>(null);

    const handleReissueInfrastructure = async () => {
        if (!ca) return;
        setReissuing(true);
        setReissueResult(null);
        setReissueError(null);
        try {
            const res = await apiPostWithMfa<any>(
                `/api/v1/admin/authorities/${caKey(ca)}/reissue-infrastructure`,
                { reissueOcspResponder: reissueOcsp, reissueTsa, reissueCmpSigner: reissueCmp, revokeSuperseded },
                requireStepUp,
                StepUpOps.ReissueInfrastructureCerts,
                caKey(ca),
                { toast: false },
            );
            setReissueResult(res);
        } catch (err: any) {
            // Cancelling the step-up prompt is a deliberate choice, not a failure to report.
            if (err?.message !== 'Step-up MFA cancelled') {
                setReissueError(errorNotice(err, 'Reissue failed'));
            }
        } finally {
            setReissuing(false);
        }
    };

    useEffect(() => {
        let cancelled = false;
        const first = loadedFor.current !== id;
        if (first) setLoading(true);
        else setRefreshing(true);
        setError(null);
        apiGet<any>('/api/v1/admin/authorities/hierarchy')
            .then((data) => {
                if (cancelled) return;
                const items = Array.isArray(data) ? data : (data.items || data.authorities || []);
                const flat = flattenCas(items);
                setVisibleCas(flat);
                setCa(flat.find((c: any) => caKey(c) === id) || null);
                loadedFor.current = id;
                setLoading(false);
                setRefreshing(false);
            })
            .catch((err) => {
                if (cancelled) return;
                setError(errorNotice(err, first ? 'Failed to load CA' : 'The CA could not be read again; what is shown may be out of date'));
                if (first) setCa(null);
                setLoading(false);
                setRefreshing(false);
            });
        return () => { cancelled = true; };
    }, [id, reload]);

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error && !ca) return <InlineNotice notice={error} />;
    if (!ca) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Certificate authority not found.</p>
            <button onClick={() => navigate('/authorities/manage')} className="px-3 py-1.5 text-sm bg-sunken rounded">Back to CA Management</button>
        </div>
    );

    const typeBadge = caTypeBadge(ca);
    const parent = parentCaDisplay(ca, visibleCas);
    const ocsp = ocspStatus(ca.ocspResponder);
    // Wire name is `isEnabled`; `ca.enabled` was always undefined, so a disabled CA
    // presented as enabled here and in CaManagement.
    const enabled = !!ca.isEnabled;
    const cert = ca.certificate;
    const pqcVerdict = !ca.isSshCa && isInPqcOnly(pqcOnly, ca.spaceId ?? null) ? pqcChainVerdict(visibleCas, ca.id) : null;
    const pqcStops = pqcVerdict?.kind === 'ownKey' || pqcVerdict?.kind === 'chain';

    let thumbprintDisplay = cert?.thumbprints;
    try { const tp = JSON.parse(cert?.thumbprints); thumbprintDisplay = Object.entries(tp).map(([k, v]) => `${k}: ${v}`).join('\n'); } catch { }
    let keyUsages = '';
    try { keyUsages = JSON.parse(cert?.keyUsagesJson || '[]').join(', '); } catch { }
    let ekuUsages = '';
    try { ekuUsages = JSON.parse(cert?.extendedKeyUsagesJson || '[]').join(', '); } catch { }

    return (
        <DetailPage
            breadcrumbs={[{ label: 'CA Management', to: '/authorities/manage' }, { label: ca.name || ca.subjectDN }]}
            title={ca.name || ca.subjectDN}
            status={<span className="flex items-center gap-2"><Tag label={typeBadge.label} /><StatusBadge status={enabled ? 'enabled' : 'disabled'} label={enabled ? 'Enabled' : 'Disabled'} /></span>}
            subtitle={ca.label ? <span className="font-mono">{ca.label}</span> : undefined}
            backTo="/authorities/manage"
            // The plain data-tour wrappers in the body are what this walkthrough points at.
            actions={<span className="flex items-center gap-3">
                {refreshing && <span className="text-xs text-ink-muted" role="status">Refreshing…</span>}
                <WalkthroughButton tourId="admin-ca-detail" />
            </span>}
        >
            {() => (<>
                {error && <InlineNotice notice={error} className="mb-3" />}
                <div data-tour="ca-information">
                <DetailSection title="CA Information">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8">
                        <DetailField label="Label" value={ca.label} mono />
                        {ca.spaceName && <DetailField label="Space" value={ca.spaceName} />}
                        <DetailField label="Default" value={ca.isDefault ? 'Yes' : 'No'} />
                        {ca.keyAlgorithm && (
                            <DetailField label="Key Algorithm" value={
                                <span className="inline-flex flex-wrap items-center gap-2">
                                    {algorithmDisplay(ca.keyAlgorithm)}
                                    {isCompositeMlDsa(ca.keyAlgorithm) && <Tag label={COMPOSITE_EXPERIMENTAL_LABEL} />}
                                </span>
                            } />
                        )}
                        {parent && (
                            <DetailField label="Parent CA" value={
                                parent.kind === 'link' ? (
                                    <span>
                                        <Link to={parent.to} className="text-accent-ink hover:underline">{parent.name}</Link>
                                        {parent.label && <span className="data-mono text-ink-muted ml-2">{parent.label}</span>}
                                    </span>
                                ) : <span className="text-ink-muted">{parent.text}</span>
                            } />
                        )}
                    </div>
                    {keyAdvisoriesOf(ca).map((a) => (
                        <InlineNotice
                            key={a.reason}
                            severity={advisoryNoticeSeverity(a)}
                            className="mt-2"
                            notice={{ title: a.reason === 'CaRsaKeyBelow3072' ? "This CA's key should be replaced" : advisoryTitle(a), detail: a.message, code: a.reason }}
                        />
                    ))}
                    {pqcStops && <InlineNotice severity="warning" className="mt-2" notice={pqcOnlyW7(pqcVerdict?.kind === 'chain')} />}
                </DetailSection>
                </div>

                {cryptoperiodRows(ca.cryptoperiod).length > 0 && (
                    <div data-tour="ca-lifetime">
                    <DetailSection title="Key and Certificate Lifetime">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8">
                            {cryptoperiodRows(ca.cryptoperiod).map((row) => (
                                <div key={row.label} title={row.hint}>
                                    <DetailField label={row.label} value={row.value} />
                                </div>
                            ))}
                        </div>
                        <p className="mt-2 text-xs text-ink-muted max-w-3xl">
                            When these raise a notice is set under <Link to="/settings?tab=Security" className="text-accent-ink underline">CA Lifecycle Notices in Settings</Link>. A notice is information: it stops nothing.
                        </p>
                    </DetailSection>
                    </div>
                )}

                <div data-tour="ca-certificate">
                <DetailSection title="Certificate Details">
                    {!cert ? (
                        <div className="text-xs text-ink-muted">No certificate data available</div>
                    ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8">
                            <DetailField label="Subject" value={cert.subjectDN} />
                            <DetailField label="Serial Number" value={displaySerial(cert.serialNumber)} mono />
                            <DetailField label="Issuer" value={cert.issuer} />
                            <DetailField label="Not Before" value={formatDate(cert.notBefore)} />
                            <DetailField label="Not After" value={formatDate(cert.notAfter)} />
                            <DetailField label="Is CA" value={cert.isCA ? 'Yes' : 'No'} />
                            <DetailField label="Revoked" value={cert.revoked ? `Yes (${cert.revocationReason})` : 'No'} />
                            {keyUsages && <DetailField label="Key Usages" value={keyUsages} />}
                            {ekuUsages && <DetailField label="Extended Key Usages" value={ekuUsages} />}
                            <DetailField label="Thumbprints" value={thumbprintDisplay} mono />
                        </div>
                    )}
                </DetailSection>
                </div>

                {cert && (
                    <div data-tour="ca-renewal">
                    <DetailSection title="Certificate History and Renewal">
                        <CaCertificateRenewal ca={ca} onRenewed={() => setReload((n) => n + 1)} />
                    </DetailSection>
                    </div>
                )}

                {cert && !ca.isSshCa && (
                    <DetailSection title="Keys">
                        <CaKeysPanel ca={ca} pqcOnly={isInPqcOnly(pqcOnly, ca.spaceId ?? null)} onChanged={() => setReload((n) => n + 1)} />
                    </DetailSection>
                )}

                {ca.protocolConfigs && ca.protocolConfigs.length > 0 && (
                    <DetailSection title="Protocol Configurations">
                        <p className="mb-2 text-xs text-ink-muted">
                            Setting this CA up for Windows clients? <Link to={`/authorities/windows/${ca.id}`} className="text-accent-ink hover:underline">Windows Autoenrollment</Link> checks every prerequisite in order and links to each.
                        </p>
                        <div className="overflow-x-auto">
                            <DataTable<any>
                                tableId="ca-protocols"
                                rows={ca.protocolConfigs}
                                rowKey={(pc: any) => pc.protocol || pc.name || pc.id}
                                empty="No protocol configuration"
                                disableExport
                                columns={[
                                    { key: 'protocol', header: 'Protocol', defaultWidth: 260, minWidth: 120, truncate: false, sortable: true, exportValue: (pc: any) => pc.protocol || pc.name, render: (pc: any) => (
                                        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 min-w-0">
                                            <span className="text-ink">{pc.protocol || pc.name}</span>
                                            {advisoriesOf(pc).length > 0 && <span className="text-xs font-medium text-warn whitespace-nowrap">Cannot run on this CA</span>}
                                            {openEnrollmentNotice(pc, true) && <span className="text-xs font-medium text-warn whitespace-nowrap">No challenge password</span>}
                                        </span>
                                    ) },
                                    { key: 'enabled', header: 'Enabled', defaultWidth: 100, truncate: false, sortable: true, sortValue: (pc: any) => !!pc.enabled, exportValue: (pc: any) => (pc.enabled ? 'Yes' : 'No'), render: (pc: any) => <StatusBadge status={pc.enabled ? 'enabled' : 'disabled'} /> },
                                    { key: 'profile', header: 'Profile', defaultWidth: 320, minWidth: 160, exportValue: (pc: any) => pc.signingProfileName || pc.signingProfile || pc.certProfile || '', render: (pc: any) => <span className="text-ink-muted truncate">{pc.signingProfileName || pc.signingProfile || pc.certProfile || '-'}</span> },
                                ] as DataTableColumn<any>[]}
                            />
                        </div>
                        {ca.protocolConfigs.flatMap((pc: any) => advisoriesOf(pc).map((a) => (
                            <InlineNotice
                                key={`${pc.protocol}-${a.reason}`}
                                severity="warning"
                                className="mt-2"
                                notice={{ title: `${pc.protocol} cannot run on this CA`, detail: a.message, code: a.reason }}
                            />
                        )))}
                        {ca.protocolConfigs.map((pc: any) => {
                            const open = openEnrollmentNotice(pc, true);
                            return open && (
                                <InlineNotice
                                    key={`${pc.protocol}-${open.reason}`}
                                    severity="warning"
                                    className="mt-2"
                                    notice={{ title: 'SCEP is open to anyone who can reach it', detail: open.message, code: open.reason }}
                                />
                            );
                        })}
                    </DetailSection>
                )}

                {ca.serviceUrls && (
                    <DetailSection title="Service URLs">
                        <div className="flex items-center justify-end -mt-1 mb-2">
                            <Link to="/distribution?tab=serviceurls" className="text-xs text-accent-ink hover:underline underline">Edit on Distribution</Link>
                        </div>
                        <DetailField label="Public Base URL" value={ca.serviceUrls.publicBaseUrl || '(not set)'} mono />
                        {ca.serviceUrls.publicBaseUrl && (
                            <>
                                <DetailField label="CDP" value={`${ca.serviceUrls.publicBaseUrl}/crl/${ca.label || ca.certificate?.serialNumber || ''}`} mono />
                                <DetailField label="OCSP" value={`${ca.serviceUrls.publicBaseUrl}/ocsp`} mono />
                                <DetailField label="CA Issuer" value={`${ca.serviceUrls.publicBaseUrl}/ca/${ca.label || ca.certificate?.serialNumber || ''}`} mono />
                            </>
                        )}
                    </DetailSection>
                )}

                {ocsp && (
                    <DetailSection title="OCSP Responder">
                        <DetailField label="Status" value={<StatusBadge status={ocsp.status} label={ocsp.label} />} />
                        {ca.ocspResponder.problem && <DetailField label="Reason" value={ca.ocspResponder.problem} />}
                        {ca.ocspResponder.mode === 'off' && (
                            <DetailField label="Reason" value="OCSP is switched off for this CA or for the instance, or the CA certificate is revoked or expired." />
                        )}
                        {ca.ocspResponder.mode === 'direct' && (
                            <DetailField label="Signed by" value="The CA's own key. No responder certificate is set, and the security policy allows it." />
                        )}
                        <DetailField label="Signed by" value={ca.ocspResponder.responderSubject} />
                        {ca.ocspResponder.responderSerial && (
                            <DetailField label="Responder serial" mono value={
                                <Link to={`/certificates/${ca.ocspResponder.responderSerial}`} className="text-accent-ink hover:underline">{displaySerial(ca.ocspResponder.responderSerial)}</Link>
                            } />
                        )}
                        {ca.ocspResponder.responderNotAfter && <DetailField label="Responder expires" value={formatDate(ca.ocspResponder.responderNotAfter)} />}
                    </DetailSection>
                )}

                {/* Infrastructure certificates.
                    Placed next to the OCSP Responder section because that is where an operator
                    looks when OCSP is answering "unauthorized" — which is the state this repairs. */}
                <DetailSection title="Infrastructure Certificate Profiles">
                    <InfrastructureProfiles caId={ca.id} />
                </DetailSection>

                <div data-tour="ca-infrastructure">
                <DetailSection title="Infrastructure Certificates">
                    <div className="space-y-3">
                        <p className="text-xs text-ink-muted max-w-3xl">
                            Issues or reissues this CA's delegated OCSP responder, TSA certificate and CMP
                            signing certificate, repoints the CA at the new certificate, and registers it
                            with the running service. The new certificate is live immediately — no restart.
                        </p>

                        {ca.ocspResponder?.problem && (
                            <div className="rounded border border-crit/40 bg-crit-soft p-3 max-w-3xl">
                                <p className="text-xs text-crit">
                                    <strong>OCSP is refusing requests for this CA.</strong> {ca.ocspResponder.problem} Every
                                    OCSP request for a certificate this CA issued is answered <code>unauthorized</code>.
                                    Tick <em>OCSP responder</em> below and reissue.
                                </p>
                            </div>
                        )}

                        {/* The CMP signer is the one of the three that is not issued at CA creation, so
                            its absence is a state the operator has to be told about here. */}
                        {!ca.cmpSigningCertificateId && cert?.carriesDigitalSignature !== true && (
                            <div className="rounded border border-warn/40 bg-warn-soft p-3 max-w-3xl">
                                <p className="text-xs text-warn">
                                    <strong>No CMP signing certificate.</strong> CMP responses are signed with the CA
                                    certificate, which OpenSSL-based clients reject. Shared-secret clients are
                                    unaffected. Tick <em>CMP signer</em> below and reissue.
                                </p>
                            </div>
                        )}
                        {!ca.cmpSigningCertificateId && cert?.carriesDigitalSignature === true && (
                            <p className="text-xs text-ink-muted max-w-3xl">
                                <strong className="text-ink">No CMP signing certificate.</strong> If CMP is enabled on
                                this CA, its signature-protected responses are signed with the CA's own key. Tick
                                <em> CMP signer</em> below and reissue to give CMP a certificate of its own, which can
                                be replaced without touching the CA.
                            </p>
                        )}
                        {/* Guidance, not a fault: a notice, in the informational tone. */}
                        <div className="rounded border border-info/40 bg-info-soft p-3 max-w-3xl">
                            <p className="text-xs text-info">
                                <strong>Reissue from here, not from a certificate's own Reissue action.</strong> That
                                action leaves this CA pointing at the revoked certificate, and OCSP then
                                answers <code>unauthorized</code> until it is reissued here.
                            </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-4">
                            <label className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                                <input type="checkbox" checked={reissueOcsp} onChange={(e) => setReissueOcsp(e.target.checked)} />
                                OCSP responder
                            </label>
                            <label className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                                <input type="checkbox" checked={reissueTsa} onChange={(e) => setReissueTsa(e.target.checked)} />
                                TSA signer
                            </label>
                            <label className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                                <input type="checkbox" checked={reissueCmp} onChange={(e) => setReissueCmp(e.target.checked)} />
                                <span title="Dedicated certificate that signs CMP responses (RFC 4210). Needed for signature-protected CMP; PBMAC clients do not use it.">
                                    CMP signer{ca.cmpSigningCertificateId ? '' : ' (not yet issued)'}
                                </span>
                            </label>
                            <label className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                                <input type="checkbox" checked={revokeSuperseded} onChange={(e) => setRevokeSuperseded(e.target.checked)} />
                                <span title="Leave on unless you have a reason to keep two valid responders for this CA. A predecessor that is already revoked is untouched either way.">
                                    Revoke the replaced certificate
                                </span>
                            </label>
                        </div>

                        <button
                            onClick={handleReissueInfrastructure}
                            disabled={reissuing || (!reissueOcsp && !reissueTsa && !reissueCmp)}
                            className="px-3 py-1.5 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 disabled:cursor-not-allowed transition-colors">
                            {reissuing ? 'Reissuing…' : 'Reissue Infrastructure Certificates'}
                        </button>

                        {reissueResult && (
                            <div className="rounded border border-ok/40 bg-ok-soft p-3 max-w-3xl space-y-1">
                                <p className="text-xs text-ok">{reissueResult.message}</p>
                                {reissueResult.newOcspResponderSerial && (
                                    <p className="text-ok data-mono">
                                        New OCSP responder: {displaySerial(reissueResult.newOcspResponderSerial)}
                                    </p>
                                )}
                                {reissueResult.newTsaSerial && (
                                    <p className="text-ok data-mono">
                                        New TSA: {displaySerial(reissueResult.newTsaSerial)}
                                    </p>
                                )}
                                {reissueResult.newCmpSignerSerial && (
                                    <p className="text-ok data-mono">
                                        New CMP signer: {displaySerial(reissueResult.newCmpSignerSerial)}
                                    </p>
                                )}
                                {reissueResult.supersededRevoked?.length > 0 && (
                                    <p className="text-ok data-mono">
                                        Revoked as superseded: {reissueResult.supersededRevoked.join(', ')}
                                    </p>
                                )}
                            </div>
                        )}

                        {reissueError && (
                            <div className="rounded border border-crit/40 bg-crit-soft p-3 max-w-3xl">
                                <InlineNotice notice={reissueError} variant="line" />
                            </div>
                        )}
                    </div>
                </DetailSection>
                </div>


                {/* The bulk reissue of what this CA issued: a plan first, then its run. The panel
                    says so itself where the CA has nothing to reissue or the reader may not. */}
                {ca.id && (
                    <DetailSection title={BULK_REISSUE_TEXT.section}>
                        <BulkReissuePanel ca={ca} allCas={visibleCas} />
                    </DetailSection>
                )}

                {/* Revocation of what this CA does not hold. Only an X.509 CA with a certificate has
                    a CRL to put a serial on, and only cert.revoke on this CA may do it. */}
                {cert && ca.id && can(Capabilities.CertRevoke, ca.id) && (
                    <DetailSection title="Certificates This CA Does Not Hold">
                        <div className="space-y-4">
                            {/* Only while the signer refuses this CA's CRL: the serials it left out, to revoke again. */}
                            <MissingFromCrlPanel caId={ca.id} caName={ca.name || ca.subjectDN} />
                            <RevokedSerialsPanel caId={ca.id} caName={ca.name || ca.subjectDN} />
                        </div>
                    </DetailSection>
                )}

                <DetailSection title="Quick Links">
                    <Link to={`/distribution?tab=ldap&caId=${caKey(ca)}`}
                        className="px-3 py-1 text-xs bg-accent-soft text-accent-ink border border-accent/40 rounded hover:bg-accent/15 transition-colors inline-block">
                        LDAP Publishers
                    </Link>
                </DetailSection>
            </>)}
        </DetailPage>
    );
};

export default CaDetail;
