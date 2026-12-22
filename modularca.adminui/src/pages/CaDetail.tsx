import { WalkthroughButton } from '../components/tour/WalkthroughButton';
import React, { useEffect, useRef, useState } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate, useSearchParams, Link } from 'react-router-dom';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import ConfirmModal from '../components/ConfirmModal';
import { actionButton } from '@shared/components/actionButtons';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { isInPqcOnly, pqcChainVerdict, pqcOnlyW7 } from './pqcOnly';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { Capabilities, StepUpOps } from '@shared/generated';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import {
    CA_MTLS_SIGN_IN_STOPS_WARNING, MTLS_ACKNOWLEDGEMENT_FIELD, MTLS_SIGN_IN_STOPS_CHECKBOX, caDisableQuestion, caDisableWarning, caDisabledToast,
    caEnableQuestion, caEnabledToast, caServiceState, casIssuingBeneath, mayChangeCaState, needsMtlsAcknowledgement,
} from './disableWarnings';
import { CopyValue } from '../components/CopyValue';
import { COMPOSITE_EXPERIMENTAL_LABEL, algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';
import { DetailPage, DetailSection } from '../components/DetailPage';
import { OCSP_DIRECT_SIGNING, OCSP_NOT_SERVED_REASON, ocspStatus } from './ocspReadiness';
import { PROTOCOL_CANNOT_RUN, advisoriesOf, advisoryCode, openEnrollmentNotice, protocolAdvisoryTitle } from './protocolAdvisories';
import { keyAdvisoriesOf } from './tighterDefaults';
import { advisoryNoticeSeverity, advisoryTitle, cryptoperiodRows } from './caLifecycle';
import { parentCaDisplay } from './caParentDisplay';
import CaServiceCertificatesPanel from '../components/CaServiceCertificatesPanel';
import RevokedSerialsPanel from '../components/RevokedSerialsPanel';
import MissingFromCrlPanel from '../components/MissingFromCrlPanel';
import CaCertificateRenewal from '../components/CaCertificateRenewal';
import CaKeysPanel from '../components/CaKeysPanel';
import BulkReissuePanel from '../components/BulkReissuePanel';
import CaIssuedCertificates from '../components/CaIssuedCertificates';
import { TEXT as BULK_REISSUE_TEXT } from './bulkReissue';
import { useAuth } from '../context/AuthContext';
import { CA_DETAIL_TABS, caDetailTab, colonThumbprint, protocolStateOf, servicesAttentionText, type CaDetailTab } from './caDetailTabs';
import { localDay, thumbprintRows } from './listDisplay';
import { caTabTitle, useRecordTitle } from '../hooks/useRecordTitle';
import { ParkedContent, ParkedSlot, useParking } from '../components/ParkedContent';
import { PROTOCOL_COLUMN_SIZES, caBlockSets, caTabCards, type CaLayoutFacts } from './caDetailLayout';
import { GatedLink } from '../components/GatedLink';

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
/// Read-only detail page for a single certificate authority. A summary on top (label, space,
/// default, key, parent, expiry), then what keeps the CA from working (key advisories, PQC Only
/// stops) and one line counting what needs attention on the Services tab, then four tabs kept in
/// the address as `?tab=`: Overview (lifetime, certificate with colon-separated thumbprints to
/// copy, service URLs), Keys & Renewal (certificate history and renewal, keys,
/// cross-certificates), Services (OCSP refusing and protocols that cannot run or are open, the
/// protocols with one state and their request, certificate and signing profiles, OCSP status,
/// and the CA's own OCSP responder, TSA and CMP signer certificates with their profiles and Reissue) and Issued
/// Certificates (the count of what it issued by state, linked to Leaf Certificates, then bulk
/// reissue, adopting or revoking a serial the CA does not hold). The summary, the notices and the
/// tab strip move with the cards of the card layout; each tab's sections are its cards
/// (caDetailLayout.ts). Every section stays mounted (ParkedContent), so a panel keeps what it
/// shows when another tab is opened. CAs are not edited in
/// place (creation lives on the CA Management page); the header's Disable or Enable, offered to
/// whoever holds ca.manage at system scope and on the CA, confirms first and changes the CA's
/// state behind step-up, with a second, ticked confirmation when the server says certificate
/// sign-in would stop where it is required. After a panel's action the CA is read again
/// in place: only the first read of a CA replaces the page with "Loading…".
/// </summary>
const CaDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const [searchParams, setSearchParams] = useSearchParams();
    const tab = caDetailTab(searchParams.get('tab'));
    const selectTab = (next: CaDetailTab) => {
        const params = new URLSearchParams(searchParams);
        if (next === 'overview') params.delete('tab');
        else params.set('tab', next);
        setSearchParams(params, { replace: true });
    };

    const { can } = useAuth();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const parking = useParking();
    // The Disable or Enable dialog, and the second one that acknowledges certificate sign-in stopping.
    const [stateConfirm, setStateConfirm] = useState<'disable' | 'enable' | null>(null);
    const [mtlsConfirm, setMtlsConfirm] = useState(false);
    const [mtlsAcknowledged, setMtlsAcknowledged] = useState(false);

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

    useRecordTitle(caTabTitle(ca));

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
    // Disabled itself, held by its space or a CA above it (Not issuing), or enabled.
    const service = caServiceState(ca);
    const cert = ca.certificate;
    const pqcVerdict = !ca.isSshCa && isInPqcOnly(pqcOnly, ca.spaceId ?? null) ? pqcChainVerdict(visibleCas, ca.id) : null;
    const pqcStops = pqcVerdict?.kind === 'ownKey' || pqcVerdict?.kind === 'chain';
    const protocols: any[] = ca.protocolConfigs ?? [];
    const reloadCa = () => setReload((n) => n + 1);
    const caName: string = ca.name || ca.subjectDN;
    const mayChangeState = mayChangeCaState(can, ca.id);
    const failed = (err: any) => { if (err?.message !== 'Step-up MFA cancelled') showToast('error', err?.message || 'Operation failed'); };

    /** PUT { isEnabled: false }; the answer counts the CAs beneath that stop issuing and the client certificates that stop signing in. */
    const disableCa = async (acknowledge: boolean) => {
        const body = acknowledge ? { isEnabled: false, [MTLS_ACKNOWLEDGEMENT_FIELD]: true } : { isEnabled: false };
        const result = await apiPutWithMfa<{ casBeneathStopIssuing?: number; mtlsCredentialsAffected?: number; mtlsUsersSignedOut?: number; callerSignedOut?: boolean }>(
            `/api/v1/admin/authorities/${ca.id}`, body, requireStepUp, StepUpOps.UpdateCa, ca.id, { toast: false });
        showToast('success', caDisabledToast(caName, result?.casBeneathStopIssuing, result?.mtlsCredentialsAffected,
            result?.mtlsUsersSignedOut, result?.callerSignedOut));
        reloadCa();
    };

    const confirmStateChange = async () => {
        const action = stateConfirm;
        setStateConfirm(null);
        try {
            if (action === 'enable') {
                const result = await apiPutWithMfa<{ casBeneathResumeIssuing?: number; advisories?: string[] }>(
                    `/api/v1/admin/authorities/${ca.id}`, { isEnabled: true }, requireStepUp, StepUpOps.UpdateCa, ca.id);
                showToast('success', caEnabledToast(caName, result?.casBeneathResumeIssuing));
                for (const advisory of result?.advisories ?? []) showToast('warning', advisory);
                reloadCa();
            } else if (action === 'disable') {
                try {
                    await disableCa(false);
                } catch (err) {
                    // No CA would be left to sign in with a client certificate where one is
                    // required: the server asks for an acknowledgement, given with a ticked box.
                    if (!needsMtlsAcknowledgement(err)) throw err;
                    setMtlsAcknowledged(false);
                    setMtlsConfirm(true);
                }
            }
        } catch (err) { failed(err); }
    };
    // What the Services tab warns of: OCSP refusing, protocols that cannot run, SCEP open to anyone.
    // Above the tabs only a count and the way there; the notices themselves are on the tab.
    const protocolNotices = protocols.flatMap((pc: any) => [
        ...advisoriesOf(pc).map((a) => ({ key: `${pc.protocol}-${a.reason}`, severity: PROTOCOL_CANNOT_RUN.severity, notice: { title: protocolAdvisoryTitle(pc.protocol, a), detail: a.message, code: advisoryCode(a.reason) } })),
        ...[openEnrollmentNotice(pc, true)].filter((o): o is NonNullable<typeof o> => !!o)
            .map((o) => ({ key: `${pc.protocol}-${o.reason}`, severity: 'warning' as const, notice: { title: 'SCEP is open to anyone who can reach it', detail: o.message, code: advisoryCode(o.reason) } })),
    ]);
    const servicesAttention = servicesAttentionText(protocolNotices.length + (ca.ocspResponder?.problem ? 1 : 0));
    const thumbprints = cert ? thumbprintRows(cert.thumbprints) : null;

    let keyUsages = '';
    try { keyUsages = JSON.parse(cert?.keyUsagesJson || '[]').join(', '); } catch { }
    let ekuUsages = '';
    try { ekuUsages = JSON.parse(cert?.extendedKeyUsagesJson || '[]').join(', '); } catch { }

    const tabButton = (key: CaDetailTab) => {
        const label = CA_DETAIL_TABS.find((t) => t.key === key)!.label;
        return (
            <button type="button" role="tab" aria-selected={tab === key} onClick={() => selectTab(key)}
                className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 whitespace-nowrap ${tab === key
                    ? 'text-accent-ink border-accent'
                    : 'text-ink-muted border-transparent hover:text-ink'}`}>
                {label}
            </button>
        );
    };

    const layoutFacts: CaLayoutFacts = {
        lifetime: cryptoperiodRows(ca.cryptoperiod).length > 0,
        certificate: !!cert,
        ssh: !!ca.isSshCa,
        ocsp: !!ocsp,
        id: !!ca.id,
        certView: !!ca.id && can(Capabilities.CertView, ca.id),
        certRevoke: !!ca.id && can(Capabilities.CertRevoke, ca.id),
    };
    // Each section of the four tabs. Only those a tab shows (caTabCards) are rendered.
    const sectionContent: Record<string, () => React.ReactNode> = {
        lifetime: () => (
            <div data-tour="ca-lifetime" className="grid">
            <DetailSection title="Key and Certificate Lifetime">
                <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                    {cryptoperiodRows(ca.cryptoperiod).map((row) => (
                        <div key={row.label} title={row.hint}>
                            <DetailField label={row.label} value={row.value} />
                        </div>
                    ))}
                </div>
                <p className="mt-2 text-xs text-ink-muted max-w-3xl">
                    When these raise a notice is set under <GatedLink to="/settings?tab=Certificates" className="text-accent-ink underline" otherwise="CA Lifecycle Notices in Settings, by a system administrator">CA Lifecycle Notices in Settings</GatedLink>. A notice is information: it stops nothing.
                </p>
            </DetailSection>
            </div>
        ),
        certificate: () => (
            <div data-tour="ca-certificate" className="grid">
            <DetailSection title="Certificate Details">
                {!cert ? (
                    <div className="text-xs text-ink-muted">No certificate data available</div>
                ) : (
                    <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                        <DetailField label="Subject" value={cert.subjectDN} />
                        <DetailField label="Serial Number" value={displaySerial(cert.serialNumber)} mono />
                        <DetailField label="Issuer" value={cert.issuer} />
                        <DetailField label="Not Before" value={formatDate(cert.notBefore)} />
                        <DetailField label="Not After" value={formatDate(cert.notAfter)} />
                        <DetailField label="Is CA" value={cert.isCA ? 'Yes' : 'No'} />
                        <DetailField label="Revoked" value={cert.revoked ? `Yes (${cert.revocationReason})` : 'No'} />
                        {keyUsages && <DetailField label="Key Usages" value={keyUsages} />}
                        {ekuUsages && <DetailField label="Extended Key Usages" value={ekuUsages} />}
                        {thumbprints
                            ? thumbprints.map((t) => <DetailField key={t.hash} label={`Thumbprint (${t.hash})`} value={<CopyValue text={colonThumbprint(t.value)} label={`${t.hash} thumbprint`} />} />)
                            : <DetailField label="Thumbprints" value={cert.thumbprints ? String(cert.thumbprints) : null} mono />}
                    </div>
                )}
            </DetailSection>
            </div>
        ),
        urls: () => (
            <DetailSection title="Service URLs">
                <div className="flex flex-wrap items-center gap-3 -mt-1 mb-2">
                    <Link to="/distribution?tab=serviceurls" className="text-xs text-accent-ink underline">Edit on Distribution</Link>
                    <Link to={`/distribution?tab=ldap&caId=${caKey(ca)}`} className="text-xs text-accent-ink underline">LDAP Publishers</Link>
                </div>
                <DetailField label="Public Base URL" value={ca.serviceUrls?.publicBaseUrl || '(not set)'} mono />
                {ca.serviceUrls?.publicBaseUrl && (
                    <>
                        <DetailField label="CDP" value={`${ca.serviceUrls.publicBaseUrl}/crl/${ca.label || ca.certificate?.serialNumber || ''}`} mono />
                        <DetailField label="OCSP" value={`${ca.serviceUrls.publicBaseUrl}/ocsp`} mono />
                        <DetailField label="CA Issuer" value={`${ca.serviceUrls.publicBaseUrl}/ca/${ca.label || ca.certificate?.serialNumber || ''}`} mono />
                    </>
                )}
            </DetailSection>
        ),
        renewal: () => (
            <div data-tour="ca-renewal" className="grid">
            <DetailSection title="Certificate History and Renewal">
                <CaCertificateRenewal ca={ca} onRenewed={reloadCa} />
            </DetailSection>
            </div>
        ),
        keys: () => (
            <DetailSection title="Keys">
                <CaKeysPanel ca={ca} pqcOnly={isInPqcOnly(pqcOnly, ca.spaceId ?? null)} onChanged={reloadCa} />
            </DetailSection>
        ),
        protocols: () => (
            <DetailSection title="Protocol Configurations">
                <p className="mb-2 text-xs text-ink-muted">
                    Setting this CA up for Windows clients? <Link to={`/authorities/windows/${ca.id}`} className="text-accent-ink hover:underline">Windows Autoenrollment</Link> checks every prerequisite in order and links to each.
                </p>
                {protocolNotices.length > 0 && (
                    <div className="mb-3 space-y-2 max-w-3xl">
                        {protocolNotices.map((n) => <InlineNotice key={n.key} severity={n.severity} notice={n.notice} />)}
                    </div>
                )}
                <div className="overflow-x-auto">
                    <DataTable<any>
                        tableId="ca-protocols" width="full"
                        rows={protocols}
                        rowKey={(pc: any) => pc.protocol || pc.name || pc.id}
                        empty="No protocol configuration"
                        disableExport
                        columns={[
                            { key: 'protocol', header: 'Protocol', ...PROTOCOL_COLUMN_SIZES.protocol, truncate: false, sortable: true, exportValue: (pc: any) => pc.protocol || pc.name, render: (pc: any) => (
                                <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 min-w-0">
                                    <span className="text-ink">{pc.protocol || pc.name}</span>
                                    {openEnrollmentNotice(pc, true) && <span className="text-xs font-medium text-warn whitespace-nowrap">No challenge password</span>}
                                </span>
                            ) },
                            // One state per protocol: an enabled protocol that cannot run says so in place of Enabled.
                            { key: 'enabled', header: 'State', ...PROTOCOL_COLUMN_SIZES.enabled, truncate: false, sortable: true, sortValue: (pc: any) => protocolStateOf(!!pc.enabled, advisoriesOf(pc)).label, exportValue: (pc: any) => protocolStateOf(!!pc.enabled, advisoriesOf(pc)).label, render: (pc: any) => { const s = protocolStateOf(!!pc.enabled, advisoriesOf(pc)); return <StatusBadge status={s.status} label={s.label} />; } },
                            // The request profile leads: it decides what a requester may ask for, then the certificate and signing profiles.
                            { key: 'requestProfile', header: 'Request profile', ...PROTOCOL_COLUMN_SIZES.requestProfile, exportValue: (pc: any) => pc.requestProfileName || '', render: (pc: any) => <span className="text-ink-muted truncate" title={pc.requestProfileName || undefined}>{pc.requestProfileName || '-'}</span> },
                            { key: 'certProfile', header: 'Certificate profile', ...PROTOCOL_COLUMN_SIZES.certProfile, exportValue: (pc: any) => pc.certProfileName || '', render: (pc: any) => <span className="text-ink-muted truncate" title={pc.certProfileName || undefined}>{pc.certProfileName || '-'}</span> },
                            { key: 'profile', header: 'Signing profile', ...PROTOCOL_COLUMN_SIZES.profile, exportValue: (pc: any) => pc.signingProfileName || '', render: (pc: any) => <span className="text-ink-muted truncate" title={pc.signingProfileName || undefined}>{pc.signingProfileName || '-'}</span> },
                        ] as DataTableColumn<any>[]}
                    />
                </div>
            </DetailSection>
        ),
        ocsp: () => ocsp && (
            <DetailSection title="OCSP Responder">
                <DetailField label="Status" value={<StatusBadge status={ocsp.status} label={ocsp.label} />} />
                {ca.ocspResponder.problem && <DetailField label="Reason" value={ca.ocspResponder.problem} />}
                {ca.ocspResponder.mode === 'off' && (
                    <DetailField label="Reason" value={OCSP_NOT_SERVED_REASON} />
                )}
                {ca.ocspResponder.mode === 'direct' && (
                    <DetailField label="Signed by" value={OCSP_DIRECT_SIGNING} />
                )}
                {ca.ocspResponder.responderSubject && <DetailField label="Signed by" value={ca.ocspResponder.responderSubject} />}
            </DetailSection>
        ),
        services: () => (
            <div data-tour="ca-infrastructure" className="grid">
            <DetailSection title="Service Certificates">
                <CaServiceCertificatesPanel ca={ca} caKey={caKey(ca)} onChanged={reloadCa} />
            </DetailSection>
            </div>
        ),
        // What this CA issued, by state, with the way to the list of them.
        issued: () => (
            <DetailSection title="Certificates This CA Issued">
                <CaIssuedCertificates caId={ca.id} refresh={reload} />
            </DetailSection>
        ),
        // The bulk reissue of what this CA issued: a plan first, then its run. The panel says so
        // itself where the CA has nothing to reissue or the reader may not.
        bulk: () => (
            <div data-tour="ca-issued" className="grid">
            <DetailSection title={BULK_REISSUE_TEXT.section}>
                <BulkReissuePanel ca={ca} allCas={visibleCas} />
            </DetailSection>
            </div>
        ),
        // Revocation of what this CA does not hold. Only an X.509 CA with a certificate has a CRL to
        // put a serial on, and only cert.revoke on this CA may do it.
        notHeld: () => (
            <DetailSection title="Certificates This CA Does Not Hold">
                <div className="space-y-4">
                    {/* Only while the signer refuses this CA's CRL: the serials it left out, to revoke again. */}
                    <MissingFromCrlPanel caId={ca.id} caName={ca.name || ca.subjectDN} />
                    <RevokedSerialsPanel caId={ca.id} caName={ca.name || ca.subjectDN} />
                </div>
            </DetailSection>
        ),
    };
    const sections: Record<string, React.ReactNode> = Object.fromEntries(CA_DETAIL_TABS
        .flatMap((t) => caTabCards(t.key, layoutFacts))
        .map((c) => [c.id, sectionContent[c.id]()]));

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Authorities', to: '/authorities/manage' }, { label: ca.name || ca.subjectDN }]}
            title={ca.name || ca.subjectDN}
            status={<span className="flex items-center gap-2"><Tag label={typeBadge.label} /><span title={service.title ?? undefined}><StatusBadge status={service.status} label={service.label} /></span></span>}
            backTo="/authorities/manage"
            // The plain data-tour wrappers in the body are what this walkthrough points at.
            tour={<WalkthroughButton tourId="admin-ca-detail" />}
            actions={(refreshing || mayChangeState) ? (
                <div className="flex items-center gap-2 flex-wrap">
                    {refreshing && <span className="text-xs text-ink-muted" role="status">Refreshing…</span>}
                    {mayChangeState && (ca.isEnabled !== false
                        ? <button type="button" onClick={() => setStateConfirm('disable')} className={actionButton}>Disable</button>
                        : <button type="button" onClick={() => setStateConfirm('enable')} className={actionButton}>Enable</button>)}
                </div>
            ) : undefined}
        >
            {() => ({
                notices: (<>
                    {error && <InlineNotice notice={error} className="mb-3" />}
                    {service.status === 'held' && service.title && (
                        <InlineNotice notice={{ severity: 'warning', title: 'This CA is not issuing', detail: `${service.title} It still answers revocation and status requests, and its certificate can still be downloaded. Its own certificate is not renewed until it issues again.` }} className="mb-3" />
                    )}

                    {/* Six short facts in a card as wide as the block: as many columns of about 28rem as fit, in reading order. */}
                    <div data-tour="ca-summary" className="grid">
                    <DetailSection>
                        <div className="grid grid-cols-1 @[58rem]:grid-cols-2 @[88rem]:grid-cols-3 @[118rem]:grid-cols-4 gap-x-8">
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
                            {cert?.notAfter && <DetailField label="Expires" value={localDay(cert.notAfter)} />}
                        </div>
                    </DetailSection>
                    </div>

                    {/* What keeps this CA from working, whichever tab is open. */}
                    {keyAdvisoriesOf(ca).map((a) => (
                        <InlineNotice
                            key={a.reason}
                            severity={advisoryNoticeSeverity(a)}
                            notice={{ title: a.reason === 'CaRsaKeyBelow3072' ? "This CA's key should be replaced" : advisoryTitle(a), detail: a.message, code: a.reason }}
                        />
                    ))}
                    {pqcStops && <InlineNotice severity="warning" notice={pqcOnlyW7(pqcVerdict?.kind === 'chain')} />}
                    {servicesAttention && tab !== 'services' && (
                        <p role="status" className={`text-sm ${ca.ocspResponder?.problem ? 'text-crit' : 'text-warn'}`}>
                            <button type="button" onClick={() => selectTab('services')} className="underline hover:no-underline">{servicesAttention}</button>
                        </p>
                    )}

                    <div data-tour="ca-tabs" className="tab-strip" role="tablist">
                        <span data-tour="ca-tab-overview">{tabButton('overview')}</span>
                        <span data-tour="ca-tab-keys">{tabButton('keys')}</span>
                        <span data-tour="ca-tab-services">{tabButton('services')}</span>
                        <span data-tour="ca-tab-issued">{tabButton('issued')}</span>
                    </div>

                    {tab === 'keys' && !cert && (
                        <p className="text-sm text-ink-muted">This CA has no certificate, so it has no history, renewal or keys to show.</p>
                    )}
                    {tab === 'services' && ca.ocspResponder?.problem && (
                        <InlineNotice severity="error" notice={{
                            title: 'OCSP is refusing requests for this CA',
                            detail: `${ca.ocspResponder.problem} Every OCSP request for a certificate it issued is answered unauthorized. Reissue the OCSP responder below.`,
                        }} />
                    )}
                </>),
                // Each tab's sections are its cards (caDetailLayout.ts). Every section stays mounted
                // whichever tab is open (ParkedContent), so a panel keeps a ceremony opened or a
                // report through a change of tab.
                cards: caTabCards(tab, layoutFacts).map((c) => ({ id: c.id, ask: c.ask, static: c.static, table: c.table, content: <ParkedSlot element={parking(c.id)} /> })),
                // One block for the four tabs, so the summary, the notices and the tab strip keep their place.
                blockSets: caBlockSets(layoutFacts),
                dialogs: (<>
                    <ParkedContent element={parking} pieces={sections} />
                    <ConfirmModal
                        isOpen={stateConfirm != null}
                        title={stateConfirm === 'enable' ? 'Enable CA' : 'Disable CA'}
                        message={stateConfirm === 'enable' ? caEnableQuestion(caName) : (
                            <>
                                <p>{caDisableQuestion(caName)}</p>
                                <p className="mt-2 text-warn">{caDisableWarning(casIssuingBeneath(ca))}</p>
                            </>
                        )}
                        confirmLabel={stateConfirm === 'enable' ? 'Enable' : 'Disable'}
                        tone={stateConfirm === 'enable' ? 'accent' : 'warn'}
                        onConfirm={confirmStateChange}
                        onCancel={() => setStateConfirm(null)}
                    />
                    <ConfirmModal
                        isOpen={mtlsConfirm}
                        title="Certificate sign-in would stop"
                        message={(
                            <>
                                <p className="text-warn">{CA_MTLS_SIGN_IN_STOPS_WARNING}</p>
                                <label className="mt-3 flex items-start gap-2 text-ink">
                                    <input type="checkbox" className="mt-0.5" checked={mtlsAcknowledged} onChange={(e) => setMtlsAcknowledged(e.target.checked)} />
                                    <span>{MTLS_SIGN_IN_STOPS_CHECKBOX}</span>
                                </label>
                            </>
                        )}
                        confirmLabel="Disable"
                        tone="warn"
                        confirmDisabled={!mtlsAcknowledged}
                        onConfirm={async () => {
                            setMtlsConfirm(false);
                            try { await disableCa(true); }
                            catch (err) { failed(err); }
                        }}
                        onCancel={() => setMtlsConfirm(false)}
                    />
                </>),
            })}
        </DetailPage>
    );
};

export default CaDetail;
