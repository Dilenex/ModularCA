import { WalkthroughButton } from '../components/tour/WalkthroughButton';
import React, { useEffect, useRef, useState } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate, useSearchParams, Link } from 'react-router-dom';
import { apiGet } from '../api/client';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { isInPqcOnly, pqcChainVerdict, pqcOnlyW7 } from './pqcOnly';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { Capabilities } from '@shared/generated';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { ThumbprintFields } from '../components/ThumbprintFields';
import { COMPOSITE_EXPERIMENTAL_LABEL, algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';
import { DetailPage, DetailSection } from '../components/DetailPage';
import { OCSP_DIRECT_SIGNING, OCSP_NOT_SERVED_REASON, ocspStatus } from './ocspReadiness';
import { advisoriesOf, openEnrollmentNotice } from './protocolAdvisories';
import { keyAdvisoriesOf } from './tighterDefaults';
import { advisoryNoticeSeverity, advisoryTitle, cryptoperiodRows } from './caLifecycle';
import { parentCaDisplay } from './caParentDisplay';
import CaServiceCertificatesPanel from '../components/CaServiceCertificatesPanel';
import RevokedSerialsPanel from '../components/RevokedSerialsPanel';
import MissingFromCrlPanel from '../components/MissingFromCrlPanel';
import CaCertificateRenewal from '../components/CaCertificateRenewal';
import CaKeysPanel from '../components/CaKeysPanel';
import BulkReissuePanel from '../components/BulkReissuePanel';
import { TEXT as BULK_REISSUE_TEXT } from './bulkReissue';
import { useAuth } from '../context/AuthContext';
import { CA_DETAIL_TABS, caDetailTab, type CaDetailTab } from './caDetailTabs';
import { localDay } from './listDisplay';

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
/// stops, OCSP refusing, protocols that cannot run), then four tabs kept in the address as
/// `?tab=`: Overview (lifetime, certificate, service URLs), Keys & Renewal (certificate history
/// and renewal, keys, cross-certificates), Services (protocols, OCSP status, and the CA's own
/// OCSP responder, TSA and CMP signer certificates with their profiles and Reissue) and Issued
/// Certificates (bulk reissue, adopting or revoking a serial the CA does not hold). The tabs stay
/// mounted, so a panel keeps what it shows when another tab is opened. CAs are not edited in
/// place (creation lives on the CA Management page). After a panel's action the CA is read again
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
    const protocols: any[] = ca.protocolConfigs ?? [];
    const reloadCa = () => setReload((n) => n + 1);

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

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Authorities', to: '/authorities/manage' }, { label: ca.name || ca.subjectDN }]}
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

                <div data-tour="ca-summary">
                <DetailSection>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-x-8">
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
                {ca.ocspResponder?.problem && (
                    <InlineNotice severity="error" notice={{
                        title: 'OCSP is refusing requests for this CA',
                        detail: `${ca.ocspResponder.problem} Every OCSP request for a certificate it issued is answered unauthorized. Reissue the OCSP responder on the Services tab.`,
                    }} />
                )}
                {protocols.flatMap((pc: any) => advisoriesOf(pc).map((a) => (
                    <InlineNotice
                        key={`${pc.protocol}-${a.reason}`}
                        severity="warning"
                        notice={{ title: `${pc.protocol} cannot run on this CA`, detail: a.message, code: a.reason }}
                    />
                )))}
                {protocols.map((pc: any) => {
                    const open = openEnrollmentNotice(pc, true);
                    return open && (
                        <InlineNotice
                            key={`${pc.protocol}-${open.reason}`}
                            severity="warning"
                            notice={{ title: 'SCEP is open to anyone who can reach it', detail: open.message, code: open.reason }}
                        />
                    );
                })}

                <div data-tour="ca-tabs" className="tab-strip" role="tablist">
                    <span data-tour="ca-tab-overview">{tabButton('overview')}</span>
                    <span data-tour="ca-tab-keys">{tabButton('keys')}</span>
                    <span data-tour="ca-tab-services">{tabButton('services')}</span>
                    <span data-tour="ca-tab-issued">{tabButton('issued')}</span>
                </div>

                {/* Every tab stays mounted, so a panel keeps a ceremony opened or a report through a change of tab. */}
                <div hidden={tab !== 'overview'} className="space-y-4 sm:space-y-6">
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
                                When these raise a notice is set under <Link to="/settings?tab=Certificates" className="text-accent-ink underline">CA Lifecycle Notices in Settings</Link>. A notice is information: it stops nothing.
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
                                <ThumbprintFields thumbprints={cert.thumbprints} />
                            </div>
                        )}
                    </DetailSection>
                    </div>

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
                </div>

                <div hidden={tab !== 'keys'} className="space-y-4 sm:space-y-6">
                    {cert ? (
                        <div data-tour="ca-renewal">
                        <DetailSection title="Certificate History and Renewal">
                            <CaCertificateRenewal ca={ca} onRenewed={reloadCa} />
                        </DetailSection>
                        </div>
                    ) : (
                        <p className="text-sm text-ink-muted">This CA has no certificate, so it has no history, renewal or keys to show.</p>
                    )}

                    {cert && !ca.isSshCa && (
                        <DetailSection title="Keys">
                            <CaKeysPanel ca={ca} pqcOnly={isInPqcOnly(pqcOnly, ca.spaceId ?? null)} onChanged={reloadCa} />
                        </DetailSection>
                    )}
                </div>

                <div hidden={tab !== 'services'} className="space-y-4 sm:space-y-6">
                    <DetailSection title="Protocol Configurations">
                        <p className="mb-2 text-xs text-ink-muted">
                            Setting this CA up for Windows clients? <Link to={`/authorities/windows/${ca.id}`} className="text-accent-ink hover:underline">Windows Autoenrollment</Link> checks every prerequisite in order and links to each.
                        </p>
                        <div className="overflow-x-auto">
                            <DataTable<any>
                                tableId="ca-protocols"
                                rows={protocols}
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
                    </DetailSection>

                    {ocsp && (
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
                    )}

                    {cert && !ca.isSshCa && (
                        <div data-tour="ca-infrastructure">
                        <DetailSection title="Service Certificates">
                            <CaServiceCertificatesPanel ca={ca} caKey={caKey(ca)} onChanged={reloadCa} />
                        </DetailSection>
                        </div>
                    )}
                </div>

                <div hidden={tab !== 'issued'} className="space-y-4 sm:space-y-6">
                    <div data-tour="ca-issued" className="space-y-4 sm:space-y-6">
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
                    </div>
                </div>
            </>)}
        </DetailPage>
    );
};

export default CaDetail;
