import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link, useNavigate } from 'react-router-dom';
import { journalAttention, type JournalAttentionItem } from '../components/journalAttention';
import { caLifecycleAttention, type CaAttentionItem } from './caLifecycle';
import { apiGet, apiPost, apiPostWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { scopeKey } from '../scope';
import { rowsInScope } from './scopedRows';
import { useStepUp } from '../components/StepUpMfaContext';
import DataCard from '../components/cards/DataCard';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { ThumbprintFields } from '../components/ThumbprintFields';
import { algorithmDisplay, compositeDescription } from '@shared/compositeMlDsa';
import { actionButton } from '@shared/components/actionButtons';
import { StructuredValue } from '@shared/components/StructuredValue';
import CertificateReissueModal from '../components/CertificateReissueModal';
import ConfirmModal from '../components/ConfirmModal';
import { REVOCATION_REASONS, RevocationReasonHint } from './CertificateDetail';
import { ServiceRevocationSection, useReplaceBeforeRevoke } from '../components/ServiceCertificateRevocation';
import { replacedAndRevokedText } from './serviceCertRevocation';
import { useToast } from '@shared/context/ToastContext';
import type { NoticeInput, NoticeSeverity } from '@shared/notifications/notice';
import { StepUpOps } from '@shared/generated';
import {
    canonicalizeUsages, parseListField, keyUsageLabel,
    KEY_USAGE_OPTIONS, CeilingList,
} from './profileHelpers';
import { AlgorithmSummary, KeyPolicySummary } from './profiles/KeyPolicyEditor';
import { useEkuCatalog } from '../hooks/useOidCatalog';
import type { CertificateLifecycleSummaryModel } from '@shared/generated';
import {
    attentionTone, capitalize, channelLabel, expiringLink, expiryPhrase, lifecycleHealth, sortAttention,
    toneDotClass, toneTextClass, type LifecycleHealthItem,
} from './certLifecycle';
import { periodText } from '@shared/periodText';
import { TourHeading } from '../components/tour/WalkthroughButton';
import { CrashCourseButton, CrashCourseOffer } from '../components/tour/TourOffer';
import { ADMIN_CRASH_COURSE } from '../tours/tourDefinitions';
import { INSTANCE_CEREMONY_SETTINGS_PATH } from './ceremonyRefusal';
import { useAuth } from '../context/AuthContext';
import { SYSTEM_ADMIN } from '../gates';
import { fetchHealthReady, useHealthInputs } from '../hooks/useHealthInputs';
import { HEADLINE_DOT, attentionItems, healthHeadline } from './systemHealthModel';
import { ATTENTION_DOT, ATTENTION_TEXT, dashboardHealthItems, emptyAttention } from './dashboardAttention';
import { groupTileParts, groupTileText } from './groupScope';
import { actionPlainName } from './auditActionNames';
import { dnDisplayName } from './listDisplay';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function certStatus(cert: any): 'active' | 'revoked' | 'expired' {
    if (cert.revoked) return 'revoked';
    if (new Date(cert.notAfter) < new Date()) return 'expired';
    return 'active';
}

/** CAs listed on the dashboard card; the rest are one link away. */
const CAS_SHOWN = 8;

/// Parses a SAN list from either an array, JSON string, or null.
function parseSansForReissue(raw: any): string[] | undefined {
    if (!raw) return undefined;
    if (Array.isArray(raw)) return raw;
    if (typeof raw === 'string') {
        try {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) return parsed;
        } catch {
            // fall through
        }
    }
    return undefined;
}

const Dashboard: React.FC = () => {
    // Extended key usages come from the OID catalog, not a hardcoded list — see useEkuCatalog.
    const ekuCatalog = useEkuCatalog();
    const navigate = useNavigate();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();

    // Every scoped load and card below is keyed on `currentScope`, which changes on every switch
    // (two spaces, a space and "all"); the CA id alone is null for all of those.
    const { scope, caId: scopeCaId, spaceId: scopeSpaceId, inScope, caQuery, allows } = useScope();
    const { loading: authLoading } = useAuth();
    // System Health is for system administrators; whoever may open it sees its lines here too.
    const canSeeHealth = !authLoading && allows(SYSTEM_ADMIN);
    const currentScope = scopeKey(scope);

    // Reissue modal state
    const [reissueOpen, setReissueOpen] = useState(false);
    const [reissueTarget, setReissueTarget] = useState<{
        id: string;
        serialNumber: string;
        subjectDN: string;
        sans?: string[];
        notBefore?: string;
        notAfter?: string;
    } | null>(null);
    const [reissueLoadingId, setReissueLoadingId] = useState<string | null>(null);

    // Quick revoke from the Recent Certificates card. It used to fire with a hardcoded
    // "Unspecified" reason behind a two-click confirm; the reason is a permanent, published
    // fact about the certificate, so the operator chooses it here with the same picker and
    // explanation the certificate page uses.
    const [quickRevoke, setQuickRevoke] = useState<any | null>(null);
    const [quickRevokeReason, setQuickRevokeReason] = useState('Unspecified');
    const [quickRevokeBusy, setQuickRevokeBusy] = useState(false);
    const [recentCertsKey, setRecentCertsKey] = useState(0);
    const quickRevokeService = useReplaceBeforeRevoke(quickRevoke?.caServiceUse, quickRevokeReason, quickRevoke?.certificateId ?? null);

    const runQuickRevoke = async () => {
        if (!quickRevoke) return;
        setQuickRevokeBusy(true);
        try {
            const replaced = await quickRevokeService.run(() => apiPostWithMfa(`/api/v1/admin/certificates/${quickRevoke.certificateId}/revoke`,
                { certificateId: quickRevoke.certificateId, reason: quickRevokeReason },
                requireStepUp, StepUpOps.RevokeCert, quickRevoke.certificateId));
            showToast('success', replaced !== null ? replacedAndRevokedText(displaySerial(replaced)) : quickRevokeReason === 'CertificateHold'
                ? 'Certificate placed on hold. Lift it from the certificate page if it turns out to be fine.'
                : 'Certificate revoked.');
            setQuickRevoke(null);
            setRecentCertsKey((k) => k + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Revocation failed');
        } finally {
            setQuickRevokeBusy(false);
        }
    };

    const openReissueFromCard = async (cert: any) => {
        const id = cert.certificateId;
        if (!id) {
            showToast('error', 'Certificate ID missing');
            return;
        }
        // The recent-certs card already exposes subjectDN, notBefore, notAfter,
        // serialNumber and subjectAlternativeNamesJson, so no extra fetch is required.
        if (cert.subjectDN) {
            setReissueTarget({
                id,
                serialNumber: cert.serialNumber,
                subjectDN: cert.subjectDN,
                sans: parseSansForReissue(cert.subjectAlternativeNames ?? cert.subjectAlternativeNamesJson),
                notBefore: cert.notBefore,
                notAfter: cert.notAfter,
            });
            setReissueOpen(true);
            return;
        }
        // Fallback: hydrate from the API if the card row is sparse.
        setReissueLoadingId(id);
        try {
            const full = await apiGet<any>(`/api/v1/admin/certificates/${id}`);
            setReissueTarget({
                id,
                serialNumber: full.serialNumber,
                subjectDN: full.subjectDN,
                sans: parseSansForReissue(full.subjectAlternativeNames ?? full.subjectAlternativeNamesJson),
                notBefore: full.notBefore,
                notAfter: full.notAfter,
            });
            setReissueOpen(true);
        } catch (err: any) {
            showToast('error', err?.message || 'Failed to load certificate');
        } finally {
            setReissueLoadingId(null);
        }
    };

    // Attention items carry no SANs, so the reissue form is filled from the full certificate.
    const openReissueForSerial = async (serial: string) => {
        setReissueLoadingId(serial);
        try {
            const full = await apiGet<any>(`/api/v1/admin/certificates/${encodeURIComponent(serial)}`);
            setReissueTarget({
                id: full.certificateId,
                serialNumber: full.serialNumber,
                subjectDN: full.subjectDN,
                sans: parseSansForReissue(full.subjectAlternativeNames ?? full.subjectAlternativeNamesJson),
                notBefore: full.notBefore,
                notAfter: full.notAfter,
            });
            setReissueOpen(true);
        } catch (err: any) {
            showToast('error', err?.message || 'Failed to load certificate');
        } finally {
            setReissueLoadingId(null);
        }
    };

    // Takes the severity the modal reports rather than assuming success: a reissue can come back
    // with a diagnostic saying the certificate is not what was asked for, and that is not green.
    const handleReissueSuccess = (message: NoticeInput, severity?: NoticeSeverity) => {
        showToast(severity ?? 'success', message);
        setSummaryKey((k) => k + 1);
    };

    // Silences one certificate's expiry warning; it can still be renewed. Undone from its page.
    const [dismissingSerial, setDismissingSerial] = useState<string | null>(null);
    const dismissWarning = async (serial: string) => {
        setDismissingSerial(serial);
        try {
            await apiPost(`/api/v1/admin/certificates/${encodeURIComponent(serial)}/expiry-warning/dismiss`, {});
            showToast('success', 'Expiry warning dismissed. Restore it from the certificate’s page.');
            setSummaryKey((k) => k + 1);
        } catch (err: any) {
            showToast('error', err?.message || 'Could not dismiss the warning');
        } finally {
            setDismissingSerial(null);
        }
    };

    const [summary, setSummary] = useState<CertificateLifecycleSummaryModel | null>(null);
    const [certStatsLoading, setCertStatsLoading] = useState(true);
    const [certStatsError, setCertStatsError] = useState<string | null>(null);
    const [summaryKey, setSummaryKey] = useState(0);

    const [caList, setCaList] = useState<any[]>([]);
    const [caLoading, setCaLoading] = useState(true);
    const [caError, setCaError] = useState<NoticeInput | null>(null);

    const [groupStats, setGroupStats] = useState<ReturnType<typeof groupTileParts> | null>(null);
    const [groupsLoading, setGroupsLoading] = useState(true);
    const [groupsError, setGroupsError] = useState<NoticeInput | null>(null);

    const [pendingCount, setPendingCount] = useState<number>(0);
    const [pendingLoading, setPendingLoading] = useState(true);
    const [pendingError, setPendingError] = useState<string | null>(null);

    // Single-administrator settings left on after a second system super-administrator arrived.
    // Only a system administrator can read them; anyone else sees no banner.
    const [administrators, setAdministrators] = useState<{ systemSuperCount: number; selfApprovalAllowed: boolean; keyCeremonyRequired: boolean; outgrown: boolean } | null>(null);
    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/security-policy/administrators', { toast: false })
            .then((a) => { if (!cancelled) setAdministrators(a); })
            .catch(() => { if (!cancelled) setAdministrators(null); });
        return () => { cancelled = true; };
    }, []);

    // Counts come from the lifecycle summary, which counts every certificate in scope on the
    // server; the certificate list is paged, so counting one page was wrong past a page's worth.
    // A scope switch drops the previous scope's summary at once; a refresh keeps it until replaced.
    useEffect(() => { setSummary(null); }, [currentScope]);
    useEffect(() => {
        let cancelled = false;
        setCertStatsLoading(true);
        setCertStatsError(null);
        apiGet<CertificateLifecycleSummaryModel>(`/api/v1/admin/certificates/lifecycle-summary${caQuery()}`)
            .then((data) => { if (!cancelled) { setSummary(data); setCertStatsLoading(false); } })
            .catch((err) => { if (!cancelled) { setCertStatsError(err.message || 'Failed to load certificate stats'); setCertStatsLoading(false); } });
        return () => { cancelled = true; };
    }, [currentScope, caQuery, summaryKey]);

    const now = new Date();
    const certsByCa: Record<string, number> = {};
    for (const c of summary?.byCa ?? []) certsByCa[c.caId] = c.total;
    const health: LifecycleHealthItem[] = summary
        ? [{ key: 'database', label: 'Database', tone: 'ok', detail: 'Connected', to: '' }, ...lifecycleHealth(summary, now)]
        : [];
    const attention = summary ? sortAttention(summary.attention, now) : [];

    // System Health's reads start once the Dashboard's own certificate counts have answered, so
    // they never hold back its first paint.
    const [painted, setPainted] = useState(false);
    useEffect(() => { if (!certStatsLoading) setPainted(true); }, [certStatsLoading]);
    const { inputs: healthInputs, ready: healthReady } = useHealthInputs({ enabled: canSeeHealth && painted, toast: false });

    // The readiness answer: System Health's read for who may open it, else one read of its own
    // (it answers a system auditor too). From it, the signer's issuance journal: an entry when its
    // volume is running out or it cannot be written (issuance stops), when the signer refuses a
    // CRL that leaves out revoked serials, and while it waits for a restore marker; and each CA
    // whose certificate is in its expiry warning or has expired. A viewer who may not read the
    // answer sees neither.
    const [ownReady, setOwnReady] = useState<unknown>(null);
    useEffect(() => {
        if (authLoading || canSeeHealth) return;
        let cancelled = false;
        fetchHealthReady()
            .then((body) => { if (!cancelled) setOwnReady(body); })
            .catch(() => { if (!cancelled) setOwnReady(null); });
        return () => { cancelled = true; };
    }, [authLoading, canSeeHealth]);
    const readyBody = canSeeHealth ? (healthInputs.health?.ok ? healthInputs.health.value : null) : ownReady;
    const journalItem: JournalAttentionItem | null = journalAttention(readyBody);
    const caItems: CaAttentionItem[] = caLifecycleAttention(readyBody);

    // What System Health lists, less what the Dashboard lists itself, and its headline.
    const systemItems = canSeeHealth ? attentionItems(healthInputs) : [];
    const healthLines = dashboardHealthItems(systemItems, { journal: !!journalItem, cas: caItems });
    const systemHeadline = healthHeadline(healthInputs.health, systemItems);
    const empty = emptyAttention(!canSeeHealth || !healthReady ? 'unchecked' : systemItems.some((i) => i.tone !== 'notice') ? 'elsewhere' : 'clear');

    // Fetch CA list. Each scoped load clears what it showed, and drops its answer if the scope
    // has moved on by the time it arrives.
    useEffect(() => {
        let cancelled = false;
        setCaLoading(true);
        setCaError(null);
        setCaList([]);
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => {
                if (cancelled) return;
                const cas = Array.isArray(data) ? data : (data.items || data.authorities || []);
                const flat: any[] = [];
                const flatten = (list: any[]) => {
                    for (const ca of list) {
                        flat.push(ca);
                        if (ca.children) flatten(ca.children);
                    }
                };
                flatten(cas);
                setCaList(flat.filter((ca) => inScope(ca.id || ca.caId)));
                setCaLoading(false);
            })
            .catch((err) => {
                if (cancelled) return;
                setCaError(errorNotice(err, 'Failed to load CAs'));
                setCaLoading(false);
            });
        return () => { cancelled = true; };
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    // Fetch group stats
    useEffect(() => {
        let cancelled = false;
        setGroupsLoading(true);
        setGroupsError(null);
        setGroupStats(null);
        apiGet<any>('/api/v1/admin/groups')
            .then((data) => {
                if (cancelled) return;
                const all: any[] = Array.isArray(data) ? data : (data.items || data.groups || []);
                // Under a CA scope, count that CA's groups only; under a space scope, the space's
                // own groups and those of the CAs it covers (as Groups lists them).
                const groups = scopeCaId
                    ? all.filter((g) => inScope(g.certificateAuthorityId || g.caId))
                    : scopeSpaceId
                        ? all.filter((g) => g.spaceId === scopeSpaceId || inScope(g.certificateAuthorityId || g.caId))
                        : all;
                setGroupStats(groupTileParts(groups));
                setGroupsLoading(false);
            })
            .catch((err) => {
                if (cancelled) return;
                setGroupsError(errorNotice(err, 'Failed to load groups'));
                setGroupsLoading(false);
            });
        return () => { cancelled = true; };
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    // Fetch pending requests count
    useEffect(() => {
        let cancelled = false;
        setPendingLoading(true);
        setPendingError(null);
        setPendingCount(0);
        apiGet<any>(`/api/v1/admin/requests${caQuery()}`)
            .then((data) => {
                if (cancelled) return;
                const items: any[] = Array.isArray(data) ? data : (data.items || []);
                // "Pending" = awaiting approval; matches the Certificate Requests page's Pending bucket
                // (pending / pendingapproval / partiallyapproved / null), excluding issued ones.
                const pending = items.filter((csr: any) => {
                    if (csr.issuedCertificateId) return false;
                    const s = (csr.status || '').toLowerCase();
                    return s === '' || s === 'pending' || s === 'pendingapproval' || s === 'partiallyapproved';
                });
                setPendingCount(pending.length);
                setPendingLoading(false);
            })
            .catch((err) => {
                if (cancelled) return;
                setPendingError(err.message || 'Failed to load requests');
                setPendingLoading(false);
            });
        return () => { cancelled = true; };
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const statCardClass = 'bg-raised border border-line rounded-lg p-4';
    const statLabelClass = 'text-xs font-semibold text-ink-muted uppercase tracking-wide';
    const statValueClass = 'text-2xl font-bold text-ink mt-1';
    const statLinkClass = `${statCardClass} block hover:bg-hover transition-colors`;
    const stat = (n: number | undefined) => (certStatsLoading ? '...' : certStatsError ? '-' : n ?? 0);
    const loudText = (t: string) => (t === 'crit' || t === 'warn' ? toneTextClass(t) : 'text-ink');
    const expiredTone = health.find((h) => h.key === 'expired')?.tone ?? 'neutral';
    const expiringTone = summary && summary.inExpiryWarningNotReplaced > 0
        ? (summary.inExpiryAlertNotReplaced > 0 ? 'crit' : 'warn')
        : 'neutral';

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <TourHeading title="Dashboard" tourId="admin-dashboard">
                <CrashCourseButton tourId={ADMIN_CRASH_COURSE} />
            </TourHeading>

            <CrashCourseOffer tourId={ADMIN_CRASH_COURSE} />

            {administrators?.outgrown && (
                <div className="bg-warn-soft border border-warn/40 rounded px-3 py-2 text-xs text-warn">
                    There are now {administrators.systemSuperCount} system super-administrators, but the instance is still set up for one:
                    {administrators.selfApprovalAllowed ? ' requesters in system-super may approve their own certificate requests' : ''}
                    {administrators.selfApprovalAllowed && !administrators.keyCeremonyRequired ? ', and' : ''}
                    {!administrators.keyCeremonyRequired ? ' key ceremonies are off' : ''}.
                    {administrators.selfApprovalAllowed && (
                        <>{' '}<button type="button" onClick={() => navigate('/settings?tab=Security')} className="underline font-semibold hover:text-ink">Review in Settings</button></>
                    )}
                    {!administrators.keyCeremonyRequired && (
                        <>{' '}<button type="button" onClick={() => navigate(INSTANCE_CEREMONY_SETTINGS_PATH)} className="underline font-semibold hover:text-ink">Review on Spaces Policy</button></>
                    )}
                </div>
            )}

            {/* System Health Indicators */}
            <div data-tour="dashboard-health" className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">System Health</h3>
                </div>
                <div className="p-4 flex flex-wrap gap-4">
                    {canSeeHealth && (
                        <Link to="/health" className="flex items-center gap-2 rounded px-1 -mx-1 hover:bg-hover transition-colors" title="Open System Health">
                            <span className={`inline-block w-2.5 h-2.5 rounded-full ${HEADLINE_DOT[systemHeadline.tone]}`} aria-hidden="true" />
                            <span className="text-sm text-ink font-medium">Overall</span>
                            <span className={`text-xs ${systemHeadline.tone === 'crit' || systemHeadline.tone === 'warn' ? toneTextClass(systemHeadline.tone) : 'text-ink-muted'}`}>{systemHeadline.text}</span>
                        </Link>
                    )}
                    {health.length === 0 && !certStatsError && (
                        <span className="text-sm text-ink-muted">Checking...</span>
                    )}
                    {certStatsError && (
                        <div className="flex items-center gap-2">
                            <span className="inline-block w-2.5 h-2.5 rounded-full bg-crit" />
                            <span className="text-sm text-ink font-medium">Database</span>
                            <span className="text-xs text-ink-muted">{certStatsError}</span>
                        </div>
                    )}
                    {health.map((h) => {
                        const body = (<>
                            <span className={`inline-block w-2.5 h-2.5 rounded-full ${toneDotClass(h.tone)}`} aria-hidden="true" />
                            <span className="text-sm text-ink font-medium">{h.label}</span>
                            <span className={`text-xs ${h.tone === 'ok' || h.tone === 'neutral' ? 'text-ink-muted' : toneTextClass(h.tone)}`}>{h.detail}</span>
                        </>);
                        return h.to ? (
                            <Link key={h.key} to={h.to} className="flex items-center gap-2 rounded px-1 -mx-1 hover:bg-hover transition-colors">{body}</Link>
                        ) : (
                            <div key={h.key} className="flex items-center gap-2">{body}</div>
                        );
                    })}
                </div>
            </div>

            {/* Stats Row */}
            <div data-tour="dashboard-stats" className="grid grid-cols-2 md:grid-cols-4 2xl:grid-cols-7 gap-4">
                <Link to="/certificates?status=all" className={statLinkClass}>
                    <div className={statLabelClass}>Total Certs</div>
                    <div className={statValueClass}>{stat(summary?.total)}</div>
                </Link>
                <Link to="/certificates?status=active" className={statLinkClass}>
                    <div className={statLabelClass}>Active</div>
                    <div className={`${statValueClass} text-ok`}>{stat(summary?.active)}</div>
                </Link>
                <Link to={expiringLink(false, !summary || summary.inExpiryWarningNotReplaced > 0)} className={statLinkClass}
                    title="Certificates in their expiry warning, which each certificate's profile sets (by default when 30 % of its lifetime is left).">
                    <div className={statLabelClass}>Expiring</div>
                    <div className={`${statValueClass} ${loudText(expiringTone)}`}>{stat(summary?.inExpiryWarning)}</div>
                    {summary && summary.inExpiryWarning > 0 && (
                        <div className="text-xs text-ink-muted mt-0.5">
                            {summary.inExpiryWarningNotReplaced} not replaced{summary.inExpiryAlert > 0 ? `, ${summary.inExpiryAlert} in alert` : ''}
                        </div>
                    )}
                </Link>
                <Link to="/certificates?status=expired" className={statLinkClass}
                    title={summary ? `Replacement is checked for certificates that expired in the last ${summary.replacementWindowDays} days.` : undefined}>
                    <div className={statLabelClass}>Expired</div>
                    <div className={`${statValueClass} ${loudText(expiredTone)}`}>{stat(summary?.expired)}</div>
                    {summary && summary.expired > 0 && (
                        <div className="text-xs text-ink-muted mt-0.5">{summary.expiredNotReplaced} not replaced</div>
                    )}
                </Link>
                <Link to="/certificates?status=revoked" className={statLinkClass}>
                    <div className={statLabelClass}>Revoked</div>
                    <div className={`${statValueClass} ${(summary?.revoked ?? 0) > 0 ? 'text-crit' : 'text-ink'}`}>{stat(summary?.revoked)}</div>
                </Link>
                <div className={statCardClass}>
                    <div className={statLabelClass}>Pending CSRs</div>
                    <div className={`${statValueClass} ${pendingCount > 0 ? 'text-accent-ink' : 'text-ink'}`}>
                        {pendingLoading ? '...' : pendingError ? '-' : pendingCount}
                    </div>
                </div>
                <Link to="/groups" className={statLinkClass}>
                    <div className={statLabelClass}>Groups</div>
                    <div className={statValueClass}>{groupsLoading ? '...' : groupsError || !groupStats ? '-' : groupStats.total}</div>
                    {groupStats && !groupsError && groupStats.total > 0 && (
                        <div className="text-xs text-ink-muted mt-0.5">{groupTileText(groupStats)}</div>
                    )}
                </Link>
            </div>

            {/* Needs attention: recently expired or soon expiring, with no replacement */}
            <div data-tour="dashboard-attention" className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="flex items-center justify-between px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">Needs attention</h3>
                    {summary && summary.attentionTotal > attention.length && (
                        <span className="text-xs text-ink-muted">Showing {attention.length} of {summary.attentionTotal}</span>
                    )}
                </div>
                {healthLines.map((item) => (
                    <div key={item.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 border-b border-line">
                        <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${ATTENTION_DOT[item.tone]}`} aria-hidden="true" />
                        <div className="min-w-0 flex-1">
                            <div className={`text-sm font-medium ${ATTENTION_TEXT[item.tone]}`}>{item.text}</div>
                            {item.detail && <div className="text-xs text-ink-muted">{item.detail}</div>}
                        </div>
                        <Link to={item.to} className={actionButton}>{item.linkText}</Link>
                    </div>
                ))}
                {canSeeHealth && !healthReady && (
                    <div className="px-4 py-2.5 border-b border-line text-xs text-ink-muted" role="status">Checking System Health...</div>
                )}
                {journalItem && (
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 border-b border-line">
                        <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${toneDotClass(journalItem.tone)}`} aria-hidden="true" />
                        <div className="min-w-0 flex-1">
                            <div className={`text-sm font-medium ${toneTextClass(journalItem.tone)}`}>{journalItem.title}</div>
                            <div className="text-xs text-ink-muted">{journalItem.message}</div>
                            {journalItem.details && (
                                <ul className="mt-1 text-xs text-ink">
                                    {journalItem.details.map((line) => <li key={line}>{line}</li>)}
                                </ul>
                            )}
                            {journalItem.links && (
                                <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
                                    {journalItem.links.map((link) => <Link key={link.to} to={link.to} className="text-accent-ink underline">{link.label}</Link>)}
                                </div>
                            )}
                        </div>
                        <Link to="/health" className={actionButton}>System health</Link>
                    </div>
                )}
                {caItems.map((item) => (
                    <div key={item.caId} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 border-b border-line">
                        <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${toneDotClass(item.tone)}`} aria-hidden="true" />
                        <div className="min-w-0 flex-1">
                            <div className={`text-sm font-medium ${toneTextClass(item.tone)}`}>{item.title}</div>
                            <div className="text-xs text-ink-muted">{item.message}</div>
                        </div>
                        <Link to={item.to} className={actionButton}>Open CA</Link>
                    </div>
                ))}
                {certStatsLoading && <div className="p-4 text-sm text-ink-muted text-center">Loading...</div>}
                {!certStatsLoading && summary && attention.length === 0 && !journalItem && caItems.length === 0 && healthLines.length === 0 && (
                    <div className="px-4 py-6 text-center">
                        <div className="text-sm text-ink font-medium">{empty.title}</div>
                        <div className="text-xs text-ink-muted mt-1">{empty.detail}</div>
                    </div>
                )}
                {!certStatsLoading && attention.length > 0 && (
                    <ul className="divide-y divide-line max-h-96 overflow-y-auto">
                        {attention.map((item) => {
                            const tone = attentionTone(item, now);
                            const channel = channelLabel(item.issuanceChannel);
                            return (
                                <li key={item.certificateId} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
                                    <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${toneDotClass(tone)}`} aria-hidden="true" />
                                    <div className="min-w-0 flex-1">
                                        <div className="flex flex-wrap items-baseline gap-x-2">
                                            <Link to={`/certificates/${item.serialNumber}`} className="text-sm text-ink font-medium truncate hover:underline">{item.commonName}</Link>
                                            <span className={`text-xs font-medium ${toneTextClass(tone)}`} title={new Date(item.notAfter).toLocaleString()}>
                                                {capitalize(expiryPhrase(item.notAfter, now))}
                                            </span>
                                        </div>
                                        <div className="flex flex-wrap items-center gap-x-2 text-xs text-ink-muted">
                                            <span>{item.caLabel || item.caName || 'Unknown CA'}</span>
                                            {channel && <span className="px-1.5 py-px rounded-sm border border-line bg-sunken text-ink-muted">{channel}</span>}
                                            {item.renewalPending && <span>Renewal request pending</span>}
                                            {item.autoRenewal === true && !item.renewalPending && <span>Auto-renewal on</span>}
                                        </div>
                                    </div>
                                    <div className="flex items-center gap-2 flex-shrink-0">
                                        <Link to={`/certificates/${item.serialNumber}`} className={actionButton} title="Retire it from its page">View</Link>
                                        <button onClick={() => dismissWarning(item.serialNumber)} disabled={dismissingSerial === item.serialNumber}
                                            title="Silence this warning; the certificate can still be renewed" className={actionButton}>
                                            {dismissingSerial === item.serialNumber ? 'Dismissing…' : 'Dismiss'}
                                        </button>
                                        <button onClick={() => openReissueForSerial(item.serialNumber)} disabled={reissueLoadingId === item.serialNumber}
                                            className={actionButton}>
                                            {reissueLoadingId === item.serialNumber ? 'Loading...' : 'Reissue'}
                                        </button>
                                    </div>
                                </li>
                            );
                        })}
                    </ul>
                )}
                {summary && summary.attentionTotal > attention.length && (
                    <div className="px-4 py-2 border-t border-line text-xs">
                        <Link to="/certificates?status=expired&replaced=no" className="text-accent-ink hover:underline">Expired, not replaced</Link>
                        <span className="text-ink-muted"> · </span>
                        <Link to={expiringLink()} className="text-accent-ink hover:underline">In expiry warning, not replaced</Link>
                    </div>
                )}
            </div>

            {/* Two independent columns: a card is as tall as its content, never stretched to its neighbour. */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                <div className="space-y-6">
                    {/* CA Overview */}
                    <div data-tour="dashboard-cas" className="bg-raised border border-line rounded-lg overflow-hidden">
                        <div className="flex items-center justify-between px-4 py-3 border-b border-line">
                            <h3 className="text-sm font-semibold text-ink">CA Overview</h3>
                            <button
                                onClick={() => navigate('/authorities/manage')}
                                className="text-xs text-accent-ink hover:underline transition-colors"
                            >
                                View All
                            </button>
                        </div>
                        <div>
                            {caLoading && <div className="p-4 text-sm text-ink-muted text-center">Loading...</div>}
                            {caError && <InlineNotice notice={caError} />}
                            {!caLoading && !caError && caList.length === 0 && (
                                <div className="p-4 text-sm text-ink-muted text-center">No CAs configured</div>
                            )}
                            {!caLoading && !caError && caList.slice(0, CAS_SHOWN).map((ca) => {
                                const caKey = ca.id || ca.serialNumber || ca.certificateId;
                                const isEnabled = ca.isEnabled !== false;
                                const count = certsByCa[ca.id || ca.caId] ?? 0;

                                return (
                                    <div
                                        key={caKey}
                                        className="flex items-center justify-between px-4 py-3 border-b border-line last:border-b-0 hover:bg-hover bg-sunken transition-colors"
                                    >
                                        <div className="flex items-center gap-2 min-w-0">
                                            <Tag label={ca.isRoot ? 'Root' : 'Sub'} />
                                            <span className="text-sm text-ink truncate">{ca.name || ca.subjectDN}</span>
                                        </div>
                                        <div className="flex items-center gap-3 flex-shrink-0">
                                            <span className="text-xs text-ink-muted">{count} cert{count !== 1 ? 's' : ''}</span>
                                            <StatusBadge status={isEnabled ? 'enabled' : 'disabled'} label={isEnabled ? 'Enabled' : 'Disabled'} />
                                        </div>
                                    </div>
                                );
                            })}
                            {!caLoading && !caError && caList.length > CAS_SHOWN && (
                                <div className="px-4 py-2 text-xs border-t border-line">
                                    <Link to="/authorities/manage" className="text-accent-ink hover:underline">{caList.length - CAS_SHOWN} more</Link>
                                </div>
                            )}
                        </div>
                    </div>

                    {/* Recent Certificates */}
                    <DataCard
                        key={`recent-${currentScope}-${recentCertsKey}`}
                        title="Recent Certificates"
                        fetchData={async () => { const r = await apiGet<any>(`/api/v1/admin/certificates?pageSize=10${caQuery(true)}`); return r.items || []; }}
                        keyExtractor={(c: any) => c.serialNumber || c.certificateId}
                        onViewAll={() => navigate('/certificates?status=all')}
                        maxItems={5}
                        emptyMessage="No certificates issued yet"
                        detailMode="modal"
                        modalTitle={(cert: any) => dnDisplayName(cert.subjectDN) || 'Certificate Details'}
                        modalFullViewUrl={() => '/certificates?status=all'}
                        renderSummary={(cert: any) => (
                            <div className="flex items-center gap-2">
                                {certStatus(cert) === 'expired' && cert.replaced
                                    ? <StatusBadge status="disabled" label="expired" />
                                    : <StatusBadge status={certStatus(cert)} />}
                                <span className="data-mono text-ink-muted">{cert.serialNumber?.substring(0, 12)}...</span>
                                <span className="truncate" title={cert.subjectDN || undefined}>{dnDisplayName(cert.subjectDN)}</span>
                            </div>
                        )}
                        renderDetail={(cert: any) => {
                            let sans = '';
                            try {
                                const s = JSON.parse(cert.subjectAlternativeNamesJson || '[]');
                                sans = Array.isArray(s) ? s.join(', ') : cert.subjectAlternativeNamesJson;
                            } catch { sans = cert.subjectAlternativeNamesJson || ''; }

                            return (
                                <div className="space-y-1">
                                    {cert.revoked && (
                                        <div className="bg-crit-soft border border-crit/40 rounded px-3 py-2 mb-3">
                                            <StatusBadge status="revoked" label="Revoked" />
                                            <span className="text-xs text-crit ml-2">{cert.revocationReason} — {formatDate(cert.revocationDate)}</span>
                                        </div>
                                    )}
                                    <DetailField label="Serial" value={displaySerial(cert.serialNumber)} mono />
                                    <DetailField label="Subject" value={cert.subjectDN} />
                                    <DetailField label="Issuer" value={cert.issuer} />
                                    <DetailField label="Not Before" value={formatDate(cert.notBefore)} />
                                    <DetailField label="Not After" value={formatDate(cert.notAfter)} />
                                    <DetailField label="Is CA" value={cert.isCA ? 'Yes' : 'No'} />
                                    {sans && <DetailField label="SANs" value={sans} />}
                                    <ThumbprintFields thumbprints={cert.thumbprints} />
                                </div>
                            );
                        }}
                        actions={(cert: any) => [
                            ...(certStatus(cert) === 'active' ? [{
                                label: 'Revoke',
                                // Opens the reason picker below; the card's own modal closes on click.
                                onClick: () => { setQuickRevokeReason('Unspecified'); setQuickRevoke(cert); },
                                variant: 'danger' as const,
                            }] : []),
                            ...(certStatus(cert) === 'active' ? [{
                                label: reissueLoadingId === cert.certificateId ? 'Loading...' : 'Reissue',
                                onClick: () => openReissueFromCard(cert),
                                variant: 'primary' as const,
                            }] : []),
                        ]}
                    />

                    {/* Signing Profiles */}
                    <DataCard
                        key={`signing-${currentScope}`}
                        title="Signing Profiles"
                        fetchData={async () => {
                            // As on the Profiles page: those issued by a CA in scope, and any with no issuer yet.
                            // The server narrows to the scope and the rows are still filtered here, as there.
                            const [profiles, cas] = await Promise.all([
                                apiGet<any>(`/api/v1/admin/signing-profiles${caQuery()}`),
                                apiGet<any>('/api/v1/admin/authorities').catch(() => []),
                            ]);
                            const list: any[] = Array.isArray(profiles) ? profiles : (profiles?.items || []);
                            const authorities: any[] = Array.isArray(cas) ? cas : (cas?.items || cas?.authorities || []);
                            return rowsInScope(list, (p) => p.issuerId, authorities, inScope, { keepUnbound: true });
                        }}
                        keyExtractor={(p: any) => p.id}
                        emptyMessage="No signing profiles"
                        detailMode="modal"
                        modalTitle={(p: any) => p.name || 'Signing Profile'}
                        modalFullViewUrl={() => '/profiles'}
                        onViewAll={() => navigate('/profiles')}
                        renderSummary={(p: any) => (
                            <div className="flex items-center gap-2">
                                {p.isDefault && <Tag label="Default" tone="accent" />}
                                <span className="truncate font-medium">{p.name}</span>
                            </div>
                        )}
                        renderDetail={(p: any) => (
                            <div className="space-y-1">
                                <DetailField label="Name" value={p.name} />
                                <DetailField label="Description" value={p.description} />
                                <div className="py-1"><span className="text-xs text-ink-muted">Allowed Algorithms</span><AlgorithmSummary items={p.allowedAlgorithms} /></div>
                                <div className="py-1"><span className="text-xs text-ink-muted">Allowed EKUs</span><CeilingList items={p.allowedEKUs || p.allowedEkus} noun="EKU" /></div>
                                <DetailField label="Max Path Length" value={p.maxPathLength?.toString()} />
                                <DetailField label="Default" value={p.isDefault ? 'Yes' : 'No'} />
                            </div>
                        )}
                    />
                </div>
                <div className="space-y-6">
                    {/* Recent Audit Logs. The wrapper is what the dashboard walkthrough points at. */}
                    <div data-tour="dashboard-activity">
                    <DataCard
                        key={`activity-${currentScope}`}
                        title="Recent Activity"
                        fetchData={async () => {
                            // Routine rows (successful scheduler, hub, backup-list and session-refresh rows) are left out, as Audit Logs does by default.
                            const data = await apiGet<any>(`/api/v1/admin/audit?pageSize=10&excludeRoutine=true${caQuery(true)}`);
                            return data.items || [];
                        }}
                        keyExtractor={(log: any) => log.id}
                        onViewAll={() => navigate('/audit')}
                        maxItems={8}
                        emptyMessage="No audit entries"
                        detailMode="modal"
                        modalTitle={(log: any) => (log.actionType ? actionPlainName(log.actionType) : 'Audit Entry')}
                        modalFullViewUrl={() => '/audit'}
                        renderSummary={(log: any) => (
                            <div className="flex items-center gap-2 text-xs">
                                <span className="text-ink-muted min-w-[140px]">{formatDate(log.timestamp)}</span>
                                <StatusBadge status={log.success ? 'active' : 'revoked'} label={log.success ? 'OK' : 'Failed'} />
                                <span className="text-accent-ink">{log.actorUsername || 'system'}</span>
                                <span className="text-ink-muted" title={log.actionType || undefined}>{log.actionType ? actionPlainName(log.actionType) : ''}</span>
                            </div>
                        )}
                        renderDetail={(log: any) => (
                            <div className="space-y-1">
                                <DetailField label="Action" value={log.actionType ? `${actionPlainName(log.actionType)} (${log.actionType})` : null} />
                                <DetailField label="Actor" value={`${log.actorUsername || 'N/A'} (${log.actorUserId || 'N/A'})`} />
                                <DetailField label="Timestamp" value={formatDate(log.timestamp)} />
                                <DetailField label="Target" value={`${log.targetEntityType || ''} ${log.targetEntityId || ''}`} />
                                <DetailField label="Source IP" value={log.sourceIp} />
                                <DetailField label="Success" value={log.success ? 'Yes' : 'No'} />
                                <DetailField label="Error" value={log.errorMessage} />
                                {log.detailsJson && (
                                    <div className="py-1">
                                        <span className="label-caps">Details</span>
                                        <StructuredValue className="mt-1" json={log.detailsJson} />
                                    </div>
                                )}
                            </div>
                        )}
                    />
                    </div>

                    {/* Pending CSRs */}
                    <DataCard
                        key={`pending-${currentScope}`}
                        title="Pending Certificate Requests"
                        fetchData={async () => {
                            // /admin/requests returns ALL requests; this card must show only the ones
                            // awaiting approval, otherwise issued/approved requests appear under a "pending"
                            // badge (and look like they're all still pending).
                            const data = await apiGet<any>(`/api/v1/admin/requests${caQuery()}`);
                            const items: any[] = Array.isArray(data) ? data : (data?.items || []);
                            return items.filter((csr: any) => {
                                if (csr.issuedCertificateId) return false;
                                const s = (csr.status || '').toLowerCase();
                                return s === '' || s === 'pending' || s === 'pendingapproval' || s === 'partiallyapproved';
                            });
                        }}
                        keyExtractor={(csr: any) => csr.requestId || csr.id}
                        maxItems={5}
                        emptyMessage="No pending requests"
                        detailMode="modal"
                        modalTitle={(csr: any) => csr.subjectName || 'CSR Details'}
                        modalFullViewUrl={() => '/certificates/requests'}
                        renderSummary={(csr: any) => (
                            <div className="flex items-center gap-2">
                                <StatusBadge status="pending" />
                                {csr.renewalOfCertificateId && <Tag label="Renewal" />}
                                <span className="truncate">{csr.subjectName}</span>
                                <span className="text-xs text-ink-muted" title={csr.keyAlgorithm || undefined}>{compositeDescription(csr.keyAlgorithm || '')} {csr.keySize}</span>
                            </div>
                        )}
                        renderDetail={(csr: any) => (
                            <div className="space-y-1">
                                <DetailField label="Subject" value={csr.subjectName} />
                                <DetailField label="Key Algorithm" value={algorithmDisplay(csr.keyAlgorithm)} />
                                <DetailField label="Key Size" value={csr.keySize} />
                                <DetailField label="Signature" value={csr.signatureAlgorithm} />
                                <DetailField label="SANs" value={Array.isArray(csr.subjectAlternativeNames) ? csr.subjectAlternativeNames.join(', ') : csr.subjectAlternativeNames} />
                            </div>
                        )}
                    />

                    {/* Certificate Profiles */}
                    <DataCard
                        key={`certprofiles-${currentScope}`}
                        title="Certificate Profiles"
                        fetchData={() => apiGet<any[]>(`/api/v1/admin/cert-profiles${caQuery()}`)}
                        keyExtractor={(p: any) => p.id}
                        emptyMessage="No certificate profiles"
                        detailMode="modal"
                        modalTitle={(p: any) => p.name || 'Certificate Profile'}
                        modalFullViewUrl={() => '/profiles'}
                        onViewAll={() => navigate('/profiles')}
                        renderSummary={(p: any) => (
                            <div className="flex items-center gap-2">
                                <Tag label={p.isCaProfile ? 'CA' : 'Leaf'} />
                                <span className="truncate font-medium">{p.name}</span>
                            </div>
                        )}
                        renderDetail={(p: any) => (
                            <div className="space-y-1">
                                <DetailField label="Name" value={p.name} />
                                <DetailField label="Description" value={p.description} />
                                <DetailField label="Validity Min" value={periodText(p.validityPeriodMin)} />
                                <DetailField label="Validity Max" value={periodText(p.validityPeriodMax)} />
                                <DetailField label="Key Usages" value={canonicalizeUsages(parseListField(p.keyUsages), KEY_USAGE_OPTIONS).map(keyUsageLabel).join(', ')} />
                                <DetailField label="Extended Key Usages" value={canonicalizeUsages(parseListField(p.extendedKeyUsages), ekuCatalog.options, ekuCatalog.aliases).map(ekuCatalog.label).join(', ')} />
                                <div className="py-1"><span className="text-xs text-ink-muted">Keys and signatures</span><KeyPolicySummary algorithms={p.allowedKeyAlgorithms} sizes={p.allowedKeySizes} signatures={p.allowedSignatureAlgorithms} /></div>
                                <DetailField label="CT Enabled" value={p.ctEnabled ? 'Yes' : 'No'} />
                            </div>
                        )}
                    />
                </div>
            </div>

            {/* Shared Reissue Modal */}
            <CertificateReissueModal
                open={reissueOpen}
                onClose={() => setReissueOpen(false)}
                onSuccess={handleReissueSuccess}
                cert={reissueTarget}
            />

            {/* Quick revoke — same reason picker and explanation as the certificate page */}
            <ConfirmModal
                isOpen={!!quickRevoke}
                title="Revoke Certificate"
                confirmLabel={quickRevokeReason === 'CertificateHold' ? 'Place on hold' : 'Revoke'}
                loading={quickRevokeBusy}
                onConfirm={runQuickRevoke}
                onCancel={() => { if (quickRevokeService.replacedSerial !== null) setRecentCertsKey((k) => k + 1); setQuickRevoke(null); }}
                message={quickRevoke ? (
                    <div className="space-y-3 text-left">
                        <div className="text-xs text-ink-muted">
                            <div className="break-all"><span className="font-semibold text-ink">Subject:</span> {quickRevoke.subjectDN}</div>
                            <div className="font-mono break-all"><span className="font-sans font-semibold text-ink">Serial:</span> {displaySerial(quickRevoke.serialNumber)}</div>
                        </div>
                        <div>
                            <label htmlFor="dashboard-revoke-reason" className="block text-xs text-ink-muted mb-1">Revocation reason</label>
                            <select id="dashboard-revoke-reason" value={quickRevokeReason} onChange={(e) => setQuickRevokeReason(e.target.value)} disabled={quickRevokeBusy}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                {REVOCATION_REASONS.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                            </select>
                            <RevocationReasonHint reason={quickRevokeReason} />
                        </div>
                        <ServiceRevocationSection state={quickRevokeService} disabled={quickRevokeBusy} />
                    </div>
                ) : ''}
            />
        </div>
    );
};

export default Dashboard;
