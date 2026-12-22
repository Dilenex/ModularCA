import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link, useNavigate } from 'react-router-dom';
import { journalAttention, type JournalAttentionItem } from '../components/journalAttention';
import { caLifecycleAttention, type CaAttentionItem } from './caLifecycle';
import { apiGet, apiPost, apiPostWithMfa, apiPut } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { scopeKey } from '../scope';
import { useStepUp } from '../components/StepUpMfaContext';
import DataCard from '../components/cards/DataCard';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { ThumbprintFields } from '../components/ThumbprintFields';
import { algorithmDisplay, compositeDescription } from '@shared/compositeMlDsa';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { StructuredValue } from '@shared/components/StructuredValue';
import CertificateReissueModal from '../components/CertificateReissueModal';
import ConfirmModal from '../components/ConfirmModal';
import { REVOCATION_REASONS, RevocationReasonHint } from './CertificateDetail';
import { ServiceRevocationSection, useReplaceBeforeRevoke } from '../components/ServiceCertificateRevocation';
import { replacedAndRevokedText } from './serviceCertRevocation';
import { mayActOnCertificate } from './certPermissions';
import { GatedLink } from '../components/GatedLink';
import { useToast } from '@shared/context/ToastContext';
import type { NoticeInput, NoticeSeverity } from '@shared/notifications/notice';
import { Capabilities, StepUpOps } from '@shared/generated';
import { can } from '../authz';
import type { CertificateLifecycleSummaryModel } from '@shared/generated';
import {
    attentionTone, capitalize, channelLabel, expiringLink, expiryPhrase, lifecycleHealth, sortAttention,
    toneDotClass, toneTextClass, type LifecycleHealthItem,
} from './certLifecycle';
import { TourHeading } from '../components/tour/WalkthroughButton';
import { CrashCourseButton, CrashCourseOffer } from '../components/tour/TourOffer';
import { useTour } from '../components/tour/TourProvider';
import { ADMIN_CRASH_COURSE } from '../tours/tourDefinitions';
import { useAuth } from '../context/AuthContext';
import { AUTHORITIES, CA_AUDIT, CA_MANAGE, CA_MANAGE_SPACE, CERT_REQUEST, CERTIFICATES, ENROLLMENT_CREDENTIALS, SYSTEM_ADMIN, USER_MANAGE } from '../gates';
import { ENDED_WITHOUT_CA_PATH } from '../components/enrollmentForm';
import { caServiceState } from './disableWarnings';
import { fetchHealthReady, useHealthInputs } from '../hooks/useHealthInputs';
import { HEADLINE_DOT, attentionItems, healthHeadline, protocolAttentionItems, type AttentionItem } from './systemHealthModel';
import { ATTENTION_DOT, ATTENTION_TEXT, dashboardHealthItems, emptyAttention } from './dashboardAttention';
import { groupTileParts } from './groupScope';
import {
    MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY, collapseRepeatedRuns, countsLine, databaseLine, multipleAdministratorsDismissal,
    caLessTokensWarning, multipleAdministratorsNotice, OUTGROWN_CHECK_FAILED, administratorsReadFailed, administratorsReadUsable, outgrownNotice, overviewCas, readMultipleAdministratorsDismissal, showMultipleAdministratorsNotice, startHere,
    TILE_GATES, withoutServiceCertificates, type AdministratorsState, type MultipleAdministratorsDismissal,
} from './dashboardModel';
import { CEREMONIES_PATH } from './ceremonyLinks';
import { actionPlainName } from './auditActionNames';
import { dnDisplayName } from './listDisplay';
import { sansToIssueText, showsNamesToIssue, subjectToIssue } from './requestNames';
import { RESERVED_ROWS, dashboardCards, reservedBodyPx, type DashboardTopId, type TileId } from './dashboardLayout';
import { CardLayout, type CardLayoutCard } from '@shared/components/CardLayout';
import { consoleDateTime } from '@shared/consoleDate';

function formatDate(d: string | null) {
    return consoleDateTime(d) || '-';
}

function certStatus(cert: any): 'active' | 'revoked' | 'expired' {
    if (cert.revoked) return 'revoked';
    if (new Date(cert.notAfter) < new Date()) return 'expired';
    return 'active';
}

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
    const navigate = useNavigate();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();

    // Every scoped load and card below is keyed on `currentScope`, which changes on every switch
    // (two spaces, a space and "all"); the CA id alone is null for all of those.
    const { scope, caId: scopeCaId, spaceId: scopeSpaceId, inScope, caQuery, allows } = useScope();
    const { loading: authLoading, capabilities } = useAuth();
    const { offerOf, loadRecords } = useTour();
    // System Health is for system administrators; whoever may open it sees its lines here too.
    const canSeeHealth = !authLoading && allows(SYSTEM_ADMIN);
    // Links go only to pages the reader may open: an operator sees the CAs here but not Authorities.
    const canOpenAuthorities = allows(AUTHORITIES);
    const canOpenCa = allows(CA_MANAGE);
    // Recent Activity, like the Events bar, is for whoever may read the audit log.
    const canOpenAudit = allows(CA_AUDIT);
    // A count shows only to a viewer who may open the page it leads to.
    const canSeeCertCounts = allows(TILE_GATES.certificates);
    const canSeeRequests = allows(TILE_GATES.requests);
    const canSeeGroups = allows(TILE_GATES.groups);
    const canOpenCertificates = allows(CERTIFICATES);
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
    // Any other failure is said, so a failed read never passes for "nothing to warn about".
    const [administrators, setAdministrators] = useState<AdministratorsState | null>(null);
    const [administratorsFailed, setAdministratorsFailed] = useState(false);
    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/security-policy/administrators', { toast: false })
            .then((a) => { if (!cancelled) { setAdministrators(administratorsReadUsable(a) ? a : null); setAdministratorsFailed(!administratorsReadUsable(a)); } })
            .catch((err) => { if (!cancelled) { setAdministrators(null); setAdministratorsFailed(administratorsReadFailed(err)); } });
        return () => { cancelled = true; };
    }, []);

    // Enrollment tokens made before 0.5.0 without a CA that no longer work, for whoever may manage
    // enrollment tokens. Nothing is dismissed: the warning stays until those tokens are revoked.
    const canManageTokens = !authLoading && allows(ENROLLMENT_CREDENTIALS);
    const [caLessTokens, setCaLessTokens] = useState<number | null>(null);
    useEffect(() => {
        if (!canManageTokens) { setCaLessTokens(null); return; }
        let cancelled = false;
        apiGet<any>('/api/v1/admin/enrollment-tokens/ended-without-ca', { toast: false })
            .then((r) => { if (!cancelled) setCaLessTokens(typeof r?.count === 'number' ? r.count : null); })
            .catch(() => { if (!cancelled) setCaLessTokens(null); });
        return () => { cancelled = true; };
    }, [canManageTokens]);

    // The account's dismissal of the more-than-one-administrator notice, kept in its preferences:
    // undefined while read, null when there is none (or the preferences could not be read).
    const [adminDismissal, setAdminDismissal] = useState<MultipleAdministratorsDismissal | null | undefined>(undefined);
    useEffect(() => {
        let cancelled = false;
        apiGet<Record<string, unknown>>('/api/v1/me/preferences', { toast: false })
            .then((prefs) => { if (!cancelled) setAdminDismissal(readMultipleAdministratorsDismissal(prefs)); })
            .catch(() => { if (!cancelled) setAdminDismissal(null); });
        return () => { cancelled = true; };
    }, []);
    const dismissMultipleAdmins = () => {
        const count = administrators?.privilegedAdministrators;
        if (typeof count !== 'number') return;
        const record = multipleAdministratorsDismissal(count, new Date());
        setAdminDismissal(record);
        // Not awaited and not toasted: if it is not kept, the notice shows again at the next visit.
        apiPut(`/api/v1/me/preferences/${encodeURIComponent(MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY)}`, record, { toast: false }).catch(() => {});
    };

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
    const health: LifecycleHealthItem[] = summary ? lifecycleHealth(summary, now) : [];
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
    // The database line comes from the readiness answer's own database check, for a viewer it answers.
    const database = databaseLine(readyBody);
    const caItems: CaAttentionItem[] = caLifecycleAttention(readyBody);

    // A CA administrator, who may not open System Health, still sees the protocol advisories of
    // the CAs it manages in this scope: one read of the CA hierarchy, as the CA page shows them.
    const readsOwnProtocols = !authLoading && !canSeeHealth && canOpenCa;
    const [managedProtocolItems, setManagedProtocolItems] = useState<AttentionItem[]>([]);
    useEffect(() => {
        setManagedProtocolItems([]);
        if (!readsOwnProtocols) return;
        let cancelled = false;
        apiGet<any[]>('/api/v1/admin/authorities/hierarchy', { toast: false })
            .then((hierarchy) => {
                if (cancelled) return;
                setManagedProtocolItems(protocolAttentionItems(Array.isArray(hierarchy) ? hierarchy : [],
                    (caId) => inScope(caId) && can(capabilities, Capabilities.CaManage, caId)));
            })
            .catch(() => { /* the CA page still shows them */ });
        return () => { cancelled = true; };
    }, [readsOwnProtocols, currentScope, inScope, capabilities, summaryKey]);

    // What System Health lists, less what the Dashboard lists itself, and its headline.
    const systemItems = canSeeHealth ? attentionItems(healthInputs) : managedProtocolItems;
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

    // Fetch group stats, for a viewer who may open Groups
    useEffect(() => {
        let cancelled = false;
        setGroupsError(null);
        setGroupStats(null);
        if (!canSeeGroups) { setGroupsLoading(false); return; }
        setGroupsLoading(true);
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
    }, [currentScope, canSeeGroups]); // eslint-disable-line react-hooks/exhaustive-deps

    // Fetch pending requests count, for a viewer who may open Certificate Requests
    useEffect(() => {
        let cancelled = false;
        setPendingError(null);
        setPendingCount(0);
        if (!canSeeRequests) { setPendingLoading(false); return; }
        setPendingLoading(true);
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
    }, [currentScope, canSeeRequests]); // eslint-disable-line react-hooks/exhaustive-deps

    // The walkthrough button waits while the crash course is offered, so the page offers one tour at a time.
    const crashCourseOffered = offerOf(ADMIN_CRASH_COURSE) === 'offer';
    // The offer is a card only while it is made; the tour records that decide it are read either way.
    useEffect(() => { loadRecords(); }, [loadRecords]);
    const visibleCas = caLoading || caError ? null : overviewCas(caList);
    const firstSteps = startHere(
        { cas: visibleCas ? visibleCas.length : null, certificates: certStatsLoading || certStatsError || !summary ? null : summary.total },
        { createCa: allows(CA_MANAGE_SPACE), requestCertificate: allows(CERT_REQUEST), manageProtocols: allows(CA_MANAGE), manageUsers: allows(USER_MANAGE) },
    );

    // More than one administrator: privileged-account changes by a non-super now need another's approval.
    const multipleAdmins = showMultipleAdministratorsNotice(administrators, adminDismissal) ? multipleAdministratorsNotice(administrators) : null;
    // Self-approval with several system-supers, or key ceremonies off in any scope while several people can manage CAs.
    const outgrown = outgrownNotice(administrators);
    const caLessWarning = caLessTokensWarning(caLessTokens);

    const statLabelClass = 'text-xs font-semibold text-ink-muted uppercase tracking-wide';
    const statValueClass = 'text-2xl font-bold text-ink mt-1';
    // Every tile is one height (TILE_PX), whatever line it has under its number.
    const statLinkClass = 'bg-raised border border-line rounded-lg p-4 block h-full min-h-[6.5rem] hover:bg-hover transition-colors';
    const stat = (n: number | undefined) => (certStatsLoading ? '...' : certStatsError ? '-' : n ?? 0);
    const loudText = (t: string) => (t === 'crit' || t === 'warn' ? toneTextClass(t) : 'text-ink');
    const expiredTone = health.find((h) => h.key === 'expired')?.tone ?? 'neutral';
    const expiringTone = summary && summary.inExpiryWarningNotReplaced > 0
        ? (summary.inExpiryAlertNotReplaced > 0 ? 'crit' : 'warn')
        : 'neutral';
    const otherCounts = countsLine({
        total: certStatsLoading || certStatsError ? null : summary?.total,
        active: certStatsLoading || certStatsError ? null : summary?.active,
        revoked: certStatsLoading || certStatsError ? null : summary?.revoked,
        groups: groupsLoading || groupsError || !groupStats ? null : groupStats.total,
    }).filter((c) => allows(c.gate));

    // Every count as a tile of its own, each only for a viewer who may open the page it leads to:
    // the three that lead somewhere to act first, then the others.
    const tiles: { id: TileId; node: React.ReactNode }[] = [];
    if (canSeeCertCounts) tiles.push(
        {
            id: 'tile-expiring', node: (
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
            ),
        },
        {
            id: 'tile-expired', node: (
                <Link to="/certificates?status=expired" className={statLinkClass}
                    title={summary ? `Replacement is checked for certificates that expired in the last ${summary.replacementWindowDays} days.` : undefined}>
                    <div className={statLabelClass}>Expired</div>
                    <div className={`${statValueClass} ${loudText(expiredTone)}`}>{stat(summary?.expired)}</div>
                    {summary && summary.expired > 0 && (
                        <div className="text-xs text-ink-muted mt-0.5">{summary.expiredNotReplaced} not replaced</div>
                    )}
                </Link>
            ),
        },
    );
    if (canSeeRequests) tiles.push({
        id: 'tile-pending', node: (
            <Link to="/certificates/requests" className={statLinkClass}>
                <div className={statLabelClass}>Pending Requests</div>
                <div className={statValueClass}>{pendingLoading ? '...' : pendingError ? '-' : pendingCount}</div>
            </Link>
        ),
    });
    for (const c of otherCounts) tiles.push({
        id: `tile-${c.key}` as TileId, node: (
            <Link to={c.to} className={statLinkClass}>
                <div className={statLabelClass}>{c.label}</div>
                <div className={statValueClass}>{(c.key === 'groups' ? groupsLoading : certStatsLoading) ? '...' : c.value ?? '-'}</div>
            </Link>
        ),
    });

    // Needs attention: what System Health lists (less what is listed here), the signer's journal,
    // the CAs, then the certificates expired or expiring with no replacement. It holds four; the
    // rest are a link away.
    const entryClass = 'flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 min-h-[57px]';
    const entries: { key: string; kind: 'system' | 'certificate'; node: React.ReactNode }[] = [
        ...healthLines.map((item) => ({
            key: `health-${item.key}`, kind: 'system' as const, node: (
                <>
                    <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${ATTENTION_DOT[item.tone]}`} aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                        <div className={`text-sm font-medium ${ATTENTION_TEXT[item.tone]}`}>{item.text}</div>
                        {item.detail && <div className="text-xs text-ink-muted">{item.detail}</div>}
                    </div>
                    <GatedLink to={item.to} className={actionButton} otherwise={null}>{item.linkText}</GatedLink>
                </>
            ),
        })),
        ...(journalItem ? [{
            key: 'journal', kind: 'system' as const, node: (
                <>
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
                                {journalItem.links.map((link) => canOpenCa
                                    ? <Link key={link.to} to={link.to} className="text-accent-ink underline">{link.label}</Link>
                                    : <span key={link.to} className="text-ink-muted">{link.label}</span>)}
                            </div>
                        )}
                    </div>
                    {canSeeHealth && <Link to="/health" className={actionButton}>System health</Link>}
                </>
            ),
        }] : []),
        ...caItems.map((item) => ({
            key: `ca-${item.caId}`, kind: 'system' as const, node: (
                <>
                    <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${toneDotClass(item.tone)}`} aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                        <div className={`text-sm font-medium ${toneTextClass(item.tone)}`}>{item.title}</div>
                        <div className="text-xs text-ink-muted">{item.message}</div>
                    </div>
                    {canOpenCa && <Link to={item.to} className={actionButton}>Open CA</Link>}
                </>
            ),
        })),
        ...(certStatsLoading ? [] : attention).map((item) => {
            const tone = attentionTone(item, now);
            const channel = channelLabel(item.issuanceChannel);
            return {
                key: `certificate-${item.certificateId}`, kind: 'certificate' as const, node: (
                    <>
                        <span className={`inline-block w-2 h-2 rounded-full flex-shrink-0 ${toneDotClass(tone)}`} aria-hidden="true" />
                        <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-baseline gap-x-2">
                                <Link to={`/certificates/${item.serialNumber}`} className="text-sm text-ink font-medium truncate hover:underline">{item.commonName}</Link>
                                <span className={`text-xs font-medium ${toneTextClass(tone)}`} title={consoleDateTime(item.notAfter)}>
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
                            <Link to={`/certificates/${item.serialNumber}`} className={actionButton} title={mayActOnCertificate(capabilities, item) ? 'Retire it from its page' : undefined}>View</Link>
                            {mayActOnCertificate(capabilities, item) && (<>
                            <button onClick={() => dismissWarning(item.serialNumber)} disabled={dismissingSerial === item.serialNumber}
                                title="Silence this warning; the certificate can still be renewed" className={actionButton}>
                                {dismissingSerial === item.serialNumber ? 'Dismissing…' : 'Dismiss'}
                            </button>
                            <button onClick={() => openReissueForSerial(item.serialNumber)} disabled={reissueLoadingId === item.serialNumber}
                                className={actionButton}>
                                {reissueLoadingId === item.serialNumber ? 'Loading...' : 'Reissue'}
                            </button>
                            </>)}
                        </div>
                    </>
                ),
            };
        }),
    ];
    const shownEntries = entries.slice(0, RESERVED_ROWS.attention);
    const hiddenEntries = entries.slice(RESERVED_ROWS.attention);
    const hiddenSystem = hiddenEntries.filter((e) => e.kind === 'system').length;
    const hiddenCertificates = hiddenEntries.filter((e) => e.kind === 'certificate').length + (summary ? Math.max(0, summary.attentionTotal - attention.length) : 0);
    const hiddenCount = hiddenSystem + hiddenCertificates;
    const checkingHealth = canSeeHealth && !healthReady;

    const nodes: Record<string, React.ReactNode> = {
        offer: <CrashCourseOffer tourId={ADMIN_CRASH_COURSE} />,
        start: (
            <section aria-label="Start here" className="bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-center gap-x-4 gap-y-2">
                <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-ink">Start here</h3>
                    <p className="text-xs text-ink-muted">{(visibleCas?.length ?? 0) === 0 ? 'There is no CA in this scope yet.' : 'No certificate has been issued in this scope yet.'}</p>
                </div>
                <span className="flex flex-wrap gap-2">
                    {firstSteps.map((step, i) => (
                        <Link key={step.key} to={step.to} className={i === 0 ? actionButtonPrimary : actionButton}>{step.label}</Link>
                    ))}
                </span>
            </section>
        ),
        outgrown: outgrown ? (
            <section aria-label="Still set up for one administrator" className="bg-warn-soft border border-warn/40 rounded px-3 py-2 text-xs text-warn">
                <p>{outgrown.text}</p>
                <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
                    {outgrown.links.map((l) => (
                        <li key={l.key}><Link to={l.to} className="underline font-semibold hover:text-ink">{l.label}</Link></li>
                    ))}
                </ul>
            </section>
        ) : administratorsFailed && (
            <p role="status" className="bg-warn-soft border border-warn/40 rounded px-3 py-2 text-xs text-warn">{OUTGROWN_CHECK_FAILED}</p>
        ),
        tokens: caLessWarning && (
            <section aria-label="Enrollment tokens no longer valid" className="bg-warn-soft border border-warn/40 rounded px-3 py-2 text-xs text-warn">
                <p>{caLessWarning}</p>
                <p className="mt-1"><Link to={ENDED_WITHOUT_CA_PATH} className="underline font-semibold hover:text-ink">Show these tokens</Link></p>
            </section>
        ),
        administrators: multipleAdmins && (
            <section aria-label={multipleAdmins.title} className="bg-info-soft border border-info/40 rounded px-3 py-2 flex items-center justify-between gap-3 flex-wrap">
                <p className="text-sm text-ink max-w-3xl">
                    <span className="font-semibold text-info">{multipleAdmins.title}.</span>{' '}{multipleAdmins.detail}
                </p>
                <span className="flex items-center gap-2 flex-shrink-0">
                    <Link to={CEREMONIES_PATH} className={actionButton}>Ceremonies</Link>
                    <button type="button" onClick={dismissMultipleAdmins} className={actionButton}>Dismiss</button>
                </span>
            </section>
        ),
        // System Health Indicators: the overall state and the database. Expiring and expired
        // certificates are the tiles, so they are not repeated here.
        health: (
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
                    {certStatsError && (
                        <div className="flex items-center gap-2">
                            <span className="inline-block w-2.5 h-2.5 rounded-full bg-ink-faint" aria-hidden="true" />
                            <span className="text-sm text-ink font-medium">Certificates</span>
                            <span className="text-xs text-ink-muted">Not known: {certStatsError}</span>
                        </div>
                    )}
                    {(database ? [database] : []).map((h) => {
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
        ),
        attention: (
            <div data-tour="dashboard-attention" className="bg-raised border border-line rounded-lg overflow-hidden flex flex-col">
                <div className="flex items-center justify-between px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">Needs attention</h3>
                    {hiddenCount > 0 && <span className="text-xs text-ink-muted">Showing {shownEntries.length} of {shownEntries.length + hiddenCount}</span>}
                </div>
                <div className="flex-1 flex flex-col" style={{ minHeight: reservedBodyPx('attention') }}>
                    {checkingHealth && (
                        <div className="px-4 py-2.5 border-b border-line text-xs text-ink-muted" role="status">Checking System Health...</div>
                    )}
                    {shownEntries.length > 0 && (
                        <ul className="divide-y divide-line border-b border-line">
                            {shownEntries.map((e) => <li key={e.key} className={entryClass}>{e.node}</li>)}
                        </ul>
                    )}
                    {certStatsLoading && shownEntries.length < RESERVED_ROWS.attention && <div className="p-4 text-sm text-ink-muted text-center">Loading...</div>}
                    {!certStatsLoading && summary && entries.length === 0 && (
                        <div className="flex-1 flex flex-col justify-center px-4 py-6 text-center">
                            <div className="text-sm text-ink font-medium">{empty.title}</div>
                            <div className="text-xs text-ink-muted mt-1">{empty.detail}</div>
                        </div>
                    )}
                    {hiddenCount > 0 && (
                        <div className="mt-auto px-4 py-2 border-t border-line text-xs flex flex-wrap items-baseline gap-x-3 gap-y-1">
                            <span className="text-ink-muted">{hiddenCount} more:</span>
                            {canSeeHealth && hiddenSystem > 0 && <Link to="/health" className="text-accent-ink hover:underline">System Health</Link>}
                            {hiddenCertificates > 0 && (<>
                                <Link to="/certificates?status=expired&replaced=no" className="text-accent-ink hover:underline">Expired, not replaced</Link>
                                <Link to={expiringLink()} className="text-accent-ink hover:underline">In expiry warning, not replaced</Link>
                            </>)}
                        </div>
                    )}
                </div>
            </div>
        ),
        cas: (
            <div data-tour="dashboard-cas" className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">CA Overview</h3>
                    <span className="flex items-center gap-3">
                        {visibleCas && visibleCas.length > RESERVED_ROWS.cas && <span className="text-xs text-ink-muted">Showing {RESERVED_ROWS.cas} of {visibleCas.length}</span>}
                        {canOpenAuthorities && (
                            <button
                                onClick={() => navigate('/authorities/manage')}
                                className="text-xs text-accent-ink hover:underline transition-colors"
                            >
                                View All
                            </button>
                        )}
                    </span>
                </div>
                <div style={{ minHeight: reservedBodyPx('cas') }}>
                    {caLoading && <div className="p-4 text-sm text-ink-muted text-center">Loading...</div>}
                    {caError && <InlineNotice notice={caError} />}
                    {visibleCas && visibleCas.length === 0 && (
                        <div className="p-4 text-sm text-ink-muted text-center">No CAs configured</div>
                    )}
                    {visibleCas && visibleCas.slice(0, RESERVED_ROWS.cas).map((ca) => {
                        const caKey = ca.id || ca.serialNumber || ca.certificateId;
                        const service = caServiceState(ca);
                        const count = certsByCa[ca.id || ca.caId] ?? 0;

                        return (
                            <div
                                key={caKey}
                                className="flex items-center justify-between gap-3 px-4 h-11 border-b border-line hover:bg-hover transition-colors"
                            >
                                <div className="flex items-center gap-2 min-w-0">
                                    <Tag label={ca.isRoot ? 'Root' : 'Sub'} />
                                    <span className="text-sm text-ink truncate">{ca.name || ca.subjectDN}</span>
                                </div>
                                <div className="flex items-center gap-3 flex-shrink-0">
                                    <span className="text-xs text-ink-muted">{count} cert{count !== 1 ? 's' : ''}</span>
                                    <span title={service.title ?? undefined}><StatusBadge status={service.status} label={service.label} /></span>
                                </div>
                            </div>
                        );
                    })}
                </div>
            </div>
        ),
        certificates: (
                    <DataCard
                        key={`recent-${currentScope}-${recentCertsKey}`}
                        title="Recent Certificates"
                        fetchData={async () => {
                            // A CA's own OCSP responder, timestamp and CMP signer certificates are left out.
                            const r = await apiGet<any>(`/api/v1/admin/certificates?pageSize=25${caQuery(true)}`);
                            return withoutServiceCertificates<any>(r.items || []);
                        }}
                        keyExtractor={(c: any) => c.serialNumber || c.certificateId}
                        onViewAll={canOpenCertificates ? () => navigate('/certificates?status=all') : undefined}
                        maxItems={RESERVED_ROWS.certificates}
                        reserveRows={RESERVED_ROWS.certificates}
                        emptyMessage="No certificates issued yet"
                        detailMode="modal"
                        modalTitle={(cert: any) => dnDisplayName(cert.subjectDN) || 'Certificate Details'}
                        modalFullViewUrl={canOpenCertificates ? () => '/certificates?status=all' : undefined}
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
                        // Revoke and Reissue only for who holds cert.revoke on the certificate's CA (certPermissions.ts).
                        actions={(cert: any) => [
                            ...(certStatus(cert) === 'active' && mayActOnCertificate(capabilities, cert) ? [{
                                label: 'Revoke',
                                // Opens the reason picker below; the card's own modal closes on click.
                                onClick: () => { setQuickRevokeReason('Unspecified'); setQuickRevoke(cert); },
                                variant: 'danger' as const,
                            }] : []),
                            ...(certStatus(cert) === 'active' && mayActOnCertificate(capabilities, cert) ? [{
                                label: reissueLoadingId === cert.certificateId ? 'Loading...' : 'Reissue',
                                onClick: () => openReissueFromCard(cert),
                                variant: 'primary' as const,
                            }] : []),
                        ]}
                    />
        ),
        // The wrapper is what the dashboard walkthrough points at.
        activity: (
                    <div data-tour="dashboard-activity" className="grid">
                    <DataCard
                        key={`activity-${currentScope}`}
                        title="Recent Activity"
                        fetchData={async () => {
                            // Routine rows (successful scheduler, hub, backup-list and session-refresh rows) are left out, as Audit Logs does by default.
                            // A run of rows by one actor with one action, such as the "Keystore loaded" rows written at each start, shows as one row with a count.
                            const data = await apiGet<any>(`/api/v1/admin/audit?pageSize=25&excludeRoutine=true${caQuery(true)}`);
                            return collapseRepeatedRuns<any>(data.items || []);
                        }}
                        keyExtractor={(log: any) => log.id}
                        onViewAll={canOpenAudit ? () => navigate('/audit') : undefined}
                        maxItems={RESERVED_ROWS.activity}
                        reserveRows={RESERVED_ROWS.activity}
                        emptyMessage="No audit entries"
                        detailMode="modal"
                        modalTitle={(log: any) => (log.actionType ? actionPlainName(log.actionType) : 'Audit Entry')}
                        modalFullViewUrl={canOpenAudit ? () => '/audit' : undefined}
                        renderSummary={(log: any) => (
                            <div className="flex items-center gap-2 text-xs">
                                <span className="text-ink-muted min-w-[140px]">{formatDate(log.timestamp)}</span>
                                <StatusBadge status={log.success ? 'active' : 'revoked'} label={log.success ? 'OK' : 'Failed'} />
                                <span className="text-accent-ink">{log.actorUsername || 'system'}</span>
                                <span className="text-ink-muted" title={log.actionType || undefined}>{log.actionType ? actionPlainName(log.actionType) : ''}</span>
                                {log.repeatCount > 1 && <span className="text-ink-muted" title={`${log.repeatCount} rows in a row by this actor with this action; the audit log keeps each`}>×{log.repeatCount}</span>}
                            </div>
                        )}
                        renderDetail={(log: any) => (
                            <div className="space-y-1">
                                <DetailField label="Action" value={log.actionType ? `${actionPlainName(log.actionType)} (${log.actionType})` : null} />
                                <DetailField label="Actor" value={`${log.actorUsername || 'N/A'} (${log.actorUserId || 'N/A'})`} />
                                <DetailField label="Timestamp" value={formatDate(log.timestamp)} />
                                {log.repeatCount > 1 && <DetailField label="Repeated" value={`${log.repeatCount} times in a row; this is the latest`} />}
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
        ),
        requests: (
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
                        maxItems={RESERVED_ROWS.requests}
                        reserveRows={RESERVED_ROWS.requests}
                        emptyMessage="No pending requests"
                        detailMode="modal"
                        modalTitle={(csr: any) => subjectToIssue(csr) || 'CSR Details'}
                        modalFullViewUrl={canSeeRequests ? () => '/certificates/requests' : undefined}
                        renderSummary={(csr: any) => (
                            <div className="flex items-center gap-2">
                                <StatusBadge status="pending" />
                                {csr.renewalOfCertificateId && <Tag label="Renewal" />}
                                <span className="truncate">{subjectToIssue(csr)}</span>
                                <span className="text-xs text-ink-muted" title={csr.keyAlgorithm || undefined}>{compositeDescription(csr.keyAlgorithm || '')} {csr.keySize}</span>
                            </div>
                        )}
                        renderDetail={(csr: any) => (
                            <div className="space-y-1">
                                <DetailField label={showsNamesToIssue(csr) ? 'Subject to be issued' : 'Subject'} value={subjectToIssue(csr)} />
                                <DetailField label="Key Algorithm" value={algorithmDisplay(csr.keyAlgorithm)} />
                                <DetailField label="Key Size" value={csr.keySize} />
                                <DetailField label="Signature" value={csr.signatureAlgorithm} />
                                <DetailField label={showsNamesToIssue(csr) ? 'SANs to be issued' : 'SANs'} value={sansToIssueText(csr)} />
                            </div>
                        )}
                    />
        ),
    };

    const tops: DashboardTopId[] = [];
    if (crashCourseOffered) tops.push('offer');
    if (firstSteps.length > 0) tops.push('start');
    if (outgrown || administratorsFailed) tops.push('outgrown');
    if (caLessWarning) tops.push('tokens');
    if (multipleAdmins) tops.push('administrators');
    if (canSeeHealth || database || certStatsError) tops.push('health');
    for (const t of tiles) {
        // The walkthrough's stop on the counters (a group stop) goes round all of them.
        nodes[t.id] = <div data-tour="dashboard-stats" className="grid">{t.node}</div>;
    }
    const layoutCards: CardLayoutCard[] = dashboardCards({
        tops,
        tiles: tiles.map((t) => t.id),
        activity: canOpenAudit,
        requests: !pendingLoading && !pendingError && pendingCount > 0,
    }).map((c) => ({ id: c.id, ask: c.ask, static: c.static, orderHeight: c.orderHeight, content: nodes[c.id] }));

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* Every card states the width it asks for (dashboardLayout.ts) and the Synergy layout places it; the heading moves with the cards. */}
            <CardLayout header={(
                <TourHeading title="Dashboard" tourId={crashCourseOffered ? null : 'admin-dashboard'}>
                    <CrashCourseButton tourId={ADMIN_CRASH_COURSE} />
                </TourHeading>
            )} cards={layoutCards} />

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
