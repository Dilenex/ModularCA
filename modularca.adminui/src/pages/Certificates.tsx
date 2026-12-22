import { TourHeading } from '../components/tour/WalkthroughButton';
import React, { useState, useEffect, useRef, useCallback } from 'react';
import { displaySerial, shortSerial } from '@shared/serial';
import { COMPOSITE_FAMILY, algorithmDisplay, compositeDescription } from '@shared/compositeMlDsa';
import { ML_KEM_FAMILY } from '@shared/mlKem';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa } from '../api/client';
import { recordTableProps } from '../components/RecordDrawer';
import type { RecordDescriptor } from '@shared/records';
import { useScope } from '../context/ScopeContext';
import { useToast } from '@shared/context/ToastContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { useTableQuery } from '@shared/hooks/useTableQuery';
import { formatSort, parseSort, viewQuery, type TableQueryValues } from '@shared/tableQuery';
import { SavedViews } from '@shared/components/SavedViews';
import { REVOCATION_REASONS, RevocationReasonHint } from './CertificateDetail';
import { Capabilities, StepUpOps } from '@shared/generated';
import { FieldHint } from '@shared/components/forms';
import { FilterBar, FilterField, filterControlClass } from '@shared/components/FilterBar';
import { Link } from 'react-router-dom';
import { capitalize, expiryHandling, expiryPhrase, expiryState, isRestoredFromJournal, lifecycleTone, toneTextClass } from './certLifecycle';
import { KindTabStrip, useKindTabs } from '../components/KindTabs';
import { useAuth } from '../context/AuthContext';
import { can, canUseSshTab } from '../authz';
import { AUTHORITIES, CA_MANAGE, CERT_VIEW } from '../gates';
import { SshCertificatesTab } from './SshCertificates';
import { bulkRevokeToasts, revocableSerials, selectionScopeKey } from './certSelection';
import { mayActOnAnyCertificate, mayActOnCertificate } from './certPermissions';
import { caServicePageHref, serviceRowsAmong } from './serviceCertRevocation';
import { caServiceRoleLabel, type CaServiceUse } from './caDetailTabs';
import { copyText } from '@shared/clipboard';
import { BulkServiceRevocationWarning } from '../components/ServiceCertificateRevocation';
import { commonNameOf, dnDisplayName, listDate, sha256Fingerprint } from './listDisplay';
import { colonised } from './webTlsStatus';
import { dayBoundParam, localDayFromNow } from './localDays';
import { CERT_LIST_QUERY_DEFAULTS, certListFiltered, certListTitle, certListUnfilteredQuery, certListViewValues, effectiveCertStatus, savedViewStatus, withStatusKept } from './certListQuery';
import { sanLines } from './certListDisplay';
import { X509_COLUMN_SIZES, x509Cards, certificatesBlockSets } from './certificatesLayout';
import type { CardSpec } from '@shared/cardLayout';
import { CardLayout } from '@shared/components/CardLayout';
import { consoleDateTime } from '@shared/consoleDate';
import { FLAG_BADGE_LABEL } from './renewalFlag';

function formatDate(d: string | null) {
    return consoleDateTime(d) || '-';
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

const certKey = (c: any): string => c.serialNumber || c.certificateId;

/** The status chip: an expired certificate that was replaced is routine, so it is shown muted. */
function StatusChip({ cert }: { cert: any }) {
    const st = certStatus(cert);
    if (st === 'expired' && cert.replaced) return <StatusBadge status="disabled" label="expired" />;
    return <StatusBadge status={st} />;
}

/**
 * The expiry cell: the date (with the time only within a year, see listDate), then for an
 * expired or soon-expiring certificate how long ago or how soon, and whether it was replaced.
 */
function ExpiryCell({ cert }: { cert: any }) {
    const now = new Date();
    const state = expiryState(cert, now);
    const show = state === 'expired' || state === 'expiring';
    const handling = expiryHandling(cert);
    const tone = lifecycleTone(cert, !!cert.replaced || handling !== null, now);
    return (
        <div className="flex flex-col min-w-0">
            <span className="text-xs text-ink-muted" title={formatDate(cert.notAfter)}>{listDate(cert.notAfter, now)}</span>
            {show && (
                <span className="text-xs truncate">
                    <span className={toneTextClass(tone)}>{capitalize(expiryPhrase(cert.notAfter, now))}</span>
                    <span className="text-ink-muted"> · </span>
                    {cert.replaced
                        ? (cert.replacedBySerial
                            ? <Link to={`/certificates/${cert.replacedBySerial}`} onClick={(e) => e.stopPropagation()} className="text-accent-ink hover:underline">Replaced by <span className="font-mono">{displaySerial(cert.replacedBySerial)}</span></Link>
                            : <span className="text-ink-muted">Replaced</span>)
                        : <span className="text-ink-muted">{handling === 'retired' ? 'Retired' : handling === 'dismissed' ? 'Warning dismissed' : 'Not replaced'}</span>}
                </span>
            )}
        </div>
    );
}

/**
 * The serial cell: the serial shortened (`shortSerial`) with the full value in its title, and a
 * small copy icon for the full value. The icon shows while the row is hovered or the icon has
 * keyboard focus (it is always in the tab order), and always on a phone, which has no hover. The
 * press does not open the row.
 */
function SerialCell({ serial }: { serial: string }) {
    const [copied, setCopied] = useState(false);
    const full = displaySerial(serial);
    const copy = async (e: React.MouseEvent) => {
        e.stopPropagation();
        if (await copyText(full)) { setCopied(true); setTimeout(() => setCopied(false), 1200); }
    };
    return (
        <span className="inline-flex items-center gap-1 min-w-0">
            <span className="data-mono text-ink-muted truncate" title={full}>{shortSerial(serial)}</span>
            <button type="button" onClick={copy} title={copied ? 'Copied' : 'Copy the full serial'} aria-label={copied ? 'Serial copied' : `Copy serial ${full}`}
                className={`flex-shrink-0 p-1 rounded text-ink-muted hover:text-ink hover:bg-hover focus-visible:opacity-100 max-md:opacity-100 group-hover/row:opacity-100 ${copied ? 'opacity-100' : 'opacity-0'}`}>
                {copied ? (
                    <svg aria-hidden="true" viewBox="0 0 16 16" className="w-3.5 h-3.5" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"><path d="M3 8.5l3 3 7-7" /></svg>
                ) : (
                    <svg aria-hidden="true" viewBox="0 0 16 16" className="w-3.5 h-3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" /><path d="M10.5 5.5V3.5a1.5 1.5 0 0 0-1.5-1.5H4a1.5 1.5 0 0 0-1.5 1.5V9A1.5 1.5 0 0 0 4 10.5h1.5" /></svg>
                )}
            </button>
        </span>
    );
}

/** What a service certificate is to its CA, for the Service tag's title and the quick view. */
const serviceUseText = (use: CaServiceUse): string => `${caServiceRoleLabel(use.role)} of ${use.caName}`;

/** Where a service certificate is reissued or revoked, said to whoever cannot do it from this list. */
const SERVICE_ELSEWHERE = 'Reissue or revoke a service certificate on the CA’s page.';

// Cross-page CSV: a fixed, complete field set (independent of which columns are visible/hidden).
/** Key algorithm families the list can be narrowed to; the server matches a family or an exact name. */
const KEY_ALGORITHM_FILTERS = ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'ML-DSA', 'SLH-DSA', COMPOSITE_FAMILY, ML_KEM_FAMILY];

/** The "Expiring" choices, in days. */
const EXPIRING_DAYS = [7, 30, 60, 90];
/** The filter values for active certificates that expire within `days`: through the end of the local day `days` from now. */
const expiringWithin = (days: number, now: Date = new Date()) =>
    ({ status: 'active', notAfterFrom: '', notAfterTo: localDayFromNow(days, now) });

const CSV_HEADERS = ['Serial', 'Subject', 'Issuer', 'Status', 'Not Before', 'Not After', 'Key Algorithm', 'Revoked', 'Revocation Reason', 'Replaced', 'Replaced By', 'Retired', 'Expiry Warning Dismissed'];
const csvCells = (c: any): (string | number)[] => [
    c.serialNumber || '', c.subjectDN || '', c.issuer || '', certStatus(c),
    c.notBefore || '', c.notAfter || '', c.keyAlgorithm || '', c.revoked ? 'Yes' : 'No', c.revocationReason || '',
    c.replaced ? 'Yes' : 'No', c.replacedBySerial || '', c.retiredAt || '', c.expiryWarningDismissedAt || '',
];
function downloadCsv(rows: any[], filename: string) {
    const esc = (v: unknown) => {
        if (typeof v === 'number') return String(v);
        let s = v == null ? '' : String(v);
        // Neutralize spreadsheet formula injection (OWASP): a leading =,+,-,@,tab,CR can execute in Excel/Sheets.
        if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
        return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const lines = [CSV_HEADERS.join(',')];
    for (const r of rows) lines.push(csvCells(r).map(esc).join(','));
    const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
}

const EXPORT_PAGE_SIZE = 200;
const EXPORT_MAX_ROWS = 50000; // safety cap on a fetch-all export

/** What the certificate list keeps in the URL. Defaults stay out of the link; the status rule is in certListQuery.ts. */
const QUERY_DEFAULTS: TableQueryValues = CERT_LIST_QUERY_DEFAULTS;
const PAGE_SIZES = [20, 50, 100];

/**
 * The X.509 tab of Leaf Certificates: the certificate list with its filters, saved views and bulk
 * revoke. It opens on active certificates when the address names no filter (see certListQuery.ts).
 * `header` is the page's heading and tab strip, laid out above the table card so it moves with it.
 */
const X509Certificates: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][] }> = ({ header, blockSets }) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { capabilities } = useAuth();
    // A certificate is revoked with cert.revoke on its CA, and a CA's service certificate only with
    // ca.manage on that CA too, as the server asks. Who may revoke nowhere is offered no Revoke.
    const mayRevokeRow = (c: any): boolean => mayActOnCertificate(capabilities, c)
        && (!c?.caServiceUse || can(capabilities, Capabilities.CaManage, c.caServiceUse.caId));
    const mayRevokeAny = mayActOnAnyCertificate(capabilities);
    // The quick view names a service certificate's CA as a link to its page, for whoever may open CA pages.
    const mayOpenCa = useScope().allows(CA_MANAGE);
    // Page, sort and every filter live in the URL (see useTableQuery), so a filtered view is a
    // link and the back button walks through filter changes.
    const [q, setQ] = useTableQuery('certificates', QUERY_DEFAULTS);
    // The console's CA scope supplies the issuing-CA filter; under a single-CA scope the
    // filter is fixed to that CA and the select below is locked to say so.
    const { scope, caId: scopeCaId, caQuery } = useScope();
    const scopeLocked = scope.kind === 'ca';
    const pinnedCaId = scopeLocked ? scopeCaId : null;
    const page = Math.max(1, parseInt(q.page, 10) || 1);
    const pageSize = PAGE_SIZES.includes(parseInt(q.pageSize, 10)) ? parseInt(q.pageSize, 10) : 20;
    const sort = parseSort(q.sort);
    const statusFilter = effectiveCertStatus(q, pinnedCaId);
    // A filter change writes the status out when the address named none, so typing a search on
    // the plain page keeps it on active rather than widening it to every status. Reads the latest
    // values, since the typed filters call it from a timer.
    const qRef = useRef(q);
    qRef.current = q;
    const setFilter = (patch: Partial<TableQueryValues>) => setQ(withStatusKept(qRef.current, patch, pinnedCaId));
    const replacedFilter = q.replaced === 'yes' || q.replaced === 'no' ? q.replaced : '';
    const restoredFilter = q.restored === 'yes' || q.restored === 'no' ? q.restored : '';
    const { caId: caIdFilter, keyAlgorithm: keyAlgorithmFilter, notAfterFrom, notAfterTo, issuedFrom, issuedTo } = q;
    // The typed filters are edited locally and written to the URL after a pause, so every
    // keystroke is not a history entry and not a request.
    const [search, setSearch] = useState(q.search);
    const [serialFilter, setSerialFilter] = useState(q.serial);
    const [sanFilter, setSanFilter] = useState(q.san);
    const [issuerFilter, setIssuerFilter] = useState(q.issuer);
    useEffect(() => {
        const t = setTimeout(() => {
            if (search !== q.search || serialFilter !== q.serial || sanFilter !== q.san || issuerFilter !== q.issuer)
                setFilter({ search, serial: serialFilter, san: sanFilter, issuer: issuerFilter });
        }, 700);
        return () => clearTimeout(t);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [search, serialFilter, sanFilter, issuerFilter]);
    // A saved view or the back button changed the URL underneath the typed fields: follow it.
    useEffect(() => { setSearch(q.search); setSerialFilter(q.serial); setSanFilter(q.san); setIssuerFilter(q.issuer); }, [q.search, q.serial, q.san, q.issuer]);
    const setPage = (n: number) => setQ({ page: String(n) });

    // Follow the scope both ways: a CA scope pins the filter; widening it back clears the pin.
    // Only a change of scope clears it, so a deep link with ?caId= survives the first render.
    const wasLocked = useRef(scopeLocked);
    useEffect(() => {
        if (scopeLocked && scopeCaId && q.caId !== scopeCaId) setQ({ caId: scopeCaId });
        else if (!scopeLocked && wasLocked.current && q.caId) setQ({ caId: '' });
        wasLocked.current = scopeLocked;
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [scopeLocked, scopeCaId]);
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [showAdvanced, setShowAdvanced] = useState(() =>
        ['restored', 'serial', 'san', 'issuer', 'caId', 'keyAlgorithm', 'notAfterFrom', 'notAfterTo', 'issuedFrom', 'issuedTo'].some((k) => q[k]));
    const [totalPages, setTotalPages] = useState(1);
    const [totalCount, setTotalCount] = useState(0);
    const [certificates, setCertificates] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // Cross-page selection (keyed by serial). Cache of every loaded row so a selected-rows export
    // has the data for keys ticked on pages no longer rendered.
    const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
    const [allMatching, setAllMatching] = useState(false);
    const [exporting, setExporting] = useState(false);
    const rowCache = useRef<Map<string, any>>(new Map());
    const [reloadKey, setReloadKey] = useState(0); // bump to re-fetch the current page (after revoke)

    // Bulk revoke — one shared reason + one step-up prompt for the explicitly-selected serials.
    const [revokeOpen, setRevokeOpen] = useState(false);
    const [revokeReason, setRevokeReason] = useState('Unspecified');
    const [revokeBusy, setRevokeBusy] = useState(false);

    useEffect(() => {
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => {
                const cas = Array.isArray(data) ? data : (data.items || data.authorities || []);
                const flat: any[] = [];
                const flatten = (list: any[]) => { for (const ca of list) { flat.push(ca); if (ca.children) flatten(ca.children); } };
                flatten(cas);
                setAuthorities(flat);
            })
            .catch(() => { /* non-critical */ });
    }, []);

    // Build the query params for the active filter (page/size supplied by the caller). The
    // space scope arrives through caQuery when no single CA is pinned.
    const buildParams = useCallback((pageNum: number, size: number) => {
        const params = new URLSearchParams({ page: String(pageNum), pageSize: String(size) });
        if (q.sort) params.set('sort', q.sort);
        if (q.search) params.set('search', q.search);
        if (statusFilter !== 'all') params.set('status', statusFilter);
        if (replacedFilter) params.set('replaced', replacedFilter);
        if (restoredFilter) params.set('restored', restoredFilter);
        if (q.serial) params.set('serial', q.serial);
        if (q.san) params.set('san', q.san);
        if (q.issuer) params.set('issuer', q.issuer);
        if (caIdFilter) params.set('caId', caIdFilter);
        else { const scoped = caQuery(); if (scoped.startsWith('?spaceId=')) params.set('spaceId', decodeURIComponent(scoped.slice('?spaceId='.length))); }
        if (keyAlgorithmFilter) params.set('keyAlgorithm', keyAlgorithmFilter);
        // The date filters hold local days; each is sent as the whole local day, start to end.
        if (notAfterFrom) params.set('notAfterFrom', dayBoundParam(notAfterFrom, 'from'));
        if (notAfterTo) params.set('notAfterTo', dayBoundParam(notAfterTo, 'to'));
        if (issuedFrom) params.set('issuedFrom', dayBoundParam(issuedFrom, 'from'));
        if (issuedTo) params.set('issuedTo', dayBoundParam(issuedTo, 'to'));
        return params;
    }, [q.sort, q.search, statusFilter, replacedFilter, restoredFilter, q.serial, q.san, q.issuer, caIdFilter, caQuery, keyAlgorithmFilter, notAfterFrom, notAfterTo, issuedFrom, issuedTo]);

    /** The current filter as a saved view sees it: filters, status and sort, never the page. */
    const currentView = viewQuery(certListViewValues(q, pinnedCaId), QUERY_DEFAULTS);
    const applyView = (view: string) => {
        const params = new URLSearchParams(view);
        const next: Partial<TableQueryValues> = {};
        for (const key of Object.keys(QUERY_DEFAULTS)) if (key !== 'page') next[key] = params.get(key) ?? QUERY_DEFAULTS[key];
        next.status = savedViewStatus(params.get('status'));
        setQ(next);
    };

    // Reset selection whenever the matching set changes (filter or scope change, not page change).
    // The space scope reaches the list through the scope context rather than the URL, so it is
    // part of the key too: switching spaces used to keep a selection made in the space just left.
    const { spaceId: scopeSpaceId } = useScope();
    const selectionKey = selectionScopeKey(currentView, caIdFilter, scopeCaId, scopeSpaceId);
    useEffect(() => {
        setSelectedKeys(new Set());
        setAllMatching(false);
        rowCache.current = new Map();
    }, [selectionKey]);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/certificates?${buildParams(page, pageSize)}`)
            .then((data) => {
                if (cancelled) return;
                const items = Array.isArray(data) ? data : (data.items || []);
                const count = data.total ?? items.length;
                setTotalCount(count);
                setTotalPages(data.totalPages || Math.ceil(count / pageSize) || 1);
                for (const c of items) rowCache.current.set(certKey(c), c);
                setCertificates(items);
                setLoading(false);
            })
            .catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load certificates')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [page, pageSize, buildParams, reloadKey]);

    // The count of every certificate in the scope, for the title's "3 of 4": asked for only while a
    // filter narrows the list, once per scope. Null when that request failed.
    const filtered = certListFiltered(q, pinnedCaId);
    const scopedQuery = caQuery();
    const unfilteredQuery = certListUnfilteredQuery(pinnedCaId,
        scopedQuery.startsWith('?spaceId=') ? decodeURIComponent(scopedQuery.slice('?spaceId='.length)) : null);
    const [unfiltered, setUnfiltered] = useState<{ query: string; count: number | null } | null>(null);
    useEffect(() => {
        if (!filtered || unfiltered?.query === unfilteredQuery) return;
        let cancelled = false;
        apiGet<any>(`/api/v1/admin/certificates?${unfilteredQuery}`)
            .then((data) => { if (!cancelled) setUnfiltered({ query: unfilteredQuery, count: typeof data?.total === 'number' ? data.total : null }); })
            .catch(() => { if (!cancelled) setUnfiltered({ query: unfilteredQuery, count: null }); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [filtered, unfilteredQuery]);
    const unfilteredCount = filtered && unfiltered?.query === unfilteredQuery && unfiltered.count != null ? unfiltered.count : undefined;

    // Bulk-revoke the explicitly-selected serials with one reason behind a single step-up prompt.
    // (Leaf certs only — the server skips CA certs, which need the RevokeCa op / a ceremony.)
    // Only serials listed under the current scope and filters are sent: the row cache is cleared
    // with the selection, so a key it does not hold was never shown in this scope.
    const revokeSerials = revocableSerials(selectedKeys, rowCache.current);
    const revokeServiceRows = revokeOpen ? serviceRowsAmong(revokeSerials.map((k) => rowCache.current.get(k))) : [];
    // Ticked service certificates the reader may not revoke: Revoke is off while any is ticked, and the line above the table says where it is done.
    const blockedServiceRows = mayRevokeAny ? serviceRowsAmong(Array.from(selectedKeys).map((k) => rowCache.current.get(k))).filter((r) => !mayRevokeRow(r)) : [];
    // Ticked rows of a CA the reader may not revoke on: Revoke is off while any is ticked, and the line above the table says why.
    const blockedCaRows = mayRevokeAny ? Array.from(selectedKeys).map((k) => rowCache.current.get(k)).filter((r) => r && !mayActOnCertificate(capabilities, r)) : [];
    const runBulkRevoke = async () => {
        const serials = revocableSerials(selectedKeys, rowCache.current);
        if (serials.length === 0) return;
        setRevokeBusy(true);
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/certificates/bulk-revoke',
                { serialNumbers: serials, reason: revokeReason }, requireStepUp, StepUpOps.RevokeCert);
            for (const toast of bulkRevokeToasts(res)) showToast(toast.kind, toast.text);
            setRevokeOpen(false);
            setSelectedKeys(new Set());
            setAllMatching(false);
            setReloadKey((k) => k + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Bulk revoke failed');
        } finally {
            setRevokeBusy(false);
        }
    };

    // A from-date after its to-date matches nothing; the server answers an empty page rather than
    // an error, so the list (and a CSV export) would silently come back empty.
    const expiresRangeInverted = !!(notAfterFrom && notAfterTo && notAfterFrom > notAfterTo);
    const issuedRangeInverted = !!(issuedFrom && issuedTo && issuedFrom > issuedTo);
    const rangeInverted = expiresRangeInverted || issuedRangeInverted;

    const handleExport = async () => {
        if (rangeInverted) { showToast('warning', 'Fix the date range first: the "after" date is later than the "before" date, so nothing matches.'); return; }
        // Specific selection across pages → export those from the cache.
        if (selectedKeys.size > 0 && !allMatching) {
            const rows = Array.from(selectedKeys).map((k) => rowCache.current.get(k)).filter(Boolean);
            downloadCsv(rows, 'certificates-selected.csv');
            return;
        }
        // "All matching" (or nothing selected) → fetch every matching page and export.
        setExporting(true);
        try {
            const first = await apiGet<any>(`/api/v1/admin/certificates?${buildParams(1, EXPORT_PAGE_SIZE)}`);
            let items: any[] = Array.isArray(first) ? first : (first.items || []);
            const count = first.total ?? items.length;
            const pages = first.totalPages || Math.ceil(count / EXPORT_PAGE_SIZE) || 1;
            const all: any[] = [...items];
            for (let pnum = 2; pnum <= pages && all.length < EXPORT_MAX_ROWS; pnum++) {
                const d = await apiGet<any>(`/api/v1/admin/certificates?${buildParams(pnum, EXPORT_PAGE_SIZE)}`);
                items = Array.isArray(d) ? d : (d.items || []);
                all.push(...items);
            }
            const capped = all.length >= EXPORT_MAX_ROWS;
            downloadCsv(all.slice(0, EXPORT_MAX_ROWS), 'certificates.csv');
            showToast('success', `Exported ${Math.min(all.length, EXPORT_MAX_ROWS)} certificate(s)${capped ? ` (capped at ${EXPORT_MAX_ROWS})` : ''}.`);
        } catch (err: any) {
            showToast('error', err.message || 'Export failed');
        } finally {
            setExporting(false);
        }
    };

    // The certificate as a record: its row, its drawer (overview, audit trail, other certificates
    // for the same subject) and its page, from one description.
    const record: RecordDescriptor<any> = {
        kind: 'certificate',
        key: certKey,
        title: (c) => commonNameOf(c.subjectDN) || c.serialNumber,
        status: (c) => { const st = certStatus(c); return { label: st, tone: st === 'active' ? 'ok' : st === 'revoked' ? 'bad' : st === 'expired' ? (c.replaced ? 'neutral' : 'warn') : 'neutral' }; },
        columns: [
            { key: 'status', header: 'Status', card: 'status', ...X509_COLUMN_SIZES.status, truncate: false, exportValue: (c) => certStatus(c), render: (c) => <StatusChip cert={c} /> },
            // The subject leads; the Service tag marks a CA's own OCSP responder, TSA or CMP signer certificate.
            { key: 'subject', header: 'Subject', ...X509_COLUMN_SIZES.subject, sortable: true, card: 'title', truncate: false, exportValue: (c) => c.subjectDN, render: (c) => (
                <span className="flex items-center gap-2 min-w-0">
                    <span className="text-sm text-ink truncate" title={c.subjectDN || undefined}>{dnDisplayName(c.subjectDN)}</span>
                    {c.caServiceUse && <span className="flex-shrink-0" title={serviceUseText(c.caServiceUse)}><Tag label="Service" /></span>}
                    {c.renewalFlag && <span className="flex-shrink-0" title={c.renewalFlag.description}><StatusBadge status="held" label={FLAG_BADGE_LABEL} /></span>}
                    {isRestoredFromJournal(c) && <span className="flex-shrink-0 text-[11px] text-info" title="Restored from the signer’s journal: no escrowed private key">restored</span>}
                </span>
            ) },
            { key: 'serial', header: 'Serial', ...X509_COLUMN_SIZES.serial, sortable: true, card: 'fact', truncate: false, exportValue: (c) => displaySerial(c.serialNumber), render: (c) => <SerialCell serial={c.serialNumber} /> },
            { key: 'issuer', header: 'Issuer', ...X509_COLUMN_SIZES.issuer, sortable: true, exportValue: (c) => c.issuer || '', render: (c) => <span className="text-xs text-ink-muted truncate" title={c.issuer || undefined}>{dnDisplayName(c.issuer) || '-'}</span> },
            { key: 'keyAlg', header: 'Key Alg', ...X509_COLUMN_SIZES.keyAlg, exportValue: (c) => c.keyAlgorithm || '', render: (c) => <span className="text-xs text-ink-muted" title={c.keyAlgorithm || undefined}>{compositeDescription(c.keyAlgorithm || '') || '-'}</span> },
            { key: 'notAfter', header: 'Expires', card: 'fact', ...X509_COLUMN_SIZES.notAfter, sortable: true, truncate: false, exportValue: (c) => formatDate(c.notAfter), render: (c) => <ExpiryCell cert={c} /> },
        ],
        sections: [
            { fields: [
                { label: 'Serial', value: (c) => c.serialNumber, mono: true, copyable: true },
                { label: 'Subject', value: (c) => c.subjectDN },
                { label: 'Issuer', value: (c) => c.issuer },
                { label: 'SHA-256 Fingerprint', value: (c) => { const fp = sha256Fingerprint(c.thumbprints); return fp ? colonised(fp) : null; }, mono: true, copyable: true },
                { label: 'Key Algorithm', value: (c) => algorithmDisplay(c.keyAlgorithm) },
                { label: 'Certificate Profile', value: (c) => c.certProfileName },
                { label: 'Service', value: (c) => (c.caServiceUse ? (
                    <span className="flex flex-col">
                        <span>
                            {caServiceRoleLabel(c.caServiceUse.role)} of{' '}
                            {mayOpenCa
                                ? <Link to={caServicePageHref(c.caServiceUse)} className="text-accent-ink hover:underline">{c.caServiceUse.caName}</Link>
                                : c.caServiceUse.caName}
                        </span>
                        {mayActOnCertificate(capabilities, c) && !mayRevokeRow(c) && (mayOpenCa
                            ? <Link to={caServicePageHref(c.caServiceUse)} className="text-accent-ink hover:underline">{SERVICE_ELSEWHERE}</Link>
                            : <span className="text-ink-muted">Reissuing or revoking it is for who manages that CA.</span>)}
                    </span>
                ) : null) },
                { label: 'Review flag', value: (c) => (c.renewalFlag ? c.renewalFlag.description : null) },
                { label: 'Restored', value: (c) => (isRestoredFromJournal(c) ? `From the signer’s journal on ${formatDate(c.journalRestoredAt)}; no escrowed private key` : null) },
            ] },
            { title: 'Validity', fields: [
                { label: 'Not Before', value: (c) => formatDate(c.notBefore) },
                { label: 'Not After', value: (c) => formatDate(c.notAfter) },
                { label: 'Expiry', value: (c) => { const st = expiryState(c); return st === 'expired' || st === 'expiring' ? capitalize(expiryPhrase(c.notAfter)) : null; } },
                { label: 'Replaced by', value: (c) => (c.replaced ? (c.replacedBySerial || 'A replacement you cannot view') : null), mono: true },
            ] },
            { title: 'Names', fields: [
                { label: 'SANs', value: (c) => { const lines = sanLines(parseSans(c.subjectAlternativeNames)); return lines.length > 0 ? <span className="flex flex-col">{lines.map((n, i) => <span key={i} className="break-all">{n}</span>)}</span> : null; } },
            ] },
        ],
        audit: { tab: 'General', target: (c) => (c.serialNumber ? { type: 'Certificate', id: c.serialNumber } : null) },
        related: [{
            title: 'Other certificates for this subject',
            load: async (c) => {
                const cn = commonNameOf(c.subjectDN);
                if (!cn) return [];
                const r = await apiGet<any>(`/api/v1/admin/certificates?search=${encodeURIComponent(cn)}&pageSize=10`);
                return (r?.items ?? []).filter((x: any) => certKey(x) !== certKey(c));
            },
            descriptor: {
                kind: 'certificate-sibling',
                key: certKey,
                title: (c) => c.subjectDN,
                columns: [
                    { key: 'status', header: 'Status', defaultWidth: 90, truncate: false, render: (c) => <StatusBadge status={certStatus(c)} /> },
                    { key: 'serial', header: 'Serial', defaultWidth: 150, render: (c) => <span className="data-mono truncate">{displaySerial(c.serialNumber)}</span> },
                    { key: 'notAfter', header: 'Expires', dateTime: true, defaultWidth: 140, render: (c) => <span className="text-xs" title={formatDate(c.notAfter)}>{listDate(c.notAfter)}</span> },
                ],
                sections: [],
                page: { path: (c) => `/certificates/${c.serialNumber}` },
            },
            listPath: (c) => `/certificates?search=${encodeURIComponent(commonNameOf(c.subjectDN) || '')}`,
        }],
        page: { path: (c) => `/certificates/${c.serialNumber}` },
    };

    const advInput = 'w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint focus:outline-none focus:border-accent';
    const advLabel = 'block label-caps mb-1';
    // Which "Expiring" choice the current filters amount to, if any.
    const expiringChoice = statusFilter === 'active' && !notAfterFrom
        ? (EXPIRING_DAYS.find((n) => expiringWithin(n).notAfterTo === notAfterTo) ?? '')
        : '';
    const advancedActive = !!(restoredFilter || serialFilter || sanFilter || issuerFilter || (caIdFilter && !scopeLocked) || keyAlgorithmFilter || notAfterFrom || notAfterTo || issuedFrom || issuedTo);
    const clearAdvanced = () => {
        setSerialFilter(''); setSanFilter(''); setIssuerFilter('');
        setFilter({ restored: '', serial: '', san: '', issuer: '', caId: scopeLocked && scopeCaId ? scopeCaId : '', keyAlgorithm: '', notAfterFrom: '', notAfterTo: '', issuedFrom: '', issuedTo: '' });
    };

    return (
        <div className="space-y-4 sm:space-y-6">
            {/* One table card (certificatesLayout.ts), its filter row inside it, placed by the Synergy layout; the page's heading and tabs move with it. */}
            <CardLayout header={header} blockSets={blockSets} cards={x509Cards().map((c) => ({ ...c, content: (
            <div data-tour="certificates-table">
            <DataTable<any>
                width="full"
                above={(
                    <div className="space-y-4 sm:space-y-6">
                        {/* Search and filters, packed left, with the saved views at the end of the row. The wrapper is what the page's walkthrough points at. */}
                        <div data-tour="certificates-filters">
                        <FilterBar>
                            <FilterField label="Search">
                                <input type="text" placeholder="Subject, serial, SAN or issuer" value={search} onChange={(e) => setSearch(e.target.value)} className={`${filterControlClass} w-72 max-w-full`} />
                            </FilterField>
                            <FilterField label="Status">
                                <select value={statusFilter} onChange={(e) => setQ({ status: e.target.value })} className={filterControlClass}>
                                    <option value="all">Any</option>
                                    <option value="active">Active</option>
                                    <option value="revoked">Revoked</option>
                                    <option value="expired">Expired</option>
                                    <option value="expiring" title="Valid certificates whose expiry warning has started, as their profile set it">In expiry warning</option>
                                    <option value="alert" title="Valid certificates whose expiry alert has started">In expiry alert</option>
                                </select>
                            </FilterField>
                            <FilterField label="Expiring">
                                <select value={expiringChoice} onChange={(e) => setFilter(e.target.value ? expiringWithin(Number(e.target.value)) : { notAfterFrom: '', notAfterTo: '' })}
                                    title="Active certificates that expire within the chosen number of days" className={filterControlClass}>
                                    <option value="">Any time</option>
                                    {EXPIRING_DAYS.map((n) => <option key={n} value={n}>Within {n} days</option>)}
                                </select>
                            </FilterField>
                            <FilterField label="Replacement">
                                <select value={replacedFilter} onChange={(e) => setFilter({ replaced: e.target.value })}
                                    title="Replaced: reissued or renewed, or a newer valid certificate from the same CA has the same subject and names" className={filterControlClass}>
                                    <option value="">Any</option>
                                    <option value="yes">Replaced</option>
                                    <option value="no">Not replaced</option>
                                </select>
                            </FilterField>
                            <button onClick={() => setShowAdvanced((v) => !v)}
                                className={`px-3 py-2 text-sm rounded border transition-colors ${advancedActive ? 'bg-accent-soft text-accent-ink border-accent/40' : 'bg-raised text-ink border-line hover:bg-hover'}`}>
                                {showAdvanced ? 'Fewer filters' : 'More filters'}{advancedActive ? ' •' : ''}
                            </button>
                            <div className="min-h-[38px] flex items-center">
                                <SavedViews tableId="certificates" current={currentView} onApply={applyView} />
                            </div>
                        </FilterBar>
                        </div>

                        {/* The rest of the filters. The issuing CA is offered only while the scope does not already name one. */}
                        {showAdvanced && (
                            <div className="bg-raised border border-line rounded-lg p-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 max-w-5xl">
                                <div>
                                    <label className={advLabel}>Origin</label>
                                    <select value={restoredFilter} onChange={(e) => setFilter({ restored: e.target.value })}
                                        title="Restored: written back from the signer’s journal after the database lost it" className={advInput}>
                                        <option value="">Any</option>
                                        <option value="yes">Restored from journal</option>
                                        <option value="no">Not restored</option>
                                    </select>
                                </div>
                                <div><label className={advLabel}>Serial Number</label><input type="text" value={serialFilter} onChange={(e) => setSerialFilter(e.target.value)} placeholder="e.g. 01AB3F..." className={advInput} /></div>
                                <div><label className={advLabel}>Subject Alternative Name</label><input type="text" value={sanFilter} onChange={(e) => setSanFilter(e.target.value)} placeholder="e.g. *.example.com" className={advInput} /></div>
                                {!scopeLocked && (
                                    <div>
                                        <label className={advLabel}>Issuing CA</label>
                                        <select value={caIdFilter} onChange={(e) => setFilter({ caId: e.target.value })} className={advInput}>
                                            <option value="">All CAs</option>
                                            {authorities.map((ca) => <option key={ca.id} value={ca.id}>{ca.name || ca.commonName || ca.subjectDN || ca.id}</option>)}
                                        </select>
                                    </div>
                                )}
                                <div>
                                    <label className={advLabel}>Key Algorithm</label>
                                    <select value={keyAlgorithmFilter} onChange={(e) => setFilter({ keyAlgorithm: e.target.value })} className={advInput}>
                                        <option value="">All Algorithms</option>
                                        {KEY_ALGORITHM_FILTERS.map((a) => <option key={a} value={a}>{a}</option>)}
                                    </select>
                                </div>
                                {/* A saved view can still carry an issuer name; it is shown so it can be cleared. */}
                                {issuerFilter && (
                                    <div><label className={advLabel}>Issuer DN</label><input type="text" value={issuerFilter} onChange={(e) => setIssuerFilter(e.target.value)} className={advInput} /></div>
                                )}
                                <div><label className={advLabel}>Expires On or After</label><input type="date" value={notAfterFrom} max={notAfterTo || undefined} onChange={(e) => setFilter({ notAfterFrom: e.target.value })} className={advInput} /></div>
                                <div>
                                    <label className={advLabel}>Expires On or Before</label>
                                    <input type="date" value={notAfterTo} min={notAfterFrom || undefined} onChange={(e) => setFilter({ notAfterTo: e.target.value })} className={advInput} />
                                    {expiresRangeInverted && <FieldHint tone="warn">"Expires On or After" is later than "Expires On or Before", so no certificate can match and the list is empty. Swap the two dates.</FieldHint>}
                                </div>
                                <div><label className={advLabel}>Issued On or After</label><input type="date" value={issuedFrom} max={issuedTo || undefined} onChange={(e) => setFilter({ issuedFrom: e.target.value })} className={advInput} /></div>
                                <div>
                                    <label className={advLabel}>Issued On or Before</label>
                                    <input type="date" value={issuedTo} min={issuedFrom || undefined} onChange={(e) => setFilter({ issuedTo: e.target.value })} className={advInput} />
                                    {issuedRangeInverted && <FieldHint tone="warn">"Issued On or After" is later than "Issued On or Before", so no certificate can match and the list is empty. Swap the two dates.</FieldHint>}
                                </div>
                                {advancedActive && (
                                    <div className="flex items-end">
                                        <button onClick={clearAdvanced} className="px-4 py-2 text-sm text-ink-muted hover:text-ink border border-line rounded transition-colors">Clear these filters</button>
                                    </div>
                                )}
                            </div>
                        )}

                        {blockedCaRows.length > 0 && (
                            <FieldHint>
                                Revoke is off: {blockedCaRows.length === 1 ? 'a ticked certificate is' : `${blockedCaRows.length} ticked certificates are`} from a CA you may not revoke on.
                            </FieldHint>
                        )}
                        {blockedServiceRows.length > 0 && (
                            <FieldHint>
                                Revoke is off: {blockedServiceRows.length === 1 ? 'a ticked certificate is a CA service certificate' : `${blockedServiceRows.length} ticked certificates are CA service certificates`}. {SERVICE_ELSEWHERE}
                            </FieldHint>
                        )}
                    </div>
                )}
                tableId="certificates"
                title={certListTitle(filtered, unfilteredCount != null)}
                unfilteredCount={unfilteredCount}
                rows={certificates}
                loading={loading}
                error={error}
                empty="No certificates found"
                {...recordTableProps(record)}
                selectable
                bulkActions={mayRevokeAny ? [
                    { label: 'Revoke', variant: 'danger', enabledFor: mayRevokeRow, onClick: () => { setRevokeReason('Unspecified'); setRevokeOpen(true); } },
                ] : []}
                exportFileName="certificates"
                selectedKeys={selectedKeys}
                onSelectedKeysChange={(next) => { setSelectedKeys(next); setAllMatching(false); }}
                totalCount={totalCount}
                allMatchingSelected={allMatching}
                onSelectAllMatching={() => setAllMatching(true)}
                onClearSelection={() => { setSelectedKeys(new Set()); setAllMatching(false); }}
                onExport={handleExport}
                exporting={exporting}
                sort={sort}
                onSortChange={(next) => setQ({ sort: formatSort(next) || QUERY_DEFAULTS.sort })}
                page={page}
                pageSize={pageSize}
                totalPages={totalPages}
                onPageChange={setPage}
                pageSizeOptions={PAGE_SIZES}
                onPageSizeChange={(n) => setQ({ pageSize: String(n), page: '1' })}
            />
            </div>
            ) }))} />

            {/* Bulk revoke — one reason, one step-up prompt */}
            {revokeOpen && (
                <div className="fixed inset-0 z-[60] flex items-center justify-center bg-scrim" onClick={() => !revokeBusy && setRevokeOpen(false)}>
                    <div className="dialog-panel bg-raised border border-line rounded-lg shadow-2xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                        <div className="px-6 py-4 border-b border-line">
                            <h3 className="text-sm font-semibold text-ink">Revoke {revokeSerials.length} certificate{revokeSerials.length === 1 ? '' : 's'}</h3>
                        </div>
                        <div className="px-6 py-4 space-y-3">
                            <p className="text-xs text-ink-muted">Every selected certificate is revoked with the same reason. CA certificates are skipped; revoke those individually. Only Certificate Hold can be lifted afterward; every other reason is permanent.</p>
                            {allMatching && <p className="text-[11px] text-warn">Note: this revokes the {revokeSerials.length} explicitly selected on loaded pages, not every match across all pages.</p>}
                            <div className="space-y-1">
                                <label htmlFor="bulk-revoke-reason" className="block text-xs text-ink-muted">Revocation reason</label>
                                <select id="bulk-revoke-reason" value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} disabled={revokeBusy} className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-50">
                                    {REVOCATION_REASONS.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                                </select>
                                <RevocationReasonHint reason={revokeReason} />
                            </div>
                            <BulkServiceRevocationWarning rows={revokeServiceRows} hold={revokeReason === 'CertificateHold'} />
                        </div>
                        <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                            <button onClick={() => setRevokeOpen(false)} disabled={revokeBusy} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                            <button onClick={runBulkRevoke} disabled={revokeBusy || revokeSerials.length === 0 || blockedServiceRows.length > 0} className="px-4 py-2 text-sm bg-crit text-on-accent rounded hover:bg-crit-hover transition-colors disabled:opacity-50">{revokeBusy ? 'Revoking…' : `Revoke ${revokeSerials.length}`}</button>
                        </div>
                    </div>
                </div>
            )}

        </div>
    );
};

/**
 * The Leaf Certificates page: the X.509 end-entity certificates, and on its SSH tab the SSH
 * certificates. CA certificates are not listed; they are on Authorities.
 * Each tab is shown only to who can use it: the X.509 tab to who may view certificates in the
 * scope, the SSH tab to who may view them on an SSH CA.
 */
const Certificates: React.FC = () => {
    const { scope, allows } = useScope();
    const { capabilities } = useAuth();
    const { tabs, active, setActive } = useKindTabs({ x509: allows(CERT_VIEW), ssh: canUseSshTab(capabilities, 'certificates') });
    const blockSets = certificatesBlockSets({ x509: tabs.includes('X.509'), ssh: tabs.includes('SSH') });
    // The heading and tabs go in each tab's layout, one block for both tabs, so they keep their
    // place when the tab changes; on SSH the find box joins them, over the table.
    const header = (
        <>
            <TourHeading title="Leaf Certificates" tourId={active === 'X.509' ? 'admin-certificates' : null}
                subtitle={active === 'X.509' && <>CA certificates are not listed here.{allows(AUTHORITIES) && <> They are on <Link to="/authorities/manage" className="text-accent-ink hover:underline">Authorities</Link>.</>}</>} />
            <KindTabStrip tabs={tabs} active={active} onChange={setActive} />
        </>
    );
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {active === 'X.509' && <X509Certificates header={header} blockSets={blockSets} />}
            {active === 'SSH' && <SshCertificatesTab scope={scope} header={header} blockSets={blockSets} />}
            {active === null && header}
        </div>
    );
};

export default Certificates;
