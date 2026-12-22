import React, { useState, useEffect, useRef, useMemo } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { useTablePrefs } from '@shared/context/TablePrefsContext';
import { USER_MANAGE } from '../gates';
import { ActionPicker, IntegrityLine } from './auditLogParts';
import {
    QUICK_RANGES, activeQuickRange, actorView, formatTimestamp, generalCsv, hidesRoutine, moreFiltersCount, moreFiltersLabel, quickRangeFrom, rangeParam,
    routineActions, targetDisplay, targetText, toInputValue, utcTitle, type RoutineRule,
} from './auditLogModel';
import { useScope } from '../context/ScopeContext';
import { FilterBar, FilterField, filterControlClass } from '@shared/components/FilterBar';
import { scopeLabel } from '../scope';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { AuditFields } from '../components/AuditFields';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { useTableQuery } from '@shared/hooks/useTableQuery';
import { formatSort, parseSort, viewQuery, type TableQueryValues } from '@shared/tableQuery';
import { SavedViews } from '@shared/components/SavedViews';
import { InlineNotice } from '@shared/components/InlineNotice';
import { FieldHint } from '@shared/components/forms';
import { Link } from 'react-router-dom';
import { explainMsaeFailure, realmBindingsPath, type MsaeAuditRow } from './msaeRefusals';
import { mayOpenPath } from '../linkGates';
import { actionPlainName, currentActionName } from './auditActionNames';
import { useAuth } from '../context/AuthContext';
import { Capabilities } from '@shared/generated';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { AUDIT_GENERAL_COLUMN_SIZES, AUDIT_NETWORK_COLUMN_SIZES, AUDIT_PROTOCOL_COLUMN_SIZES, AUDIT_TABS, auditTabAsk } from './listPageLayout';
import { tablePageCards } from '@shared/cardLayout';

/** A timestamp in the browser's time zone to the second, with UTC on hover. */
export const Timestamp: React.FC<{ value: string | null | undefined; className?: string }> = ({ value, className = '' }) => (
    <span className={className} title={utcTitle(value)}>{formatTimestamp(value)}</span>
);

/// Renders the ACME `identifiers` field, which arrives either as a JSON array of
/// {type,value} objects (order/issuance events) or a plain domain string (challenge events).
function formatIdentifiers(raw: any): string {
    if (!raw) return '';
    if (typeof raw !== 'string') return String(raw);
    const s = raw.trim();
    if (s.startsWith('[')) {
        try {
            const arr = JSON.parse(s);
            if (Array.isArray(arr)) {
                return arr.map((i: any) => (typeof i === 'string' ? i : (i.value ?? i.Value ?? ''))).filter(Boolean).join(', ');
            }
        } catch { /* not JSON — fall through to raw */ }
    }
    return s;
}

const TABS = AUDIT_TABS;
/** Every tab's table card, for the one block the page keeps on every tab. */
const AUDIT_BLOCK_SETS = TABS.map((t) => tablePageCards(auditTabAsk(t)));
export type Tab = typeof TABS[number];

/** The tab as the page names it; the URL keeps `tab=Network` so older links still open it. */
export const tabLabel = (tab: Tab): string => (tab === 'Network' ? 'Request audit' : tab);

/** What the audit list keeps in the URL. Defaults stay out of the link. */
const QUERY_DEFAULTS: TableQueryValues = { page: '1', pageSize: '25', sort: '-timestamp', tab: 'General', from: '', to: '', caId: '', actionType: '', user: '', outcome: '', serial: '', target: '' };
const EXPORT_PAGE_SIZE = 500;
const EXPORT_MAX_ROWS = 50000;
const PAGE_SIZES = [25, 50, 100];

type Category = 'general' | 'protocol' | 'network';
function tabCategory(tab: Tab): Category {
    if (tab === 'General') return 'general';
    if (tab === 'Network') return 'network';
    return 'protocol';
}

const okFailBadge = (log: any) => <StatusBadge status={log.success ? 'active' : 'revoked'} label={log.success ? 'OK' : 'Failed'} />;
const networkBadge = (log: any) =>
    log.blocked ? <StatusBadge status="revoked" label="Blocked" />
        : log.statusCode >= 400 ? <StatusBadge status="expired" label={`${log.statusCode}`} />
            : <StatusBadge status="active" label={`${log.statusCode ?? 'OK'}`} />;

/** The actor of a General row: a link to the account for a reader who can open it, plain text otherwise; the system never links. */
const ActorCell: React.FC<{ log: any; canOpenUsers?: boolean }> = ({ log, canOpenUsers }) => {
    const actor = actorView(log);
    if (actor.userId && canOpenUsers) {
        return <Link to={`/users/${actor.userId}`} onClick={(e) => e.stopPropagation()} className="text-xs text-accent-ink hover:underline truncate">{actor.label}</Link>;
    }
    return <span className="text-xs text-ink truncate" title={actor.userId ?? undefined}>{actor.label}</span>;
};

/// <summary>
/// Builds the DataTable columns for the active audit tab. General (app), protocol (EST/SCEP/CMP/ACME)
/// and network entries have distinct shapes, so each gets a tailored column set. `canOpenUsers`
/// makes a General row's actor a link to the account's page.
/// </summary>
export function buildColumns(tab: Tab, opts: { canOpenUsers?: boolean } = {}): DataTableColumn<any>[] {
    const cat = tabCategory(tab);
    const timeCol: DataTableColumn<any> = { key: 'timestamp', header: 'Timestamp', card: 'fact', ...AUDIT_GENERAL_COLUMN_SIZES.timestamp, sortable: tab === 'General', sortValue: (l) => (l.timestamp ? new Date(l.timestamp) : null), exportValue: (l) => (l.timestamp ? new Date(l.timestamp).toISOString() : ''), render: (l) => <Timestamp value={l.timestamp} className="text-xs text-ink-muted" /> };

    if (cat === 'network') {
        return [
            timeCol,
            { key: 'status', header: 'Status', card: 'status', ...AUDIT_NETWORK_COLUMN_SIZES.status, truncate: false, exportValue: (l) => (l.blocked ? 'BLOCKED' : String(l.statusCode ?? '')), render: networkBadge },
            { key: 'sourceIp', header: 'Source IP', card: 'fact', ...AUDIT_NETWORK_COLUMN_SIZES.sourceIp, exportValue: (l) => l.sourceIp || '', render: (l) => <span className={`data-mono ${l.blocked ? 'text-crit' : 'text-ink'}`}>{l.sourceIp}</span> },
            { key: 'method', header: 'Method', ...AUDIT_NETWORK_COLUMN_SIZES.method, exportValue: (l) => l.httpMethod || '', render: (l) => <span className="text-xs text-ink-muted font-medium">{l.httpMethod}</span> },
            { key: 'path', header: 'Request Path', card: 'title', ...AUDIT_NETWORK_COLUMN_SIZES.path, exportValue: (l) => l.requestPath || '', render: (l) => <span className="text-xs text-ink-muted truncate">{l.requestPath}</span> },
            { key: 'protocol', header: 'Protocol', ...AUDIT_NETWORK_COLUMN_SIZES.protocol, truncate: false, exportValue: (l) => l.protocol || '', render: (l) => l.protocol ? <Tag label={l.protocol} /> : <span className="text-xs text-ink-muted">-</span> },
            { key: 'caLabel', header: 'CA', ...AUDIT_NETWORK_COLUMN_SIZES.caLabel, exportValue: (l) => l.caLabel || '', render: (l) => <span className="text-xs text-ink-muted truncate">{l.caLabel || '-'}</span> },
        ];
    }

    if (cat === 'protocol') {
        // ACME identifies subjects by domain (identifiers), not Subject DN — which is empty
        // for everything but issuance. Swap in an Identifiers column so ACME rows are legible.
        const subjectOrIdentifiers: DataTableColumn<any> = tab === 'ACME'
            ? { key: 'identifiers', header: 'Identifiers', card: 'fact', ...AUDIT_PROTOCOL_COLUMN_SIZES.identifiers, exportValue: (l) => formatIdentifiers(l.identifiers) || l.subjectDN || '', render: (l) => { const v = formatIdentifiers(l.identifiers) || l.subjectDN; return <span className="text-xs text-ink-muted truncate">{v || '-'}</span>; } }
            : { key: 'subjectDN', header: 'Subject DN', card: 'fact', ...AUDIT_PROTOCOL_COLUMN_SIZES.subjectDN, exportValue: (l) => l.subjectDN || '', render: (l) => <span className="text-xs text-ink-muted truncate">{l.subjectDN || '-'}</span> };
        return [
            timeCol,
            { key: 'status', header: 'Status', card: 'status', ...AUDIT_PROTOCOL_COLUMN_SIZES.status, truncate: false, exportValue: (l) => (l.success ? 'OK' : 'FAIL'), render: okFailBadge },
            { key: 'operation', header: 'Operation', card: 'title', ...AUDIT_PROTOCOL_COLUMN_SIZES.operation, exportValue: (l) => l.operation || l.messageType || '', render: (l) => <span className="text-xs text-ink">{l.operation || l.messageType || '-'}</span> },
            subjectOrIdentifiers,
            { key: 'serial', header: 'Serial', ...AUDIT_PROTOCOL_COLUMN_SIZES.serial, exportValue: (l) => l.certificateSerial || '', render: (l) => <span className="data-mono text-ink-muted truncate">{l.certificateSerial || '-'}</span> },
            { key: 'caLabel', header: 'CA', ...AUDIT_PROTOCOL_COLUMN_SIZES.caLabel, exportValue: (l) => l.caLabel || '', render: (l) => <span className="text-xs text-ink-muted truncate">{l.caLabel || '-'}</span> },
            ...(tab === 'MSAE' ? [
                { key: 'callerPrincipal', header: 'Caller', ...AUDIT_PROTOCOL_COLUMN_SIZES.callerPrincipal, exportValue: (l: any) => l.callerPrincipal || '', render: (l: any) => <span className="data-mono text-ink-muted truncate">{l.callerPrincipal || '-'}</span> },
                { key: 'realm', header: 'Realm', ...AUDIT_PROTOCOL_COLUMN_SIZES.realm, exportValue: (l: any) => l.realm || '', render: (l: any) => <span className="data-mono text-ink-muted truncate">{l.realm || '-'}</span> },
                { key: 'authMethod', header: 'Auth', ...AUDIT_PROTOCOL_COLUMN_SIZES.authMethod, exportValue: (l: any) => l.authMethod || '', render: (l: any) => <span className="text-xs text-ink-muted">{l.authMethod || '-'}</span> },
                // The refusal in one phrase; the drawer and the detail page carry the explanation and the fix.
                { key: 'why', header: 'Why', headerTitle: 'What the refusal means. Open the row for the explanation and the fix.', ...AUDIT_PROTOCOL_COLUMN_SIZES.why, exportValue: (l: any) => explainMsaeFailure(l)?.title || '', render: (l: any) => {
                    const why = explainMsaeFailure(l);
                    return why
                        ? <span title={why.explanation} className="text-xs text-warn truncate">{why.title}</span>
                        : <span className="text-xs text-ink-muted">-</span>;
                } },
            ] as DataTableColumn<any>[] : []),
        ];
    }

    // general (app)
    return [
        timeCol,
        { key: 'success', header: 'Status', card: 'status', ...AUDIT_GENERAL_COLUMN_SIZES.success, truncate: false, sortable: true, exportValue: (l) => (l.success ? 'OK' : 'FAIL'), render: okFailBadge },
        { key: 'actorUsername', header: 'Actor', card: 'fact', ...AUDIT_GENERAL_COLUMN_SIZES.actorUsername, sortable: true, exportValue: (l) => actorView(l).label, render: (l) => <ActorCell log={l} canOpenUsers={opts.canOpenUsers} /> },
        { key: 'actionType', header: 'Action', card: 'title', ...AUDIT_GENERAL_COLUMN_SIZES.actionType, sortable: true, exportValue: (l) => l.actionType || '', render: (l) => (
            <span className="text-xs truncate" title={l.actionType}>
                <span className="text-ink">{actionPlainName(l.actionType || '')}</span>{' '}
                <span className="data-mono text-[11px] text-ink-muted">{l.actionType}</span>
            </span>
        ) },
        { key: 'target', header: 'Target', ...AUDIT_GENERAL_COLUMN_SIZES.target, exportValue: (l) => targetText(l), render: (l) => <span className="text-xs text-ink-muted truncate" title={targetText(l) || undefined}>{targetDisplay(l)}</span> },
        { key: 'sourceIp', header: 'Source IP', ...AUDIT_GENERAL_COLUMN_SIZES.sourceIp, exportValue: (l) => l.sourceIp || '', render: (l) => <span className="data-mono text-ink-muted">{l.sourceIp || '-'}</span> },
    ];
}

/**
 * What an MSAE refusal means and what resolves it, rendered where the row lands. Null when the
 * row is not a refusal this console can explain, so callers can place it unconditionally.
 */
export const MsaeWhyNotice: React.FC<{ log: MsaeAuditRow; className?: string }> = ({ log, className = '' }) => {
    const { allows } = useScope();
    // Each fix's page is offered only to who may open it (linkGates.ts): the realm pages are a
    // system administrator's, templates and protocol settings a CA manager's.
    const why = explainMsaeFailure(log, { canOpenRealms: mayOpenPath(allows, realmBindingsPath(log.spaceId)) });
    if (!why) return null;
    return (
        <div className={`space-y-2 ${className}`}>
            <InlineNotice severity="warning" notice={{ title: why.title, detail: why.explanation, remediation: why.fix }} />
            {why.link && mayOpenPath(allows, why.link.path) && (
                <Link to={why.link.path}
                    className="inline-block px-3 py-1.5 text-xs font-medium rounded border border-warn/40 bg-warn-soft text-warn hover:bg-warn/15 transition-colors">
                    {why.link.label}
                </Link>
            )}
        </div>
    );
};

/** True when a row came from the MSAE audit table: the tab says so, or the row carries MSAE-only columns. */
function isMsaeRow(log: any, tab?: Tab): boolean {
    return tab ? tab === 'MSAE' : (log != null && typeof log === 'object' && ('authMethod' in log || 'callerPrincipal' in log));
}

const DRAWER_OWN: ReadonlySet<string> = new Set(['timestamp', 'success', 'actorusername']);

/** The Outcome field of a row that has one: an OK or Failed badge. */
export const OutcomeField: React.FC<{ log: any }> = ({ log }) =>
    typeof log?.success === 'boolean' ? <DetailField label="Outcome" value={okFailBadge(log)} /> : null;

/** The Actor field of a General row: the account linked when the reader can open it, "system" never linked. */
const ActorField: React.FC<{ log: any }> = ({ log }) => {
    const { allows } = useScope();
    if (!('actorUsername' in log) && !('actorUserId' in log)) return null;
    return <DetailField label="Actor" value={<ActorCell log={log} canOpenUsers={allows(USER_MANAGE)} />} />;
};

/* read-only drawer — every populated field, JSON details as nested rows; an MSAE refusal is explained first */
export const AuditDrawer: React.FC<{ log: any; tab?: Tab }> = ({ log, tab }) => (
    <div className="text-sm">
        {isMsaeRow(log, tab) && <MsaeWhyNotice log={log} className="mb-3" />}
        <DetailField label="Timestamp" value={<Timestamp value={log.timestamp} />} />
        <OutcomeField log={log} />
        <ActorField log={log} />
        <AuditFields log={log} omit={'actorUsername' in log || 'actorUserId' in log ? DRAWER_OWN : new Set(['timestamp', 'success'])} />
    </div>
);

function downloadText(text: string, filename: string) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8;' }));
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
}

const AuditLogs: React.FC = () => {
    // Tab, page, sort and filters live in the URL (see useTableQuery).
    const [q, setQ] = useTableQuery('audit', QUERY_DEFAULTS);
    const activeTab: Tab = (TABS as readonly string[]).includes(q.tab) ? (q.tab as Tab) : 'General';
    const page = Math.max(1, parseInt(q.page, 10) || 1);
    const pageSize = PAGE_SIZES.includes(parseInt(q.pageSize, 10)) ? parseInt(q.pageSize, 10) : 25;
    const sort = parseSort(q.sort);
    const { from: dateFrom, to: dateTo } = q;
    // A bookmark may carry a retired spelling of an action; the list offers the current one.
    const filterActionType = currentActionName(q.actionType);
    const { can } = useAuth();
    const { showToast } = useToast();
    const [logs, setLogs] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [totalPages, setTotalPages] = useState(1);
    const [totalCount, setTotalCount] = useState(0);
    const [routineHidden, setRoutineHidden] = useState<number | null>(null);
    // Typed filters reach the URL after a pause.
    const [filterUser, setFilterUser] = useState(q.user);
    useEffect(() => {
        const t = setTimeout(() => { if (filterUser !== q.user) setQ({ user: filterUser }); }, 700);
        return () => clearTimeout(t);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [filterUser]);
    useEffect(() => { setFilterUser(q.user); }, [q.user]);
    const [filterTarget, setFilterTarget] = useState(q.target);
    useEffect(() => {
        const t = setTimeout(() => { if (filterTarget !== q.target) setQ({ target: filterTarget }); }, 700);
        return () => clearTimeout(t);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [filterTarget]);
    useEffect(() => { setFilterTarget(q.target); }, [q.target]);
    // A revoked serial, looked for among the records that carry serials, also inside a batch record.
    const [filterSerial, setFilterSerial] = useState(q.serial);
    useEffect(() => {
        const t = setTimeout(() => { if (filterSerial !== q.serial) setQ({ serial: filterSerial }); }, 700);
        return () => clearTimeout(t);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [filterSerial]);
    useEffect(() => { setFilterSerial(q.serial); }, [q.serial]);
    // The sidebar scope pins the CA filter; the select below is locked while it does.
    const { caId: scopeCaId, caQuery, scope, allows } = useScope();
    const scopeLocked = !!scopeCaId;
    const filterCaId = q.caId;
    // Only a change of scope clears the pin, so a deep link with ?caId= survives the first render.
    const wasLocked = useRef(scopeLocked);
    useEffect(() => {
        if (scopeLocked && q.caId !== scopeCaId) setQ({ caId: scopeCaId! });
        else if (!scopeLocked && wasLocked.current && q.caId) setQ({ caId: '' });
        wasLocked.current = scopeLocked;
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [scopeLocked, scopeCaId]);
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [knownActionTypes, setKnownActionTypes] = useState<string[]>([]);
    // "Hide routine" is a view choice kept per browser, like the table's columns; on by default.
    const [viewPrefs, setViewPrefs] = useTablePrefs('audit:view', { hideRoutine: true });
    const [routineRules, setRoutineRules] = useState<RoutineRule[]>([]);
    const leaveOutRoutine = activeTab === 'General' && hidesRoutine(viewPrefs.hideRoutine, filterActionType, routineRules);
    const askedForRoutineAction = activeTab === 'General' && viewPrefs.hideRoutine && !!filterActionType && routineActions(routineRules).has(filterActionType);

    // Every action the server can record, for the Action filter.
    useEffect(() => {
        apiGet<string[]>('/api/v1/admin/audit/action-types')
            .then((names) => setKnownActionTypes(Array.isArray(names) ? names : []))
            .catch(() => { /* the filter then offers only "Any" */ });
    }, []);

    // The rows the server counts as routine, for the toggle's wording.
    useEffect(() => {
        apiGet<RoutineRule[]>('/api/v1/admin/audit/routine')
            .then((rules) => setRoutineRules(Array.isArray(rules) ? rules : []))
            .catch(() => { /* the toggle still works; the server applies its own rules */ });
    }, []);

    // Fetch CAs for the filter dropdown
    useEffect(() => {
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => {
                const cas = Array.isArray(data) ? data : (data.items || data.authorities || []);
                const flat: any[] = [];
                const flatten = (list: any[]) => {
                    for (const ca of list) {
                        flat.push(ca);
                        if (ca.children) flatten(ca.children);
                    }
                };
                flatten(cas);
                setAuthorities(flat);
            })
            .catch(() => {
                // Non-critical — filter just won't show CAs
            });
    }, []);

    // Raised by the table's Refresh button and its auto-refresh: the same load, asked for again.
    const [refreshTick, setRefreshTick] = useState(0);

    /** The query of the current view; `everything` keeps only the scope, for an export of every General row. */
    const buildParams = (everything = false): URLSearchParams => {
        const params = new URLSearchParams();
        const caId = everything && !scopeLocked ? '' : filterCaId;
        if (caId) params.set('caId', caId);
        else { const scoped = caQuery(); if (scoped.startsWith('?spaceId=')) params.set('spaceId', decodeURIComponent(scoped.slice('?spaceId='.length))); }
        if (everything) return params;
        const from = rangeParam(dateFrom, 'from');
        const to = rangeParam(dateTo, 'to');
        if (from) params.set('from', from);
        if (to) params.set('to', to);
        if (activeTab === 'General') {
            if (filterActionType) params.set('actionType', filterActionType);
            if (q.user.trim()) params.set('actorContains', q.user.trim());
            if (q.target.trim()) params.set('targetContains', q.target.trim());
            if (q.outcome) params.set('success', q.outcome === 'ok' ? 'true' : 'false');
            if (q.serial.trim()) params.set('revokedSerial', q.serial.trim());
            if (leaveOutRoutine) params.set('excludeRoutine', 'true');
            if (q.sort) params.set('sort', q.sort);
        }
        return params;
    };

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);

        const params = buildParams();
        params.set('page', String(page));
        params.set('pageSize', String(pageSize));
        const path = activeTab === 'General'
            ? `/api/v1/admin/audit?${params}`
            : `/api/v1/admin/audit/${activeTab.toLowerCase()}?${params}`;

        apiGet<any>(path)
            .then((data) => {
                if (cancelled) return;
                const items = Array.isArray(data) ? data : (data.items || []);
                const total = data.totalPages || Math.ceil((data.total || data.totalCount || items.length) / pageSize) || 1;
                setLogs(items);
                setTotalPages(total);
                setTotalCount(data.total ?? data.totalCount ?? items.length);
                setRoutineHidden(typeof data?.routineHidden === 'number' ? data.routineHidden : null);
                setLoading(false);
            })
            .catch((err) => {
                if (!cancelled) {
                    setError(errorNotice(err, 'Failed to load audit logs'));
                    setLoading(false);
                }
            });

        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [activeTab, page, pageSize, dateFrom, dateTo, filterCaId, filterActionType, q.user, q.target, q.outcome, q.serial, q.sort, leaveOutRoutine, caQuery, refreshTick]);

    // Export of the General log, page by page from the server, so it is not limited to the rows on screen.
    const [exporting, setExporting] = useState<'view' | 'everything' | null>(null);
    const exportGeneral = async (everything: boolean) => {
        setExporting(everything ? 'everything' : 'view');
        try {
            const params = buildParams(everything);
            params.set('pageSize', String(EXPORT_PAGE_SIZE));
            const rows: any[] = [];
            let pages = 1;
            for (let n = 1; n <= pages && rows.length < EXPORT_MAX_ROWS; n++) {
                params.set('page', String(n));
                const data = await apiGet<any>(`/api/v1/admin/audit?${params}`);
                rows.push(...(data.items ?? []));
                pages = data.totalPages || 1;
            }
            const capped = rows.length >= EXPORT_MAX_ROWS;
            const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
            downloadText(generalCsv(rows.slice(0, EXPORT_MAX_ROWS)), `audit-general-${everything ? 'everything' : 'view'}-${stamp}.csv`);
            showToast(capped ? 'warning' : 'success', capped
                ? `Exported the newest ${EXPORT_MAX_ROWS.toLocaleString('en-US')} rows; more match. Narrow the date range and export again for the rest.`
                : `Exported ${rows.length.toLocaleString('en-US')} row(s)${everything ? ', every General row this scope can see' : ' of this view'}.`);
        } catch (err) {
            showToast('error', errorNotice(err, 'Export failed') ?? 'Export failed');
        } finally {
            setExporting(null);
        }
    };

    const handleTabChange = (tab: Tab) => setQ({ tab, sort: QUERY_DEFAULTS.sort });

    /** The current filter as a saved view sees it: tab, filters and sort, never the page. */
    const currentView = viewQuery(q, QUERY_DEFAULTS);
    const applyView = (view: string) => {
        const params = new URLSearchParams(view);
        const next: Partial<TableQueryValues> = {};
        for (const key of Object.keys(QUERY_DEFAULTS)) if (key !== 'page') next[key] = params.get(key) ?? QUERY_DEFAULTS[key];
        setQ(next);
    };

    const canOpenUsers = allows(USER_MANAGE);
    const columns = useMemo(() => buildColumns(activeTab, { canOpenUsers }), [activeTab, canOpenUsers]);
    const now = new Date();
    const quick = activeQuickRange(dateFrom, dateTo, now);
    const generalFilters = activeTab === 'General' && !!(filterActionType || q.user || q.target || q.serial || q.outcome);
    const anyFilter = !!(dateFrom || dateTo || (!scopeLocked && filterCaId) || generalFilters);
    const general = activeTab === 'General';
    // Range, Action and User stay in the bar; the rest sit under More filters, whose button counts those set.
    const [moreOpen, setMoreOpen] = useState(false);
    const moreCount = moreFiltersCount({
        caId: filterCaId, scopeLocked, from: dateFrom, to: dateTo, quickRange: quick !== null, general,
        outcome: q.outcome, target: q.target, serial: q.serial,
    });

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading, the integrity line and the tabs above it (TablePage),
                in one block for every tab, so none of them moves when the tab changes. */}
            <TablePage ask={tableAskWidth(columns, { open: true, tick: true })} blockSets={AUDIT_BLOCK_SETS} header={(<>
            <h1 className="text-xl font-semibold text-ink">Audit Logs</h1>

            <IntegrityLine />

            {/* Tabs */}
            <div className="tab-strip">
                {TABS.map((tab) => (
                    <button
                        key={tab}
                        onClick={() => handleTabChange(tab)}
                        className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${activeTab === tab
                            ? 'text-accent-ink border-accent'
                            : 'text-ink-muted border-transparent hover:text-ink'
                            }`}
                    >
                        {tabLabel(tab)}
                    </button>
                ))}
            </div>
            </>)}>
            <DataTable<any>
                width="full"
                above={(
                    <div className="space-y-4 sm:space-y-6">
                        {/* Filters. Range, Action and User are in the bar; the rest under More filters. The CA is
                            offered only while the scope does not already name one; the action, outcome, user and
                            target filters exist on the General log only. */}
                        <FilterBar>
                            <FilterField label="Range">
                                <div className="flex items-center gap-1" role="group" aria-label="Quick ranges">
                                    {QUICK_RANGES.map((r) => (
                                        <button key={r.key} type="button" aria-pressed={quick === r.key}
                                            onClick={() => setQ({ from: quickRangeFrom(r.key, new Date()), to: '' })}
                                            className={`px-2 py-1.5 text-xs rounded border transition-colors ${quick === r.key ? 'border-accent text-accent-ink bg-raised' : 'border-line-strong text-ink-muted bg-raised hover:bg-hover hover:text-ink'}`}>
                                            {r.label}
                                        </button>
                                    ))}
                                </div>
                            </FilterField>
                            {general && (
                                <>
                                    <FilterField label="Action">
                                        <ActionPicker value={filterActionType} names={knownActionTypes} onChange={(name) => setQ({ actionType: name })} />
                                    </FilterField>
                                    <FilterField label="User">
                                        <input type="text" value={filterUser} maxLength={255} onChange={(e) => setFilterUser(e.target.value)} placeholder="Part of a username"
                                            title="Matches part of the actor's username, in any case." className={`${filterControlClass} w-40`} />
                                    </FilterField>
                                </>
                            )}
                            <button type="button" onClick={() => setMoreOpen((v) => !v)} aria-expanded={moreOpen}
                                className="px-3 py-2 text-sm rounded border transition-colors bg-raised text-ink border-line-strong hover:bg-hover">
                                {moreFiltersLabel(moreOpen, moreCount)}
                            </button>
                            {anyFilter && (
                                <button
                                    onClick={() => { setFilterUser(''); setFilterSerial(''); setFilterTarget(''); setQ({ from: '', to: '', caId: scopeCaId ?? '', actionType: '', user: '', outcome: '', serial: '', target: '' }); }}
                                    className="px-3 py-2 text-sm text-ink-muted hover:text-ink transition-colors"
                                >
                                    Clear filters
                                </button>
                            )}
                        </FilterBar>

                        {moreOpen && (
                            <div className="bg-raised border border-line rounded-lg p-4">
                                <FilterBar>
                                    {!scopeLocked && (
                                        <FilterField label="CA">
                                            <select value={filterCaId} onChange={(e) => setQ({ caId: e.target.value })} className={filterControlClass}>
                                                <option value="">All CAs</option>
                                                {authorities.map((ca) => (
                                                    <option key={ca.id} value={ca.id}>{ca.label || ca.commonName || ca.id}</option>
                                                ))}
                                            </select>
                                        </FilterField>
                                    )}
                                    <FilterField label="From">
                                        <input type="datetime-local" value={toInputValue(dateFrom, 'from')} onChange={(e) => setQ({ from: e.target.value })} className={filterControlClass}
                                            title="Your browser's time zone. A time to the minute includes that whole minute." />
                                    </FilterField>
                                    <FilterField label="To">
                                        <input type="datetime-local" value={toInputValue(dateTo, 'to')} onChange={(e) => setQ({ to: e.target.value })} className={filterControlClass}
                                            title="Your browser's time zone. The minute shown is included; leave empty for up to now." />
                                    </FilterField>
                                    {general && (
                                        <>
                                            <FilterField label="Outcome">
                                                <select value={q.outcome} onChange={(e) => setQ({ outcome: e.target.value })} className={filterControlClass}>
                                                    <option value="">Any</option>
                                                    <option value="ok">OK</option>
                                                    <option value="failed">Failed</option>
                                                </select>
                                            </FilterField>
                                            <FilterField label="Target contains">
                                                <input type="text" value={filterTarget} maxLength={255} onChange={(e) => setFilterTarget(e.target.value)} placeholder="Id, serial or type"
                                                    title="Matches part of the target's id or type, in any case. A serial is found with or without separators."
                                                    className={`${filterControlClass} w-44 data-mono`} />
                                            </FilterField>
                                            <FilterField label="Revoked serial">
                                                <input type="text" value={filterSerial} onChange={(e) => setFilterSerial(e.target.value)} placeholder="Hex serial"
                                                    title="Finds the records that restored a revocation from the signer's journal or recorded a serial without its certificate, also where one record carries many serials."
                                                    className={`${filterControlClass} w-44 data-mono`} />
                                            </FilterField>
                                            <FilterField label="View">
                                                <label className="inline-flex items-center gap-2 py-1.5 text-sm text-ink cursor-pointer select-none"
                                                    title="Leaves out successful scheduler, hub, backup-list and session-refresh rows. A failure is never hidden, and nothing is removed from the log.">
                                                    <input type="checkbox" checked={viewPrefs.hideRoutine} onChange={(e) => setViewPrefs({ ...viewPrefs, hideRoutine: e.target.checked })}
                                                        className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                                                    Hide routine
                                                </label>
                                            </FilterField>
                                        </>
                                    )}
                                </FilterBar>
                            </div>
                        )}

                        {general && (leaveOutRoutine || askedForRoutineAction || anyFilter) && (
                            <div className="space-y-1">
                                {leaveOutRoutine && (
                                    <FieldHint tone="info">
                                        {routineHidden != null && routineHidden > 0
                                            ? `${routineHidden.toLocaleString('en-US')} routine row${routineHidden === 1 ? '' : 's'} hidden: successful scheduler, hub, backup-list and session-refresh rows. They stay recorded; Export everything includes them.`
                                            : 'Hide routine is on: successful scheduler, hub, backup-list and session-refresh rows are left out. None match these filters now.'}
                                        {' '}
                                        <button type="button" onClick={() => setViewPrefs({ ...viewPrefs, hideRoutine: false })} className="underline hover:text-ink">Show them</button>.
                                        {can(Capabilities.SystemManage) && (
                                            <>
                                                {' '}View only; request recording is set in{' '}
                                                <Link to="/settings?tab=Logging" className="underline hover:text-ink">Settings, Logging, Request audit</Link>.
                                            </>
                                        )}
                                    </FieldHint>
                                )}
                                {askedForRoutineAction && (
                                    <FieldHint tone="info">Routine rows are shown because the Action filter asks for {filterActionType}, which is one of the routine actions.</FieldHint>
                                )}
                                {anyFilter && (
                                    <FieldHint>Filters narrow this view and Export CSV. Export everything ignores them and takes every General row this scope can see.</FieldHint>
                                )}
                            </div>
                        )}

                        <SavedViews tableId="audit" current={currentView} onApply={applyView} />
                    </div>
                )}
                key={activeTab}
                tableId={`audit-${activeTab.toLowerCase()}`}
                title={`${tabLabel(activeTab)} Audit Logs`}
                rows={logs}
                rowKey={(l) => l.id || `${l.timestamp}-${l.actionType || l.operation || l.messageType || ''}`}
                loading={loading}
                error={error}
                empty={scopeCaId ? `No audit entries in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No audit entries found'}
                columns={columns}
                selectable
                exportFileName={`audit-${activeTab.toLowerCase()}`}
                onExport={general ? () => exportGeneral(false) : undefined}
                exporting={general ? exporting === 'view' : undefined}
                toolbarAction={general ? (<>
                    {leaveOutRoutine && routineHidden != null && (
                        <span className="text-xs text-info" title="Successful routine rows matching these filters, left out by Hide routine">
                            {routineHidden.toLocaleString('en-US')} routine hidden
                        </span>
                    )}
                    <button type="button" onClick={() => exportGeneral(true)} disabled={exporting != null}
                        title="Every General row this scope can see, ignoring the filters and Hide routine (CSV)"
                        className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors disabled:opacity-50">
                        {exporting === 'everything' ? 'Exporting…' : 'Export everything'}
                    </button>
                </>) : undefined}
                onRefresh={() => setRefreshTick((t) => t + 1)}
                renderDrawer={(l) => <AuditDrawer log={l} tab={activeTab} />}
                drawerTitle={(l) => (l.actionType ? actionPlainName(l.actionType) : null) || l.operation || l.messageType || (l.requestPath ? `${l.httpMethod} ${l.requestPath}` : 'Audit entry')}
                detailPath={(l) => `/audit/${activeTab.toLowerCase()}/${l.id}`}
                sort={general ? sort : null}
                onSortChange={general ? (next) => setQ({ sort: formatSort(next) || QUERY_DEFAULTS.sort }) : undefined}
                page={page}
                pageSize={pageSize}
                totalPages={totalPages}
                totalCount={totalCount}
                onPageChange={(n) => setQ({ page: String(n) })}
                pageSizeOptions={PAGE_SIZES}
                onPageSizeChange={(n) => setQ({ pageSize: String(n), page: '1' })}
            />
            </TablePage>
        </div>
    );
};

export default AuditLogs;
