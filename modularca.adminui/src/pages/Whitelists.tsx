import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { Capabilities, StepUpOps } from '@shared/generated';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { ChipListInput } from '@shared/components/ChipListInput';
import { invalidItems } from '@shared/components/chipList';
import { validateIpOrCidr } from '@shared/validators';
import { TourHeading } from '../components/tour/WalkthroughButton';
import { useAuth } from '../context/AuthContext';
import AuditTable from '../components/AuditTable';
import { IpAccessSwitchCard, type IpAccessSwitch } from '../components/IpAccessSwitchCard';
import { IpAccessTestBox } from '../components/IpAccessTestBox';
import { RULE_COLUMN_SIZES, whitelistsCards } from './whitelistsLayout';
import { CardLayout } from '@shared/components/CardLayout';
import { LockoutWarning, useCallerAddress, useLockoutConfirm, useLockoutPreview, type LockoutChange } from '../components/IpAccessLockout';
import {
    BUILT_IN_BADGE, OPEN_TO_EVERY_ADDRESS, PAGE_TITLE, PRECEDENCE_LINE, PRECEDENCE_STEPS, SCOPE_ORDER, appliesTo, cidrSummary, enforcementState, inOpenArea,
    openAreas, rulePaths, ruleStatus, scopeLabel, sendWithLockoutAck, warnsOpen, type AccessScope,
} from './ipAccessLists';

/// <summary>
/// One IP access list rule as the admin whitelist API returns it (WhitelistEntity).
/// </summary>
interface AccessRule {
    id: string;
    name: string;
    description: string | null;
    scope: AccessScope;
    certificateAuthorityId: string | null;
    protocol: string | null;
    cidrs: string[];
    isEnabled: boolean;
    isSystemDefault: boolean;
    createdAt: string;
    updatedAt: string;
}

/** The scopes a new rule can take. Public is seeded and edited, not created: the server refuses it on create. */
const CREATE_SCOPES: AccessScope[] = ['System', 'Setup', 'Admin', 'Auth', 'Api', 'ShortUrl', 'Ca', 'Protocol'];
const PROTOCOLS = ['ACME', 'EST', 'SCEP', 'CMP', 'MSAE', 'OCSP', 'TSA', 'CRL', 'CA'];

/** One entry: an address or a CIDR range. The matcher tolerates host bits (10.0.0.1/8). */
const validateCidr = (value: string) => validateIpOrCidr(value);

function formatDate(d: string | null): string {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', {
        year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    });
}

interface FormState {
    name: string;
    description: string;
    scope: AccessScope;
    certificateAuthorityId: string;
    protocol: string;
    cidrs: string[];
    isEnabled: boolean;
}

const emptyForm: FormState = {
    name: '', description: '', scope: 'System', certificateAuthorityId: '', protocol: '', cidrs: [], isEnabled: true,
};

/** The create body for a form, as POST /api/v1/admin/whitelists and the lock-out check take it. */
function createBody(form: FormState) {
    return {
        name: form.name.trim(),
        description: form.description.trim() || null,
        scope: form.scope,
        certificateAuthorityId: form.scope === 'Ca' ? form.certificateAuthorityId || null
            : form.scope === 'Protocol' && form.certificateAuthorityId ? form.certificateAuthorityId : null,
        protocol: form.scope === 'Protocol' ? form.protocol || null : null,
        cidrs: form.cidrs,
        isEnabled: form.isEnabled,
    };
}

/**
 * "+N more" after the first addresses: a button that shows the rest on hover and on keyboard
 * focus, and reads them to a screen reader through aria-describedby. The list is placed against
 * the window, so the table's scrolling box does not clip it; a click does not expand the row.
 * While hidden, the list stays inside the cell's box, so a cut-off cell does not widen the page.
 */
const MoreAddresses: React.FC<{ rest: string[] }> = ({ rest }) => {
    const id = React.useId();
    const [at, setAt] = useState<{ top: number; left: number } | null>(null);
    const show = (e: React.SyntheticEvent<HTMLButtonElement>) => {
        const box = e.currentTarget.getBoundingClientRect();
        setAt({ top: box.bottom + 4, left: Math.max(8, Math.min(box.left, window.innerWidth - 248)) });
    };
    const hide = () => setAt(null);
    return (
        <span className="relative">
            <button type="button" aria-describedby={id} onMouseEnter={show} onMouseLeave={hide} onFocus={show} onBlur={hide}
                onClick={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === 'Escape') hide(); }}
                className="font-sans text-ink-muted underline decoration-dotted underline-offset-2 hover:text-ink rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-accent">
                +{rest.length} more
            </button>
            <span role="tooltip" id={id} style={at ? { top: at.top, left: at.left } : undefined}
                className={at ? 'fixed z-50 w-60 max-h-72 overflow-y-auto rounded-md border border-line bg-raised px-3 py-2 data-mono text-xs text-ink shadow-lg' : 'sr-only'}>
                {rest.map((c) => <span key={c} className="block">{c}</span>)}
            </span>
        </span>
    );
};

/**
 * The address list of a rule in a few words, amber when it blocks everyone, and amber "Open to
 * every address" for an enabled admin, setup or Everything else rule that admits any address.
 */
const CidrCell: React.FC<{ cidrs: string[]; openWarn?: boolean }> = ({ cidrs, openWarn }) => {
    const summary = cidrSummary(cidrs);
    if (summary.kind === 'none') return <span className="text-warn font-medium">{summary.text}</span>;
    if (summary.kind === 'any') {
        return openWarn
            ? <span className="text-warn font-medium">{OPEN_TO_EVERY_ADDRESS}</span>
            : <span className="text-ink">{summary.text}</span>;
    }
    return (
        <span className="font-mono text-xs text-ink">
            {summary.shown.join(', ')}
            {summary.more > 0 && <>{' '}<MoreAddresses rest={summary.rest} /></>}
        </span>
    );
};

/// <summary>
/// IP Access Lists (route /whitelists): the enforcement state and the caller's own address, the
/// master switch and exempt paths for system administrators, the rules with their addresses, and
/// a box that tests an address against the live rules. A change that would refuse the caller's
/// own address on the admin console or sign-in is warned about while edited and, refused by the
/// server, offered again behind a "Save anyway" confirmation.
/// </summary>
const Whitelists: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const { can } = useAuth();
    const isSystemAdmin = can(Capabilities.SystemManage);
    const { confirmLockout, lockoutModal } = useLockoutConfirm();

    const [rules, setRules] = useState<AccessRule[]>([]);
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const refresh = useCallback(() => setRefreshTrigger((t) => t + 1), []);
    const { caller, failed: callerFailed } = useCallerAddress(refreshTrigger);

    const [switchValue, setSwitchValue] = useState<IpAccessSwitch | null>(null);
    const [switchError, setSwitchError] = useState<NoticeInput | null>(null);

    const [showModal, setShowModal] = useState(false);
    const [form, setForm] = useState<FormState>(emptyForm);
    const [formError, setFormError] = useState<NoticeInput | null>(null);
    const [saving, setSaving] = useState(false);

    const [confirmToggle, setConfirmToggle] = useState<{ rows: AccessRule[]; enabled: boolean } | null>(null);
    const [confirmBulk, setConfirmBulk] = useState<AccessRule[] | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>('/api/v1/admin/whitelists'),
            apiGet<any>('/api/v1/admin/authorities').catch(() => []),
        ])
            .then(([wlData, authData]) => {
                if (cancelled) return;
                setRules(Array.isArray(wlData) ? wlData : wlData.items || wlData.whitelists || []);
                const cas = Array.isArray(authData) ? authData : authData.items || authData.authorities || [];
                const flat: any[] = [];
                const flatten = (list: any[]) => { for (const ca of list) { flat.push(ca); if (ca.children && Array.isArray(ca.children)) flatten(ca.children); } };
                flatten(cas);
                setAuthorities(flat);
                setLoading(false);
            })
            .catch((err) => {
                if (!cancelled) { setError(errorNotice(err, 'The IP access list rules could not be loaded.')); setLoading(false); }
            });
        return () => { cancelled = true; };
    }, [refreshTrigger]);

    useEffect(() => {
        if (!isSystemAdmin) return;
        let cancelled = false;
        apiGet<any>('/api/v1/admin/config', { toast: false })
            .then((c) => {
                if (cancelled) return;
                const ip = c?.ipWhitelist ?? {};
                setSwitchValue({ enabled: ip.enabled ?? true, exemptPaths: Array.isArray(ip.exemptPaths) ? ip.exemptPaths : [] });
                setSwitchError(null);
            })
            .catch((err) => { if (!cancelled) setSwitchError(errorNotice(err, 'The master switch could not be read.')); });
        return () => { cancelled = true; };
    }, [isSystemAdmin, refreshTrigger]);

    const enforcing = caller?.enforcing ?? switchValue?.enabled ?? true;

    const caNameById = useCallback((caId: string | null | undefined): string => {
        if (!caId) return '-';
        const ca = authorities.find((a) => a.id === caId || a.certificateId === caId);
        if (!ca) return caId.substring(0, 8);
        return ca.label || ca.name || ca.commonName || caId.substring(0, 8);
    }, [authorities]);
    const caLabels = useMemo(() => authorities.map((a) => a.label).filter((l): l is string => typeof l === 'string' && l.length > 0), [authorities]);

    const openCreate = () => { setForm(emptyForm); setFormError(null); setShowModal(true); };
    const closeModal = () => { setShowModal(false); setForm(emptyForm); setFormError(null); };

    const formReady = form.name.trim().length > 0 && invalidItems(form.cidrs, validateCidr).length === 0
        && (form.scope !== 'Ca' || !!form.certificateAuthorityId) && (form.scope !== 'Protocol' || !!form.protocol);
    const createPreview = useLockoutPreview(showModal && formReady ? { create: createBody(form) } : null);

    const validateForm = (): boolean => {
        if (!form.name.trim()) { setFormError('Name is required.'); return false; }
        if (form.scope === 'Ca' && !form.certificateAuthorityId) { setFormError('Certificate Authority is required for a rule on one CA.'); return false; }
        if (form.scope === 'Protocol' && !form.protocol) { setFormError('Protocol is required for a protocol rule.'); return false; }
        const bad = invalidItems(form.cidrs, validateCidr);
        if (bad.length > 0) { setFormError(`Fix the CIDRs marked invalid: ${bad.join(', ')}`); return false; }
        setFormError(null);
        return true;
    };

    const handleSave = async () => {
        if (!validateForm()) return;
        setSaving(true);
        try {
            const body = createBody(form);
            const outcome = await sendWithLockoutAck(
                (ack) => apiPostWithMfa('/api/v1/admin/whitelists', ack ? { ...body, acknowledgeLockout: true } : body,
                    requireStepUp, StepUpOps.CreateWhitelist, undefined, { toast: false }),
                confirmLockout);
            if (!outcome.sent) return;
            showToast('success', 'Access list rule created');
            closeModal();
            refresh();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setFormError(errorNotice(err, 'The rule could not be saved.'));
        } finally {
            setSaving(false);
        }
    };

    const toggleTargets = confirmToggle ? confirmToggle.rows.filter((r) => r.isEnabled !== confirmToggle.enabled) : [];
    const togglePreview = useLockoutPreview(confirmToggle && toggleTargets.length
        ? { setEnabledIds: toggleTargets.map((r) => r.id), setEnabled: confirmToggle.enabled } as LockoutChange : null);
    const deleteIds = confirmBulk ? confirmBulk.filter((w) => !w.isSystemDefault).map((w) => w.id) : [];
    const deletePreview = useLockoutPreview(deleteIds.length ? { deleteIds } : null);

    /// <summary>
    /// Enables or disables the selected rules with one step-up through bulk-set-enabled. Rows
    /// already in the target state are left out.
    /// </summary>
    const bulkSetEnabled = async (rows: AccessRule[], enabled: boolean) => {
        const targets = rows.filter((wl) => wl.isEnabled !== enabled);
        if (targets.length === 0) { showToast('info', `All selected are already ${enabled ? 'enabled' : 'disabled'}.`); return; }
        const acknowledged = !!togglePreview?.locksOut;
        try {
            const ids = targets.map((wl) => wl.id);
            const outcome = await sendWithLockoutAck(
                (ack) => apiPostWithMfa<any>('/api/v1/admin/whitelists/bulk-set-enabled', { ids, enabled, ...(ack ? { acknowledgeLockout: true } : {}) },
                    requireStepUp, StepUpOps.UpdateWhitelist, undefined, { toast: false }),
                confirmLockout, acknowledged);
            if (outcome.sent) {
                const updated = outcome.value?.updated ?? ids.length;
                showToast('success', `${enabled ? 'Enabled' : 'Disabled'} ${updated} rule${updated !== 1 ? 's' : ''}.`);
            }
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to update');
        }
        refresh();
    };

    const performBulkDelete = async () => {
        if (!confirmBulk) return;
        setConfirmLoading(true);
        const acknowledged = !!deletePreview?.locksOut;
        try {
            const ids = confirmBulk.filter((w) => !w.isSystemDefault).map((w) => w.id);
            if (ids.length === 0) { showToast('info', 'Only built-in rules selected, so nothing was deleted.'); return; }
            const outcome = await sendWithLockoutAck(
                (ack) => apiPostWithMfa<any>('/api/v1/admin/whitelists/bulk-delete', { ids, ...(ack ? { acknowledgeLockout: true } : {}) },
                    requireStepUp, StepUpOps.DeleteWhitelist, undefined, { toast: false }),
                confirmLockout, acknowledged);
            if (outcome.sent) {
                const deleted = outcome.value?.deleted ?? ids.length;
                showToast('success', `Deleted ${deleted} rule${deleted !== 1 ? 's' : ''}.`);
                refresh();
            }
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to delete');
        } finally {
            setConfirmLoading(false);
            setConfirmBulk(null);
        }
    };

    const sorted = useMemo(() => {
        const order = (s: string) => { const i = SCOPE_ORDER.indexOf(s as AccessScope); return i < 0 ? SCOPE_ORDER.length : i; };
        return [...rules].sort((a, b) => {
            const ds = order(a.scope) - order(b.scope);
            return ds !== 0 ? ds : a.name.localeCompare(b.name);
        });
    }, [rules]);

    const anyCa = rules.some((r) => !!r.certificateAuthorityId);
    const open = useMemo(() => openAreas(rules), [rules]);

    const columns: DataTableColumn<AccessRule>[] = [
        {
            key: 'name', header: 'Name', ...RULE_COLUMN_SIZES.name, truncate: false, sortable: true,
            exportValue: (wl) => wl.name,
            render: (wl) => (
                <div className="min-w-0">
                    <div className="flex items-center gap-2">
                        <span className="text-ink font-medium truncate">{wl.name}</span>
                        {wl.isSystemDefault && (
                            <span className="px-1.5 py-0.5 text-[10px] bg-sunken text-ink-muted border border-line-strong rounded shrink-0">{BUILT_IN_BADGE}</span>
                        )}
                    </div>
                    {wl.description && <div className="text-xs text-ink-muted truncate">{wl.description}</div>}
                </div>
            ),
        },
        { key: 'appliesTo', header: 'Applies to', ...RULE_COLUMN_SIZES.appliesTo, sortable: true, truncate: false,
            sortValue: (wl) => SCOPE_ORDER.indexOf(wl.scope), exportValue: (wl) => appliesTo(wl),
            render: (wl) => <span className="text-ink">{appliesTo(wl)}</span> },
        ...(anyCa ? [{ key: 'ca', header: 'CA', ...RULE_COLUMN_SIZES.ca, sortable: true,
            exportValue: (wl: AccessRule) => (wl.certificateAuthorityId ? caNameById(wl.certificateAuthorityId) : ''),
            render: (wl: AccessRule) => (wl.certificateAuthorityId ? caNameById(wl.certificateAuthorityId) : '-') }] : []),
        { key: 'cidrs', header: 'Addresses', ...RULE_COLUMN_SIZES.cidrs, truncate: false, sortable: true,
            sortValue: (wl) => (wl.cidrs || []).length, exportValue: (wl) => (wl.cidrs || []).join(' '),
            render: (wl) => <CidrCell cidrs={wl.cidrs || []} openWarn={warnsOpen(wl)} /> },
        { key: 'enabled', header: 'Status', ...RULE_COLUMN_SIZES.enabled, truncate: false, sortable: true, sortValue: (wl) => wl.isEnabled,
            exportValue: (wl) => ruleStatus(wl.isEnabled, enforcing).label,
            render: (wl) => {
                const status = ruleStatus(wl.isEnabled, enforcing);
                return (
                    <div>
                        <span className={`px-2 py-0.5 text-[11px] rounded border whitespace-nowrap ${status.tone === 'ok'
                            ? 'bg-ok-soft text-ok border-ok/40'
                            : 'bg-sunken text-ink-muted border-line-strong'}`}>{status.label}</span>
                        {inOpenArea(wl, open) && <div className="mt-1 text-xs text-warn font-medium">{OPEN_TO_EVERY_ADDRESS}</div>}
                    </div>
                );
            } },
        { key: 'updated', header: 'Updated', ...RULE_COLUMN_SIZES.updated, sortable: true, sortValue: (wl) => wl.updatedAt ? new Date(wl.updatedAt) : null, exportValue: (wl) => wl.updatedAt, render: (wl) => formatDate(wl.updatedAt) },
    ];

    const renderExpanded = (wl: AccessRule) => (
        <div className="space-y-3 text-sm">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-1">
                <div><span className="text-ink-muted">Applies to: </span><span className="text-ink">{appliesTo(wl)}</span>
                    <span className="text-ink-muted"> (scope {wl.scope})</span></div>
                {wl.certificateAuthorityId && <div><span className="text-ink-muted">CA: </span><span className="text-ink">{caNameById(wl.certificateAuthorityId)}</span></div>}
                <div><span className="text-ink-muted">Created: </span><span className="text-ink">{formatDate(wl.createdAt)}</span></div>
                <div><span className="text-ink-muted">Updated: </span><span className="text-ink">{formatDate(wl.updatedAt)}</span></div>
            </div>
            <div>
                <div className="label-caps mb-1">Description</div>
                <p className="text-ink whitespace-pre-wrap break-words">{wl.description || <span className="text-ink-muted">None</span>}</p>
            </div>
            {rulePaths(wl).length > 0 && (
                <div>
                    <div className="label-caps mb-1">Paths it covers</div>
                    <ul className="data-mono text-xs text-ink space-y-0.5">
                        {rulePaths(wl).map((path) => <li key={path}>{path}</li>)}
                    </ul>
                    <p className="mt-1 text-xs text-ink-muted">A more specific rule for a CA or a protocol decides first.</p>
                </div>
            )}
            <div>
                <div className="label-caps mb-1">Addresses ({(wl.cidrs || []).length})</div>
                <div className="max-h-60 overflow-y-auto rounded border border-line bg-raised p-2 data-mono space-y-0.5">
                    {(wl.cidrs || []).length === 0
                        ? <span className="text-warn">None: this rule blocks every address for what it covers.</span>
                        : (wl.cidrs || []).map((c, i) => <div key={i} className="text-ink">{c}</div>)}
                </div>
            </div>
            <div>
                <div className="label-caps mb-1">Recent changes</div>
                <AuditTable tab="General" target={{ type: 'Whitelist', id: wl.id }} pageSize={5} />
            </div>
            <Link to={`/whitelists/${wl.id}`} className="inline-block px-3 py-1.5 text-xs font-medium rounded border bg-raised text-ink border-line-strong hover:bg-hover transition-colors">
                Open to edit or delete
            </Link>
        </div>
    );

    const bulkActions: DataTableBulkAction<AccessRule>[] = [
        { label: 'Enable', onClick: (rows) => setConfirmToggle({ rows, enabled: true }) },
        { label: 'Disable', onClick: (rows) => setConfirmToggle({ rows, enabled: false }) },
        { label: 'Delete', variant: 'danger', enabledFor: (wl) => !wl.isSystemDefault, onClick: (rows) => setConfirmBulk(rows) },
    ];

    const enforcement = enforcementState(enforcing);
    const adminSurface = caller?.surfaces.find((s) => s.surface === 'admin');

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* The rules table and the address test box as cards (whitelistsLayout.ts); the heading, the banner and the master switch move with them. */}
            <CardLayout header={(<>
                <div>
                    <TourHeading title={PAGE_TITLE} tourId="admin-ip-access" />
                    <div data-tour="ip-access-precedence" className="mt-1 max-w-4xl text-xs text-ink-muted">
                        <p>{PRECEDENCE_LINE}</p>
                        <details className="mt-1">
                            <summary className="cursor-pointer select-none hover:text-ink">How rules are chosen</summary>
                            <p className="mt-1">The first of these with an enabled rule decides:</p>
                            <ol className="mt-1 list-decimal list-outside pl-5 space-y-0.5">
                                {PRECEDENCE_STEPS.map((step) => <li key={step}>{step}</li>)}
                            </ol>
                        </details>
                    </div>
                </div>

                <div data-tour="ip-access-banner" className="space-y-2">
                    {enforcement.kind === 'quiet'
                        ? <p className="text-xs text-ink-muted">{enforcement.text}</p>
                        : <InlineNotice severity="warning" notice={{ severity: 'warning', title: enforcement.title, detail: enforcement.detail }} />}
                    <p className="text-xs text-ink-muted">
                        {caller?.address
                            ? <>Your address, as enforcement sees it: <span className="font-mono text-ink">{caller.address}</span>
                                {adminSurface && enforcing && (adminSurface.exempt
                                    ? '. The admin console is on an exempt path.'
                                    : adminSurface.denied
                                        ? '. The rules refuse it on the admin console.'
                                        : adminSurface.ruleName ? `. The rule "${adminSurface.ruleName}" lets it into the admin console.` : '. The rules let it into the admin console.')}
                            </>
                            : callerFailed ? 'Your address could not be read.' : caller ? 'Your address could not be determined from this connection.' : 'Reading your address...'}
                    </p>
                </div>

                {isSystemAdmin && (
                    <div data-tour="ip-access-switch">
                        <IpAccessSwitchCard value={switchValue} error={switchError} onSaved={refresh} />
                    </div>
                )}
            </>)} cards={whitelistsCards(anyCa).map((c) => ({ ...c, content: c.id === 'rules' ? (
                <div data-tour="ip-access-rules">
                    <DataTable<AccessRule>
                        tableId="whitelists" width="full"
                        toolbarAction={<NewButton what="access list rule" onClick={openCreate} />}
                        title="Rules"
                        rows={sorted}
                        rowKey={(wl) => wl.id}
                        columns={columns}
                        renamedColumns={{ scope: 'appliesTo' }}
                        loading={loading}
                        error={error}
                        empty="No rules found. Setup creates the built-in rules; reload after running setup."
                        selectable
                        bulkActions={bulkActions}
                        exportFileName="ip-access-lists"
                        renderExpanded={renderExpanded}
                    />
                </div>
            ) : (
                <IpAccessTestBox defaultAddress={caller?.address} caLabels={caLabels} caName={caNameById} refresh={refreshTrigger} />
            ) }))} />

            {showModal && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim p-4">
                    <div className="dialog-panel bg-raised border border-line rounded-xl shadow-2xl w-full max-w-2xl mx-4 max-h-[90vh] overflow-y-auto">
                        <div className="px-6 py-4 border-b border-line flex items-center justify-between">
                            <h3 className="text-lg font-bold text-ink">New access list rule</h3>
                            <button onClick={closeModal} className="text-ink-muted hover:text-ink transition-colors" title="Close">
                                <svg className="h-5 w-5" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                                </svg>
                            </button>
                        </div>

                        <div className="p-6 space-y-4">
                            <div>
                                <label className={labelClass}>Name *</label>
                                <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g., corporate-network"
                                    autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={inputClass} />
                            </div>
                            <div>
                                <label className={labelClass}>Description</label>
                                <input type="text" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Optional description"
                                    autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={inputClass} />
                            </div>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                <div>
                                    <label className={labelClass}>Applies to *</label>
                                    <select value={form.scope} onChange={(e) => {
                                        const scope = e.target.value as AccessScope;
                                        setForm({ ...form, scope, certificateAuthorityId: scope === 'Ca' || scope === 'Protocol' ? form.certificateAuthorityId : '', protocol: scope === 'Protocol' ? form.protocol : '' });
                                    }} className={inputClass}>
                                        {CREATE_SCOPES.map((s) => <option key={s} value={s}>{scopeLabel(s)} ({s})</option>)}
                                    </select>
                                </div>
                                {(form.scope === 'Ca' || form.scope === 'Protocol') && (
                                    <div>
                                        <label className={labelClass}>Certificate Authority{form.scope === 'Ca' ? ' *' : ''}</label>
                                        <select value={form.certificateAuthorityId} onChange={(e) => setForm({ ...form, certificateAuthorityId: e.target.value })} className={inputClass}>
                                            <option value="">{form.scope === 'Protocol' ? 'Every CA' : '-- Select CA --'}</option>
                                            {authorities.map((ca) => <option key={ca.id} value={ca.id}>{ca.label || ca.name || ca.commonName || ca.id}</option>)}
                                        </select>
                                    </div>
                                )}
                                {form.scope === 'Protocol' && (
                                    <div>
                                        <label className={labelClass}>Protocol *</label>
                                        <select value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value })} className={inputClass}>
                                            <option value="">-- Select Protocol --</option>
                                            {PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
                                        </select>
                                    </div>
                                )}
                            </div>
                            <div>
                                <label htmlFor="wl-cidrs" className={labelClass}>Addresses (CIDRs) *</label>
                                <ChipListInput id="wl-cidrs" value={form.cidrs} onChange={(next) => { setForm({ ...form, cidrs: next }); setFormError(null); }}
                                    validate={validateCidr} caseInsensitive mono placeholder="e.g. 10.0.0.0/8, then Enter" />
                                <FieldHint>At least one address or range. Use <code>0.0.0.0/0</code> and <code>::/0</code> together to allow any address.</FieldHint>
                            </div>
                            <div className="flex items-center gap-2">
                                <input id="wl-enabled" type="checkbox" checked={form.isEnabled} onChange={(e) => setForm({ ...form, isEnabled: e.target.checked })} className="h-4 w-4 rounded border-line-strong text-accent-ink focus:ring-accent" />
                                <label htmlFor="wl-enabled" className="text-sm text-ink">Enabled</label>
                            </div>
                            <LockoutWarning lockout={createPreview} />
                            {formError && <InlineNotice notice={formError} />}
                        </div>

                        <div className="px-6 py-4 border-t border-line flex justify-end gap-3">
                            <button onClick={closeModal} disabled={saving} className="px-4 py-2 text-sm bg-sunken text-ink rounded hover:bg-hover transition-colors">Cancel</button>
                            <button onClick={handleSave} disabled={saving} className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                                {saving ? 'Saving...' : 'Create'}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            <ConfirmModal
                isOpen={!!confirmToggle}
                title={confirmToggle?.enabled ? `Enable ${confirmToggle.rows.length} rule(s)?` : `Disable ${confirmToggle?.rows.length ?? 0} rule(s)?`}
                message={(
                    <div className="space-y-2">
                        <p>{confirmToggle?.enabled
                            ? 'An enabled rule decides alone for what it covers: an address outside its list is refused, yours included.'
                            : 'A disabled rule stops deciding at once. The next rule that covers the path decides: for an area with no other rule, that is the Default rule, and with that disabled too, every address is let in.'}</p>
                        <LockoutWarning lockout={togglePreview} />
                    </div>
                )}
                confirmLabel={togglePreview?.locksOut ? (confirmToggle?.enabled ? 'Enable anyway' : 'Disable anyway') : (confirmToggle?.enabled ? 'Enable' : 'Disable')}
                tone={togglePreview?.locksOut ? 'warn' : 'accent'}
                onConfirm={() => { const t = confirmToggle; setConfirmToggle(null); if (t) bulkSetEnabled(t.rows, t.enabled); }}
                onCancel={() => setConfirmToggle(null)}
            />

            <ConfirmModal
                isOpen={!!confirmBulk}
                title="Delete access list rules"
                message={confirmBulk
                    ? (
                        <div className="space-y-2">
                            <p>{(() => {
                                const skipped = confirmBulk.length - deleteIds.length;
                                return `Delete ${deleteIds.length} rule${deleteIds.length !== 1 ? 's' : ''}?${skipped ? ` ${skipped} built-in rule${skipped !== 1 ? 's' : ''} will be skipped.` : ''} This cannot be undone.`;
                            })()}</p>
                            <LockoutWarning lockout={deletePreview} />
                        </div>
                    )
                    : ''}
                confirmLabel={deletePreview?.locksOut ? 'Delete anyway' : 'Delete'}
                loading={confirmLoading}
                onConfirm={performBulkDelete}
                onCancel={() => setConfirmBulk(null)}
            />

            {lockoutModal}
        </div>
    );
};

export default Whitelists;
