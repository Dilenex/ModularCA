import { actionButton } from '@shared/components/actionButtons';
import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { SystemQuorumCard } from '../components/UserQuorumPanel';
import { InstancePolicyEditor } from '../components/InstancePolicyEditor';
import KerberosRealmsPanel from '../components/KerberosRealmsPanel';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { labelClass as labelCls } from '@shared/components/forms';
import type { ValidityCeilingBehavior } from '@shared/generated';
import { SPACE_INTERSTITIAL } from './spaceCreation';
import { INSTANCE_REALMS_ANCHOR } from './msaeRefusals';
import { useScrollToHash } from '../hooks/useScrollToHash';
import { StepUpOps } from '@shared/generated';
import { useStepUp } from '../components/StepUpMfaContext';
import { InlineNotice } from '@shared/components/InlineNotice';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { PQC_ONLY_N15, pqcOnlyColumnText } from './pqcOnly';
import { SPACE_COLUMN_SIZES, spacesPolicyCards } from './spacesPolicyLayout';
import { CardLayout } from '@shared/components/CardLayout';

/* ── shared helpers (re-used by SpaceDetail) ─────────────────────────────── */
export function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
export const usagePercent = (used: number, max: number) => (!max || max <= 0 ? 0 : Math.min(100, Math.round((used / max) * 100)));
export const usageBarColor = (p: number) => (p > 80 ? 'bg-crit' : p >= 60 ? 'bg-warn' : 'bg-ok');
/** A CA's own page, where the quota table's names lead. */
export const caPagePath = (caId: string): string => `/authorities/manage/${encodeURIComponent(caId)}`;
export const usageTextColor = (p: number) => (p > 80 ? 'text-crit' : p >= 60 ? 'text-warn' : 'text-ok');
// 0 = unlimited by convention across space and CA quotas.

export const numInput = 'w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent';

export interface Quota {
    groupId: string | null;
    maxCertificates: number;
    maxPendingRequests: number;
    issuedCount: number;
    pendingCount: number;
    remainingCount: number;
    usagePercent: number;
    isExceeded: boolean;
}
export interface Ca {
    id: string;
    name: string;
    label?: string;
    type: string;
    isEnabled: boolean;
    /** Why the CA does not issue (itself, its space, or a CA above it disabled); null while it issues. */
    notIssuing?: string | null;
    isSshCa: boolean;
    quota: Quota | null;
}
export interface Space {
    id: string;
    name: string;
    slug?: string;
    description?: string;
    isEnabled: boolean;
    createdAt: string;
    maxValidityDays: number;
    validityCeilingBehavior: ValidityCeilingBehavior;
    requireKeyCeremony: boolean;
    ceremonyRequiredApprovals: number;
    caCount: number;
    userCount: number;
    issuedCertificates: number;
    certificateAuthorities: Ca[];
}
/** The instance's own CA policy and its CAs (no space: the system signing CA, SSH CAs). */
export interface InstanceSummary {
    requireKeyCeremony: boolean;
    ceremonyRequiredApprovals: number;
    maxValidityDays: number;
    validityCeilingBehavior: ValidityCeilingBehavior;
    caCount: number;
    userCount: number;
    issuedCertificates: number;
    certificateAuthorities: Ca[];
}

/**
 * The quota table's grid, packed left: a bounded name column and the numbers right after it, the
 * spare width left empty at the end.
 */
const QUOTA_GRID = 'grid grid-cols-[minmax(10rem,16rem)_5rem_5rem_5rem_9.5rem_5rem_6.5rem] gap-3 max-md:min-w-[840px]';

/** Column headings for CaQuotaRow, on the same grid. */
export const CaQuotaHeader: React.FC = () => (
    <div className={`px-3 py-2 border-b border-line ${QUOTA_GRID} text-[10px] text-ink-muted font-semibold uppercase tracking-wide bg-sunken`}>
        <span>CA</span><span>Max</span><span>Issued</span><span>Left</span><span>Usage</span><span>Pending</span><span title="A guide value that ModularCA records but does not enforce">Max Pending (soft cap)</span>
    </div>
);

/* ── per-CA quota row (used in the space detail Per-CA Issuance Quotas table and the Instance card) ──
   Fully controlled: the parent owns the edited values and the (page-level) save. `readOnly` shows
   values; otherwise the maxCerts/maxPending inputs are bound to `value`/`onChange`. */
export const CaQuotaRow: React.FC<{
    ca: Ca;
    readOnly?: boolean;
    value?: { maxCertificates: number; maxPendingRequests: number };
    onChange?: (next: { maxCertificates: number; maxPendingRequests: number }) => void;
}> = ({ ca, readOnly, value, onChange }) => {
    const q = ca.quota;
    const issued = q?.issuedCount ?? 0;
    const pending = q?.pendingCount ?? 0;
    const maxCerts = value?.maxCertificates ?? (q?.maxCertificates ?? 0);
    const maxPending = value?.maxPendingRequests ?? (q?.maxPendingRequests ?? 0);
    const liveMax = readOnly ? (q?.maxCertificates ?? 0) : maxCerts;
    const pct = usagePercent(issued, liveMax);

    return (
        <div className={`px-3 py-2 ${QUOTA_GRID} items-center border-b border-line last:border-b-0 text-xs`}>
            <div className="min-w-0">
                {readOnly
                    ? <Link to={caPagePath(ca.id)} className="text-ink truncate block underline decoration-dotted hover:decoration-solid" title={`Open ${ca.name}`}>{ca.label || ca.name}</Link>
                    : <span className="text-ink truncate block">{ca.label || ca.name}</span>}
                <span className="text-[10px] text-ink-muted" title={ca.notIssuing ?? undefined}>{ca.type}{ca.isSshCa ? ' · SSH' : ''}{!ca.isEnabled ? ' · disabled' : ca.notIssuing ? ' · not issuing' : ''}</span>
            </div>

            {!q ? (
                <span className="col-span-6 text-ink-muted italic">{ca.isSshCa ? 'Quota not applicable to SSH CA' : 'No admin group / quota'}</span>
            ) : readOnly ? (
                <>
                    <span className="text-ink-muted">{q.maxCertificates || 'Unlimited'}</span>
                    <span className="text-ink-muted">{issued}</span>
                    <span className="text-ink-muted">{q.maxCertificates ? q.remainingCount : '-'}</span>
                    <div className="flex items-center gap-1">
                        <div className="flex-1 bg-sunken rounded-full h-2 overflow-hidden">
                            <div className={`h-full rounded-full ${usageBarColor(pct)}`} style={{ width: `${pct}%` }} />
                        </div>
                        <span className={`font-mono w-9 text-right ${usageTextColor(pct)}`}>{q.maxCertificates ? `${pct}%` : '-'}</span>
                    </div>
                    <span className="text-ink-muted">{pending}</span>
                    <span className="text-ink-muted">{q.maxPendingRequests || '-'}</span>
                </>
            ) : (
                <>
                    <input inputMode="numeric" value={maxCerts}
                        onChange={(e) => onChange?.({ maxCertificates: parseInt(e.target.value.replace(/\D/g, '') || '0', 10), maxPendingRequests: maxPending })}
                        className="px-2 py-1 bg-raised border border-line-strong rounded w-full text-ink" />
                    <span className="text-ink-muted">{issued}</span>
                    <span className="text-ink-muted">{Math.max(0, maxCerts - issued)}</span>
                    <div className="flex items-center gap-1">
                        <div className="flex-1 bg-sunken rounded-full h-2 overflow-hidden">
                            <div className={`h-full rounded-full ${usageBarColor(pct)}`} style={{ width: `${pct}%` }} />
                        </div>
                        <span className={`font-mono w-9 text-right ${usageTextColor(pct)}`}>{maxCerts ? `${pct}%` : '-'}</span>
                    </div>
                    <span className="text-ink-muted">{pending}</span>
                    <input inputMode="numeric" value={maxPending}
                        onChange={(e) => onChange?.({ maxCertificates: maxCerts, maxPendingRequests: parseInt(e.target.value.replace(/\D/g, '') || '0', 10) })}
                        className="px-2 py-1 bg-raised border border-line-strong rounded w-full text-ink" />
                </>
            )}
        </div>
    );
};

/* ── page (Spaces Policy): spaces list (DataTable) + create, the instance CAs' policy, instance
   Kerberos realms, and the system user quorum ── */
const SpacesAndQuotas: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [spaces, setSpaces] = useState<Space[]>([]);
    const [instance, setInstance] = useState<InstanceSummary | null>(null);
    const [totals, setTotals] = useState<{ totalSpaces: number; totalCAs: number; casAtLimit: number; casNearLimit: number } | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // create-space form
    const [showCreate, setShowCreate] = useState(false);
    const [createForm, setCreateForm] = useState({ name: '', description: '', maxValidityDays: 0, validityCeilingBehavior: 'Shorten' as ValidityCeilingBehavior, pqcOnly: false });
    const { state: pqcOnly, reload: reloadPqcOnly } = usePqcOnlyState();
    const [creating, setCreating] = useState(false);

    const load = useCallback(() => {
        setLoading(true);
        apiGet<any>('/api/v1/admin/quotas/by-space')
            .then((data) => {
                setSpaces(data.spaces || []);
                setInstance(data.instance || null);
                setTotals(data.totals || null);
                setError(null);
            })
            .catch((err) => setError(errorNotice(err, 'Failed to load')))
            .finally(() => setLoading(false));
    }, []);

    useEffect(() => { load(); }, [load]);
    useScrollToHash(!!instance);

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault();
        setCreating(true);
        try {
            await apiPostWithMfa<any>('/api/v1/admin/spaces', {
                name: createForm.name,
                description: createForm.description,
                maxValidityDays: createForm.maxValidityDays,
                validityCeilingBehavior: createForm.validityCeilingBehavior,
                pqcOnly: createForm.pqcOnly,
            }, requireStepUp, StepUpOps.CreateSpace);
            showToast('success', `Space '${createForm.name}' created`);
            setShowCreate(false);
            setCreateForm({ name: '', description: '', maxValidityDays: 0, validityCeilingBehavior: 'Shorten', pqcOnly: false });
            load();
            reloadPqcOnly();
        } catch (err: any) {
            showToast('error', err.message || 'Failed to create space');
        } finally {
            setCreating(false);
        }
    };

    const columns: DataTableColumn<Space>[] = [
        { key: 'status', header: 'Status', ...SPACE_COLUMN_SIZES.status, truncate: false, exportValue: (t) => (t.isEnabled !== false ? 'Enabled' : 'Disabled'), render: (t) => <StatusBadge status={t.isEnabled !== false ? 'active' : 'disabled'} label={t.isEnabled !== false ? 'Enabled' : 'Disabled'} /> },
        {
            key: 'name', header: 'Name', ...SPACE_COLUMN_SIZES.name, truncate: false,
            exportValue: (t) => t.name,
            render: (t) => <span className="text-ink font-medium truncate">{t.name}</span>,
        },
        { key: 'cas', header: 'CAs', ...SPACE_COLUMN_SIZES.cas, exportValue: (t) => String(t.caCount), render: (t) => <span className="text-xs text-ink-muted">{t.caCount}</span> },
        { key: 'users', header: 'Users', ...SPACE_COLUMN_SIZES.users, exportValue: (t) => String(t.userCount), render: (t) => <span className="text-xs text-ink-muted">{t.userCount}</span> },
        { key: 'certs', header: 'Certs', ...SPACE_COLUMN_SIZES.certs, headerTitle: 'Active certificates', exportValue: (t) => String(t.issuedCertificates), render: (t) => <span className="text-xs text-ink-muted">{t.issuedCertificates}</span> },
        { key: 'pqcOnly', header: 'PQC Only', ...SPACE_COLUMN_SIZES.pqcOnly, headerTitle: 'Since when the space issues only post-quantum certificates', exportValue: (t) => pqcOnlyColumnText(pqcOnly, t.id), render: (t) => <span className="text-xs text-ink-muted">{pqcOnlyColumnText(pqcOnly, t.id)}</span> },
        { key: 'created', header: 'Created', ...SPACE_COLUMN_SIZES.created, exportValue: (t) => formatDate(t.createdAt), render: (t) => <span className="text-xs text-ink-muted">{formatDate(t.createdAt)}</span> },
    ];

    const drawer = (t: Space) => (
        <div className="text-sm">
            <DetailField label="Name" value={t.name} />
            <DetailField label="Description" value={t.description || '-'} />
            <DetailField label="Status" value={t.isEnabled !== false ? 'Enabled' : 'Disabled'} />
            <DetailField label="CAs" value={t.caCount} />
            <DetailField label="Users" value={t.userCount} />
            <DetailField label="Active Certs" value={t.issuedCertificates} />
            <DetailField label="PQC Only" value={pqcOnlyColumnText(pqcOnly, t.id)} />
            <DetailField label="Key Ceremony" value={t.requireKeyCeremony ? `Yes (${t.ceremonyRequiredApprovals} approval${t.ceremonyRequiredApprovals === 1 ? '' : 's'} from others; the initiator is never counted)` : 'No'} />
            <DetailField label="Created" value={formatDate(t.createdAt)} />
            <p className="text-[11px] text-ink-muted pt-3">Open the full page to edit the validity ceiling, toggle status, or set per-CA quotas.</p>
        </div>
    );

    const newSpaceForm = showCreate && (
        <form onSubmit={handleCreate} className="bg-raised border border-line rounded-lg p-4 space-y-3">
            <h3 className="text-sm font-semibold text-ink">New Space</h3>
            <p className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">{SPACE_INTERSTITIAL}</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <input type="text" placeholder="Space Name" required value={createForm.name}
                    onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })}
                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint focus:outline-none focus:border-accent" />
                <input type="text" placeholder="Description" value={createForm.description}
                    onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint focus:outline-none focus:border-accent" />
                <div><label className={labelCls}>Max Cert Validity (days, 0 = unlimited)</label>
                    <input inputMode="numeric" value={createForm.maxValidityDays} onChange={(e) => setCreateForm({ ...createForm, maxValidityDays: parseInt(e.target.value.replace(/[^0-9]/g, '') || '0', 10) })} className={numInput} /></div>
                <div><label className={labelCls}>Over the ceiling</label>
                    <select value={createForm.validityCeilingBehavior}
                        onChange={(e) => setCreateForm({ ...createForm, validityCeilingBehavior: e.target.value as ValidityCeilingBehavior })}
                        className={numInput}>
                        <option value="Shorten">Shorten to the ceiling</option>
                        <option value="Refuse">Refuse the request</option>
                    </select>
                    <p className="text-[11px] text-ink-muted mt-1">Refuse applies to admin issuance only; ACME/EST/SCEP/CMP enrollments and automatic renewals always shorten.</p></div>
            </div>
            <div className="space-y-2">
                <label className="flex items-center gap-2 text-xs text-ink">
                    <input type="checkbox" checked={createForm.pqcOnly} onChange={(e) => setCreateForm({ ...createForm, pqcOnly: e.target.checked })}
                        className="h-4 w-4 rounded border-line-strong" />
                    Create in PQC Only
                </label>
                {createForm.pqcOnly && <InlineNotice notice={PQC_ONLY_N15} severity="info" />}
            </div>
            <div className="flex gap-2">
                <button type="submit" disabled={creating} className="px-4 py-2 text-sm bg-ok text-on-accent rounded hover:bg-ok-hover disabled:opacity-50">{creating ? 'Creating…' : 'Create'}</button>
                <button type="button" onClick={() => setShowCreate(false)} className={actionButton}>Cancel</button>
            </div>
        </form>
    );

    const nodes: Record<string, React.ReactNode> = {
        counters: totals && (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {[
                    { label: 'Spaces', value: totals.totalSpaces, cls: 'text-ink' },
                    { label: 'Total CAs', value: totals.totalCAs, cls: 'text-ink' },
                    { label: 'CAs at Limit', value: totals.casAtLimit, cls: totals.casAtLimit > 0 ? 'text-crit' : 'text-ink' },
                    { label: 'CAs Near Limit (>80%)', value: totals.casNearLimit, cls: totals.casNearLimit > 0 ? 'text-warn' : 'text-ink' },
                ].map((t) => (
                    <div key={t.label} className="bg-raised border border-line rounded-lg p-4">
                        <div className="text-xs text-ink-muted uppercase tracking-wider">{t.label}</div>
                        <div className={`text-2xl font-bold mt-1 ${t.cls}`}>{t.value}</div>
                    </div>
                ))}
            </div>
        ),
        spaces: (
            <DataTable<Space>
                width="full"
                above={newSpaceForm || undefined}
                tableId="spaces"
                toolbarAction={<NewButton what="space" open={showCreate} onClick={() => setShowCreate(!showCreate)} />}
                title="All Spaces"
                rows={spaces}
                rowKey={(t) => t.id}
                loading={loading}
                error={error}
                empty="No spaces found"
                columns={columns}
                selectable
                exportFileName="spaces"
                renderDrawer={drawer}
                drawerTitle={(t) => t.name}
                detailPath={(t) => `/spaces/${t.id}`}
            />
        ),
        instance: instance && (
            <div className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">Instance</h3>
                    <p className="text-xs text-ink-muted mt-1">
                        The instance&apos;s own CAs (the system signing CA and SSH CAs) belong to no space. Their policy is set here and is
                        independent of every space&apos;s: nothing merges. System administrators only.
                    </p>
                </div>
                <InstancePolicyEditor instance={instance} onSaved={load} />
                <div className="px-4 py-2 border-t border-line grid grid-cols-2 md:grid-cols-4 gap-x-4 text-sm">
                    <DetailField label="Users" value={String(instance.userCount)} />
                    <DetailField label="Active Certs" value={String(instance.issuedCertificates)} />
                </div>
                {instance.certificateAuthorities.length === 0 ? (
                    <div className="px-4 py-2 text-xs text-ink-muted">No instance CAs.</div>
                ) : (
                    <div className="overflow-x-auto border-t border-line">
                        <CaQuotaHeader />
                        {instance.certificateAuthorities.map((ca) => <CaQuotaRow key={ca.id} ca={ca} readOnly />)}
                    </div>
                )}
            </div>
        ),
        // The instance's Kerberos realms (GET /admin/instance/kerberos-realms): Windows autoenrollment
        // for the instance CAs. Each space binds its own forests on its page.
        realms: instance && (
            <div id={INSTANCE_REALMS_ANCHOR} className="scroll-mt-4 bg-raised border border-line rounded-lg px-4 py-3 space-y-2">
                <div>
                    <h3 className="text-sm font-semibold text-ink">Kerberos realms for instance CAs</h3>
                    <p className="text-xs text-ink-muted mt-1">
                        Active Directory forests whose machines and users enroll with the instance&apos;s own CAs through Windows autoenrollment.
                        A space&apos;s CAs use the forests bound on that space&apos;s page. Each forest holds a service account with the
                        enrollment SPN; its key is imported here and never shown again.
                    </p>
                </div>
                <KerberosRealmsPanel spaceId={null} spaceName="Instance" caLabels={instance.certificateAuthorities.filter((c) => !c.isSshCa && c.label).map((c) => c.label!)} />
            </div>
        ),
        // System-scope controlled-user approval quorum: space and CA scopes live on each space's page.
        quorum: <SystemQuorumCard />,
    };

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* Every card states the width it asks for (spacesPolicyLayout.ts) and the Synergy layout places it; the heading moves with the cards. */}
            <CardLayout header={(
                <div className="flex items-start justify-between flex-wrap gap-3">
                    <div>
                        <h1 className="text-xl font-semibold text-ink">Spaces Policy</h1>
                        <p className="text-sm text-ink-muted mt-1">A space groups CAs for delegated administration and carries their ceilings. Open a space to edit its ceilings and set per-CA issuance quotas. The instance&apos;s own CAs have their policy in the Instance card below.</p>
                    </div>
                </div>
            )} cards={spacesPolicyCards({ totals: !!totals, instance: !!instance }).map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

export default SpacesAndQuotas;
