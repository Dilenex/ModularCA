import React, { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { apiGet, apiPutWithMfa, apiDeleteWithMfa, apiPostWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { roleCards } from './detailPageLayout';
import { StepUpOps } from '@shared/generated';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { checkboxInputClass } from '@shared/components/CheckboxList';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { useRecordTitle } from '../components/TitleManager';
import { NOT_ENFORCED_TEXT, PROFILE_KIND_TEXT, catalogByArea, type CapabilityCatalog } from './accessText';
import { useScrollToHash } from '../hooks/useScrollToHash';
import {
    addLimited, bindingKey, bindingsBody, bindingsDiffer, deleteRolesText, holdersText, limitIsRead, limitableEntries, limited, removeBinding,
    setUnlimited, unlimited, type RoleBinding,
} from './roleModel';
import { listDate } from './listDisplay';

interface RoleRecord {
    id: string;
    name: string;
    description: string | null;
    isBuiltIn: boolean;
    createdAt: string;
    capabilities: Array<RoleBinding & { id: string }>;
}

interface Assignment {
    id: string;
    groupId: string | null;
    groupName: string | null;
    groupIsBuiltIn: boolean;
    isBaseRole: boolean;
    userId: string | null;
    userName: string | null;
}

const PROFILE_LISTS: ReadonlyArray<[string, string]> = [
    ['CertProfile', '/api/v1/admin/cert-profiles'],
    ['SigningProfile', '/api/v1/admin/signing-profiles'],
    ['RequestProfile', '/api/v1/admin/request-profiles'],
];

/**
 * One role: what it gives, in plain words by area and where it applies, and who holds it. A
 * custom role's name, description and capabilities are changed in Edit and saved together; a
 * capability is held wherever the role applies, or for one profile only where the server reads
 * such a limit. A built-in role is the same on every instance and is read-only. A role is given
 * to a custom group here or on the group's page.
 */
const RoleDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();

    const [role, setRole] = useState<RoleRecord | null>(null);
    const [catalog, setCatalog] = useState<CapabilityCatalog | null>(null);
    const [assignments, setAssignments] = useState<Assignment[] | null>(null);
    const [groups, setGroups] = useState<any[]>([]);
    const [profiles, setProfiles] = useState<Record<string, Array<{ id: string; name: string }>>>({});
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    const [form, setForm] = useState({ name: '', description: '' });
    const [bindings, setBindings] = useState<RoleBinding[]>([]);
    const [limit, setLimit] = useState({ capability: '', resourceType: 'CertProfile', resourceId: '' });
    const [groupToGive, setGroupToGive] = useState('');
    const [giving, setGiving] = useState(false);
    const [confirm, setConfirm] = useState<{ title: string; message: string; confirmLabel: string; action: () => Promise<void> } | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    useRecordTitle(role?.name);
    useScrollToHash(!loading && !!role && assignments !== null);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<RoleRecord>(`/api/v1/admin/roles/${id}`),
            apiGet<CapabilityCatalog>('/api/v1/admin/roles/capability-catalog', { toast: false }).catch(() => null),
        ]).then(([r, cat]) => {
            if (cancelled) return;
            setRole(r);
            setCatalog(cat);
            setForm({ name: r.name || '', description: r.description || '' });
            setBindings((r.capabilities || []).map((c) => ({ capability: c.capability, resourceType: c.resourceType ?? null, resourceId: c.resourceId ?? null })));
            setLoading(false);
        }).catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load role')); setLoading(false); } });
        apiGet<Assignment[]>(`/api/v1/admin/role-assignments?roleId=${id}`, { toast: false })
            .then((a) => { if (!cancelled) setAssignments(Array.isArray(a) ? a : []); })
            .catch(() => { if (!cancelled) setAssignments([]); });
        return () => { cancelled = true; };
    }, [id, refresh]);

    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/groups', { toast: false })
            .then((d) => { if (!cancelled) setGroups(Array.isArray(d) ? d : (d.items || [])); })
            .catch(() => { });
        for (const [kind, url] of PROFILE_LISTS) {
            apiGet<any>(url, { toast: false })
                .then((d) => { if (!cancelled) setProfiles((p) => ({ ...p, [kind]: (Array.isArray(d) ? d : (d.items || [])).map((x: any) => ({ id: x.id, name: x.name })) })); })
                .catch(() => { });
        }
        return () => { cancelled = true; };
    }, []);

    const original: RoleBinding[] = useMemo(() => (role?.capabilities || []).map((c) => ({ capability: c.capability, resourceType: c.resourceType ?? null, resourceId: c.resourceId ?? null })), [role]);
    const profileName = (b: RoleBinding) => (b.resourceType && b.resourceId ? profiles[b.resourceType]?.find((p) => p.id === b.resourceId)?.name : undefined);
    const limitText = (b: RoleBinding) => {
        if (!limitIsRead(b, catalog)) return 'A limit the server does not read: it grants nothing. Remove it.';
        const kind = PROFILE_KIND_TEXT[b.resourceType!] ?? b.resourceType;
        return `For the ${kind} ${profileName(b) ?? 'that no longer exists'} only`;
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <div className="p-6"><InlineNotice notice={error} /></div>;
    if (!role) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Role not found.</p>
            <button onClick={() => navigate('/roles')} className={actionButton}>Back to Roles</button>
        </div>
    );

    const dirty = form.name !== role.name || form.description !== (role.description || '') || bindingsDiffer(bindings, original);
    const groupHolders = (assignments ?? []).filter((a) => a.groupId);
    const userHolders = (assignments ?? []).filter((a) => a.userId);
    const heldGroupIds = new Set(groupHolders.map((a) => a.groupId));
    const groupChoices = groups.filter((g) => !g.isAutoGenerated && !heldGroupIds.has(g.id));

    const handleSave = async () => {
        try {
            await apiPutWithMfa(`/api/v1/admin/roles/${id}`, { name: form.name, description: form.description, capabilities: bindingsBody(bindings) },
                requireStepUp, StepUpOps.UpdateRole, id!);
            showToast('success', 'Role saved');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The role was not saved') ?? 'The role was not saved');
            throw err;
        }
    };

    const handleCancel = () => {
        setForm({ name: role.name, description: role.description || '' });
        setBindings(original);
        setLimit({ capability: '', resourceType: 'CertProfile', resourceId: '' });
    };

    const giveToGroup = async () => {
        const g = groups.find((x) => x.id === groupToGive);
        if (!g) return;
        setGiving(true);
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/role-assignments', {
                roleId: id, groupId: g.id, spaceId: g.spaceId ?? null, certificateAuthorityId: g.certificateAuthorityId ?? null,
            }, requireStepUp, StepUpOps.AssignRole);
            setGroupToGive('');
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony ? 'A ceremony was opened to give the role to this group.' : `Given to ${g.displayName || g.name}`);
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The role was not given') ?? 'The role was not given');
        } finally {
            setGiving(false);
        }
    };

    const takeAway = (a: Assignment) => setConfirm({
        title: 'Take the role away',
        message: `Take ${role.name} from ${a.groupName || a.userName}? ${a.groupId ? 'Its members lose' : 'They lose'} what only this role gave.`,
        confirmLabel: 'Take away',
        action: async () => {
            const res: any = await apiDeleteWithMfa(`/api/v1/admin/role-assignments/${a.id}`, requireStepUp, StepUpOps.UnassignRole, a.id);
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony ? 'A ceremony was opened to take the role away.' : 'Role taken away');
            setRefresh((r) => r + 1);
        },
    });

    const deleteRole = () => setConfirm({
        title: 'Delete role',
        message: deleteRolesText([{ name: role.name, isBuiltIn: false, groupCount: groupHolders.length, userCount: userHolders.length }]),
        confirmLabel: 'Delete',
        action: async () => { await apiDeleteWithMfa(`/api/v1/admin/roles/${id}`, requireStepUp, StepUpOps.DeleteRole, id!); navigate('/roles'); },
    });

    const limitedBindings = limited(bindings);
    const addLimit = () => {
        if (!limit.capability || !limit.resourceId) return;
        setBindings((b) => addLimited(b, { capability: limit.capability, resourceType: limit.resourceType, resourceId: limit.resourceId }));
        setLimit((l) => ({ ...l, capability: '', resourceId: '' }));
    };

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Roles', to: '/roles' }, { label: role.name }]}
            title={role.name}
            status={role.isBuiltIn ? <Tag label="Built-in" /> : undefined}
            subtitle={role.description || undefined}
            backTo="/roles"
            editable={!role.isBuiltIn}
            onSave={handleSave}
            onCancel={handleCancel}
            saveDisabled={!dirty || !form.name.trim()}
            actions={!role.isBuiltIn ? <button onClick={deleteRole} className={actionButtonDanger}>Delete role</button> : undefined}
        >
            {(mode) => {
                const held = unlimited(mode === 'edit' ? bindings : original);
                const shownLimited = limited(mode === 'edit' ? bindings : original);
                return {
                    notices: role.isBuiltIn && (
                        <InlineNotice severity="info" notice={{
                            title: 'Built-in role: read-only',
                            detail: 'Built-in roles are the same on every instance, so their capabilities cannot be changed. Make a custom role for anything else and give it to a custom group.',
                        }} />
                    ),
                    cards: detailCards(roleCards({ mode }), {
                    roleForm: (
                        <DetailSection title="Edit role">
                            <div className="grid grid-cols-1 @[34rem]:grid-cols-2 gap-3 max-w-3xl">
                                <div>
                                    <label htmlFor="role-name" className={labelClass}>Name</label>
                                    <input id="role-name" type="text" maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputClass} />
                                </div>
                                <div>
                                    <label htmlFor="role-description" className={labelClass}>Description</label>
                                    <input id="role-description" type="text" maxLength={500} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className={inputClass} />
                                </div>
                            </div>
                        </DetailSection>
                    ),
                    role: (
                        <DetailSection title="Role">
                            <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                                {!role.isBuiltIn && <DetailField label="Kind" value="Custom" />}
                                <DetailField label="Created" value={listDate(role.createdAt)} />
                                <DetailField label="Held by" value={assignments ? holdersText(groupHolders.length, userHolders.length) : '…'} />
                            </div>
                        </DetailSection>
                    ),
                    gives: (
                    <DetailSection title="What it gives">
                        {!catalog && <InlineNotice severity="warning" notice="The capability list could not be loaded. Reload the page to try again." />}
                        <div className="space-y-4">
                            <p className="text-xs text-ink-muted">
                                Members of a group holding this role get these where the group applies: on its CA, across its space, or on every CA for an instance group.
                            </p>
                            {catalogByArea(catalog).map((s) => {
                                const rows = mode === 'edit' ? s.entries : s.entries.filter((e) => held.has(e.capability));
                                if (rows.length === 0) return null;
                                return (
                                    <div key={s.area}>
                                        <div className="label-caps text-ink-muted mb-1">{s.area}</div>
                                        <ul className="divide-y divide-line border border-line rounded bg-ground max-w-2xl">
                                            {rows.map((e) => (
                                                <li key={e.capability} className="px-3 py-1.5 text-sm">
                                                    {mode === 'edit' ? (
                                                        <label className="flex items-start gap-2 cursor-pointer">
                                                            <input type="checkbox" className={checkboxInputClass} checked={held.has(e.capability)}
                                                                onChange={(ev) => setBindings((b) => setUnlimited(b, e.capability, ev.target.checked))} />
                                                            <span>
                                                                <span className="text-ink">{e.label}</span>
                                                                {e.unchecked && <span className="ml-2 text-xs text-ink-muted">{NOT_ENFORCED_TEXT}</span>}
                                                            </span>
                                                        </label>
                                                    ) : (
                                                        <span className="text-ink">
                                                            {e.label}
                                                            {e.unchecked && <span className="ml-2 text-xs text-ink-muted">{NOT_ENFORCED_TEXT}</span>}
                                                        </span>
                                                    )}
                                                </li>
                                            ))}
                                        </ul>
                                    </div>
                                );
                            })}
                            {mode === 'view' && held.size === 0 && shownLimited.length === 0 && <p className="text-sm text-ink-muted">Nothing yet.</p>}

                            {(shownLimited.length > 0 || mode === 'edit') && (
                                <div>
                                    <div className="label-caps text-ink-muted mb-1">For one profile only</div>
                                    {shownLimited.length > 0 && (
                                        <ul className="divide-y divide-line border border-line rounded bg-ground max-w-2xl">
                                            {shownLimited.map((b) => (
                                                <li key={bindingKey(b)} className="px-3 py-1.5 text-sm flex items-center justify-between gap-3">
                                                    <span>
                                                        <span className="text-ink">{catalog?.capabilities.find((c) => c.capability === b.capability)?.label ?? b.capability}</span>
                                                        <span className={`ml-2 text-xs ${limitIsRead(b, catalog) ? 'text-ink-muted' : 'text-warn'}`}>{limitText(b)}</span>
                                                    </span>
                                                    {mode === 'edit' && <button type="button" onClick={() => setBindings((x) => removeBinding(x, b))} className={actionButton}>Remove</button>}
                                                </li>
                                            ))}
                                        </ul>
                                    )}
                                    {mode === 'edit' && (
                                        <div className="mt-2 grid grid-cols-1 @[34rem]:grid-cols-3 gap-2 max-w-3xl items-end">
                                            <div>
                                                <label htmlFor="limit-capability" className={labelClass}>Capability</label>
                                                <select id="limit-capability" value={limit.capability} onChange={(e) => setLimit({ ...limit, capability: e.target.value })} className={inputClass}>
                                                    <option value="">Choose…</option>
                                                    {limitableEntries(catalog).map((c) => <option key={c.capability} value={c.capability}>{c.label}</option>)}
                                                </select>
                                            </div>
                                            <div>
                                                <label htmlFor="limit-kind" className={labelClass}>Profile kind</label>
                                                <select id="limit-kind" value={limit.resourceType} onChange={(e) => setLimit({ ...limit, resourceType: e.target.value, resourceId: '' })} className={inputClass}>
                                                    {(catalog?.limitResourceTypes ?? []).map((t) => <option key={t} value={t}>{PROFILE_KIND_TEXT[t] ?? t}</option>)}
                                                </select>
                                            </div>
                                            <div>
                                                <label htmlFor="limit-profile" className={labelClass}>Profile</label>
                                                <select id="limit-profile" value={limit.resourceId} onChange={(e) => setLimit({ ...limit, resourceId: e.target.value })} className={inputClass}>
                                                    <option value="">Choose…</option>
                                                    {(profiles[limit.resourceType] ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                                </select>
                                            </div>
                                            <div className="@[34rem]:col-span-3 flex items-center gap-2">
                                                <button type="button" onClick={addLimit} disabled={!limit.capability || !limit.resourceId} className={actionButton}>Add for this profile</button>
                                                <FieldHint className="mt-0">Holding a capability for one profile lets members see or use that profile wherever they are.</FieldHint>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    </DetailSection>
                    ),
                    heldBy: (
                    <div id="held-by" className="scroll-mt-4 grid">
                    <DetailSection title="Held by">
                        <div className="space-y-3">
                            {assignments === null && <p className="text-sm text-ink-muted">Loading…</p>}
                            {assignments && groupHolders.length === 0 && userHolders.length === 0 && <p className="text-sm text-ink-muted">Nobody holds this role yet.</p>}
                            {groupHolders.length > 0 && (
                                <ul className="divide-y divide-line border border-line rounded bg-ground max-w-2xl">
                                    {groupHolders.map((a) => (
                                        <li key={a.id} className="px-3 py-1.5 text-sm flex items-center gap-3 flex-wrap">
                                            <span className="flex items-center gap-2 flex-wrap">
                                                <Link to={`/groups/${a.groupId}`} className="text-accent-ink hover:underline">{a.groupName || 'A group'}</Link>
                                                {a.isBaseRole ? <span className="text-xs text-ink-muted">base role</span> : <span className="text-xs text-ink-muted">extra role</span>}
                                                {a.groupIsBuiltIn && <Tag label="Built-in" />}
                                            </span>
                                            {!(a.isBaseRole && a.groupIsBuiltIn) && <button type="button" onClick={() => takeAway(a)} className={actionButton}>Take away</button>}
                                        </li>
                                    ))}
                                </ul>
                            )}
                            {userHolders.length > 0 && (
                                <div className="space-y-1">
                                    <ul className="divide-y divide-line border border-line rounded bg-ground max-w-2xl">
                                        {userHolders.map((a) => (
                                            <li key={a.id} className="px-3 py-1.5 text-sm flex items-center gap-3 flex-wrap">
                                                <span><Link to={`/users/${a.userId}`} className="text-accent-ink hover:underline">{a.userName || 'An account'}</Link> <span className="text-xs text-ink-muted">assigned directly</span></span>
                                                <button type="button" onClick={() => takeAway(a)} className={actionButton}>Take away</button>
                                            </li>
                                        ))}
                                    </ul>
                                    <FieldHint>Roles reach people through groups. These were assigned through the API; give the role to a group instead.</FieldHint>
                                </div>
                            )}
                            <div className="flex items-end gap-2 flex-wrap max-w-xl">
                                <div className="flex-1 min-w-[12rem]">
                                    <label htmlFor="role-give-group" className={labelClass}>Give to a group</label>
                                    <select id="role-give-group" value={groupToGive} onChange={(e) => setGroupToGive(e.target.value)} className={inputClass}>
                                        <option value="">Choose a custom group…</option>
                                        {groupChoices.map((g) => <option key={g.id} value={g.id}>{g.displayName || g.name}</option>)}
                                    </select>
                                </div>
                                <button type="button" onClick={giveToGroup} disabled={!groupToGive || giving} className={actionButtonPrimary}>{giving ? 'Giving…' : 'Give role'}</button>
                            </div>
                            <FieldHint>Built-in groups are not offered: their roles are fixed so that every instance is set up alike.</FieldHint>
                        </div>
                    </DetailSection>
                    </div>
                    ),
                    }),
                    dialogs: (
                    <ConfirmModal
                        isOpen={!!confirm}
                        title={confirm?.title || ''}
                        message={confirm?.message || ''}
                        confirmLabel={confirm?.confirmLabel || 'Confirm'}
                        loading={confirmLoading}
                        onConfirm={async () => {
                            if (!confirm) return;
                            setConfirmLoading(true);
                            try { await confirm.action(); }
                            catch (err: any) { if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The change was not made') ?? 'The change was not made'); }
                            finally { setConfirmLoading(false); setConfirm(null); }
                        }}
                        onCancel={() => setConfirm(null)}
                    />
                    ),
                };
            }}
        </DetailPage>
    );
};

export default RoleDetail;
