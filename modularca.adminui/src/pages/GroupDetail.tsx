import React, { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { apiGet, apiPutWithMfa, apiPostWithMfa, apiDeleteWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { GROUP_MEMBER_COLUMN_SIZES, groupCards } from './detailPageLayout';
import { DataTable, type DataTableColumn, type DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { Capabilities, StepUpOps, type GroupAccessDto } from '@shared/generated';
import { useAuth } from '../context/AuthContext';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { SshGroupLoginNames } from '../components/SshLoginNameGrants';
import { useRecordTitle } from '../components/TitleManager';
import SearchPickList from '../components/SearchPickList';
import AccessSummary from '../components/AccessSummary';
import { keyAdvisoriesOf } from './tighterDefaults';
import { isSystemSigningCa } from './caKeys';
import { caDisplayName } from './groupScope';
import { baseRoleLabel, belongsToText, scopeText } from './accessText';
import { memberNameText } from './userAccount';
import { useScrollToHash } from '../hooks/useScrollToHash';
import { batchTooLarge, memberBatchSummary } from './memberships';
import { userStatus, lockedOut } from './userFilters';
import { listDate } from './listDisplay';

/** The advisory the server puts on a CA whose chain this host cannot check (CaKeyPolicy.ChainNotVerifiedHere). */
const CHAIN_NOT_VERIFIED_HERE = 'CaChainNotVerifiedHere';

/** What a group without an mTLS signing CA means for its members. */
const NO_MTLS_TEXT = 'None: members cannot get a client certificate to sign in with. Choose an issuing CA to let them request one.';

/**
 * A group's page: where it applies, its base role and other roles, what that lets members do,
 * and its members. A system administrator renames a custom group, sets its mTLS signing CA,
 * gives it extra roles and deletes it in Edit; a built-in CA or space group has only its mTLS
 * signing CA to change, so that is changed in place on the page, with no Edit. A built-in
 * group's roles are fixed. Anyone the server lets change the group's members (group.manage on its
 * scope) adds and removes them here.
 */
const GroupDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { can } = useAuth();
    const isSystemAdmin = can(Capabilities.SystemManage);
    // The account and role pages are for those who administer accounts and the instance.
    const canOpenAccounts = can(Capabilities.UserManage);

    const [group, setGroup] = useState<any | null>(null);
    const [access, setAccess] = useState<GroupAccessDto | null>(null);
    const [accessError, setAccessError] = useState<NoticeInput | null>(null);
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [allUsers, setAllUsers] = useState<any[] | null>(null);
    const [usersError, setUsersError] = useState<NoticeInput | null>(null);
    const [roles, setRoles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    const [form, setForm] = useState({ displayName: '', mtlsSigningCaId: '' });
    const [initialForm, setInitialForm] = useState({ displayName: '', mtlsSigningCaId: '' });
    const [adding, setAdding] = useState(false);
    const [selectedUserIds, setSelectedUserIds] = useState<string[]>([]);
    const [memberProblems, setMemberProblems] = useState<string[]>([]);
    const [roleToAdd, setRoleToAdd] = useState('');
    const [roleBusy, setRoleBusy] = useState(false);
    const [confirm, setConfirm] = useState<{ title: string; message: string; confirmLabel: string; tone?: 'crit' | 'warn' | 'accent'; action: () => Promise<void> } | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);
    const [changingMtls, setChangingMtls] = useState(false);
    const [savingMtls, setSavingMtls] = useState(false);

    useRecordTitle(group ? (group.displayName || group.name) : null);
    useScrollToHash(!loading && !!group);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/groups/${id}`)
            .then((g) => {
                if (cancelled) return;
                setGroup(g);
                const snap = { displayName: g?.displayName || '', mtlsSigningCaId: g?.mtlsSigningCaId || '' };
                setForm(snap);
                setInitialForm(snap);
                setLoading(false);
            })
            .catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load group')); setLoading(false); } });
        apiGet<GroupAccessDto>(`/api/v1/admin/groups/${id}/access`, { toast: false })
            .then((a) => { if (!cancelled) { setAccess(a); setAccessError(null); } })
            .catch((err) => { if (!cancelled) setAccessError(errorNotice(err, 'What this group gives could not be loaded.')); });
        return () => { cancelled = true; };
    }, [id, refresh]);

    // The hierarchy feed carries each CA's advisories, which the mTLS signing CA choice reads.
    useEffect(() => {
        if (!group?.canEdit) return;
        let cancelled = false;
        apiGet<any>('/api/v1/admin/authorities/hierarchy', { toast: false }).then((authData) => {
            if (cancelled) return;
            const cas = Array.isArray(authData) ? authData : (authData.items || authData.authorities || []);
            const flat: any[] = [];
            const flatten = (l: any[]) => { for (const c of l) { flat.push(c); if (c.children) flatten(c.children); } };
            flatten(cas);
            setAuthorities(flat);
        }).catch(() => { });
        return () => { cancelled = true; };
    }, [group?.canEdit]);

    useEffect(() => {
        if (!isSystemAdmin || !group || group.isAutoGenerated) return;
        let cancelled = false;
        apiGet<any>('/api/v1/admin/roles', { toast: false })
            .then((data) => { if (!cancelled) setRoles(Array.isArray(data) ? data : (data.items || [])); })
            .catch(() => { });
        return () => { cancelled = true; };
    }, [isSystemAdmin, group?.id, group?.isAutoGenerated]);

    const mayChangeMembers = !!group && group.membershipRefusal == null;
    useEffect(() => {
        if (!adding || allUsers !== null) return;
        let cancelled = false;
        setUsersError(null);
        apiGet<any>('/api/v1/admin/users', { toast: false })
            .then((data) => { if (!cancelled) setAllUsers(Array.isArray(data) ? data : (data.items || data.users || [])); })
            .catch((err) => { if (!cancelled) setUsersError(errorNotice(err, 'The accounts you may add could not be loaded.')); });
        return () => { cancelled = true; };
    }, [adding, allUsers]);

    const members: any[] = group?.members || [];
    const memberIds = useMemo(() => new Set(members.map((m) => m.userId)), [members]);
    const userOptions = useMemo(() => (allUsers ?? [])
        .filter((u) => !memberIds.has(u.id))
        .map((u) => ({ id: u.id, label: u.username, detail: u.email || null, section: 'Accounts' })), [allUsers, memberIds]);
    const nameOfUser = (userId?: string) => members.find((m) => m.userId === userId)?.username
        || allUsers?.find((u) => u.id === userId)?.username || 'An account';

    const dirty = JSON.stringify(form) !== JSON.stringify(initialForm);

    const handleSave = async () => {
        try {
            await apiPutWithMfa(`/api/v1/admin/groups/${id}`, {
                displayName: group.isAutoGenerated ? undefined : form.displayName,
                mtlsSigningCaId: form.mtlsSigningCaId || null,
            }, requireStepUp, StepUpOps.UpdateGroup, id!);
            showToast('success', 'Group saved');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The group was not saved') ?? 'The group was not saved');
            throw err;
        }
    };

    const handleCancel = () => setForm(initialForm);

    const saveMtls = async () => {
        setSavingMtls(true);
        try {
            await handleSave();
            setChangingMtls(false);
        } catch {
            // handleSave has said why.
        } finally {
            setSavingMtls(false);
        }
    };

    const reportBatch = (res: any) => {
        const summary = memberBatchSummary(res, (r) => nameOfUser(r.userId) );
        showToast(summary.tone, summary.text);
        setMemberProblems(summary.lines);
        setRefresh((r) => r + 1);
    };

    const performAddMembers = async () => {
        const res: any = await apiPostWithMfa(`/api/v1/admin/groups/${id}/members/bulk`, { userIds: selectedUserIds }, requireStepUp, StepUpOps.AddGroupMember, id!);
        setSelectedUserIds([]);
        setAdding(false);
        setAllUsers(null);
        reportBatch(res);
    };

    const addMembers = () => {
        if (selectedUserIds.length === 0) return;
        const n = selectedUserIds.length;
        setConfirm({
            title: 'Add members',
            message: `Add ${n} account${n === 1 ? '' : 's'} to ${group.displayName || group.name}? They get what the group gives, below.`
                + (group.isControlled ? ' This group is privileged: each addition opens a ceremony for approval.' : ''),
            confirmLabel: 'Add',
            tone: 'accent',
            action: performAddMembers,
        });
    };

    const removeMembers = (rows: any[]) => {
        const n = rows.length;
        if (batchTooLarge(n)) { showToast('warning', batchTooLarge(n)!); return; }
        setConfirm({
            title: 'Remove members',
            message: `Remove ${n} member${n === 1 ? '' : 's'}? They lose what this group gives, and SSH certificates held only through it are revoked.`
                + (group.isControlled ? ' Each removal from this privileged group opens a ceremony.' : ''),
            confirmLabel: 'Remove',
            action: async () => {
                const res: any = await apiPostWithMfa(`/api/v1/admin/groups/${id}/members/bulk-remove`, { userIds: rows.map((r) => r.userId) }, requireStepUp, StepUpOps.RemoveGroupMember, id!);
                reportBatch(res);
            },
        });
    };

    const addRole = async () => {
        if (!roleToAdd) return;
        setRoleBusy(true);
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/role-assignments', {
                roleId: roleToAdd, groupId: id, spaceId: group.spaceId ?? null, certificateAuthorityId: group.certificateAuthorityId ?? null,
            }, requireStepUp, StepUpOps.AssignRole);
            setRoleToAdd('');
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony ? 'A ceremony was opened to give the group this role.' : 'Role given to the group');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The role was not given') ?? 'The role was not given');
        } finally {
            setRoleBusy(false);
        }
    };

    const removeRole = (assignmentId: string, roleName: string) => setConfirm({
        title: 'Remove role',
        message: `Take the role ${roleName} from ${group.displayName || group.name}? Its members lose what only this role gave them.`,
        confirmLabel: 'Remove',
        action: async () => {
            const res: any = await apiDeleteWithMfa(`/api/v1/admin/role-assignments/${assignmentId}`, requireStepUp, StepUpOps.UnassignRole, assignmentId);
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony ? 'A ceremony was opened to take the role away.' : 'Role removed');
            setRefresh((r) => r + 1);
        },
    });

    const deleteGroup = () => setConfirm({
        title: 'Delete group',
        message: `Delete ${group.displayName || group.name}? Its ${members.length} member${members.length === 1 ? '' : 's'} lose what it gives them, and SSH certificates held only through it are revoked. This cannot be undone.`,
        confirmLabel: 'Delete',
        action: async () => { await apiDeleteWithMfa(`/api/v1/admin/groups/${id}`, requireStepUp, StepUpOps.DeleteGroup, id!); navigate('/groups'); },
    });

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <div className="p-6"><InlineNotice notice={error} /></div>;
    if (!group) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Group not found.</p>
            <button onClick={() => navigate('/groups')} className={actionButton}>Back to Groups</button>
        </div>
    );

    const canEdit = !!group.canEdit;
    // A built-in system group has nothing to change; a built-in CA or space group only its mTLS
    // signing CA, which is changed in place; a custom group in Edit.
    const editable = canEdit && !group.isAutoGenerated;
    const mtlsInPlace = canEdit && group.isAutoGenerated && !group.isSystemGroup;
    const eligibleCas = authorities.filter((ca: any) => !ca.isSshCa && !isSystemSigningCa(ca) && (ca.type || '').toLowerCase() !== 'root');
    const mtlsCa = group.mtlsSigningCaId ? authorities.find((a) => a.id === group.mtlsSigningCaId) : null;
    const mtlsChainAdvisory = keyAdvisoriesOf(authorities.find((ca: any) => ca.id === form.mtlsSigningCaId))
        .find((a) => a.reason === CHAIN_NOT_VERIFIED_HERE) || null;
    const heldRoleIds = new Set([access?.baseRole?.roleId, ...(access?.extraRoles ?? []).map((r) => r.roleId)].filter(Boolean));
    const roleChoices = roles.filter((r) => !heldRoleIds.has(r.id));
    const now = new Date();

    const memberColumns: DataTableColumn<any>[] = [
        { key: 'username', header: 'Username', ...GROUP_MEMBER_COLUMN_SIZES.username, truncate: false, exportValue: (m) => m.username,
            render: (m) => canOpenAccounts
                ? <Link to={`/users/${m.userId}`} className="text-accent-ink hover:underline">{m.username}</Link>
                : <span className="text-ink">{m.username}</span> },
        { key: 'name', header: 'Name', ...GROUP_MEMBER_COLUMN_SIZES.name, exportValue: memberNameText,
            render: (m) => <span className={`text-xs ${memberNameText(m) === '-' ? 'text-ink-muted' : 'text-ink'}`}>{memberNameText(m)}</span> },
        { key: 'email', header: 'Email', ...GROUP_MEMBER_COLUMN_SIZES.email, exportValue: (m) => m.email || '', render: (m) => <span className="text-xs text-ink-muted truncate">{m.email || '-'}</span> },
        { key: 'status', header: 'Status', ...GROUP_MEMBER_COLUMN_SIZES.status, truncate: false, exportValue: (m) => userStatus(m, now),
            render: (m) => <StatusBadge status={userStatus(m, now)} label={lockedOut(m, now) && !m.isLocked ? 'Locked out' : undefined} /> },
        { key: 'lastLogin', header: 'Last sign-in', ...GROUP_MEMBER_COLUMN_SIZES.lastLogin, exportValue: (m) => m.lastLoginAt || '',
            render: (m) => <span className="text-xs text-ink-muted">{m.lastLoginAt ? listDate(m.lastLoginAt, now) : 'Never'}</span> },
    ];
    const mtlsChoice = (
        <div>
            <label htmlFor="group-mtls" className={labelClass}>mTLS signing CA</label>
            <select id="group-mtls" value={form.mtlsSigningCaId} aria-describedby="group-mtls-hint"
                onChange={(e) => setForm({ ...form, mtlsSigningCaId: e.target.value })} className={inputClass}>
                <option value="">None</option>
                {eligibleCas.map((ca) => <option key={ca.id} value={ca.id}>{caDisplayName(ca)}</option>)}
            </select>
            <FieldHint id="group-mtls-hint">
                Members may request a client certificate from this CA to sign in with. Only issuing and intermediate CAs are offered.
            </FieldHint>
            {mtlsChainAdvisory && (
                <InlineNotice severity="warning" className="mt-2"
                    notice={{ title: 'Certificate sign-in will not work with this CA', detail: mtlsChainAdvisory.message, code: mtlsChainAdvisory.reason }} />
            )}
        </div>
    );
    const mtlsText = group.mtlsSigningCaId ? (mtlsCa ? caDisplayName(mtlsCa) : 'A CA you cannot see') : NO_MTLS_TEXT;

    const memberActions: DataTableBulkAction<any>[] = mayChangeMembers
        ? [{ label: 'Remove', variant: 'danger', onClick: (rows) => removeMembers(rows) }]
        : [];

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Groups', to: '/groups' }, { label: group.displayName || group.name }]}
            title={group.displayName || group.name}
            status={group.isAutoGenerated ? <Tag label="Built-in" /> : undefined}
            subtitle={access ? scopeText(access.appliesTo) : undefined}
            backTo="/groups"
            editable={editable}
            onSave={handleSave}
            onCancel={handleCancel}
            saveDisabled={!dirty || (!group.isAutoGenerated && !form.displayName.trim())}
            actions={canEdit && !group.isAutoGenerated ? <button onClick={deleteGroup} className={actionButtonDanger}>Delete group</button> : undefined}
        >
            {(mode) => ({
                cards: detailCards(groupCards({ mode }), {
                group: (
                    <DetailSection title="Group">
                        <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                            <DetailField label="Applies to" value={access ? scopeText(access.appliesTo) : '…'} />
                            <DetailField label="Base role" value={baseRoleLabel(group.templateName)} />
                            <DetailField label="Kind" value={group.isAutoGenerated ? 'Built-in: made by the instance' : 'Custom'} />
                            <DetailField label="Internal name" value={group.name} mono />
                            {!group.isSystemGroup && !changingMtls && (
                                <DetailField label="mTLS signing CA" value={mtlsInPlace ? (
                                    <span className="inline-flex items-baseline gap-3 flex-wrap">
                                        <span>{mtlsText}</span>
                                        <button type="button" onClick={() => { setForm(initialForm); setChangingMtls(true); }} className={actionButton}>Change</button>
                                    </span>
                                ) : mtlsText} />
                            )}
                        </div>
                        {mtlsInPlace && changingMtls && (
                            <div className="mt-3 max-w-xl space-y-3">
                                {mtlsChoice}
                                <div className="flex gap-2">
                                    <button type="button" onClick={saveMtls} disabled={!dirty || savingMtls} className={actionButtonPrimary}>{savingMtls ? 'Saving…' : 'Save'}</button>
                                    <button type="button" onClick={() => { setForm(initialForm); setChangingMtls(false); }} className={actionButton}>Cancel</button>
                                </div>
                            </div>
                        )}
                    </DetailSection>
                ),
                groupForm: (
                    <DetailSection title="Edit group">
                        <div className="grid grid-cols-1 @[34rem]:grid-cols-2 gap-3 max-w-3xl">
                            {!group.isAutoGenerated && (
                                <div>
                                    <label htmlFor="group-name" className={labelClass}>Name</label>
                                    <input id="group-name" type="text" value={form.displayName} maxLength={255}
                                        onChange={(e) => setForm({ ...form, displayName: e.target.value })} className={inputClass} />
                                </div>
                            )}
                            {!group.isSystemGroup && mtlsChoice}
                        </div>
                    </DetailSection>
                ),
                access: (
                <DetailSection title="What members can do">
                    {accessError && <InlineNotice notice={accessError} />}
                    {!access && !accessError && <p className="text-sm text-ink-muted">Loading…</p>}
                    {access && (
                        <div className="space-y-4">
                            <div className="space-y-2">
                                <div className="flex items-center gap-2 flex-wrap text-sm">
                                    <span className="label-caps text-ink-muted">Base role</span>
                                    {access.baseRole
                                        ? (isSystemAdmin ? <Link to={`/roles/${access.baseRole.roleId}`} className="text-accent-ink hover:underline">{access.baseRole.name}</Link> : <span className="text-ink">{access.baseRole.name}</span>)
                                        : <span className="text-ink-muted">None</span>}
                                </div>
                                <div className="flex items-start gap-2 flex-wrap text-sm">
                                    <span className="label-caps text-ink-muted mt-0.5">Extra roles</span>
                                    {access.extraRoles.length === 0 && <span className="text-ink-muted">None</span>}
                                    {access.extraRoles.map((r) => (
                                        <span key={r.assignmentId} className="inline-flex items-center gap-2 border border-line rounded px-2 py-0.5">
                                            {isSystemAdmin ? <Link to={`/roles/${r.roleId}`} className="text-accent-ink hover:underline">{r.name}</Link> : <span className="text-ink">{r.name}</span>}
                                            {isSystemAdmin && (
                                                <button type="button" onClick={() => removeRole(r.assignmentId, r.name)} className="text-xs text-ink-muted hover:text-crit">Remove</button>
                                            )}
                                        </span>
                                    ))}
                                </div>
                                {group.isAutoGenerated ? (
                                    <FieldHint>A built-in group's roles are fixed, so that every instance is set up alike. Give extra roles to a custom group.</FieldHint>
                                ) : isSystemAdmin && (
                                    <div className="flex items-end gap-2 flex-wrap max-w-xl">
                                        <div className="flex-1 min-w-[12rem]">
                                            <label htmlFor="group-add-role" className={labelClass}>Give a role</label>
                                            <select id="group-add-role" value={roleToAdd} onChange={(e) => setRoleToAdd(e.target.value)} className={inputClass}>
                                                <option value="">Choose a role…</option>
                                                {roleChoices.map((r) => <option key={r.id} value={r.id}>{r.name}{r.isBuiltIn ? ' (built-in)' : ''}</option>)}
                                            </select>
                                        </div>
                                        <button type="button" onClick={addRole} disabled={!roleToAdd || roleBusy} className={actionButtonPrimary}>
                                            {roleBusy ? 'Giving…' : 'Give role'}
                                        </button>
                                    </div>
                                )}
                            </div>
                            {access.everything && (
                                <InlineNotice severity="info" notice={{
                                    title: 'Members pass every check',
                                    detail: 'This system group holds instance administration, so its members may do everything on every CA, whatever else is listed below.',
                                }} />
                            )}
                            {access.appliesTo.kind === 'none' && (
                                <InlineNotice severity="warning" notice={{
                                    title: 'This group gives nothing',
                                    detail: 'It belongs to no CA and no space and is not a system group, so the server applies none of its roles anywhere.',
                                }} />
                            )}
                            <AccessSummary holdings={access.capabilities} empty="No capabilities: give the group a role." />
                        </div>
                    )}
                </DetailSection>
                ),
                members: (
                <div id="members" className="scroll-mt-4 grid">
                <DetailSection title="Members">
                    <div className="space-y-3">
                        {!mayChangeMembers && group.membershipRefusal && (
                            <p className="text-xs text-ink-muted">You can see this group's members but not change them: {group.membershipRefusal}</p>
                        )}
                        {adding && (
                            <div className="bg-sunken border border-line rounded p-3 space-y-3 max-w-2xl">
                                {usersError ? <InlineNotice notice={usersError} /> : allUsers === null ? <p className="text-sm text-ink-muted">Loading accounts…</p> : (
                                    <SearchPickList label="Accounts to add" options={userOptions} selected={selectedUserIds} onChange={setSelectedUserIds}
                                        placeholder="Search by username or email" empty="Every account you can see is already a member." />
                                )}
                                {batchTooLarge(selectedUserIds.length) && <FieldHint tone="warn">{batchTooLarge(selectedUserIds.length)}</FieldHint>}
                                <div className="flex gap-2">
                                    <button type="button" onClick={addMembers} disabled={selectedUserIds.length === 0 || !!batchTooLarge(selectedUserIds.length)} className={actionButtonPrimary}>
                                        Add {selectedUserIds.length || ''} {selectedUserIds.length === 1 ? 'account' : 'accounts'}
                                    </button>
                                    <button type="button" onClick={() => { setAdding(false); setSelectedUserIds([]); }} className={actionButton}>Cancel</button>
                                </div>
                            </div>
                        )}
                        {memberProblems.length > 0 && (
                            <InlineNotice severity="warning" onDismiss={() => setMemberProblems([])} notice={{ title: 'Some changes did not apply', items: memberProblems }} />
                        )}
                        <DataTable<any>
                            tableId="group-members" width="full"
                            rows={members}
                            rowKey={(m) => m.userId}
                            columns={memberColumns}
                            empty="No members yet."
                            selectable={mayChangeMembers}
                            bulkActions={memberActions}
                            toolbarAction={mayChangeMembers ? <NewButton what="members" label="Add" open={adding} onClick={() => { setAdding(!adding); setSelectedUserIds([]); }} /> : undefined}
                            exportFileName={`group-members-${group.name}`}
                        />
                    </div>
                </DetailSection>
                </div>
                ),
                ssh: (
                <SshGroupLoginNames group={{ id: group.id, name: group.name, displayName: group.displayName }} isInstance={group.spaceId == null}
                    belongsTo={access ? belongsToText(access.appliesTo) : undefined} />
                ),
                }),
                dialogs: (
                <ConfirmModal
                    isOpen={!!confirm}
                    title={confirm?.title || ''}
                    message={confirm?.message || ''}
                    confirmLabel={confirm?.confirmLabel || 'Confirm'}
                    tone={confirm?.tone}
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
            })}
        </DetailPage>
    );
};

export default GroupDetail;
