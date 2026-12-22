import React, { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa, apiPutWithMfa, apiDeleteWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { USER_GROUP_COLUMN_SIZES, USER_REQUEST_COLUMN_SIZES, userCards } from './detailPageLayout';
import { DataTable, type DataTableColumn, type DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { Capabilities, PasswordSource, StepUpOps, type UserAccessDto, type UserEntityDto } from '@shared/generated';
import { AccessBadgesPanel } from '@shared-auth/components/AccessBadgesPanel';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import { SshUserLoginNames } from '../components/SshLoginNameGrants';
import { useRecordTitle } from '../components/TitleManager';
import AccountActions from '../components/AccountActions';
import AccessSummary, { GroupAccessSection } from '../components/AccessSummary';
import SearchPickList from '../components/SearchPickList';
import type { PickOption } from '../components/pickList';
import { PASSWORD_SOURCES, PASSWORD_SOURCE_TEXT, accountPasswordSource } from './passwordSource';
import { lockedOut, userStatus } from './userFilters';
import { accountEditBody, fullName, passwordExpiryText, type AccountEditForm } from './userAccount';
import { groupAppliesTo, groupSortKey, mayChangeMembers, spaceNameMap, type GroupCaName } from './groupScope';
import { CAPABILITY_LIST_CLASS, CAPABILITY_ROW_CLASS, baseRoleLabel, scopeText, sourceText } from './accessText';
import { batchTooLarge, memberBatchSummary } from './memberships';
import { listDate } from './listDisplay';
import { subjectToIssue } from './requestNames';
import { spacesOf } from '../authz';

const editFormOf = (u: UserEntityDto): AccountEditForm => ({
    username: u.username, email: u.email || '', firstName: u.firstName || '', lastName: u.lastName || '',
    passwordNeverExpires: !!u.passwordNeverExpires, passwordSource: accountPasswordSource(u),
});

/**
 * One account: its state and sign-in facts, its groups (with where each applies and its base
 * role) and what each lets it do, roles or capabilities given to it directly, its certificates
 * and requests, its SSH login names, and its badges. Edit changes the account's details; groups
 * are changed in their own section; the account actions are offered as the server says, with
 * Delete apart. Roles reach people through groups: the page never assigns one to the account,
 * and lists one already assigned directly, with Remove.
 */
const UserDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { user: me, capabilities, can, canAnywhere } = useAuth();
    const isSuper = !!me?.isSuper;

    const [user, setUser] = useState<UserEntityDto | null>(null);
    const [access, setAccess] = useState<UserAccessDto | null>(null);
    const [accessError, setAccessError] = useState<NoticeInput | null>(null);
    const [allGroups, setAllGroups] = useState<any[]>([]);
    const [authorities, setAuthorities] = useState<GroupCaName[]>([]);
    const [requests, setRequests] = useState<any[] | null>(null);
    const [requestsError, setRequestsError] = useState<NoticeInput | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    const [form, setForm] = useState<AccountEditForm | null>(null);
    const [addingGroups, setAddingGroups] = useState(false);
    const [groupsToAdd, setGroupsToAdd] = useState<string[]>([]);
    const [groupProblems, setGroupProblems] = useState<string[]>([]);
    const [confirm, setConfirm] = useState<{ title: string; message: string; confirmLabel: string; action: () => Promise<void> } | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    useRecordTitle(user?.username);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<UserEntityDto>(`/api/v1/admin/users/${id}`)
            .then((u) => { if (!cancelled) { setUser(u); setForm(editFormOf(u)); setLoading(false); } })
            .catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load user')); setLoading(false); } });
        apiGet<UserAccessDto>(`/api/v1/admin/users/${id}/access`, { toast: false })
            .then((a) => { if (!cancelled) { setAccess(a); setAccessError(null); } })
            .catch((err) => { if (!cancelled) setAccessError(errorNotice(err, 'What this account can do could not be loaded.')); });
        Promise.all([
            apiGet<any>('/api/v1/admin/groups', { toast: false }).catch(() => []),
            apiGet<any>('/api/v1/admin/authorities', { toast: false }).catch(() => []),
        ]).then(([groupsData, authData]) => {
            if (cancelled) return;
            setAllGroups(Array.isArray(groupsData) ? groupsData : (groupsData.items || groupsData.groups || []));
            const flat: GroupCaName[] = [];
            const flatten = (l: any[]) => { for (const c of l) { flat.push(c); if (c.children) flatten(c.children); } };
            flatten(Array.isArray(authData) ? authData : (authData.items || []));
            setAuthorities(flat);
        });
        return () => { cancelled = true; };
    }, [id, refresh]);

    const canSeeCertificates = canAnywhere(Capabilities.CertView);
    useEffect(() => {
        if (!canSeeCertificates) return;
        let cancelled = false;
        apiGet<any>('/api/v1/admin/requests', { toast: false })
            .then((data) => { if (!cancelled) setRequests((Array.isArray(data) ? data : (data.items || [])).filter((r: any) => r.requestorUserId === id)); })
            .catch((err) => { if (!cancelled) setRequestsError(errorNotice(err, 'The certificate requests could not be loaded.')); });
        return () => { cancelled = true; };
    }, [id, canSeeCertificates, refresh]);

    const caMap = useMemo(() => new Map(authorities.map((a) => [a.id, a])), [authorities]);
    const spaceNames = useMemo(() => spaceNameMap(spacesOf(capabilities), authorities.map((a: any) => ({ id: a.spaceId, name: a.spaceName }))), [capabilities, authorities]);
    const groupById = useMemo(() => new Map(allGroups.map((g) => [g.id, g])), [allGroups]);

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <div className="p-6"><InlineNotice notice={error} /></div>;
    if (!user || !form) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">User not found.</p>
            <button onClick={() => navigate('/users')} className={actionButton}>Back to Users</button>
        </div>
    );

    const now = new Date();
    const isSelf = user.id === me?.id;
    const actions = user.actions;
    const before = editFormOf(user);
    const body = accountEditBody(before, form);
    const dirty = Object.keys(body).length > 0;
    const statusText = user.isLocked ? 'Locked by an administrator' : lockedOut(user, now) ? `Locked out until ${listDate(user.lockoutEndUtc!, now)}` : user.isActive === false ? 'Disabled' : 'Active';
    const signIn = user.signIn;
    const userGroups = [...(user.groups || [])].sort((a, b) => groupSortKey(groupById.get(a.groupId) ?? a, caMap, spaceNames)
        .localeCompare(groupSortKey(groupById.get(b.groupId) ?? b, caMap, spaceNames)));
    const mayChange = (groupId: string) => {
        const g = groupById.get(groupId);
        return !isSelf && !!g && mayChangeMembers(capabilities, isSuper, g);
    };
    const groupOptions: PickOption[] = allGroups
        .filter((g) => !userGroups.some((ug) => ug.groupId === g.id))
        .sort((a, b) => groupSortKey(a, caMap, spaceNames).localeCompare(groupSortKey(b, caMap, spaceNames)))
        .map((g) => ({
            id: g.id, label: g.displayName || g.name, detail: g.templateName || null, section: groupAppliesTo(g, caMap, spaceNames),
            refusal: mayChangeMembers(capabilities, isSuper, g) ? null : 'You do not manage this group\'s members.',
        }));

    const handleSave = async () => {
        try {
            const res: any = await apiPutWithMfa(`/api/v1/admin/users/${id}`, body, requireStepUp, StepUpOps.UpdateUser, id!);
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony
                ? 'A ceremony was opened. The change applies once another administrator approves it on the Ceremonies page.'
                : 'Account saved');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The account was not saved') ?? 'The account was not saved');
            throw err;
        }
    };

    const groupName = (groupId?: string) => groupById.get(groupId ?? '')?.displayName || userGroups.find((g) => g.groupId === groupId)?.displayName || 'A group';
    const applyGroups = async (addGroupIds: string[], removeGroupIds: string[]) => {
        const res: any = await apiPostWithMfa(`/api/v1/admin/users/${id}/groups/bulk`, { addGroupIds, removeGroupIds }, requireStepUp, StepUpOps.UpdateUserGroups, id!);
        const summary = memberBatchSummary(res, (r) => groupName(r.groupId));
        showToast(summary.tone, summary.text);
        setGroupProblems(summary.lines);
        setAddingGroups(false);
        setGroupsToAdd([]);
        setRefresh((r) => r + 1);
    };
    const addGroups = () => setConfirm({
        title: 'Add to groups',
        message: `Add ${user.username} to ${groupsToAdd.length} group${groupsToAdd.length === 1 ? '' : 's'}? A privileged group opens a ceremony for approval instead.`,
        confirmLabel: 'Add',
        action: () => applyGroups(groupsToAdd, []),
    });
    const removeGroups = (rows: any[]) => batchTooLarge(rows.length) ? showToast('warning', batchTooLarge(rows.length)!) : setConfirm({
        title: 'Remove from groups',
        message: `Remove ${user.username} from ${rows.length} group${rows.length === 1 ? '' : 's'}? They lose what only those groups give. A privileged group opens a ceremony instead.`,
        confirmLabel: 'Remove',
        action: () => applyGroups([], rows.map((r) => r.groupId)),
    });
    const removeDirectRole = (assignmentId: string, roleName: string) => setConfirm({
        title: 'Remove a role assigned directly',
        message: `Take the role ${roleName} from ${user.username}? Roles reach people through groups; give it to a group they are in if they still need it.`,
        confirmLabel: 'Remove',
        action: async () => {
            const res: any = await apiDeleteWithMfa(`/api/v1/admin/role-assignments/${assignmentId}`, requireStepUp, StepUpOps.UnassignRole, assignmentId);
            showToast(res?.requiresCeremony ? 'info' : 'success', res?.requiresCeremony ? 'A ceremony was opened to take the role away.' : 'Role removed');
            setRefresh((r) => r + 1);
        },
    });

    const accessByGroup = new Map((access?.groups ?? []).map((g) => [g.groupId, g]));
    const everythingThrough = (access?.groups ?? []).filter((g) => g.everything);
    const groupColumns: DataTableColumn<any>[] = [
        { key: 'group', header: 'Group', ...USER_GROUP_COLUMN_SIZES.group, truncate: false, exportValue: (g) => g.displayName || g.groupName,
            render: (g) => <Link to={`/groups/${g.groupId}`} className="text-accent-ink hover:underline">{g.displayName || g.groupName}</Link> },
        { key: 'appliesTo', header: 'Applies to', ...USER_GROUP_COLUMN_SIZES.appliesTo, exportValue: (g) => (accessByGroup.get(g.groupId) ? scopeText(accessByGroup.get(g.groupId)!.appliesTo) : groupAppliesTo(g, caMap, spaceNames)),
            render: (g) => <span className="text-xs text-ink">{accessByGroup.get(g.groupId) ? scopeText(accessByGroup.get(g.groupId)!.appliesTo) : groupAppliesTo(g, caMap, spaceNames)}</span> },
        { key: 'role', header: 'Base role', ...USER_GROUP_COLUMN_SIZES.role, exportValue: (g) => baseRoleLabel(g.templateName === 'Custom' ? null : g.templateName),
            render: (g) => <span className="text-xs text-ink">{baseRoleLabel(g.templateName === 'Custom' ? null : g.templateName)}</span> },
        { key: 'extra', header: 'Extra roles', ...USER_GROUP_COLUMN_SIZES.extra, exportValue: (g) => (accessByGroup.get(g.groupId)?.extraRoles ?? []).map((r) => r.name).join(', '),
            render: (g) => <span className="text-xs text-ink-muted">{(accessByGroup.get(g.groupId)?.extraRoles ?? []).map((r) => r.name).join(', ') || '-'}</span> },
        { key: 'kind', header: 'Kind', ...USER_GROUP_COLUMN_SIZES.kind, exportValue: (g) => (g.isAutoGenerated ? 'Built-in' : 'Custom'),
            render: (g) => (g.isAutoGenerated ? <Tag label="Built-in" /> : <span className="text-xs text-ink-muted">Custom</span>) },
    ];
    const groupActions: DataTableBulkAction<any>[] = [{ label: 'Remove from group', variant: 'danger', enabledFor: (g) => mayChange(g.groupId), onClick: removeGroups }];
    const canChangeAnyGroup = !isSelf && allGroups.some((g) => mayChangeMembers(capabilities, isSuper, g));

    const requestRows = requests ?? [];
    const requestColumns: DataTableColumn<any>[] = [
        { key: 'subject', header: 'Subject', ...USER_REQUEST_COLUMN_SIZES.subject, exportValue: (r) => subjectToIssue(r),
            render: (r) => <Link to={`/certificates/requests/${r.requestId}`} className="text-accent-ink hover:underline truncate">{subjectToIssue(r)}</Link> },
        { key: 'status', header: 'Request', ...USER_REQUEST_COLUMN_SIZES.status, exportValue: (r) => r.status, render: (r) => <span className="text-xs text-ink">{r.status}</span> },
        { key: 'certificate', header: 'Certificate', ...USER_REQUEST_COLUMN_SIZES.certificate, exportValue: (r) => r.issuedCertificateSerial || '',
            render: (r) => r.issuedCertificateSerial
                ? <Link to={`/certificates/${r.issuedCertificateSerial}`} className="data-mono text-accent-ink hover:underline truncate">{r.issuedCertificateSerial}</Link>
                : <span className="text-xs text-ink-muted">-</span> },
        { key: 'ca', header: 'CA', ...USER_REQUEST_COLUMN_SIZES.ca, exportValue: (r) => r.certificateAuthorityName || '', render: (r) => <span className="text-xs text-ink-muted">{r.certificateAuthorityName || '-'}</span> },
        { key: 'submitted', header: 'Submitted', ...USER_REQUEST_COLUMN_SIZES.submitted, exportValue: (r) => r.submittedAt, render: (r) => <span className="text-xs text-ink-muted">{listDate(r.submittedAt, now)}</span> },
    ];

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Users', to: '/users' }, { label: user.username }]}
            title={user.username}
            status={<StatusBadge status={userStatus(user, now)} label={user.isLocked ? 'Locked' : lockedOut(user, now) ? 'Locked out' : undefined} />}
            subtitle={fullName(user) !== '-' ? fullName(user) : undefined}
            backTo="/users"
            editable={!!actions?.edit.allowed}
            onSave={handleSave}
            onCancel={() => setForm(editFormOf(user))}
            saveDisabled={!dirty || !form.username.trim() || !form.email.trim()}
        >
            {(mode) => ({
                cards: detailCards(userCards({ mode, certificates: canSeeCertificates, ssh: canAnywhere(Capabilities.UserManage), delete: !!actions }), {
                account: (
                    <DetailSection title="Account">
                        <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                            <DetailField label="Username" value={user.username} />
                            <DetailField label="Email" value={user.email || '-'} />
                            <DetailField label="Full name" value={fullName(user)} />
                            <DetailField label="Status" value={statusText} />
                            <DetailField label="Created" value={listDate(user.createdAt, now)} />
                            <DetailField label="Password source" value={PASSWORD_SOURCE_TEXT[accountPasswordSource(user)].label} />
                        </div>
                        {actions && (
                            <div className="mt-4 pt-3 border-t border-line">
                                <AccountActions user={user} only={['unlock', 'enable', 'disable', 'resetPassword', 'resetMfa']}
                                    onChanged={() => setRefresh((r) => r + 1)} />
                                {actions.edit.reason && <FieldHint>Edit: {actions.edit.reason}</FieldHint>}
                            </div>
                        )}
                    </DetailSection>
                ),
                accountForm: (
                    <DetailSection title="Edit account">
                        <div className="grid grid-cols-1 @[34rem]:grid-cols-2 gap-3 max-w-3xl">
                            <div>
                                <label htmlFor="user-username" className={labelClass}>Username</label>
                                <input id="user-username" type="text" maxLength={255} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="user-email" className={labelClass}>Email</label>
                                <input id="user-email" type="email" maxLength={255} value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="user-first" className={labelClass}>First name</label>
                                <input id="user-first" type="text" maxLength={255} value={form.firstName} onChange={(e) => setForm({ ...form, firstName: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="user-last" className={labelClass}>Last name</label>
                                <input id="user-last" type="text" maxLength={255} value={form.lastName} onChange={(e) => setForm({ ...form, lastName: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="password-source" className={labelClass}>Password source</label>
                                <select id="password-source" aria-describedby="password-source-hint" value={form.passwordSource} disabled={isSelf}
                                    onChange={(e) => setForm({ ...form, passwordSource: e.target.value as PasswordSource })} className={inputClass}>
                                    {PASSWORD_SOURCES.map((s) => <option key={s} value={s}>{PASSWORD_SOURCE_TEXT[s].label}</option>)}
                                </select>
                                <FieldHint id="password-source-hint">
                                    {isSelf ? 'You cannot change your own password source; another administrator can.' : PASSWORD_SOURCE_TEXT[form.passwordSource as PasswordSource].hint}
                                </FieldHint>
                            </div>
                            <div className="self-center">
                                <ToggleField label="Password never expires" checked={form.passwordNeverExpires}
                                    onChange={(v) => setForm({ ...form, passwordNeverExpires: v })}
                                    description="Exempts this account from the password policy's maximum age." />
                            </div>
                        </div>
                        {actions?.edit.opensCeremony && <FieldHint tone="info">This account is privileged: a change to its username, email, password source or expiry opens a ceremony for approval.</FieldHint>}
                    </DetailSection>
                ),
                signIn: (
                <DetailSection title="Sign-in">
                    <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                        <DetailField label="Last sign-in" value={user.lastLoginAt ? listDate(user.lastLoginAt, now) : 'Never'} />
                        {signIn ? (<>
                            <DetailField label="Failed sign-ins since then" value={String(user.failedLoginAttempts ?? 0)} />
                            <DetailField label="Second factor" value={signIn.authenticatorApps + signIn.securityKeys === 0 ? 'None enrolled'
                                : [signIn.authenticatorApps ? `${signIn.authenticatorApps} authenticator app${signIn.authenticatorApps === 1 ? '' : 's'}` : '',
                                    signIn.securityKeys ? `${signIn.securityKeys} security key${signIn.securityKeys === 1 ? '' : 's'}` : ''].filter(Boolean).join(', ')} />
                            <DetailField label="Client certificates" value={String(signIn.clientCertificates)} />
                            <DetailField label="Active sessions" value={String(signIn.activeSessions)} />
                            <DetailField label="Password last changed" value={signIn.passwordChangedAt ? listDate(signIn.passwordChangedAt, now) : 'Not since the account was created'} />
                        </>) : null}
                        <DetailField label="Password expires" value={passwordExpiryText(user, now, (d) => listDate(d, now))} />
                        <DetailField label="Must change password at next sign-in" value={user.passwordChangeOnNextLogon ? 'Yes' : 'No'} />
                        {lockedOut(user, now) && <DetailField label="Locked out until" value={listDate(user.lockoutEndUtc!, now)} />}
                    </div>
                    {!user.signInFactsShown && (
                        <FieldHint>Second factors, sessions, failed sign-ins and lockouts are shown only to those who administer this account.</FieldHint>
                    )}
                </DetailSection>
                ),
                groups: (
                <DetailSection title="Groups">
                    <div className="space-y-3">
                        {isSelf && <p className="text-xs text-ink-muted">You cannot change your own groups; another administrator can.</p>}
                        {addingGroups && (
                            <div className="bg-sunken border border-line rounded p-3 space-y-3 max-w-2xl">
                                <SearchPickList label="Groups to add" options={groupOptions} selected={groupsToAdd} onChange={setGroupsToAdd}
                                    placeholder="Search groups, spaces or CAs" empty="No other group you can see." />
                                {batchTooLarge(groupsToAdd.length) && <FieldHint tone="warn">{batchTooLarge(groupsToAdd.length)}</FieldHint>}
                                <div className="flex gap-2">
                                    <button type="button" onClick={addGroups} disabled={groupsToAdd.length === 0 || !!batchTooLarge(groupsToAdd.length)} className={actionButtonPrimary}>
                                        Add to {groupsToAdd.length || ''} {groupsToAdd.length === 1 ? 'group' : 'groups'}
                                    </button>
                                    <button type="button" onClick={() => { setAddingGroups(false); setGroupsToAdd([]); }} className={actionButton}>Cancel</button>
                                </div>
                            </div>
                        )}
                        {groupProblems.length > 0 && (
                            <InlineNotice severity="warning" onDismiss={() => setGroupProblems([])} notice={{ title: 'Some changes did not apply', items: groupProblems }} />
                        )}
                        <DataTable<any>
                            tableId="user-groups" width="full"
                            rows={userGroups}
                            rowKey={(g) => g.groupId}
                            columns={groupColumns}
                            empty={`${user.username} is in no group you can see.`}
                            selectable={canChangeAnyGroup}
                            rowSelectable={(g) => mayChange(g.groupId)}
                            bulkActions={canChangeAnyGroup ? groupActions : undefined}
                            toolbarAction={canChangeAnyGroup ? <NewButton label="Add" what="to groups" open={addingGroups} onClick={() => { setAddingGroups(!addingGroups); setGroupsToAdd([]); }} /> : undefined}
                            exportFileName={`user-groups-${user.username}`}
                        />
                    </div>
                </DetailSection>
                ),
                access: (
                <DetailSection title="What this account can do">
                    {accessError && <InlineNotice notice={accessError} />}
                    {!access && !accessError && <p className="text-sm text-ink-muted">Loading…</p>}
                    {access && (
                        <div className="space-y-5">
                            {access.groups.length === 0 && access.directRoles.length === 0 && access.directGrants.length === 0 && (
                                <p className="text-sm text-ink-muted">Nothing you can see: the account holds no group, role or capability inside your view.</p>
                            )}
                            {everythingThrough.length > 0 && (
                                <p className="text-sm text-ink">
                                    <span className="font-semibold">Everything, on every CA</span>, through {everythingThrough.map((g, i) => (
                                        <React.Fragment key={g.groupId}>
                                            {i > 0 && (i === everythingThrough.length - 1 ? ' and ' : ', ')}
                                            <Link to={`/groups/${g.groupId}`} className="text-accent-ink hover:underline">{g.displayName}</Link>
                                        </React.Fragment>
                                    ))}: {everythingThrough.length === 1 ? 'a system group that holds' : 'system groups that hold'} instance administration.
                                </p>
                            )}
                            {access.groups.map((g) => <GroupAccessSection key={g.groupId} group={g} />)}
                            {access.directRoles.map((r) => (
                                <div key={r.assignmentId} className="space-y-2">
                                    <div className="flex items-center gap-2 flex-wrap">
                                        <h4 className="text-sm font-semibold text-ink">
                                            Role {can(Capabilities.SystemManage) ? <Link to={`/roles/${r.roleId}`} className="text-accent-ink hover:underline">{r.name}</Link> : r.name}, assigned directly
                                            <span className="ml-2 font-normal text-xs text-ink-muted">{scopeText(r.appliesTo)}</span>
                                        </h4>
                                        {can(Capabilities.SystemManage) && (
                                            <button type="button" onClick={() => removeDirectRole(r.assignmentId, r.name)} className={actionButton}>Remove</button>
                                        )}
                                    </div>
                                    <AccessSummary holdings={r.capabilities} showSources={false} empty="The role holds no capability." />
                                </div>
                            ))}
                            {access.directRoles.length > 0 && (
                                <FieldHint>Roles reach people through groups. A role assigned to the account directly was made through the API; give the role to a group instead.</FieldHint>
                            )}
                            {access.directGrants.length > 0 && (
                                <div className="space-y-2">
                                    <h4 className="text-sm font-semibold text-ink">Granted directly</h4>
                                    <ul className={CAPABILITY_LIST_CLASS}>
                                        {access.directGrants.map((d) => (
                                            <li key={d.grantId} className={CAPABILITY_ROW_CLASS}>
                                                <span className="text-ink">{d.capability.label}</span>
                                                <span className="text-xs text-ink-muted">{scopeText(d.appliesTo)}; {d.capability.sources.map(sourceText).join('; ')}</span>
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            )}
                        </div>
                    )}
                </DetailSection>
                ),
                requests: canSeeCertificates && (
                    <DataTable<any>
                        tableId="user-certificate-requests" width="full"
                        title="X.509 certificates and requests"
                        rows={requestRows}
                        rowKey={(r) => r.requestId}
                        loading={requests === null && !requestsError}
                        error={requestsError}
                        columns={requestColumns}
                        empty={`${user.username} made no certificate request on a CA you can see.`}
                        exportFileName={`certificate-requests-${user.username}`}
                    />
                ),
                ssh: canAnywhere(Capabilities.UserManage) && <SshUserLoginNames user={{ id: user.id, username: user.username }} />,
                badges: (
                <DetailSection title="Badges">
                    <p className="text-xs text-ink-muted mb-3">
                        A badge lets {user.username} work with only some of what they hold, such as one group's rights. It never adds anything.
                    </p>
                    <AccessBadgesPanel basePath={`/api/v1/admin/users/${id}/badges`} embedded stepUp={{ operation: StepUpOps.ManageUserBadge, targetId: id! }} />
                </DetailSection>
                ),
                delete: actions && (
                    <DetailSection title="Delete account">
                        <div className="space-y-2">
                            <p className="text-xs text-ink-muted">Deleting cannot be undone. Disabling keeps the account and its history and can be reversed.</p>
                            <AccountActions user={user} only={['delete']} onChanged={() => setRefresh((r) => r + 1)} onDeleted={() => navigate('/users')} />
                        </div>
                    </DetailSection>
                ),
                }),
                dialogs: (
                <ConfirmModal
                    isOpen={!!confirm}
                    title={confirm?.title || ''}
                    message={confirm?.message || ''}
                    confirmLabel={confirm?.confirmLabel || 'Confirm'}
                    tone="warn"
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

export default UserDetail;
