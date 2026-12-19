import React, { useState, useEffect, useMemo } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { InlineNotice } from '@shared/components/InlineNotice';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { checkboxInputClass, radioInputClass } from '@shared/components/CheckboxList';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { Capabilities, StepUpOps, type UserEntityDto } from '@shared/generated';
import { FilterBar, FilterField, filterControlClass } from '@shared/components/FilterBar';
import { lockedOut, userMatches, userStatus, usersEmptyText, type UserFilter } from './userFilters';
import { cryptoRandom, fullName, generateTemporaryPassword, groupCountText, mfaText, passwordExpiryText, passwordRulesText, type PasswordRules } from './userAccount';
import { PASSWORD_SOURCE_TEXT, accountPasswordSource } from './passwordSource';
import { groupAppliesTo, groupSortKey, mayChangeMembers, spaceNameMap, type GroupCaName } from './groupScope';
import { listDate } from './listDisplay';
import { spacesOf } from '../authz';
import ServiceIdentitiesPanel from '../components/ServiceIdentitiesPanel';
import DeletedAccountsPanel from '../components/DeletedAccountsPanel';
import SearchPickList from '../components/SearchPickList';
import AccountActions from '../components/AccountActions';
import TemporaryPasswordModal from '../components/TemporaryPasswordModal';
import type { PickOption } from '../components/pickList';
import { USER_COLUMN_SIZES, USERS_BLOCK_SETS } from './listPageLayout';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';

const emptyForm = {
    username: '', email: '', firstName: '', lastName: '', password: '',
    passwordMode: 'generate' as 'generate' | 'set', mustChange: true, groupIds: [] as string[],
};

/* ── side panel: the account at a glance and its common actions ──────────────── */
const UserDrawer: React.FC<{ row: UserEntityDto; onChanged: () => void }> = ({ row, onChanged }) => {
    const [user, setUser] = useState<UserEntityDto | null>(null);
    const [problem, setProblem] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);
    useEffect(() => {
        let cancelled = false;
        setProblem(null);
        apiGet<UserEntityDto>(`/api/v1/admin/users/${row.id}`, { toast: false })
            .then((u) => { if (!cancelled) setUser(u); })
            .catch((err) => { if (!cancelled) setProblem(errorNotice(err, 'The account could not be loaded.')); });
        return () => { cancelled = true; };
    }, [row.id, refresh]);
    const now = new Date();
    const shown = user ?? row;
    const groups = [...(shown.groups || [])].sort((a, b) => (a.displayName || a.groupName).localeCompare(b.displayName || b.groupName));
    return (
        <div className="text-sm space-y-3">
            <div>
                <DetailField label="Full name" value={fullName(shown)} />
                <DetailField label="Email" value={shown.email || '-'} />
                <DetailField label="Second factor" value={mfaText(shown)} />
                <DetailField label="Last sign-in" value={shown.lastLoginAt ? listDate(shown.lastLoginAt, now) : 'Never'} />
                {lockedOut(shown, now) && <DetailField label="Locked out until" value={listDate(shown.lockoutEndUtc!, now)} />}
            </div>
            <div>
                <div className="label-caps text-ink-muted mb-1">Groups ({groups.length})</div>
                {groups.length === 0
                    ? <p className="text-ink-muted">In no group.</p>
                    : <ul className="space-y-0.5">{groups.map((g) => (
                        <li key={g.groupId}><Link to={`/groups/${g.groupId}`} className="text-accent-ink hover:underline">{g.displayName || g.groupName}</Link></li>
                    ))}</ul>}
            </div>
            {problem && <InlineNotice notice={problem} />}
            {user && (
                <AccountActions user={user} only={['unlock', 'enable', 'disable', 'resetPassword']}
                    onChanged={() => { setRefresh((r) => r + 1); onChanged(); }} />
            )}
        </div>
    );
};

/**
 * Users: people with their state (a temporary lockout included), name, second factor, password
 * source and expiry, groups and last sign-in; a create form whose group list offers only the
 * groups the caller may place an account in; and a side panel with the common account actions,
 * offered as the server says. Service identities and deleted accounts have their own tabs.
 */
const Users: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { user: me, capabilities, can } = useAuth();
    const [users, setUsers] = useState<UserEntityDto[]>([]);
    const [allGroups, setAllGroups] = useState<any[]>([]);
    const [authorities, setAuthorities] = useState<GroupCaName[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [filter, setFilter] = useState<UserFilter>({ search: '', status: '', signIn: '', groupId: '' });
    const [showCreate, setShowCreate] = useState(false);
    const [createForm, setCreateForm] = useState(emptyForm);
    const [creating, setCreating] = useState(false);
    const [createError, setCreateError] = useState<NoticeInput | null>(null);
    const [created, setCreated] = useState<{ username: string; password: string } | null>(null);
    const [rules, setRules] = useState<PasswordRules | null>(null);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [tab, setTab] = useState<'people' | 'service' | 'deleted'>('people');

    const isSuper = !!me?.isSuper;
    // A system-super or a holder of user.manage at system scope may leave an account in no group.
    const isSystemUserAdmin = isSuper || can(Capabilities.UserManage);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>('/api/v1/admin/users'),
            apiGet<any>('/api/v1/admin/groups'),
            apiGet<any>('/api/v1/admin/authorities', { toast: false }).catch(() => []),
        ]).then(([usersData, groupsData, authData]) => {
            if (cancelled) return;
            setUsers(Array.isArray(usersData) ? usersData : (usersData.items || usersData.users || []));
            setAllGroups(Array.isArray(groupsData) ? groupsData : (groupsData.items || groupsData.groups || []));
            const flat: GroupCaName[] = [];
            const flatten = (l: any[]) => { for (const c of l) { flat.push(c); if (c.children) flatten(c.children); } };
            flatten(Array.isArray(authData) ? authData : (authData.items || []));
            setAuthorities(flat);
            setLoading(false);
        }).catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load users')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [refreshTrigger]);

    // The rules a new password must meet; only a system administrator may read the stored policy.
    useEffect(() => {
        if (!showCreate || !can(Capabilities.SystemManage)) return;
        let cancelled = false;
        apiGet<PasswordRules>('/api/v1/admin/password-policy', { toast: false })
            .then((p) => { if (!cancelled) setRules(p); })
            .catch(() => { });
        return () => { cancelled = true; };
    }, [showCreate, can]);

    const caMap = useMemo(() => new Map(authorities.map((a) => [a.id, a])), [authorities]);
    const spaceNames = useMemo(() => spaceNameMap(spacesOf(capabilities), authorities.map((a: any) => ({ id: a.spaceId, name: a.spaceName }))), [capabilities, authorities]);
    const groupOptions: PickOption[] = useMemo(() => [...allGroups]
        .sort((a, b) => groupSortKey(a, caMap, spaceNames).localeCompare(groupSortKey(b, caMap, spaceNames)))
        .map((g) => ({
            id: g.id,
            label: g.displayName || g.name,
            detail: g.templateName || null,
            section: groupAppliesTo(g, caMap, spaceNames),
            refusal: !mayChangeMembers(capabilities, isSuper, g)
                ? 'You do not manage this group\'s members.'
                : g.isControlled && !isSuper
                    ? 'Privileged: create the account first, then add it, which opens a ceremony.'
                    : null,
        })), [allGroups, caMap, spaceNames, capabilities, isSuper]);

    const filteredUsers = users.filter((u) => userMatches(u, filter));

    const openCreate = () => {
        setShowCreate((v) => !v);
        setCreateForm(emptyForm);
        setCreateError(null);
    };

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault();
        setCreating(true);
        setCreateError(null);
        const generated = createForm.passwordMode === 'generate';
        const password = generated ? generateTemporaryPassword(rules, cryptoRandom) : createForm.password;
        try {
            await apiPostWithMfa<any>('/api/v1/admin/users', {
                username: createForm.username, email: createForm.email, password,
                firstName: createForm.firstName, lastName: createForm.lastName, groupIds: createForm.groupIds,
                passwordChangeOnNextLogon: generated || createForm.mustChange,
            }, requireStepUp, StepUpOps.CreateUser);
            if (generated) setCreated({ username: createForm.username, password });
            else showToast('success', `${createForm.username} created`);
            setShowCreate(false);
            setCreateForm(emptyForm);
            setRefreshTrigger((t) => t + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) setCreateError(errorNotice(err, 'The account was not created'));
        } finally {
            setCreating(false);
        }
    };

    const now = new Date();
    const groupNames = (u: UserEntityDto) => (u.groups || []).map((g) => g.displayName || g.groupName);
    const statusLabel = (u: UserEntityDto) => (u.isLocked ? 'Locked' : lockedOut(u, now) ? 'Locked out' : u.isActive === false ? 'Disabled' : 'Active');

    const columns: DataTableColumn<UserEntityDto>[] = [
        { key: 'status', header: 'Status', ...USER_COLUMN_SIZES.status, card: 'status', truncate: false, exportValue: statusLabel,
            render: (u) => <StatusBadge status={userStatus(u, now)} label={statusLabel(u)} /> },
        { key: 'username', header: 'Username', ...USER_COLUMN_SIZES.username, card: 'title', truncate: false, exportValue: (u) => u.username,
            render: (u) => <span className="text-ink font-medium truncate">{u.username}</span> },
        { key: 'fullName', header: 'Full name', ...USER_COLUMN_SIZES.fullName, card: 'fact', exportValue: (u) => fullName(u), render: (u) => <span className="text-xs text-ink truncate">{fullName(u)}</span> },
        { key: 'email', header: 'Email', ...USER_COLUMN_SIZES.email, card: 'fact', exportValue: (u) => u.email || '', render: (u) => <span className="text-xs text-ink-muted truncate">{u.email || '-'}</span> },
        {
            key: 'groups', header: 'Groups', ...USER_COLUMN_SIZES.groups,
            exportValue: (u) => groupNames(u).join(', '), sortValue: (u) => groupNames(u).length,
            render: (u) => <span className={`text-xs ${groupNames(u).length ? 'text-ink' : 'text-ink-muted'}`}>{groupCountText(groupNames(u).length)}</span>,
        },
        { key: 'mfa', header: '2nd factor', ...USER_COLUMN_SIZES.mfa, headerTitle: 'Second factor', exportValue: mfaText, render: (u) => <span className="text-xs text-ink">{mfaText(u)}</span> },
        { key: 'passwordSource', header: 'Password source', ...USER_COLUMN_SIZES.passwordSource, exportValue: (u) => PASSWORD_SOURCE_TEXT[accountPasswordSource(u)].label,
            render: (u) => <span className="text-xs text-ink">{PASSWORD_SOURCE_TEXT[accountPasswordSource(u)].label}</span> },
        { key: 'passwordExpires', header: 'Password expires', ...USER_COLUMN_SIZES.passwordExpires, exportValue: (u) => passwordExpiryText(u, now, (d) => listDate(d, now)),
            render: (u) => <span className="text-xs text-ink-muted">{passwordExpiryText(u, now, (d) => listDate(d, now))}</span> },
        { key: 'lastLogin', header: 'Last sign-in', ...USER_COLUMN_SIZES.lastLogin, card: 'fact', exportValue: (u) => u.lastLoginAt || '',
            render: (u) => <span className="text-xs text-ink-muted">{u.lastLoginAt ? listDate(u.lastLoginAt, now) : 'Never'}</span> },
    ];

    const setF = (patch: Partial<UserFilter>) => setFilter((f) => ({ ...f, ...patch }));

    // Each tab is one table card, centered with the heading and the tabs above it (TablePage), all three in one block.
    const header = (<>
            <h1 className="text-xl font-semibold text-ink">Users</h1>
            <div className="tab-strip" role="tablist" aria-label="Accounts to show">
                {([['people', 'People'], ['service', 'Service identities'], ['deleted', 'Deleted']] as const).map(([k, label]) => (
                    <button key={k} type="button" role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
                        className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${tab === k ? 'border-accent text-accent-ink' : 'border-transparent text-ink-muted hover:text-ink'}`}>
                        {label}
                    </button>
                ))}
            </div>
    </>);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {tab === 'service' && <ServiceIdentitiesPanel header={header} />}
            {tab === 'deleted' && <DeletedAccountsPanel header={header} />}

            {tab === 'people' && (
                <TablePage ask={tableAskWidth(columns, { open: true })} blockSets={USERS_BLOCK_SETS} header={(<>
                {header}
                {showCreate && (
                    <form onSubmit={handleCreate} className="bg-raised border border-line rounded-lg p-4 space-y-3 max-w-3xl">
                        <h3 className="text-sm font-semibold text-ink">New user</h3>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div>
                                <label htmlFor="new-user-username" className={labelClass}>Username</label>
                                <input id="new-user-username" type="text" required maxLength={255} autoComplete="off" value={createForm.username}
                                    onChange={(e) => setCreateForm({ ...createForm, username: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="new-user-email" className={labelClass}>Email (required)</label>
                                <input id="new-user-email" type="email" required maxLength={255} autoComplete="off" value={createForm.email}
                                    onChange={(e) => setCreateForm({ ...createForm, email: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="new-user-first" className={labelClass}>First name</label>
                                <input id="new-user-first" type="text" required maxLength={255} value={createForm.firstName}
                                    onChange={(e) => setCreateForm({ ...createForm, firstName: e.target.value })} className={inputClass} />
                            </div>
                            <div>
                                <label htmlFor="new-user-last" className={labelClass}>Last name</label>
                                <input id="new-user-last" type="text" required maxLength={255} value={createForm.lastName}
                                    onChange={(e) => setCreateForm({ ...createForm, lastName: e.target.value })} className={inputClass} />
                            </div>
                        </div>
                        <fieldset className="space-y-2">
                            <legend className={labelClass}>Password</legend>
                            <label className="flex items-center gap-2 text-sm text-ink">
                                <input type="radio" name="password-mode" className={radioInputClass} checked={createForm.passwordMode === 'generate'}
                                    onChange={() => setCreateForm({ ...createForm, passwordMode: 'generate' })} />
                                Generate a temporary password, shown once; they change it at first sign-in
                            </label>
                            <label className="flex items-center gap-2 text-sm text-ink">
                                <input type="radio" name="password-mode" className={radioInputClass} checked={createForm.passwordMode === 'set'}
                                    onChange={() => setCreateForm({ ...createForm, passwordMode: 'set' })} />
                                Set a password
                            </label>
                            {createForm.passwordMode === 'set' && (<>
                                <div className="sm:w-1/2">
                                    <label htmlFor="new-user-password" className="sr-only">Password</label>
                                    <input id="new-user-password" type="password" autoComplete="new-password" required value={createForm.password}
                                        onChange={(e) => setCreateForm({ ...createForm, password: e.target.value })} aria-describedby="new-user-password-hint" className={inputClass} />
                                </div>
                                <label className="flex items-center gap-2 text-sm text-ink">
                                    <input type="checkbox" className={checkboxInputClass} checked={createForm.mustChange}
                                        onChange={(e) => setCreateForm({ ...createForm, mustChange: e.target.checked })} />
                                    Must change it at first sign-in
                                </label>
                            </>)}
                            <FieldHint id="new-user-password-hint">{passwordRulesText(rules)}</FieldHint>
                        </fieldset>
                        <div className="max-w-xl">
                            <SearchPickList label="Groups" options={groupOptions} selected={createForm.groupIds}
                                onChange={(groupIds) => setCreateForm({ ...createForm, groupIds })}
                                placeholder="Search groups, spaces or CAs" empty="No groups you can see." />
                            <FieldHint>
                                {isSystemUserAdmin
                                    ? 'The account gets what its groups give. It may also start in none.'
                                    : 'Choose at least one group you manage: an account in no group belongs to no scope, and only a system administrator could reach it.'}
                            </FieldHint>
                        </div>
                        {createError && <InlineNotice notice={createError} />}
                        <div className="flex gap-2">
                            <button type="submit" disabled={creating} className={actionButtonPrimary}>{creating ? 'Creating…' : 'Create user'}</button>
                            <button type="button" onClick={openCreate} className={actionButton}>Cancel</button>
                        </div>
                    </form>
                )}
                </>)}>
                <DataTable<UserEntityDto>
                    width="full"
                    above={(
                        <FilterBar>
                            <FilterField label="Search" grow>
                                <input type="text" placeholder="Username or email" value={filter.search} onChange={(e) => setF({ search: e.target.value })} className={filterControlClass} />
                            </FilterField>
                            <FilterField label="Status">
                                <select value={filter.status} onChange={(e) => setF({ status: e.target.value })} className={filterControlClass}>
                                    <option value="">Any</option>
                                    <option value="active">Active</option>
                                    <option value="locked">Locked or locked out</option>
                                    <option value="disabled">Disabled</option>
                                </select>
                            </FilterField>
                            <FilterField label="Signed in">
                                <select value={filter.signIn} onChange={(e) => setF({ signIn: e.target.value })} className={filterControlClass}>
                                    <option value="">Any</option>
                                    <option value="never">Never</option>
                                    <option value="90">Not in the last 90 days</option>
                                </select>
                            </FilterField>
                            <FilterField label="Group">
                                <select value={filter.groupId} onChange={(e) => setF({ groupId: e.target.value })} className={filterControlClass}>
                                    <option value="">Any</option>
                                    {allGroups.map((g: any) => <option key={g.id} value={g.id}>{g.displayName || g.name}</option>)}
                                </select>
                            </FilterField>
                            {(filter.search || filter.status || filter.signIn || filter.groupId) && (
                                <button onClick={() => setFilter({ search: '', status: '', signIn: '', groupId: '' })} className="px-3 py-2 text-sm text-ink-muted hover:text-ink transition-colors">Clear filters</button>
                            )}
                        </FilterBar>
                    )}
                    tableId="users"
                    toolbarAction={<NewButton what="user" open={showCreate} onClick={openCreate} />}
                    title="Users"
                    rows={filteredUsers}
                    unfilteredCount={users.length}
                    rowKey={(u) => u.id}
                    loading={loading}
                    error={error}
                    empty={usersEmptyText(filter)}
                    columns={columns}
                    exportFileName="users"
                    renderDrawer={(u) => <UserDrawer row={u} onChanged={() => setRefreshTrigger((t) => t + 1)} />}
                    drawerTitle={(u) => u.username}
                    detailPath={(u) => `/users/${u.id}`}
                />
                </TablePage>
            )}

            <TemporaryPasswordModal password={created?.password ?? null} username={created?.username} reason="created" onClose={() => setCreated(null)} />
        </div>
    );
};

export default Users;
