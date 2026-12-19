import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { copyText } from '@shared/clipboard';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { DataTable, type DataTableColumn, type DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { useDebouncedValue } from '@shared/hooks/useDebouncedValue';
import { useToast } from '@shared/context/ToastContext';
import { Capabilities, StepUpOps } from '@shared/generated';
import { apiGet, apiDeleteWithMfa, apiPostWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from '../components/StepUpMfaContext';
import ConfirmModal from '../components/ConfirmModal';
import { AcmePoliciesCard } from '../components/AcmePoliciesCard';
import { SYSTEM_ADMIN } from '../gates';
import { listDate } from './listDisplay';
import {
    ACCOUNT_PAGE_SIZES, ACME_TABS, DEFAULT_KEY_DAYS, KEY_STATUS_BADGE, KEY_STATUS_WORDS, STATE_BADGE, STATE_WORDS, UNBOUND_KEYS_NOTICE,
    accountCa, accountsQuery, accountStatusBadge, accountStatusWords, auditLink, canDeactivate, certbotCommand, dateInputValue,
    deactivateMessage, eabRequiredCaNames, eabRequirementSummary, hasUnboundKeys, keyScope, keyStatus, newKeyBody,
    newKeyProblem, offersCertbot, pickDirectory, readAccountsPage, readDirectories, readEabKey, servingDirectories, stateSentence, tabFromQuery,
    ACCOUNT_COLUMN_SIZES, KEY_COLUMN_SIZES, acmeBlockSets, acmeTabCards,
    type AcmeAccount, type AcmeDirectories, type AcmeTab, type EabKey, type NewEabKey,
} from './acmePage';
import type { CardSpec } from '@shared/cardLayout';
import { CardLayout } from '@shared/components/CardLayout';

const cardClass = 'bg-raised border border-line rounded-lg p-4 space-y-3';
const preClass = 'text-xs text-ink bg-sunken rounded p-3 overflow-x-auto data-mono';

const cancelled = (err: any) => err?.message === 'Step-up MFA cancelled';

/** A value with a Copy button beside it. */
const Copyable: React.FC<{ label: string; value: string; block?: boolean }> = ({ label, value, block }) => {
    const { showToast } = useToast();
    const copy = async () => { if (await copyText(value)) showToast('success', `${label} copied`); };
    return (
        <div>
            <div className="flex items-center gap-2 mb-1">
                <span className="label-caps">{label}</span>
                <button type="button" onClick={copy} className={actionButton}>Copy</button>
            </div>
            {block
                ? <pre className={preClass}>{value}</pre>
                : <code className="block data-mono text-sm text-ink break-all select-all">{value}</code>}
        </div>
    );
};

/* ─── Client address: where clients are pointed, whether each directory answers ─── */
const ClientAddress: React.FC<{ all: AcmeDirectories | null; loading: boolean; error: NoticeInput | null; selected: string | null; onSelect: (caId: string) => void }> = ({ all, loading, error, selected, onSelect }) => {
    const serving = all ? servingDirectories(all.directories) : [];
    const notServing = (all?.directories.length ?? 0) - serving.length;
    const certbotCas = serving.filter(offersCertbot);
    const certbotCa = certbotCas.find((d) => d.caId === selected) ?? certbotCas[0] ?? null;
    const required = all ? eabRequiredCaNames(all) : [];
    return (
        <section className={cardClass} aria-labelledby="acme-client-address">
            <h2 id="acme-client-address" className="text-sm font-semibold text-ink">Client address</h2>
            {loading && <p className="text-sm text-ink-muted">Loading...</p>}
            {error && <InlineNotice notice={error} />}
            {all && all.directories.length === 0 && !loading && (
                <p className="text-sm text-ink-muted">No CA in this scope can serve ACME. Change the scope in the top bar to see others.</p>
            )}
            {all && all.directories.length > 0 && !all.protocolEnabledInstanceWide && (
                <p className="text-sm text-ink-muted">No directory answers: ACME is switched off instance-wide under Settings, Features.</p>
            )}
            {serving.length > 0 && (
                <ul className="space-y-3">
                    {serving.map((d) => (
                        <li key={d.caId} className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                                <span className="text-sm font-medium text-ink">{d.caName}</span>
                                <StatusBadge status={STATE_BADGE[d.state]} label={STATE_WORDS[d.state]} />
                            </div>
                            <p className="text-xs text-ink-muted">{stateSentence(d)}</p>
                            {d.state === 'answering' && d.stockClientsRefused && <FieldHint tone="warn">{d.stockClientsRefused}</FieldHint>}
                            {d.clientAddress
                                ? <Copyable label="Directory URL" value={d.clientAddress} />
                                : <p className="text-sm text-ink-muted">This CA has no label, so it has no directory address of its own. Give it a label on its CA page.</p>}
                        </li>
                    ))}
                </ul>
            )}
            {all && all.protocolEnabledInstanceWide && notServing > 0 && (
                <p className="text-xs text-ink-muted">
                    {serving.length === 0 ? 'No CA in this scope serves ACME' : `${notServing} other CA${notServing === 1 ? '' : 's'} in this scope do${notServing === 1 ? 'es' : ''} not serve ACME`}: turn it on for a CA under{' '}
                    <Link to="/authorities/protocols?protocol=ACME" className="text-accent-ink hover:underline">Protocol Config</Link>.
                </p>
            )}
            {certbotCa && (
                <div className="space-y-2 pt-2 border-t border-line">
                    {certbotCas.length > 1 && (
                        <div>
                            <label htmlFor="acme-ca" className={labelClass}>certbot example for</label>
                            <select id="acme-ca" value={certbotCa.caId} onChange={(e) => onSelect(e.target.value)} className={inputClass}>
                                {certbotCas.map((d) => <option key={d.caId} value={d.caId}>{d.caName}</option>)}
                            </select>
                        </div>
                    )}
                    <Copyable label={certbotCas.length > 1 ? 'certbot' : `certbot, for ${certbotCa.caName}`} value={certbotCommand(certbotCa.clientAddress!, certbotCa.eabRequired)} block />
                    {certbotCa.eabRequired && (
                        <FieldHint>This CA requires an account key: create one under Account keys (EAB) and give its key ID and HMAC key to the client.</FieldHint>
                    )}
                </div>
            )}
            {all && all.directories.length > 0 && (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-2 border-t border-line text-xs">
                    <span className="text-ink" title={required.length > 0 ? required.join(', ') : undefined}>
                        <span className="text-ink-muted">Account keys: </span>{eabRequirementSummary(all)}
                        {!all.externalAccountRequiredInstanceWide && required.length > 0 && required.length <= 3 && <span className="text-ink-muted"> ({required.join(', ')})</span>}
                    </span>
                    <Link to={auditLink(selected)} className="text-accent-ink hover:underline">ACME audit log</Link>
                </div>
            )}
        </section>
    );
};

/* ─── Accounts ─── */
const AccountsTab: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][] }> = ({ header, blockSets }) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { caId: scopeCaId, spaceId: scopeSpaceId } = useScope();
    const [rows, setRows] = useState<AcmeAccount[]>([]);
    const [totalCount, setTotalCount] = useState(0);
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(ACCOUNT_PAGE_SIZES[0]);
    // The table's find box; the server is asked once typing pauses.
    const [typed, setTyped] = useState('');
    const search = useDebouncedValue(typed);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [confirm, setConfirm] = useState<AcmeAccount | null>(null);
    const [busy, setBusy] = useState(false);
    const now = new Date();

    // A change of scope or of the text to find starts at the first page.
    useEffect(() => { setPage(1); }, [scopeCaId, scopeSpaceId, search]);

    const query = accountsQuery({ page, pageSize, caId: scopeCaId, spaceId: scopeSpaceId, search });
    const load = useCallback(() => {
        let gone = false;
        setLoading(true);
        apiGet<any>(`/api/v1/admin/acme/accounts?${query}`)
            .then((data) => { if (gone) return; const p = readAccountsPage(data); setRows(p.items); setTotalCount(p.totalCount); setError(null); })
            .catch((err) => { if (!gone) setError(errorNotice(err, 'The ACME accounts could not be loaded.')); })
            .finally(() => { if (!gone) setLoading(false); });
        return () => { gone = true; };
    }, [query]);
    useEffect(load, [load]);

    const deactivate = async (account: AcmeAccount) => {
        setBusy(true);
        try {
            await apiPostWithMfa(`/api/v1/admin/acme/accounts/${account.id}/deactivate`, {}, requireStepUp, StepUpOps.DeactivateAcmeAccount, account.id);
            showToast('success', 'ACME account deactivated.');
            load();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'The account was not deactivated.');
        } finally {
            setBusy(false);
            setConfirm(null);
        }
    };

    const columns: DataTableColumn<AcmeAccount>[] = [
        { key: 'ca', header: 'CA', ...ACCOUNT_COLUMN_SIZES.ca, card: 'title', exportValue: accountCa,
            render: (a) => <span className="text-ink truncate">{accountCa(a)}</span> },
        { key: 'status', header: 'Status', ...ACCOUNT_COLUMN_SIZES.status, truncate: false, exportValue: (a) => accountStatusWords(a.status),
            render: (a) => <StatusBadge status={accountStatusBadge(a.status)} label={accountStatusWords(a.status)} /> },
        { key: 'contact', header: 'Contact', ...ACCOUNT_COLUMN_SIZES.contact, exportValue: (a) => a.contact.join(' '),
            render: (a) => <span className="text-xs text-ink truncate">{a.contact.length > 0 ? a.contact.map((c) => c.replace(/^mailto:/i, '')).join(', ') : '-'}</span> },
        { key: 'eab', header: 'Account key', ...ACCOUNT_COLUMN_SIZES.eab, exportValue: (a) => a.eabKeyId ?? '',
            render: (a) => <span className="data-mono text-xs text-ink-muted truncate">{a.eabKeyId ?? '-'}</span> },
        { key: 'orders', header: 'Orders', ...ACCOUNT_COLUMN_SIZES.orders, exportValue: (a) => String(a.orders),
            render: (a) => <span className="text-xs text-ink">{a.orders}</span> },
        { key: 'lastOrder', header: 'Last order', ...ACCOUNT_COLUMN_SIZES.lastOrder, exportValue: (a) => a.lastOrderAt ?? '',
            render: (a) => <span className="text-xs text-ink-muted">{a.lastOrderAt ? listDate(a.lastOrderAt, now) : '-'}</span> },
        { key: 'created', header: 'Registered', ...ACCOUNT_COLUMN_SIZES.created, exportValue: (a) => a.createdAt,
            render: (a) => <span className="text-xs text-ink-muted">{listDate(a.createdAt, now)}</span> },
    ];

    const bulkActions: DataTableBulkAction<AcmeAccount>[] = [
        { label: 'Deactivate', single: true, variant: 'danger', onClick: (selected) => setConfirm(selected[0]) },
    ];

    const drawer = (a: AcmeAccount) => (
        <div className="text-sm">
            <DetailField label="Account" value={a.id} mono />
            <DetailField label="CA" value={accountCa(a)} />
            <DetailField label="Status" value={accountStatusWords(a.status)} />
            <DetailField label="Contact" value={a.contact.join(', ') || '-'} />
            <DetailField label="Account key" value={a.eabKeyId ?? 'None'} mono={!!a.eabKeyId} />
            <DetailField label="Key thumbprint" value={a.jwkThumbprint} mono />
            <DetailField label="Orders" value={String(a.orders)} />
            <DetailField label="Registered" value={listDate(a.createdAt, now)} />
            <p className="pt-3"><Link to={auditLink(a.certificateAuthorityId)} className="text-xs text-accent-ink hover:underline">ACME audit log of this CA</Link></p>
        </div>
    );

    return (
        <>
            <CardLayout header={header} blockSets={blockSets} cards={acmeTabCards('accounts', false).map((c) => ({ ...c, content: (
                <DataTable<AcmeAccount>
                    tableId="acme-accounts" width="full"
                    title="ACME Accounts"
                    search={typed}
                    onSearchChange={setTyped}
                    searchPlaceholder="Contact, key thumbprint, CA label or account ID"
                    columns={columns}
                    rows={rows}
                    rowKey={(a) => a.id}
                    loading={loading}
                    error={error}
                    onRefresh={load}
                    selectable
                    rowSelectable={canDeactivate}
                    bulkActions={bulkActions}
                    empty={search.trim() ? 'No ACME account matches.' : scopeCaId || scopeSpaceId ? 'No ACME account in this scope.' : 'No ACME accounts. An account is registered by its client.'}
                    page={page}
                    pageSize={pageSize}
                    totalCount={totalCount}
                    onPageChange={setPage}
                    pageSizeOptions={ACCOUNT_PAGE_SIZES}
                    onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
                    exportFileName="acme-accounts"
                    renderDrawer={drawer}
                    drawerTitle={(a) => `${accountCa(a)} account`}
                />
            ) }))} />
            <ConfirmModal
                isOpen={!!confirm}
                title="Deactivate ACME Account"
                message={confirm ? deactivateMessage(confirm) : ''}
                confirmLabel="Deactivate"
                tone="crit"
                loading={busy}
                onConfirm={() => confirm && deactivate(confirm)}
                onCancel={() => setConfirm(null)}
            />
        </>
    );
};

/* ─── Account keys (EAB) ─── */
const KeysTab: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][]; all: AcmeDirectories | null; selected: string | null }> = ({ header, blockSets, all, selected }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    // Keys are managed as instance credentials, by a system-scope ca.manage holder.
    const { can } = useAuth();
    const canManage = can(Capabilities.CaManage);
    const [keys, setKeys] = useState<EabKey[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [showForm, setShowForm] = useState(false);
    const [form, setForm] = useState({ caId: '', expires: '', description: '' });
    const [creating, setCreating] = useState(false);
    const [newKey, setNewKey] = useState<NewEabKey | null>(null);
    const [confirmDelete, setConfirmDelete] = useState<EabKey | null>(null);
    const [deleting, setDeleting] = useState(false);
    const now = new Date();
    const cas = all?.directories ?? [];

    const load = useCallback(() => {
        setLoading(true);
        apiGet<any[]>('/api/v1/admin/acme/eab-keys')
            .then((data) => { setKeys(Array.isArray(data) ? data.map(readEabKey) : []); setError(null); })
            .catch((err) => setError(errorNotice(err, 'The account keys could not be loaded.')))
            .finally(() => setLoading(false));
    }, []);
    useEffect(load, [load]);

    const openForm = () => {
        setNewKey(null);
        if (showForm) { setShowForm(false); return; }
        setForm({ caId: selected ?? cas[0]?.caId ?? '', expires: dateInputValue(new Date(), DEFAULT_KEY_DAYS), description: '' });
        setShowForm(true);
    };

    const problem = showForm ? newKeyProblem(form, now) : null;

    const create = async () => {
        if (problem) return;
        setCreating(true);
        try {
            const result = await apiPostWithMfa<any>('/api/v1/admin/acme/eab-keys', newKeyBody(form, new Date()), requireStepUp, StepUpOps.CreateEabKey);
            setNewKey({ ...readEabKey(result), hmacKey: String(result?.hmacKey ?? result?.HmacKey ?? '') });
            setShowForm(false);
            load();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'The key was not created.');
        } finally {
            setCreating(false);
        }
    };

    const remove = async (key: EabKey) => {
        setDeleting(true);
        try {
            await apiDeleteWithMfa(`/api/v1/admin/acme/eab-keys/${key.id}`, requireStepUp, StepUpOps.DeleteEabKey, key.id);
            load();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'The key was not deleted.');
        } finally {
            setDeleting(false);
            setConfirmDelete(null);
        }
    };

    const columns: DataTableColumn<EabKey>[] = [
        { key: 'keyId', header: 'Key ID', ...KEY_COLUMN_SIZES.keyId, card: 'title', truncate: false, exportValue: (k) => k.keyId,
            render: (k) => <span className="data-mono text-ink truncate">{k.keyId}</span> },
        { key: 'ca', header: 'CA', ...KEY_COLUMN_SIZES.ca, sortable: true, exportValue: keyScope,
            render: (k) => <span className={`text-xs truncate ${k.certificateAuthorityId ? 'text-ink' : 'text-ink-muted'}`}>{keyScope(k)}</span> },
        { key: 'status', header: 'Status', ...KEY_COLUMN_SIZES.status, truncate: false, sortable: true, exportValue: (k) => KEY_STATUS_WORDS[keyStatus(k, now)],
            render: (k) => { const s = keyStatus(k, now); return <StatusBadge status={KEY_STATUS_BADGE[s]} label={KEY_STATUS_WORDS[s]} />; } },
        { key: 'expires', header: 'Expires', ...KEY_COLUMN_SIZES.expires, sortable: true, sortValue: (k) => k.expiresAt ?? '9999', exportValue: (k) => k.expiresAt ?? '',
            render: (k) => <span className="text-xs text-ink-muted">{k.expiresAt ? listDate(k.expiresAt, now) : 'No end'}</span> },
        { key: 'description', header: 'Description', ...KEY_COLUMN_SIZES.description, exportValue: (k) => k.description ?? '',
            render: (k) => <span className="text-xs text-ink truncate">{k.description || '-'}</span> },
        { key: 'created', header: 'Created', ...KEY_COLUMN_SIZES.created, sortable: true, sortValue: (k) => k.createdAt, exportValue: (k) => k.createdAt,
            render: (k) => <span className="text-xs text-ink-muted">{listDate(k.createdAt, now)}</span> },
    ];

    const bulkActions: DataTableBulkAction<EabKey>[] = canManage
        ? [{ label: 'Delete', single: true, variant: 'danger', onClick: (rows) => setConfirmDelete(rows[0]) }]
        : [];

    const drawer = (k: EabKey) => (
        <div className="text-sm">
            <DetailField label="Key ID" value={k.keyId} mono />
            <DetailField label="CA" value={keyScope(k)} />
            <DetailField label="Status" value={KEY_STATUS_WORDS[keyStatus(k, now)]} />
            <DetailField label="Description" value={k.description || '-'} />
            <DetailField label="Created" value={listDate(k.createdAt, now)} />
            <DetailField label="Expires" value={k.expiresAt ? listDate(k.expiresAt, now) : 'No end'} />
            {k.usedAt && <DetailField label="Used" value={listDate(k.usedAt, now)} />}
            {k.usedByAccountId && <DetailField label="Used by account" value={k.usedByAccountId} mono />}
            <p className="text-[11px] text-ink-muted pt-3">The HMAC key is shown once, when the key is created. It is kept sealed, and erased once the key has registered an account.</p>
        </div>
    );

    return (
        <>
            <CardLayout header={(<>
                {header}
                {showForm && (
                    <div className={cardClass}>
                        <h3 className="text-sm font-semibold text-ink">New account key</h3>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div>
                                <label htmlFor="eab-ca" className={labelClass}>CA</label>
                                <select id="eab-ca" value={form.caId} onChange={(e) => setForm({ ...form, caId: e.target.value })} className={inputClass}>
                                    {cas.length === 0 && <option value="">No CA can serve ACME</option>}
                                    {cas.map((d) => <option key={d.caId} value={d.caId}>{d.caName}</option>)}
                                </select>
                                <FieldHint>The key registers an account at this CA only.</FieldHint>
                            </div>
                            <div>
                                <label htmlFor="eab-expires" className={labelClass}>Expires</label>
                                <input id="eab-expires" type="date" value={form.expires} onChange={(e) => setForm({ ...form, expires: e.target.value })} className={inputClass} />
                                <FieldHint>An unused key stops working at the end of this day. Leave it empty for no end.</FieldHint>
                            </div>
                            <div>
                                <label htmlFor="eab-description" className={labelClass}>Description (optional)</label>
                                <input id="eab-description" type="text" value={form.description} maxLength={255} placeholder="e.g., Web servers, staging"
                                    onChange={(e) => setForm({ ...form, description: e.target.value })} className={inputClass} />
                            </div>
                        </div>
                        {problem && <FieldHint tone="warn">{problem}</FieldHint>}
                        <div className="flex gap-2">
                            <button type="button" onClick={create} disabled={creating || !!problem} className={actionButtonPrimary}>{creating ? 'Creating...' : 'Create Key'}</button>
                            <button type="button" onClick={() => setShowForm(false)} className={actionButton}>Cancel</button>
                        </div>
                    </div>
                )}

                {newKey && (
                    <div className={cardClass}>
                        <InlineNotice severity="warning" notice={{ title: 'Copy the HMAC key now', detail: 'It is shown only this once. Give the key ID and the HMAC key to the ACME client; the key registers one account.' }} />
                        <p className="text-xs text-ink-muted">For {keyScope(newKey)}{newKey.expiresAt ? `, until ${listDate(newKey.expiresAt, now)}` : ', with no end'}.</p>
                        <Copyable label="Key ID" value={newKey.keyId} />
                        <Copyable label="HMAC key" value={newKey.hmacKey} />
                        <button type="button" onClick={() => setNewKey(null)} className={actionButton}>Done</button>
                    </div>
                )}

                {hasUnboundKeys(keys) && <InlineNotice severity="info" notice={UNBOUND_KEYS_NOTICE} />}
            </>)} blockSets={blockSets} cards={acmeTabCards('keys', canManage).map((c) => ({ ...c, content: (
                <DataTable<EabKey>
                    tableId="acme-eab-keys" width="full"
                    title="Account Keys (EAB)"
                    toolbarAction={canManage ? <NewButton what="account key" open={showForm} onClick={openForm} /> : undefined}
                    columns={columns}
                    rows={keys}
                    rowKey={(k) => k.id}
                    loading={loading}
                    error={error}
                    onRefresh={load}
                    findable
                    selectable={canManage}
                    bulkActions={bulkActions}
                    empty={canManage
                        ? 'No account keys. Create one for a client of a CA that requires one.'
                        : 'Account keys are managed by those who hold certificate revocation instance-wide, so none are shown here.'}
                    sort={{ key: 'created', dir: 'desc' }}
                    exportFileName="acme-account-keys"
                    renderDrawer={drawer}
                    drawerTitle={(k) => k.keyId}
                />
            ) }))} />

            <ConfirmModal
                isOpen={!!confirmDelete}
                title="Delete Account Key"
                message={confirmDelete ? `Delete account key "${confirmDelete.keyId}"? A client that has not used it yet can no longer register with it. This cannot be undone.` : ''}
                confirmLabel="Delete"
                tone="crit"
                loading={deleting}
                onConfirm={() => confirmDelete && remove(confirmDelete)}
                onCancel={() => setConfirmDelete(null)}
            />
        </>
    );
};

/* ─── Settings ─── */
const SettingsTab: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][] }> = ({ header, blockSets }) => {
    // The ACME policies are the instance's settings, which only a system administrator reads and saves.
    const { allows } = useScope();
    return (
        <CardLayout header={header} blockSets={blockSets} cards={acmeTabCards('settings', false).map((c) => ({ ...c, content: (
            <div className="space-y-3 min-w-0">
                {allows(SYSTEM_ADMIN) && <AcmePoliciesCard />}
                <p className="text-sm text-ink-muted max-w-3xl">
                    Whether a CA serves ACME, which challenge types it offers and whether it requires an account key are set for each CA
                    under <Link to="/authorities/protocols?protocol=ACME" className="text-accent-ink hover:underline">Protocol Config</Link>.
                    The instance setting above can only add to that: when it is on, every CA requires an account key.
                </p>
            </div>
        ) }))} />
    );
};

/**
 * ACME: on top, the directory address of each CA in the scope that serves ACME, whether it answers
 * and issues to the common clients, and a certbot command where it would work; below, the accounts, the account keys (EAB) and the settings,
 * as tabs. Every list is of the CAs the caller manages, narrowed by the top-bar scope. Each tab's
 * cards are on the card layout (acmeTabCards), with the heading, the client address and the tabs
 * as their header.
 */
const AcmeManagement: React.FC = () => {
    const { caId: scopeCaId, spaceId: scopeSpaceId, inScope } = useScope();
    const [searchParams, setSearchParams] = useSearchParams();
    const [tab, setTab] = useState<AcmeTab>(tabFromQuery(searchParams.get('tab')));
    const [all, setAll] = useState<AcmeDirectories | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [selected, setSelected] = useState<string | null>(null);

    useEffect(() => {
        let gone = false;
        setLoading(true);
        apiGet<any>('/api/v1/admin/acme/directories')
            .then((data) => { if (!gone) { setAll(readDirectories(data)); setError(null); } })
            .catch((err) => { if (!gone) setError(errorNotice(err, 'The ACME directories could not be loaded.')); })
            .finally(() => { if (!gone) setLoading(false); });
        return () => { gone = true; };
    }, []);

    // The directories of the CAs in the top-bar scope.
    const shown = useMemo<AcmeDirectories | null>(
        () => all ? { ...all, directories: all.directories.filter((d) => inScope(d.caId)) } : null,
        [all, inScope]);

    useEffect(() => {
        if (shown) setSelected((current) => pickDirectory(shown.directories, scopeCaId, current));
    }, [shown, scopeCaId, scopeSpaceId]);

    const selectTab = (t: AcmeTab) => {
        setTab(t);
        const next = new URLSearchParams(searchParams);
        next.set('tab', t);
        setSearchParams(next, { replace: true });
    };

    // The heading, the client address and the tabs move with the cards of the tab shown (acmePage.ts's acmeTabCards),
    // in one block for the three tabs, so they keep their place when the tab changes.
    const { can } = useAuth();
    const blockSets = acmeBlockSets(can(Capabilities.CaManage));
    const header = (<>
        <h1 className="text-xl font-semibold text-ink">ACME</h1>
        <ClientAddress all={shown} loading={loading} error={error} selected={selected} onSelect={setSelected} />

        <div className="tab-strip" role="tablist">
            {ACME_TABS.map((t) => (
                <button key={t.key} type="button" role="tab" aria-selected={tab === t.key} onClick={() => selectTab(t.key)}
                    className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${tab === t.key
                        ? 'text-accent-ink border-accent'
                        : 'text-ink-muted border-transparent hover:text-ink'}`}>
                    {t.label}
                </button>
            ))}
        </div>
    </>);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {tab === 'accounts' && <AccountsTab header={header} blockSets={blockSets} />}
            {tab === 'keys' && <KeysTab header={header} blockSets={blockSets} all={shown} selected={selected} />}
            {tab === 'settings' && <SettingsTab header={header} blockSets={blockSets} />}
        </div>
    );
};

export default AcmeManagement;
