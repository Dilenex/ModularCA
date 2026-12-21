import { useToast } from '@shared/context/ToastContext';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import React, { useEffect, useState, useMemo } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { apiGet, apiDelete, apiPostWithMfa } from '../api/client';
import { recordTableProps } from '../components/RecordDrawer';
import type { RecordDescriptor } from '@shared/records';
import { useScope } from '../context/ScopeContext';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { useDebouncedValue } from '@shared/hooks/useDebouncedValue';
import { scopeKey } from '../scope';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, type DataTableBulkAction, type DataTableColumn } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { FieldHint, ToggleField, inputClass, inputClassNarrow, labelClass } from '@shared/components/forms';
import { copyText } from '@shared/clipboard';
import { generateQrSvg } from '@shared-auth/utils/qrcode';
import {
    buildOpensslCmpCommand, drawerTitle, isCmpCredentialRow, validateReferenceValue,
} from '../components/cmpCredential';
import {
    applyDefaults, buildCmpRequest, buildTokenRequest, caIdOfScope, CREDENTIAL_PAGE_SIZES, credentialsQuery, credentialStatus, endedWithoutCaFilter, ENDED_WITHOUT_CA_PARAM,
    defaultsMismatch, defaultsMismatchText, defaultsSource, defaultTokenScope, enrollmentFormProblem, readCredentialsPage,
    DURATION_UNITS, emptyEnrollmentForm, enrollmentKind, enrollmentProtocolMeta, madeBeforeNamedProfiles, NAME_MAX_LENGTH,
    namesProfiles, offeredProtocols, protocolOffText, protocolStart, readDefaults, scopeDisplayName, showsQrResult, soleScopeHint, STATUS_BADGE, tokenAcceptedAt,
    tokenScopeOptions, usesText, createdByText,
    type CaEnrollmentDefaults, type DurationUnit, type EnrollmentFormField, type EnrollmentFormProblem, type EnrollmentFormState,
} from '../components/enrollmentForm';
import { useAuth } from '../context/AuthContext';
import { SAN_RESTRICTION_TYPES, SUBJECT_RESTRICTION_TYPES, restrictionRowsFromText } from '../components/enrollmentRestriction';
import { TypedEntryListEditor, TypedEntryListView, type TypedEntryType } from '@shared/components/TypedEntryListEditor';
import { Capabilities, StepUpOps } from '@shared/generated';
import { can } from '../authz';
import { CA_MANAGE } from '../gates';
import { useStepUp } from '../components/StepUpMfaContext';
import { listDate } from './listDisplay';
import { requestProfileOptionLabel } from './requestProfileLabel';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';

/** A stored restriction as the patterns the server reads from it, or null when unset. */
function restrictionView(text: string | null | undefined, types: readonly TypedEntryType[]) {
    if (!text || !text.trim()) return null;
    return <TypedEntryListView entries={restrictionRowsFromText(text)} types={types} />;
}

const cardClass = 'bg-raised border border-line rounded-lg p-4 space-y-3';

/** The hint above the subject restriction: what it holds a CSR to once a pattern is added. */
export const SUBJECT_RESTRICTION_HINT =
    'Once a pattern is added, a CSR is accepted only when its subject carries one of these DN attributes, or every Common Name is one of these domains or under one.';

/** The hint above the SAN restriction: what it holds a CSR to once a domain is added. */
export const SAN_RESTRICTION_HINT =
    'Once a domain is added, every SAN must be a DNS name equal to or under one of them, and IP, email and URI SANs are refused.';
const preClass = 'text-xs text-ink bg-sunken rounded p-3 overflow-x-auto data-mono whitespace-pre';

const cancelled = (err: any) => err?.message === 'Step-up MFA cancelled';

/** A credential's id on one line in the quick view, cut short when the drawer is narrow, with a Copy button. */
const CredentialId: React.FC<{ id: string }> = ({ id }) => {
    const { showToast } = useToast();
    const copy = async () => { if (await copyText(id)) showToast('success', 'Credential ID copied'); };
    return (
        <span className="flex items-center gap-1.5 min-w-0">
            <span className="data-mono text-xs truncate" title={id}>{id}</span>
            <button type="button" onClick={copy} aria-label="Copy credential ID"
                className="text-[10px] px-1 rounded border border-line-strong text-ink-muted hover:text-ink flex-shrink-0">copy</button>
        </span>
    );
};

/** What the form lacks, by the field it concerns: a plain hint for a choice not made yet, amber for a wrong value. */
const ProblemHint: React.FC<{ problem: EnrollmentFormProblem | null; field: EnrollmentFormField }> = ({ problem, field }) =>
    problem?.field === field ? <FieldHint tone={problem.missing ? undefined : 'warn'}>{problem.message}</FieldHint> : null;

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

/** The one-time panel's notice for a token with no link: a SCEP challenge password. */
export const TOKEN_NOTICE = {
    title: 'Copy the token now',
    detail: 'It is shown only this once: only its hash is kept, so it cannot be shown again. Hand it to the client over a channel you trust.',
} as const;

/** The one-time panel's notice for a token with an enrollment link, which carries the token. */
export const TOKEN_WITH_LINK_NOTICE = {
    title: 'Copy the token now',
    detail: 'It is shown only this once: only its hash is kept. The enrollment link and its QR code contain the token, so keep them as secret as the token and hand them over a channel you trust.',
} as const;

interface CreatedToken {
    kind: 'token';
    token: string;
    protocol: string;
    enrollmentUrl: string | null;
    clientAddress: string | null;
    expiresAt: string | null;
    where: string;
}
interface CreatedCmp {
    kind: 'cmp';
    referenceValue: string;
    sharedSecret: string;
    expiresAt: string | null;
    clientAddress: string | null;
    where: string;
}

/** The one-time panel: the secret, how to hand it over, and nothing kept after Done. */
const CreatedPanel: React.FC<{ created: CreatedToken | CreatedCmp; onDone: () => void }> = ({ created, onDone }) => {
    const now = new Date();
    const until = created.expiresAt ? `, until ${listDate(created.expiresAt, now)}` : '';
    if (created.kind === 'cmp') {
        return (
            <div className={`${cardClass} lg:w-1/2`}>
                <InlineNotice severity="warning" notice={{ title: 'Copy the shared secret now', detail: 'It is shown only this once and cannot be shown again. Give the client the reference value and the secret over a channel you trust.' }} />
                <p className="text-xs text-ink-muted">CMP credential at {created.where}{until}.</p>
                <Copyable label="Reference value" value={created.referenceValue} />
                <Copyable label="Shared secret" value={created.sharedSecret} />
                <Copyable label="Initial request with OpenSSL" value={buildOpensslCmpCommand(created.clientAddress, created.referenceValue)} block />
                <FieldHint>Put the shared secret in place of the placeholder. It is left out of the command so it does not land in a shell history.</FieldHint>
                <button type="button" onClick={onDone} className={actionButton}>Done</button>
            </div>
        );
    }
    const qrSvg = created.enrollmentUrl && showsQrResult(created.protocol) ? generateQrSvg(created.enrollmentUrl, 4, 4) : '';
    return (
        <div className={`${cardClass} lg:w-1/2`}>
            <InlineNotice severity="warning" notice={created.enrollmentUrl ? TOKEN_WITH_LINK_NOTICE : TOKEN_NOTICE} />
            <p className="text-xs text-ink-muted">{created.protocol === 'SCEP' ? 'SCEP challenge password' : 'Public enrollment page token'} at {created.where}{until}.</p>
            <Copyable label={created.protocol === 'SCEP' ? 'Challenge password' : 'Token'} value={created.token} />
            {created.enrollmentUrl && <Copyable label="Enrollment link" value={created.enrollmentUrl} />}
            {created.clientAddress && <Copyable label="SCEP address" value={created.clientAddress} />}
            {qrSvg && (
                <div>
                    <div className="mb-1"><span className="label-caps">QR code</span></div>
                    <div className="bg-white p-2 rounded-lg inline-block" dangerouslySetInnerHTML={{ __html: qrSvg }} />
                    <FieldHint>Scanning it opens the enrollment page on a phone or tablet.</FieldHint>
                </div>
            )}
            <button type="button" onClick={onDone} className={actionButton}>Done</button>
        </div>
    );
};

/**
 * Enrollment Credentials: the tokens the public enrollment page and SCEP accept, and CMP shared
 * secrets. One form makes each kind; the list shows every credential in the scope, usable or not,
 * with what each was used for.
 */
const EnrollmentManagement: React.FC = () => {
    const { caQuery, scope, cas, spaces, allows } = useScope();
    // The Dashboard's warning links here to the tokens made before 0.5.0 without a CA that would
    // otherwise still work. They name no CA, so the console's scope is not applied to that list.
    const [searchParams, setSearchParams] = useSearchParams();
    const endedWithoutCa = endedWithoutCaFilter(searchParams);
    const showAllCredentials = () => { const next = new URLSearchParams(searchParams); next.delete(ENDED_WITHOUT_CA_PARAM); setSearchParams(next); };
    const currentScope = scopeKey(scope);
    const { capabilities } = useAuth();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [tokens, setTokens] = useState<any[]>([]);
    const [totalCount, setTotalCount] = useState(0);
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(CREDENTIAL_PAGE_SIZES[0]);
    // The table's find box; the server is asked once typing pauses.
    const [typed, setTyped] = useState('');
    const search = useDebouncedValue(typed);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [served, setServed] = useState<string[] | null>(null);

    const [showCreate, setShowCreate] = useState(false);
    const [form, setForm] = useState<EnrollmentFormState>(emptyEnrollmentForm());
    const [formError, setFormError] = useState<NoticeInput | null>(null);
    const [submitting, setSubmitting] = useState(false);
    const [defaults, setDefaults] = useState<CaEnrollmentDefaults | null>(null);
    const [defaultsError, setDefaultsError] = useState<NoticeInput | null>(null);
    const [created, setCreated] = useState<CreatedToken | CreatedCmp | null>(null);

    const [confirmBulk, setConfirmBulk] = useState<any[] | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    const kind = enrollmentKind(form.protocol);
    const meta = enrollmentProtocolMeta(form.protocol);
    const protocols = useMemo(() => offeredProtocols(served), [served]);
    const scopeOptions = useMemo(() => tokenScopeOptions(scope, capabilities, form.protocol === 'SCEP'), [scope, capabilities, form.protocol]);
    const chosenCaId = caIdOfScope(form.tokenScope);

    // One page of the credentials the caller may manage in the scope, usable or not; the server
    // pages, counts and finds. Only the newest load writes, so a slow answer for a scope or page
    // already left is dropped.
    const tokenLoads = useLatestRequest();
    const loadTokens = async () => {
        const current = tokenLoads.begin();
        setLoading(true);
        setError(null);
        try {
            const data = await apiGet<any>(`/api/v1/admin/enrollment-tokens?${credentialsQuery({ page, pageSize, search, endedWithoutCa })}${endedWithoutCa ? '' : caQuery(true)}`);
            if (!current()) return;
            const read = readCredentialsPage(data);
            setTokens(read.items);
            setTotalCount(read.totalCount);
        } catch (err: any) {
            if (!current()) return;
            setError(errorNotice(err, 'The enrollment credentials could not be loaded.'));
        }
        setLoading(false);
    };

    // A change of scope or of the text to find starts at the first page.
    useEffect(() => { setPage(1); }, [currentScope, search, endedWithoutCa]);

    useEffect(() => {
        loadTokens();
    }, [currentScope, page, pageSize, search, endedWithoutCa]); // eslint-disable-line react-hooks/exhaustive-deps

    useEffect(() => {
        apiGet<any>('/api/v1/admin/protocol-configs/system-protocols')
            .then(data => setServed(Array.isArray(data?.enabledProtocols) ? data.enabledProtocols : null))
            .catch(() => setServed(null));
    }, []);

    // The chosen CA's defaults and what it may name. The answer fills the profiles; only the
    // newest request writes, so switching CAs quickly cannot leave another CA's profiles behind.
    const defaultsLoads = useLatestRequest();
    useEffect(() => {
        if (!showCreate || !chosenCaId || kind === null) {
            setDefaults(null);
            return;
        }
        const current = defaultsLoads.begin();
        setDefaultsError(null);
        apiGet<any>(`/api/v1/admin/enrollment-tokens/by-ca/${chosenCaId}/defaults`)
            .then(data => {
                if (!current()) return;
                const read = readDefaults(data);
                setDefaults(read);
                setForm(prev => applyDefaults(prev, read));
            })
            .catch(err => {
                if (!current()) return;
                setDefaults(null);
                setForm(prev => applyDefaults(prev, null));
                setDefaultsError(errorNotice(err, 'The settings of this CA could not be loaded.'));
            });
    }, [showCreate, chosenCaId, form.protocol]); // eslint-disable-line react-hooks/exhaustive-deps

    const openCreate = () => {
        setForm(emptyEnrollmentForm());
        setDefaults(null);
        setDefaultsError(null);
        setFormError(null);
        setCreated(null);
        setShowCreate(true);
    };

    // A new protocol starts on its own lifetime and uses, and on the view's own CA (or space, for
    // SCEP) when that is offered; the profiles follow from the CA.
    const selectProtocol = (protocol: string) => {
        setFormError(null);
        const options = tokenScopeOptions(scope, capabilities, protocol === 'SCEP');
        setForm(prev => {
            const keep = options.some(o => o.value === prev.tokenScope) ? prev.tokenScope : defaultTokenScope(scope, options);
            return { ...prev, protocol, ...protocolStart(protocol), tokenScope: keep, signingProfileId: '', certProfileId: '', requestProfileId: '' };
        });
    };

    const scepUnavailable = form.protocol === 'SCEP' && chosenCaId ? defaults?.scep.unavailable ?? null : null;
    const problemAt = showCreate ? enrollmentFormProblem(form, validateReferenceValue, scepUnavailable) : null;
    const problem = problemAt?.message ?? null;
    const mismatch = defaultsMismatch(defaults);
    const scopeName = scopeDisplayName(scope, cas);
    // Where the CA's protocol settings are fixed is said only to who may open Protocol Config for
    // it (ca.manage on the CA, which the server asks to change them); others read what it means.
    const canFixProtocols = !!chosenCaId && allows(CA_MANAGE) && can(capabilities, Capabilities.CaManage, chosenCaId);
    const soleScope = scopeOptions.length === 1 ? scopeOptions[0] : null;

    const whereLabel = (scopeValue: string) => scopeOptions.find(o => o.value === scopeValue)?.label ?? 'the chosen CA';

    const handleCreate = async () => {
        if (problem) { setFormError(problem); return; }
        setFormError(null);
        setSubmitting(true);
        try {
            if (kind === 'cmp') {
                const result = await apiPostWithMfa<any>('/api/v1/admin/enrollment-tokens/cmp-secret', buildCmpRequest(form), requireStepUp, StepUpOps.CreateEnrollmentSecret);
                setCreated({
                    kind: 'cmp', referenceValue: String(result?.cmpReferenceValue ?? ''), sharedSecret: String(result?.sharedSecret ?? ''),
                    expiresAt: result?.expiresAt ?? null, clientAddress: result?.clientAddress ?? null, where: whereLabel(form.tokenScope),
                });
            } else {
                const result = await apiPostWithMfa<any>('/api/v1/admin/enrollment-tokens', buildTokenRequest(form), requireStepUp, StepUpOps.CreateEnrollmentSecret);
                setCreated({
                    kind: 'token', token: String(result?.token ?? ''), protocol: form.protocol, enrollmentUrl: result?.enrollmentUrl ?? null,
                    clientAddress: result?.clientAddress ?? null, expiresAt: result?.expiresAt ?? null, where: whereLabel(form.tokenScope),
                });
            }
            setShowCreate(false);
            loadTokens();
        } catch (err: any) {
            if (!cancelled(err)) setFormError(errorNotice(err, 'The enrollment credential was not created.'));
        } finally {
            setSubmitting(false);
        }
    };

    const performBulkRevoke = async () => {
        if (!confirmBulk) return;
        setConfirmLoading(true);
        try {
            // One failure must not stop the rest, and it must not pass unnoticed either: a
            // credential the operator believes revoked and that is still live is the worst outcome.
            let ok = 0;
            const failed: string[] = [];
            for (const t of confirmBulk) {
                if (credentialStatus(t) === 'Revoked') continue;
                try { await apiDelete(`/api/v1/admin/enrollment-tokens/${t.id}`); ok++; }
                catch (err: any) { failed.push(`${drawerTitle(t)}: ${err?.message || 'failed'}`); }
            }
            if (failed.length === 0) showToast('success', `Revoked ${ok} credential${ok !== 1 ? 's' : ''}.`);
            else showToast('error', `Revoked ${ok}, failed ${failed.length}. Still not revoked: ${failed.join('; ')}`);
            loadTokens();
        } finally {
            setConfirmLoading(false);
            setConfirmBulk(null);
        }
    };

    const issuesUnderProfiles = (t: any) => t.namedTarget === true && !isCmpCredentialRow(t) && t.protocol !== 'SCEP';
    const record: RecordDescriptor<any> = useMemo(() => {
        const now = new Date();
        return {
            kind: 'enrollment-credential',
            key: (t) => t.id,
            title: drawerTitle,
            status: (t) => {
                const s = credentialStatus(t);
                return { label: STATUS_BADGE[s].label, tone: s === 'Active' ? 'ok' : s === 'Revoked' ? 'bad' : s === 'Expired' ? 'warn' : 'neutral' };
            },
            // Packed left at their default widths (no growth), so the table is about as wide as the
            // form above it on a wide screen; who made a credential and its requests are in the quick view.
            columns: ([
                { key: 'credential', header: 'Credential', defaultWidth: 220, minWidth: 140, card: 'title', exportValue: drawerTitle,
                    render: (t) => (
                        <span className="flex items-center gap-2 min-w-0">
                            <span className={`truncate text-ink ${t.name ? '' : 'data-mono'}`}>{drawerTitle(t)}</span>
                            {madeBeforeNamedProfiles(t) && <Tag label="Before 0.5.0" />}
                        </span>
                    ) },
                { key: 'status', header: 'Status', defaultWidth: 100, truncate: false, exportValue: (t) => STATUS_BADGE[credentialStatus(t)].label,
                    render: (t) => { const b = STATUS_BADGE[credentialStatus(t)]; return <span title={t.statusReason || undefined}><StatusBadge status={b.status} label={b.label} /></span>; } },
                { key: 'protocol', header: 'Protocol', defaultWidth: 100, truncate: false, exportValue: (t) => t.protocol || '',
                    render: (t) => (t.protocol ? <Tag label={t.protocol} /> : <span className="text-ink-muted">Any</span>) },
                { key: 'acceptedAt', header: 'Accepted at', defaultWidth: 180,
                    exportValue: (t) => tokenAcceptedAt(t, cas, spaces), render: (t) => tokenAcceptedAt(t, cas, spaces) },
                { key: 'uses', header: 'Uses', defaultWidth: 110, exportValue: (t) => usesText(t), render: (t) => <span className="text-ink-muted">{usesText(t)}</span> },
                { key: 'issued', header: 'Requests', defaultWidth: 90, align: 'right', defaultHidden: true, exportValue: (t) => String(t.issued ?? 0),
                    render: (t) => <span className="text-ink">{t.issued ?? 0}</span> },
                { key: 'createdBy', header: 'Created by', defaultWidth: 130, defaultHidden: true, exportValue: (t) => createdByText(t), render: (t) => <span className="text-ink-muted truncate">{createdByText(t)}</span> },
                { key: 'created', header: 'Created', dateTime: true, defaultWidth: 150, exportValue: (t) => t.createdAt, render: (t) => listDate(t.createdAt, now) },
                { key: 'expires', header: 'Expires', dateTime: true, defaultWidth: 150, exportValue: (t) => t.expiresAt, render: (t) => listDate(t.expiresAt, now) },
            ] as DataTableColumn<any>[]).map((c) => ({ ...c, grow: false })),
            sections: [
                { fields: [
                    { label: 'Type', value: (t) => (isCmpCredentialRow(t) ? 'CMP shared-secret credential' : t.protocol === 'SCEP' ? 'SCEP challenge password' : 'Public enrollment page token') },
                    { label: 'Why expired', value: (t) => t.statusReason || null },
                    { label: 'Name', value: (t) => t.name || null },
                    { label: 'Reference value', value: (t) => (isCmpCredentialRow(t) ? t.cmpReferenceValue : null), mono: true, copyable: true },
                    { label: 'Secret', value: (t) => (isCmpCredentialRow(t) ? 'Shown once at creation; it cannot be shown again.' : null) },
                    { label: 'Token', value: (t) => (isCmpCredentialRow(t) ? null : 'Shown once at creation; only a hash is kept, so it cannot be shown again.') },
                    { label: 'Credential ID', value: (t) => (t.id ? <CredentialId id={t.id} /> : null) },
                    { label: 'Protocol', value: (t) => t.protocol || 'Any' },
                    { label: 'Accepted at', value: (t) => tokenAcceptedAt(t, cas, spaces) },
                    { label: 'Created by', value: (t) => createdByText(t) },
                ] },
                { title: 'Issues under', fields: [
                    { label: 'Signing profile', value: (t) => (issuesUnderProfiles(t) ? t.signingProfileName ?? t.signingProfileId : null) },
                    { label: 'Certificate profile', value: (t) => (issuesUnderProfiles(t) ? t.certProfileName ?? t.certProfileId : null) },
                    { label: 'Request profile', value: (t) => (issuesUnderProfiles(t) ? t.requestProfileName ?? t.requestProfileId : null) },
                    { label: 'Settings', value: (t) => (isCmpCredentialRow(t) ? 'The CA\'s CMP settings.' : t.protocol === 'SCEP' ? 'The CA\'s SCEP settings.' : null) },
                    { label: 'Made before 0.5.0', value: (t) => (madeBeforeNamedProfiles(t) && !t.statusReason
                        ? 'The page issues under its own signing and certificate profiles when it names both, otherwise under a protocol setting of its CA, until it expires, is used up or is revoked.'
                        : null) },
                ] },
                { title: 'Use', fields: [
                    { label: 'Uses', value: (t) => usesText(t) },
                    { label: 'Requests made', value: (t) => String(t.issued ?? 0) },
                    { label: 'Created', value: (t) => listDate(t.createdAt, now) },
                    { label: 'Expires', value: (t) => listDate(t.expiresAt, now) },
                    { label: 'Revoked', value: (t) => (t.revokedAt ? listDate(t.revokedAt, now) : null) },
                ] },
                { title: 'Restrictions', fields: [
                    { label: 'Subject restriction', value: (t) => restrictionView(t.subjectRestriction, SUBJECT_RESTRICTION_TYPES) },
                    { label: 'SAN restriction', value: (t) => restrictionView(t.sanRestriction, SAN_RESTRICTION_TYPES) },
                ] },
            ],
            audit: { tab: 'General', target: (t) => ({ type: 'EnrollmentToken', id: t.id }) },
            related: [{
                title: 'Requests made with it',
                load: async (t) => {
                    const rows = await apiGet<any[]>(`/api/v1/admin/enrollment-tokens/${t.id}/requests`);
                    return Array.isArray(rows) ? rows : [];
                },
                descriptor: {
                    kind: 'enrollment-credential-request',
                    key: (r: any) => r.id,
                    title: (r: any) => r.subject || r.id,
                    columns: [
                        { key: 'subject', header: 'Subject', defaultWidth: 200, render: (r: any) => <span className="truncate">{r.subject || '-'}</span> },
                        { key: 'status', header: 'Status', defaultWidth: 120, render: (r: any) => <span className="text-xs">{r.status}</span> },
                        { key: 'serial', header: 'Serial', defaultWidth: 150, render: (r: any) => <span className="data-mono truncate">{r.serialNumber || '-'}</span> },
                        { key: 'submitted', header: 'Submitted', dateTime: true, defaultWidth: 140, render: (r: any) => <span className="text-xs">{listDate(r.submittedAt, now)}</span> },
                    ],
                    sections: [],
                },
            }],
            actions: [
                { label: 'Revoke', tone: 'danger', enabled: (t) => credentialStatus(t) !== 'Revoked', run: (t) => { setConfirmBulk([t]); } },
            ],
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [cas, spaces]);

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Revoke', variant: 'danger', enabledFor: (t) => credentialStatus(t) !== 'Revoked', onClick: (rows) => setConfirmBulk(rows) },
    ];

    const oneCa = kind === 'cmp' || namesProfiles(form.protocol);
    const approval = defaults?.requestProfiles.find(p => p.id === form.requestProfileId)?.requireApproval === true;
    const setNumber = (key: 'lifetime' | 'maxUses') => (e: React.ChangeEvent<HTMLInputElement>) => {
        const v = e.target.value.replace(/\D/g, '');
        setForm({ ...form, [key]: v === '' ? '' : +v });
    };

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading, the form and the new credential above it (TablePage). */}
            <TablePage ask={tableAskWidth(record.columns, { open: true, tick: true })} header={(<>
            <h1 className="text-xl font-semibold text-ink">Enrollment Credentials</h1>

            {showCreate && (
                <div className={`${cardClass} lg:w-1/2`}>
                    <h3 className="text-ink text-sm font-semibold">New enrollment credential</h3>

                    <div>
                        <label htmlFor="enroll-protocol" className={labelClass}>Protocol</label>
                        <select id="enroll-protocol" value={form.protocol} onChange={e => selectProtocol(e.target.value)} className={inputClass}>
                            <option value="">Choose a protocol…</option>
                            {protocols.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
                        </select>
                        {meta && <FieldHint>{meta.description}</FieldHint>}
                        {served && protocols.length < 3 && <FieldHint>A protocol switched off instance-wide is not offered.</FieldHint>}
                    </div>

                    {kind !== null && (
                        <>
                            {soleScope ? (
                            <div>
                                {/* The only place: a plain line, not a dropdown of one. */}
                                <span className={labelClass}>{oneCa ? 'CA' : 'Accepted at'}</span>
                                <p id="enroll-scope" className="py-2 text-sm text-ink">{soleScope.name}</p>
                                {problemAt?.field === 'scope'
                                    ? <ProblemHint problem={problemAt} field="scope" />
                                    : <FieldHint>{soleScopeHint(scope, soleScope, oneCa)}</FieldHint>}
                            </div>
                            ) : (
                            <div>
                                <label htmlFor="enroll-scope" className={labelClass}>{oneCa ? 'CA' : 'Accepted at'}</label>
                                <select id="enroll-scope" value={form.tokenScope} onChange={e => setForm({ ...form, tokenScope: e.target.value })} className={inputClass}
                                    disabled={scopeOptions.length === 0}>
                                    {scopeOptions.length !== 1 && <option value="">{scopeOptions.length === 0 ? 'No CA here' : 'Choose…'}</option>}
                                    {(['Instance', 'Spaces', 'CAs'] as const).map(group => {
                                        const inGroup = scopeOptions.filter(o => o.group === group);
                                        return inGroup.length === 0 ? null : (
                                            <optgroup key={group} label={group}>
                                                {inGroup.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                                            </optgroup>
                                        );
                                    })}
                                </select>
                                {scopeOptions.length === 0
                                    ? <FieldHint tone="warn">You can create credentials only at a CA where you may revoke certificates, and there is none in {scopeName}.</FieldHint>
                                    : problemAt?.field === 'scope'
                                        ? <ProblemHint problem={problemAt} field="scope" />
                                        : <FieldHint>{oneCa ? 'The credential is accepted at this CA only.' : 'The token is refused at any CA outside this.'}</FieldHint>}
                            </div>
                            )}

                            {defaultsError && <InlineNotice notice={defaultsError} variant="line" />}

                            {namesProfiles(form.protocol) && chosenCaId && defaults && (
                                <>
                                    <div>
                                        <label htmlFor="enroll-signing" className={labelClass}>Signing profile</label>
                                        <select id="enroll-signing" value={form.signingProfileId} onChange={e => setForm({ ...form, signingProfileId: e.target.value })} className={inputClass}>
                                            <option value="">Choose…</option>
                                            {defaults.signingProfiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
                                        </select>
                                        <ProblemHint problem={problemAt} field="signing" />
                                    </div>
                                    <div>
                                        <label htmlFor="enroll-cert" className={labelClass}>Certificate profile</label>
                                        <select id="enroll-cert" value={form.certProfileId} onChange={e => setForm({ ...form, certProfileId: e.target.value })} className={inputClass}>
                                            <option value="">Choose…</option>
                                            {defaults.certProfiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
                                        </select>
                                        <ProblemHint problem={problemAt} field="cert" />
                                    </div>
                                    <div>
                                        <label htmlFor="enroll-request" className={labelClass}>Request profile</label>
                                        <select id="enroll-request" value={form.requestProfileId} onChange={e => setForm({ ...form, requestProfileId: e.target.value })} className={inputClass}>
                                            <option value="">Choose…</option>
                                            {defaults.requestProfiles.map(p => <option key={p.id} value={p.id}>{requestProfileOptionLabel(p)}</option>)}
                                        </select>
                                        <ProblemHint problem={problemAt} field="request" />
                                        {approval && <FieldHint tone="info">Requests made with this token wait for approval before a certificate is issued.</FieldHint>}
                                        <FieldHint>{defaultsSource(defaults)}</FieldHint>
                                        {mismatch && (canFixProtocols ? (
                                            <FieldHint tone="warn">
                                                {defaultsMismatchText(mismatch)}{' '}
                                                <Link to="/authorities/protocols" className="underline">Protocol Config</Link>.
                                            </FieldHint>
                                        ) : <FieldHint>{defaultsMismatchText(mismatch, false)}</FieldHint>)}
                                    </div>
                                </>
                            )}

                            {form.protocol === 'SCEP' && chosenCaId && defaults && (
                                defaults.scep.unavailable
                                    ? <FieldHint tone="warn">{defaults.scep.unavailable}</FieldHint>
                                    : (
                                        <FieldHint>
                                            SCEP issues under this CA&apos;s SCEP settings.
                                            {!defaults.scep.enabledAtCa && protocolOffText('SCEP', canFixProtocols)}
                                        </FieldHint>
                                    )
                            )}

                            {kind === 'cmp' && (
                                <>
                                    <div>
                                        <label htmlFor="enroll-reference" className={labelClass}>Reference value (senderKID)</label>
                                        <input id="enroll-reference" type="text" value={form.referenceValue} onChange={e => setForm({ ...form, referenceValue: e.target.value })}
                                            className={`${inputClass} font-mono`} placeholder="e.g., printer-fleet" />
                                        <ProblemHint problem={problemAt} field="reference" />
                                        <FieldHint>The client sends this to name its credential. One that expired, was used up or was revoked does not hold it.</FieldHint>
                                    </div>
                                    {chosenCaId && defaults && (
                                        <div>
                                            <label htmlFor="enroll-cmp-signing" className={labelClass}>Signing profile</label>
                                            <select id="enroll-cmp-signing" value={form.signingProfileId} onChange={e => setForm({ ...form, signingProfileId: e.target.value })} className={inputClass}>
                                                <option value="">Choose…</option>
                                                {defaults.signingProfiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
                                            </select>
                                            <ProblemHint problem={problemAt} field="signing" />
                                            <FieldHint>
                                                CMP issues under this CA&apos;s CMP settings
                                                {defaults.cmp.certProfileName ? `: certificate profile ${defaults.cmp.certProfileName}` : ''}
                                                {defaults.cmp.requestProfileName ? `, request profile ${defaults.cmp.requestProfileName}` : ''}.
                                                {!defaults.cmp.enabledAtCa && protocolOffText('CMP', canFixProtocols)}
                                            </FieldHint>
                                        </div>
                                    )}
                                </>
                            )}

                            <div>
                                <label htmlFor="enroll-name" className={labelClass}>Name (optional)</label>
                                <input id="enroll-name" type="text" value={form.name} maxLength={NAME_MAX_LENGTH} onChange={e => setForm({ ...form, name: e.target.value })}
                                    className={inputClass} placeholder="e.g., Lobby kiosk" />
                                <ProblemHint problem={problemAt} field="name" />
                                <FieldHint>Shown in the list, to tell credentials apart.</FieldHint>
                            </div>

                            <div>
                                <label htmlFor="enroll-lifetime" className={labelClass}>Valid for</label>
                                <div className="flex gap-2">
                                    <input id="enroll-lifetime" type="text" inputMode="numeric" value={form.lifetime} onChange={setNumber('lifetime')}
                                        className={`${inputClassNarrow} w-28`} />
                                    <select value={form.lifetimeUnit} onChange={e => setForm({ ...form, lifetimeUnit: e.target.value as DurationUnit })}
                                        className={inputClassNarrow} aria-label="Valid for, unit">
                                        {DURATION_UNITS.map(u => <option key={u.unit} value={u.unit}>{u.label}</option>)}
                                    </select>
                                </div>
                                <ProblemHint problem={problemAt} field="lifetime" />
                            </div>

                            <div>
                                <label htmlFor="enroll-uses" className={labelClass}>Uses</label>
                                <div className="flex items-center gap-3">
                                    <input id="enroll-uses" type="text" inputMode="numeric" value={form.unlimitedUses ? '' : form.maxUses} onChange={setNumber('maxUses')}
                                        disabled={form.unlimitedUses} placeholder={form.unlimitedUses ? 'No limit' : undefined}
                                        className={`${inputClassNarrow} w-28 disabled:opacity-50`} />
                                    <ToggleField label="Unlimited uses" checked={form.unlimitedUses} onChange={v => setForm({ ...form, unlimitedUses: v })} />
                                </div>
                                <ProblemHint problem={problemAt} field="uses" />
                                <FieldHint>{form.unlimitedUses
                                    ? 'No limit: it lets requests in until it expires or is revoked.'
                                    : 'How many requests it lets in before it is used up.'}</FieldHint>
                            </div>

                            {kind === 'token' && (
                                <>
                                    <div>
                                        <span id="enroll-subject-label" className={labelClass}>Subject restriction (optional)</span>
                                        <FieldHint id="enroll-subject-hint" className="mb-1.5">
                                            {SUBJECT_RESTRICTION_HINT}
                                        </FieldHint>
                                        <TypedEntryListEditor id="enroll-subject" aria-label="Subject restriction" aria-describedby="enroll-subject-hint"
                                            value={form.subjectRestriction} onChange={rows => setForm({ ...form, subjectRestriction: rows })}
                                            types={SUBJECT_RESTRICTION_TYPES} addLabel="+ Add pattern" emptyText="No restriction: any subject." />
                                    </div>
                                    <div>
                                        <span id="enroll-san-label" className={labelClass}>SAN restriction (optional)</span>
                                        <FieldHint id="enroll-san-hint" className="mb-1.5">
                                            {SAN_RESTRICTION_HINT}
                                        </FieldHint>
                                        <TypedEntryListEditor id="enroll-san" aria-label="SAN restriction" aria-describedby="enroll-san-hint"
                                            value={form.sanRestriction} onChange={rows => setForm({ ...form, sanRestriction: rows })}
                                            types={SAN_RESTRICTION_TYPES} check={{ allowedTypes: ['DNS'] }} addLabel="+ Add domain" emptyText="No restriction: any SAN." />
                                    </div>
                                    <ProblemHint problem={problemAt} field="restrictions" />
                                </>
                            )}
                        </>
                    )}

                    {formError && <InlineNotice notice={formError} variant="line" />}
                    <div className="flex gap-2">
                        <button type="button" onClick={handleCreate} disabled={submitting || !!problem} className={actionButtonPrimary}>
                            {submitting ? 'Creating…' : 'Create'}
                        </button>
                        <button type="button" onClick={() => setShowCreate(false)} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}

            {created && <CreatedPanel created={created} onDone={() => setCreated(null)} />}

            {endedWithoutCa && (
                <div className="bg-warn-soft border border-warn/40 rounded px-3 py-2 text-xs text-warn flex flex-wrap items-center justify-between gap-2">
                    <p>Showing only tokens made before 0.5.0 without a CA, in every scope you manage. They are refused as expired; revoke them and create new tokens that name a CA.</p>
                    <button type="button" onClick={showAllCredentials} className={actionButton}>Show all credentials</button>
                </div>
            )}
            </>)}>
            <DataTable<any>
                width="full"
                tableId="enrollment-tokens"
                toolbarAction={<NewButton what="enrollment credential" open={showCreate} onClick={() => (showCreate ? setShowCreate(false) : openCreate())} />}
                title="Enrollment Credentials"
                search={typed}
                onSearchChange={setTyped}
                searchPlaceholder="Name or CMP reference value"
                rows={tokens}
                loading={loading}
                error={error}
                onRefresh={loadTokens}
                empty={endedWithoutCa ? 'No token made before 0.5.0 without a CA is left to revoke.'
                    : search.trim() ? 'No enrollment credential matches.'
                    : scope.kind === 'ca' || scope.kind === 'space' ? `No enrollment credentials in ${scopeName}. Change the scope in the top bar to see others.` : 'No enrollment credentials.'}
                page={page}
                pageSize={pageSize}
                totalCount={totalCount}
                onPageChange={setPage}
                pageSizeOptions={CREDENTIAL_PAGE_SIZES}
                onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
                {...recordTableProps(record)}
                selectable
                bulkActions={bulkActions}
                exportFileName="enrollment-credentials"
            />
            </TablePage>

            <ConfirmModal
                isOpen={!!confirmBulk}
                title="Revoke Enrollment Credentials"
                message={confirmBulk ? `Revoke ${confirmBulk.filter((t) => credentialStatus(t) !== 'Revoked').length} credential(s)? A revoked credential can no longer be used to enroll. This cannot be undone.` : ''}
                confirmLabel="Revoke"
                tone="crit"
                loading={confirmLoading}
                onConfirm={performBulkRevoke}
                onCancel={() => setConfirmBulk(null)}
            />
        </div>
    );
};

export default EnrollmentManagement;
