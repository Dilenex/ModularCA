import React, { useState, useEffect, useCallback } from 'react';
import type { NoticeInput, NoticeSeverity } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { InlineNotice } from '@shared/components/InlineNotice';
import { Drawer } from '@shared/components/Drawer';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { CEREMONIES_PATH, ceremonyPath } from './ceremonyLinks';
import { pqcOnlyDate } from './pqcOnly';
import { USERS_PATH, stuckCeremonyNotice } from './ceremonyRefusal';
import { apiGet, apiPostWithMfa, apiDeleteWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { algorithmDisplay } from '@shared/compositeMlDsa';
import ConfirmModal from '../components/ConfirmModal';
import TemporaryPasswordModal from '../components/TemporaryPasswordModal';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { Capabilities, StepUpOps } from '@shared/generated';
import { useAuth } from '../context/AuthContext';
import { can } from '../authz';
import { FieldHint } from '@shared/components/forms';
import { NameConstraintsView } from '@shared/components/NameConstraintsEditor';
import { storedPasswordSourceName } from './passwordSource';
import { advisoryBox } from './caLifecycle';
import { retireCeremonyOldChains } from './caKeys';
import { useScope } from '../context/ScopeContext';
import {
    CEREMONY_PAGE_SIZES, FAMILY_LABELS, ceremoniesQuery, ceremonyFamily, ceremonyStatusBadge, controlledChangeLabel,
    emptyText, executeStepText, familyOptions, isOpenCeremony, operationName, readCeremoniesPage, requirementNotice, requirementPath, requirementSpaceId,
    waitingOn, type CeremonyCounts, type CeremonyFamily, type CeremonyRequirement, type CeremonyRow, type CeremonyView, type CeremonyViewer,
} from './ceremoniesPage';
import { SYSTEM_ADMIN } from '../gates';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';

const APPROVALS_HINT = 'Approvals collected / required. The initiator is never counted.';

/* the page's one notice: the inline notice's colors, a title in the status color, normal text, and its action */
const NOTICE_BOX: Record<NoticeSeverity, string> = {
    info: 'bg-info-soft border-info/40', warning: 'bg-warn-soft border-warn/40', error: 'bg-crit-soft border-crit/40', success: 'bg-ok-soft border-ok/40',
};
const NOTICE_TITLE: Record<NoticeSeverity, string> = { info: 'text-info', warning: 'text-warn', error: 'text-crit', success: 'text-ok' };

/** A CA-creation parameter, read in either case: stored parameters are PascalCase, API echoes may be camelCase. */
const param = (params: any, camel: string): any => params?.[camel] ?? params?.[camel.charAt(0).toUpperCase() + camel.slice(1)];

/** The subject parts besides the Common Name, which is shown first. */
const SUBJECT_PARTS: [string, string][] = [
    ['subjectO', 'Organization (O)'], ['subjectOU', 'Org Unit (OU)'], ['subjectL', 'Locality (L)'],
    ['subjectST', 'State (ST)'], ['subjectC', 'Country (C)'],
];

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const TIER_LABELS: Record<number, string> = {
    2: 'CA Admin', 3: 'System Admin', 4: 'System Super', 5: 'Space Operator', 6: 'Space Admin', 7: 'System Operator',
    8: 'CA Operator', 9: 'System Manager', 10: 'Space Manager', 11: 'CA Manager',
};

/* the scope of a controlled-user ceremony's affected tier, as the server names it (CA label,
   space name or instance); the raw ids only if the server did not name it */
function tierScope(detail: any, params: any): string {
    if (detail?.tierScope) return detail.tierScope === 'instance' ? ' (instance)' : ` (${detail.tierScope})`;
    const caId = params.mintedTierCaId || params.MintedTierCaId;
    if (caId) return ` (CA ${caId})`;
    const spaceId = params.mintedTierSpaceId || params.MintedTierSpaceId;
    return spaceId ? ` (space ${spaceId})` : ' (instance)';
}

/* the fields an UpdateIdentity change sets, for the drawer */
function identityChanges(identity: any): { label: string; value: string }[] {
    if (!identity) return [];
    const get = (k: string) => identity[k] ?? identity[k.charAt(0).toUpperCase() + k.slice(1)];
    const yesNo = (v: any) => (v ? 'Yes' : 'No');
    const rows: { label: string; value: string }[] = [];
    const add = (label: string, k: string, fmt: (v: any) => string = String) => { const v = get(k); if (v !== null && v !== undefined) rows.push({ label, value: fmt(v) }); };
    add('Username', 'username');
    add('Email', 'email');
    add('First name', 'firstName');
    add('Last name', 'lastName');
    add('Display name', 'displayName');
    add('Enabled', 'isActive', yesNo);
    add('Locked', 'isLocked', yesNo);
    add('Password never expires', 'passwordNeverExpires', yesNo);
    add('Change password at next logon', 'passwordChangeOnNextLogon', yesNo);
    add('Password source', 'passwordSource', storedPasswordSourceName);
    return rows;
}

const parseJson = (json: string | null): any => { if (!json) return null; try { return JSON.parse(json); } catch { return null; } };

const WARNING_PREFIX = 'WARNING: ';

/* the server leads a description with "WARNING: " lines for approvers, such as a recent password
   or MFA reset of the account a promotion raises; split them from the description itself */
function splitDescription(c: any): { text: string; warnings: string[] } {
    const lines = String(c?.description || '').split('\n');
    const warnings = lines.filter((l) => l.startsWith(WARNING_PREFIX)).map((l) => l.slice(WARNING_PREFIX.length));
    const text = lines.filter((l) => !l.startsWith(WARNING_PREFIX)).join(' ').trim();
    return { text: text || c?.operationType || '', warnings };
}

const CeremonyWarnings: React.FC<{ warnings: string[]; className?: string }> = ({ warnings, className = '' }) => warnings.length === 0 ? null : (
    <div role="alert" className={`bg-warn-soft border border-warn/40 rounded p-3 text-xs text-warn space-y-1 ${className}`}>
        {warnings.map((w, i) => <p key={i} className="font-semibold">{w}</p>)}
    </div>
);

/** The detail drawer: what the ceremony would do and where it stands. Its actions are in the drawer's footer. */
const CeremonyDrawer: React.FC<{ ceremony: any; detail: any | null; loading: boolean; isInitiator: boolean }> = ({ ceremony, detail, loading, isInitiator }) => {
    const { capabilities } = useAuth();
    const family = ceremonyFamily(ceremony);
    const params = parseJson(detail?.parametersJson);
    const approvalLog = (parseJson(detail?.approvalsJson || ceremony.approvalsJson) as any[]) || [];
    const { text, warnings } = splitDescription(ceremony);
    const approvalRefusal: string | null = ceremony.status === 'Pending' ? (detail?.approvalRefusal ?? ceremony.approvalRefusal ?? null) : null;
    // A ceremony opened before the server refused unreachable ones can sit pending with nobody to approve it.
    const stuck = stuckCeremonyNotice(detail ? { ...detail, status: ceremony.status } : null);
    const badge = ceremonyStatusBadge(ceremony.status);

    return (
        <div className="text-sm space-y-4">
            <CeremonyWarnings warnings={warnings} />
            {stuck && (
                <div role="alert" className="bg-warn-soft border border-warn/40 rounded p-3 text-xs text-warn space-y-2">
                    <p className="font-semibold">{stuck}</p>
                    <p>
                        {isInitiator
                            ? 'Cancel it, then add an administrator who can approve or turn the key ceremony requirement off, and start again.'
                            : 'Its initiator can cancel it. It needs another administrator who can approve before it can go ahead.'}
                    </p>
                    {can(capabilities, Capabilities.UserManage) && (
                        <Link to={USERS_PATH} className={actionButton}>Add an administrator</Link>
                    )}
                </div>
            )}
            {ceremony.status === 'Approved' && (
                <InlineNotice notice={{ severity: 'info', detail: executeStepText(ceremony, formatDate) }} />
            )}
            {approvalRefusal && (
                <div className="bg-raised border border-line rounded p-3 text-xs text-ink">
                    <span className="font-semibold">You cannot approve this ceremony.</span> {approvalRefusal}
                </div>
            )}
            <div>
                <DetailField label="Type" value={FAMILY_LABELS[family]} />
                <DetailField label="Operation" value={ceremony.operationType} mono />
                <DetailField label="Description" value={text} />
                <DetailField label="Status" value={<StatusBadge status={badge.tone} label={badge.label} />} />
                <DetailField label="Initiator" value={ceremony.initiatedByUsername || '-'} />
                <DetailField label="Approvals" value={`${ceremony.currentApprovals ?? 0} / ${ceremony.requiredApprovals ?? '-'}`} />
                <FieldHint className="-mt-1 mb-1">{APPROVALS_HINT}</FieldHint>
                <DetailField label="Created" value={formatDate(ceremony.createdAt)} />
                <DetailField label="Expires" value={isOpenCeremony(ceremony.status) ? formatDate(ceremony.expiresAt) : '-'} />
                {ceremony.executedAt && <DetailField label="Executed" value={formatDate(ceremony.executedAt)} />}
                <DetailField label="ID" value={ceremony.id} mono />
            </div>

            {loading && <div className="text-xs text-ink-muted">Loading details…</div>}

            {params && family === 'ControlledUserChange' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">Controlled-User Change</span>
                    <DetailField label="Action" value={controlledChangeLabel(params.changeType || params.ChangeType)} />
                    <DetailField label="Target user" value={params.targetUsername || params.TargetUsername || params.targetUserId || params.TargetUserId || '-'} mono />
                    <DetailField label="Affected tier" value={`${TIER_LABELS[params.mintedTierLevel ?? params.MintedTierLevel] || '-'}` + tierScope(detail, params)} />
                    {(params.capability || params.Capability) && <DetailField label="Capability" value={params.capability || params.Capability} mono />}
                    {(params.roleId || params.RoleId) && <DetailField label="Role" value={params.roleId || params.RoleId} mono />}
                    {(params.groupId || params.GroupId) && <DetailField label="Group" value={params.groupId || params.GroupId} mono />}
                    {identityChanges(params.identity || params.Identity).map((row) => <DetailField key={row.label} label={row.label} value={row.value} />)}
                    {(params.changeType || params.ChangeType) === 'ResetPassword' && (
                        <FieldHint className="mt-1">The temporary password is generated when this is executed and shown once, to whoever executes it.</FieldHint>
                    )}
                </div>
            )}

            {params && family === 'PolicyChange' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">Policy Change</span>
                    <DetailField label="Scope" value={params.spaceId || params.SpaceId || 'Instance'} mono={!!(params.spaceId || params.SpaceId)} />
                    {(() => {
                        const pReq = params.proposedRequireKeyCeremony ?? params.ProposedRequireKeyCeremony;
                        const cReq = params.currentRequireKeyCeremony ?? params.CurrentRequireKeyCeremony;
                        return (pReq === null || pReq === undefined) ? null : <DetailField label="Ceremony Required" value={`${cReq} → ${pReq}`} />;
                    })()}
                    {(() => {
                        const pA = params.proposedCeremonyRequiredApprovals ?? params.ProposedCeremonyRequiredApprovals;
                        const cA = params.currentCeremonyRequiredApprovals ?? params.CurrentCeremonyRequiredApprovals;
                        return (pA === null || pA === undefined) ? null : <DetailField label="Required Approvals" value={`${cA} → ${pA}`} />;
                    })()}
                    {(() => {
                        const off = params.pqcOnlyOff ?? params.PqcOnlyOff;
                        const since = off?.currentSince ?? off?.CurrentSince;
                        return off ? <DetailField label="PQC Only" value={`on since ${pqcOnlyDate(since)} → off`} /> : null;
                    })()}
                </div>
            )}

            {params && ceremony?.operationType === 'RenewCaCertificate' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">CA Certificate Renewal</span>
                    <DetailField label="CA" value={param(params, 'caName') || '-'} />
                    <DetailField label="CA ID" value={param(params, 'caId') || '-'} mono />
                    <DetailField label="Certificate to Renew (Serial)" value={param(params, 'currentSerialNumber') || '-'} mono />
                    <DetailField label="New Certificate Valid Until" value={param(params, 'notAfter') ? String(param(params, 'notAfter')).replace('T', ' ').replace(/\.\d+/, '') : '-'} />
                    <DetailField label="Key" value="Unchanged: the CA's existing key" />
                    <DetailField label="Subject and Extensions" value="Unchanged: copied from the current certificate" />
                    {(Array.isArray(param(params, 'advisories')) ? param(params, 'advisories') : []).map((a: any) => {
                        const reason = a?.reason ?? a?.Reason;
                        const warning = (a?.severity ?? a?.Severity) !== 'notice';
                        const acknowledged = (Array.isArray(param(params, 'acknowledged')) ? param(params, 'acknowledged') : []).includes(reason);
                        return (
                            <div key={reason} className={`mt-2 rounded border p-3 ${advisoryBox(warning ? 'warn' : 'notice').box}`}>
                                <p className={`text-xs ${advisoryBox(warning ? 'warn' : 'notice').text}`}>
                                    <strong>{a?.title ?? a?.Title ?? reason}.</strong> {a?.message ?? a?.Message}
                                </p>
                                {warning && (
                                    <p className="mt-1 text-xs text-ink">
                                        {acknowledged
                                            ? `Acknowledged by ${ceremony?.initiatedByUsername || 'the initiator'} when this ceremony was opened. Approving it approves the renewal with this warning.`
                                            : 'Not acknowledged by the initiator.'}
                                    </p>
                                )}
                            </div>
                        );
                    })}
                    <p className="mt-1 text-xs text-ink-muted">
                        The signer signs only a certificate for this CA that ends at exactly this time and repeats the current certificate in everything but its serial and validity. The earlier certificate stays valid and is not revoked.
                    </p>
                </div>
            )}

            {params && ceremony?.operationType === 'RekeyCa' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">CA Re-key</span>
                    <DetailField label="CA" value={param(params, 'caName') || '-'} />
                    <DetailField label="CA ID" value={param(params, 'caId') || '-'} mono />
                    <DetailField label="Current Certificate (Serial)" value={param(params, 'currentSerialNumber') || '-'} mono />
                    <DetailField label="New Key" value={`${algorithmDisplay(param(params, 'keyAlgorithm')) || '-'}${param(params, 'keySize') ? ` (${param(params, 'keySize')})` : ''}`} />
                    <DetailField label="New Certificate Valid Until" value={param(params, 'notAfter') ? String(param(params, 'notAfter')).replace('T', ' ').replace(/\.\d+/, '') : '-'} />
                    <DetailField label="On Execute" value={param(params, 'activateOnExecute') ? 'Staged and made active at once' : 'Staged; activated later from the CA'} />
                    <p className="mt-1 text-xs text-ink-muted">
                        The parent CA certifies a new key for this CA with its current subject and extensions. Until the new key is activated the CA issues with its earlier key; after that the earlier key signs revocation for what it issued and nothing new.
                    </p>
                </div>
            )}

            {params && ceremony?.operationType === 'RetireCaKey' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">CA Key Retirement</span>
                    <DetailField label="CA" value={param(params, 'caName') || '-'} />
                    <DetailField label="CA ID" value={param(params, 'caId') || '-'} mono />
                    <DetailField label="Key Generation" value={param(params, 'generation') || '-'} />
                    <DetailField label="Key ID" value={param(params, 'keyId') || '-'} mono />
                    <DetailField label="Certificate (Serial)" value={param(params, 'headSerialNumber') || '-'} mono />
                    <DetailField label="Certificates Still Valid" value={String(param(params, 'stillValid') ?? 0)} />
                    {(() => {
                        const oldChains = retireCeremonyOldChains(param(params, 'validBelow'), param(params, 'acknowledgeOldChains'), ceremony?.initiatedByUsername);
                        return oldChains && (
                            <div className={`mt-2 rounded border p-3 ${advisoryBox('warn').box}`}>
                                <DetailField label="Certificates Below Revoked Child CA Certificates" value={oldChains.count} />
                                <p className={`mt-1 text-xs ${advisoryBox('warn').text}`}>Their chains through the child CA certificates this revokes stop validating.</p>
                                <p className="mt-1 text-xs text-ink">{oldChains.acknowledgment}</p>
                            </div>
                        );
                    })()}
                    <p className="mt-1 text-xs text-crit">
                        Irreversible. The certificates this key issued that are still valid are revoked, it signs its last CRL, and then it signs nothing ever again. Their status can no longer change.
                    </p>
                </div>
            )}

            {params && ceremony?.operationType === 'CrossCertifyCa' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">Cross-certification</span>
                    <DetailField label="Root Certified" value={param(params, 'subjectCaName') || '-'} />
                    <DetailField label="Its Certificate (Serial)" value={param(params, 'subjectSerialNumber') || '-'} mono />
                    <DetailField label="Root Signing" value={param(params, 'issuerCaName') || '-'} />
                    <DetailField label="Its Certificate (Serial)" value={param(params, 'issuerSerialNumber') || '-'} mono />
                    <DetailField label="Path Length" value={String(param(params, 'subjectPathLength') ?? '-')} />
                    <DetailField label="Both Directions" value={param(params, 'reverse') ? `Yes; the reverse has path length ${String(param(params, 'issuerPathLength') ?? '-')}` : 'No'} />
                    <DetailField label="Valid Until" value={param(params, 'notAfter') ? String(param(params, 'notAfter')).replace('T', ' ').replace(/\.\d+/, '') : '-'} />
                    <p className="mt-1 text-xs text-ink-muted">
                        {param(params, 'reverse')
                            ? "Each root's active key certifies the other's, so clients that trust one root accept what the other issues."
                            : "The signing root's active key certifies the root certified, so clients that trust the signing root accept what the root certified issues. The other direction is not signed."}
                        {' '}The signer signs only these roots, these certificates, this path length and this end of validity.
                    </p>
                </div>
            )}

            {params && family === 'CaCreation' && ceremony?.operationType !== 'RenewCaCertificate' && ceremony?.operationType !== 'RekeyCa' && ceremony?.operationType !== 'RetireCaKey' && ceremony?.operationType !== 'CrossCertifyCa' && (
                <div>
                    <span className="text-xs font-semibold text-ink-muted">CA Parameters</span>
                    <DetailField label="Common Name" value={params.subjectCN || params.SubjectCN || '-'} />
                    <DetailField label="Algorithm" value={algorithmDisplay(params.keyAlgorithm || params.KeyAlgorithm) || '-'} />
                    <DetailField label="Key Size" value={params.keySize || params.KeySize || '-'} />
                    <DetailField label="Validity (Years)" value={params.validityYears || params.ValidityYears || '-'} />
                    <DetailField label="Space ID" value={params.spaceId || params.SpaceId || 'Instance'} mono={!!(params.spaceId || params.SpaceId)} />
                    {(params.parentCaId || params.ParentCaId) && <DetailField label="Parent CA ID" value={params.parentCaId || params.ParentCaId} mono />}
                    {(params.label || params.Label) && <DetailField label="Label" value={params.label || params.Label} />}
                    {SUBJECT_PARTS.map(([key, label]) => {
                        const v = param(params, key);
                        return v ? <DetailField key={key} label={label} value={v} /> : null;
                    })}
                    {/* Approvers vote on everything that ends up in the CA certificate, so these are
                        shown even when empty: an absent value is a decision too. */}
                    {param(params, 'parentCaId')
                        ? <DetailField label="CA Cert Profile ID" value={param(params, 'certProfileId') || 'Not set: Main CA Certificate Profile'} mono={!!param(params, 'certProfileId')} />
                        : param(params, 'certProfileId') && <DetailField label="CA Cert Profile ID" value={`${param(params, 'certProfileId')} (not used: a root CA is built without one)`} mono />}
                    <DetailField label="Public Base URL" value={param(params, 'publicBaseUrl') || (param(params, 'parentCaId') ? "Not set: the parent CA's, else the instance default" : 'Not set: the instance default')} mono={!!param(params, 'publicBaseUrl')} />
                    <div className="mt-2">
                        <span className="text-xs font-semibold text-ink-muted">Name Constraints</span>
                        <div className="mt-1">
                            <NameConstraintsView permitted={param(params, 'nameConstraintsPermitted')} excluded={param(params, 'nameConstraintsExcluded')} />
                        </div>
                    </div>
                </div>
            )}

            {approvalLog.length > 0 && (
                <div>
                    <h4 className="text-xs text-ink-muted font-semibold mb-2">Approval Log</h4>
                    <div className="space-y-1">
                        {approvalLog.map((entry: any, idx: number) => (
                            <div key={idx} className="flex items-center gap-3 py-1 px-2 bg-raised rounded text-xs">
                                <StatusBadge status={entry.action === 'Approved' ? 'active' : entry.action === 'Rejected' ? 'revoked' : 'disabled'} label={entry.action || entry.type} />
                                <span className="text-ink">{entry.Username || entry.userName || entry.user || '-'}</span>
                                <span className="text-ink-muted ml-auto">{formatDate(entry.timestamp || entry.date)}</span>
                            </div>
                        ))}
                    </div>
                </div>
            )}

        </div>
    );
};

const Ceremonies: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const { scope, allows } = useScope();
    const [rows, setRows] = useState<CeremonyRow[]>([]);
    const [totalCount, setTotalCount] = useState(0);
    const [counts, setCounts] = useState<CeremonyCounts | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    // `confirmClass` tells the destructive confirmations (Reject, Cancel: red) from the affirmative ones.
    const [confirmAction, setConfirmAction] = useState<{ action: () => Promise<void>; title: string; message: React.ReactNode; confirmLabel: string; confirmClass?: string } | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);
    const [currentUserId, setCurrentUserId] = useState<string | null>(null);
    const [temporaryPassword, setTemporaryPassword] = useState<string | null>(null);
    const [requirement, setRequirement] = useState<CeremonyRequirement | null>(null);
    const [viewer, setViewer] = useState<CeremonyViewer | null>(null);

    const [view, setView] = useState<CeremonyView>('mine');
    const [family, setFamily] = useState<'all' | CeremonyFamily>('all');
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(CEREMONY_PAGE_SIZES[0]);

    // `/ceremonies/:id` opens that ceremony's drawer, read by id whatever page or filter the list
    // shows; closing it returns to `/ceremonies`.
    const { id: openId } = useParams<{ id?: string }>();
    const navigate = useNavigate();
    const location = useLocation();
    const [detail, setDetail] = useState<any | null>(null);
    const [detailLoading, setDetailLoading] = useState(false);
    const [detailError, setDetailError] = useState<NoticeInput | null>(null);
    const openRow = (c: CeremonyRow) => navigate({ pathname: ceremonyPath(c.id), search: location.search });
    const closeDrawer = () => navigate({ pathname: CEREMONIES_PATH, search: location.search });

    const query = ceremoniesQuery({ page, pageSize, view, family });
    const fetchCeremonies = useCallback(async () => {
        try {
            const data = readCeremoniesPage(await apiGet<any>(`/api/v1/admin/ceremonies?${query}`));
            setRows(data.items);
            setTotalCount(data.totalCount);
            setCounts(data.counts);
            setViewer(data.viewer);
            setError(null);
        } catch (err: any) {
            setError(errorNotice(err, 'Failed to load ceremonies'));
        } finally {
            setLoading(false);
        }
    }, [query]);

    useEffect(() => {
        setLoading(true);
        fetchCeremonies();
    }, [refreshTrigger, fetchCeremonies]);

    useEffect(() => {
        apiGet<any>('/api/v1/account').then((me) => setCurrentUserId(me?.id || me?.userId || null)).catch(() => {});
    }, []);

    useEffect(() => {
        if (!counts?.pending) return;
        const interval = setInterval(() => fetchCeremonies(), 30000);
        return () => clearInterval(interval);
    }, [counts?.pending, fetchCeremonies]);

    // Whether key ceremonies are on for the scope in the top bar: a space, a CA's space, or the instance.
    const requirementScope = requirementSpaceId(scope);
    useEffect(() => {
        let gone = false;
        setRequirement(null);
        apiGet<CeremonyRequirement>(requirementPath(requirementScope), { toast: false })
            .then((r) => { if (!gone) setRequirement(r); })
            .catch(() => { if (!gone) setRequirement(null); });
        return () => { gone = true; };
    }, [requirementScope, refreshTrigger]);

    useEffect(() => {
        setDetail(null);
        setDetailError(null);
        if (!openId) return;
        let gone = false;
        setDetailLoading(true);
        apiGet<any>(`/api/v1/admin/ceremonies/${encodeURIComponent(openId)}`)
            .then((d) => { if (!gone) setDetail(d); })
            .catch((err) => { if (!gone) setDetailError(errorNotice(err, 'Failed to load the ceremony')); })
            .finally(() => { if (!gone) setDetailLoading(false); });
        return () => { gone = true; };
    }, [openId, refreshTrigger]);

    const primaryConfirmClass = 'px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors';

    const handleApprove = (ceremony: any) => {
        const { text, warnings } = splitDescription(ceremony);
        setConfirmAction({
            title: 'Approve Ceremony',
            message: (
                <>
                    <CeremonyWarnings warnings={warnings} className="mb-2" />
                    <p>Approve &ldquo;{text}&rdquo;?</p>
                    <p className="mt-2">You are one of the approvers of record for this ceremony; your approval is audited under your name.</p>
                    <p className="mt-2">Once it has every approval it needs, it still has to be executed before anything changes.</p>
                </>
            ),
            confirmLabel: 'Approve',
            confirmClass: primaryConfirmClass,
            action: async () => {
                await apiPostWithMfa(`/api/v1/admin/ceremonies/${ceremony.id}/approve`, {}, requireStepUp, StepUpOps.ApproveCeremony, ceremony.id);
                showToast('success', 'Ceremony approved.');
                setRefreshTrigger((t) => t + 1);
            },
        });
    };

    const handleReject = (ceremony: any) => {
        setConfirmAction({
            title: 'Reject Ceremony',
            message: `Reject "${splitDescription(ceremony).text}"? This is permanent.`,
            confirmLabel: 'Reject',
            action: async () => {
                await apiPostWithMfa(`/api/v1/admin/ceremonies/${ceremony.id}/reject`, {}, requireStepUp, StepUpOps.RejectCeremony, ceremony.id);
                showToast('success', 'Ceremony rejected.');
                setRefreshTrigger((t) => t + 1);
            },
        });
    };

    const handleCancel = (ceremony: any) => {
        setConfirmAction({
            title: 'Cancel Ceremony',
            message: `Cancel "${splitDescription(ceremony).text}"? This cannot be undone.`,
            confirmLabel: 'Cancel Ceremony',
            action: async () => {
                await apiDeleteWithMfa(`/api/v1/admin/ceremonies/${ceremony.id}`, requireStepUp, StepUpOps.CancelCeremony, ceremony.id);
                showToast('success', 'Ceremony canceled.');
                setRefreshTrigger((t) => t + 1);
            },
        });
    };

    const handleExecute = (ceremony: any) => {
        // Only a CA-creation ceremony generates keys; the other two families apply a policy or
        // user change. The irreversibility is the same for all three.
        const isCa = ceremonyFamily(ceremony) === 'CaCreation';
        const { text, warnings } = splitDescription(ceremony);
        setConfirmAction({
            title: 'Execute Ceremony',
            message: (
                <>
                    <CeremonyWarnings warnings={warnings} className="mb-2" />
                    <p>Execute &ldquo;{text}&rdquo;?</p>
                    <p className="mt-2">
                        {ceremony.operationType === 'RenewCaCertificate'
                            ? 'This signs the CA’s new certificate over its existing key now. The earlier certificate stays valid and is not revoked. It cannot be re-run; a mistake means a new ceremony.'
                            : ceremony.operationType === 'RekeyCa'
                            ? 'This generates the CA’s new key and has its parent certify it now. A ceremony that stops part way can be executed again; once executed, a mistake means aborting the re-key and a new ceremony.'
                            : ceremony.operationType === 'CrossCertifyCa'
                            ? 'This signs the cross-certificates this ceremony names now, in one direction or both as it says. A ceremony that stops part way can be executed again and signs no direction twice; a mistake means withdrawing the cross-certificate.'
                            : ceremony.operationType === 'RetireCaKey'
                            ? 'This revokes what the key issued that is still valid, signs its last CRL and retires it now. It is not undone; a ceremony that stops part way can be executed again.'
                            : isCa
                            ? 'This generates the CA’s key pair now. It cannot be re-run; a mistake means a new ceremony.'
                            : 'This applies the approved change now. It cannot be re-run; a mistake means a new ceremony.'}
                    </p>
                    {ceremonyFamily(ceremony) === 'ControlledUserChange' && (
                        <p className="mt-2">A password reset shows its temporary password to you once, when it executes. It is not stored and cannot be shown again.</p>
                    )}
                </>
            ),
            confirmLabel: 'Execute',
            confirmClass: primaryConfirmClass,
            action: async () => {
                const result = await apiPostWithMfa<any>(`/api/v1/admin/ceremonies/${ceremony.id}/execute`, {}, requireStepUp, StepUpOps.ExecuteCeremony, ceremony.id);
                if (result?.temporaryPassword) setTemporaryPassword(result.temporaryPassword);
                showToast('success', result?.message || 'Ceremony executed successfully.');
                setRefreshTrigger((t) => t + 1);
            },
        });
    };

    const isInitiator = (c: any) =>
        !!currentUserId && (c.initiatedByUserId === currentUserId || c.initiatorId === currentUserId || c.initiatedBy === currentUserId);

    const listed = openId ? rows.find((c) => c.id === openId) ?? null : null;
    const opened: any = detail ?? listed;
    const changeType = (() => { const p = parseJson(detail?.parametersJson); return p?.changeType ?? p?.ChangeType ?? null; })();

    const chooseView = (next: CeremonyView) => { setView(next); setPage(1); };
    // The console's underlined tabs, as on a CA's page.
    const viewTab = (active: boolean) =>
        `px-4 py-2 text-sm font-medium transition-colors border-b-2 whitespace-nowrap ${active
            ? 'text-accent-ink border-accent'
            : 'text-ink-muted border-transparent hover:text-ink'}`;

    const columns: DataTableColumn<CeremonyRow>[] = [
        { key: 'description', header: 'Description', card: 'title', defaultWidth: 300, minWidth: 200, exportValue: (c) => c.description || c.operationType || '',
            render: (c) => {
                const { text, warnings } = splitDescription(c);
                return (
                    <span className="inline-flex items-center gap-2">
                        {warnings.length > 0 && (
                            <span title={warnings.join('\n')} className="inline-block px-1.5 py-0.5 text-[10px] font-semibold rounded border bg-warn-soft text-warn border-warn/40">Warning</span>
                        )}
                        <span className="font-medium text-ink">{text}</span>
                    </span>
                );
            } },
        { key: 'type', header: 'Type', defaultWidth: 150, truncate: false, exportValue: (c) => FAMILY_LABELS[ceremonyFamily(c)],
            render: (c) => <Tag label={FAMILY_LABELS[ceremonyFamily(c)]} /> },
        { key: 'status', header: 'Status', card: 'status', defaultWidth: 110, truncate: false, exportValue: (c) => ceremonyStatusBadge(c.status).label,
            render: (c) => { const b = ceremonyStatusBadge(c.status); return <StatusBadge status={b.tone} label={b.label} />; } },
        { key: 'next', header: 'Waiting on', card: 'fact', defaultWidth: 220, exportValue: (c) => waitingOn(c)?.text ?? '',
            render: (c) => { const w = waitingOn(c); return w ? <span className={w.warn ? 'text-warn' : 'text-ink'}>{w.text}</span> : <span className="text-ink-muted">-</span>; } },
        { key: 'approvals', header: 'Approvals', defaultWidth: 100, align: 'right', headerTitle: APPROVALS_HINT, exportValue: (c) => `${c.currentApprovals ?? 0}/${c.requiredApprovals ?? '-'}`,
            render: (c) => <span className="text-ink-muted" title={APPROVALS_HINT}>{c.currentApprovals ?? 0} / {c.requiredApprovals ?? '-'}</span> },
        { key: 'initiator', header: 'Initiator', card: 'fact', defaultWidth: 140, exportValue: (c) => c.initiatedByUsername || '',
            render: (c) => c.initiatedByUsername || '-' },
        { key: 'created', header: 'Created', dateTime: true, defaultWidth: 150, exportValue: (c) => c.createdAt ?? '', render: (c) => formatDate(c.createdAt ?? null) },
        { key: 'expires', header: 'Expires', dateTime: true, defaultWidth: 150, exportValue: (c) => (isOpenCeremony(c.status) ? c.expiresAt ?? '' : ''),
            render: (c) => (isOpenCeremony(c.status) ? formatDate(c.expiresAt ?? null) : <span className="text-ink-muted">-</span>) },
    ];

    // The drawer's actions: the next step first, the destructive one last.
    const drawerFooter = opened && (opened.canApprove || opened.canExecute || (opened.status === 'Pending' && isInitiator(opened))) ? (
        <div className="flex flex-wrap items-center gap-2">
            {opened.canApprove && <button type="button" onClick={() => handleApprove(opened)} className={actionButtonPrimary}>Approve</button>}
            {opened.canExecute && <button type="button" onClick={() => handleExecute(opened)} className={actionButtonPrimary}>Execute</button>}
            {opened.status === 'Pending' && isInitiator(opened) && <button type="button" onClick={() => handleCancel(opened)} className={actionButton}>Cancel ceremony</button>}
            {opened.status === 'Pending' && (opened.canApprove || isInitiator(opened)) && <button type="button" onClick={() => handleReject(opened)} className={actionButtonDanger}>Reject</button>}
        </div>
    ) : undefined;

    // One notice at most: the requirement of the scope in the top bar, how ceremonies start while
    // there are none, and the single-administrator case, with the settings as its action. A viewer
    // who may not change the requirement reads what they themselves could be asked to approve.
    // The settings are linked only for who may open them (Spaces Policy, a system administrator).
    const requirementLine = requirementNotice(requirement, counts?.all === 0 && !error, viewer);
    const settingsLink = requirementLine?.link && allows(SYSTEM_ADMIN) ? requirementLine.link : null;
    const typeOptions = familyOptions(viewer);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading and the requirement line above it (TablePage). */}
            <TablePage ask={tableAskWidth(columns, { open: true })} header={(<>
            <h1 className="text-xl font-semibold text-ink">Ceremonies</h1>

            {requirementLine && (
                <div role="status" className={`flex flex-wrap items-start gap-3 px-3 py-2 rounded-md border ${NOTICE_BOX[requirementLine.notice.severity ?? 'info']}`}>
                    <div className="flex-1 min-w-[16rem] space-y-1">
                        {requirementLine.notice.title && <p className={`text-sm font-semibold ${NOTICE_TITLE[requirementLine.notice.severity ?? 'info']}`}>{requirementLine.notice.title}</p>}
                        <p className="text-sm text-ink">{requirementLine.notice.detail}</p>
                    </div>
                    {settingsLink && <Link to={settingsLink.to} className={`${actionButton} flex-shrink-0`}>{settingsLink.label}</Link>}
                </div>
            )}
            </>)}>
            <DataTable<CeremonyRow>
                width="full"
                above={(
                    <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
                        <div className="tab-strip" role="tablist" aria-label="Ceremonies to show">
                            <button type="button" role="tab" aria-selected={view === 'mine'} className={viewTab(view === 'mine')} onClick={() => chooseView('mine')}>Needs my action ({counts?.needsMyAction ?? 0})</button>
                            <button type="button" role="tab" aria-selected={view === 'pending'} className={viewTab(view === 'pending')} onClick={() => chooseView('pending')}>Pending ({counts?.pending ?? 0})</button>
                            <button type="button" role="tab" aria-selected={view === 'all'} className={viewTab(view === 'all')} onClick={() => chooseView('all')}>All ({counts?.all ?? 0})</button>
                        </div>
                        {/* Only the kinds this viewer can ever see; with one kind or none there is nothing to choose. */}
                        {typeOptions.length > 2 && (
                            <>
                                <label htmlFor="ceremony-type" className="sr-only">Type</label>
                                <select id="ceremony-type" value={family} onChange={(e) => { setFamily(e.target.value as 'all' | CeremonyFamily); setPage(1); }}
                                    className="px-3 py-1.5 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent">
                                    {typeOptions.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                                </select>
                            </>
                        )}
                    </div>
                )}
                tableId="ceremonies"
                title="Ceremonies"
                rows={rows}
                rowKey={(c) => c.id}
                loading={loading}
                error={error}
                empty={emptyText(view)}
                columns={columns}
                exportFileName="ceremonies"
                onRowClick={openRow}
                page={page}
                pageSize={pageSize}
                totalCount={totalCount}
                onPageChange={setPage}
                pageSizeOptions={CEREMONY_PAGE_SIZES}
                onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
            />
            </TablePage>

            <Drawer open={!!openId} onClose={closeDrawer} title={opened ? operationName(opened, changeType) : 'Ceremony'} footer={drawerFooter}>
                {opened
                    ? <CeremonyDrawer ceremony={opened} detail={detail} loading={detailLoading} isInitiator={isInitiator(opened)} />
                    : detailError
                        ? <InlineNotice notice={detailError} />
                        : <div className="text-xs text-ink-muted">Loading…</div>}
            </Drawer>

            <ConfirmModal
                isOpen={!!confirmAction}
                title={confirmAction?.title || ''}
                message={confirmAction?.message || ''}
                confirmLabel={confirmAction?.confirmLabel || 'Confirm'}
                confirmClass={confirmAction?.confirmClass || 'px-4 py-2 text-sm bg-crit text-on-accent rounded hover:bg-crit-hover transition-colors'}
                loading={confirmLoading}
                onConfirm={async () => {
                    if (!confirmAction) return;
                    setConfirmLoading(true);
                    try {
                        await confirmAction.action();
                    } catch (err: any) {
                        if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Action failed');
                    } finally {
                        setConfirmLoading(false);
                        setConfirmAction(null);
                    }
                }}
                onCancel={() => setConfirmAction(null)}
            />
            <TemporaryPasswordModal password={temporaryPassword} onClose={() => setTemporaryPassword(null)} />
        </div>
    );
};

export default Ceremonies;
