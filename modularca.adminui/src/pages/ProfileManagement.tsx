import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { useSearchParams } from 'react-router-dom';
import { apiGet, apiDeleteWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { scopeKey } from '../scope';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { rowsInScope, sshSigningProfileCaRef } from './scopedRows';
import { KIND_TABS, sshScopeSentence, type KindTab } from './sshPlaces';
import { KindTabStrip, SshScopeSentence } from '../components/KindTabs';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { InlineNotice } from '@shared/components/InlineNotice';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { canonicalizeUsages, parseListField, parseJsonArray, BadgeList, CeilingList, caRowId, KEY_USAGE_OPTIONS, keyUsageLabel } from './profileHelpers';
import { AlgorithmSummary, KeyPolicySummary } from './profiles/KeyPolicyEditor';
import RequestProfilesTab from './RequestProfiles';
import { Capabilities, StepUpOps } from '@shared/generated';
import { useAuth } from '../context/AuthContext';
import { isInstanceWideCertProfile, isUnboundRequestProfile, isUnboundSigningProfile, mayChangeProfile } from './profiles/instanceWide';
import { useEkuCatalog } from '../hooks/useOidCatalog';
import { NewProfileButton } from './profiles/NewProfileButton';
import { PROFILE_KINDS, PROFILE_TYPES, isLegacyProfileSearch, profileListSearch, profileTypeFromSearch, profileTypeOf, type ProfileKindTab, type ProfileType } from './profiles/profileRoutes';
import { periodRangeText, periodText } from '@shared/periodText';
import { profileTypeLabel } from './sshProfileType';
import { certProfileInUse, certProfileUseText } from './infrastructureProfiles';
import { CaScopeName } from '../components/CaScopeName';
import { expiryAlertText, expiryWarningText } from './profiles/certProfile';
import { DrawerUsedBy, UnusedTag, ProfileDeleteModal } from './profiles/ProfileUsedBy';
import { PQC_ONLY_REFUSED, algorithmsUnderPqcOnly, anyRowHas, certProfileUnderPqcOnly, keyFamiliesText, keyFamiliesUnderPqcOnly, keyFamiliesUnderPqcOnlyText, usagesText } from './profiles/profileColumns';
import { hoursText } from './profiles/sshLifetime';
import { fittedKeyUsages, fittedKeyUsagesText } from './profiles/keyUsageFit';
import { KeyUsageText } from './profiles/KeyUsageText';
import { usePqcCaRows, usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { PQC_ONLY_W12, signingProfilePqcView, sshBlockedByPqcOnly } from './pqcOnly';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { CERT_PROFILE_COLUMN_SIZES, SIGNING_PROFILE_COLUMN_SIZES, SSH_CERT_PROFILE_COLUMN_SIZES, SSH_REQUEST_PROFILE_COLUMN_SIZES, SSH_SIGNING_PROFILE_COLUMN_SIZES, profilesBlockSets } from './profilesLayout';

/** The six tabs' table cards: one block on every tab, so the heading and tabs keep their place. */
const PROFILES_BLOCK_SETS = profilesBlockSets();

/** How the three kinds of profile fit together, under the page's title. */
const PROFILES_FIT_TOGETHER =
    'A request profile sets what a requester may ask for, a certificate profile what the certificate holds, and a signing profile which CA signs it and within what limits.';

/** Beside the SSH tabs' disabled "+ New" while the instance is in PQC Only mode. */
const PQC_ONLY_SSH_PROFILE_REASON = 'PQC Only is on for the instance, so no SSH certificate is signed under a new profile.';

/** A list's Delete: opens the confirmation, which reads what uses the profile and holds Delete while anything does. */
function useProfileDelete(type: ProfileType, path: (id: string) => string, op: string, onDeleted: () => void) {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [target, setTarget] = useState<{ id: string; name: string } | null>(null);
    const [deleting, setDeleting] = useState(false);
    const confirm = async () => {
        if (!target) return;
        setDeleting(true);
        try {
            await apiDeleteWithMfa(path(target.id), requireStepUp, op, target.id);
            const noun = PROFILE_TYPES[type].noun;
            showToast('success', `${noun.charAt(0).toUpperCase()}${noun.slice(1)} deleted`);
            onDeleted();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to delete');
        } finally {
            setDeleting(false);
            setTarget(null);
        }
    };
    const modal = <ProfileDeleteModal type={type} profile={target} deleting={deleting} onConfirm={confirm} onCancel={() => setTarget(null)} />;
    return { ask: (row: any, id: string) => setTarget({ id, name: row.name }), modal };
}

/* ─── Certificate Profiles Tab ─── */
const CertProfilesTab: React.FC<{ header: React.ReactNode }> = ({ header }) => {
    const ekuCatalog = useEkuCatalog();
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const { caQuery, scope, caId, spaceId } = useScope();
    const currentScope = scopeKey(scope);
    const { can } = useAuth();
    const systemCertProfileManage = can(Capabilities.CaManage);
    // PQC Only refuses a profile's classical keys where the viewer's scope is in the mode; those are dimmed and say so.
    const { state: pqcOnly } = usePqcOnlyState();
    const pqcCas = usePqcCaRows();
    const underPqcOnly = (p: any) => certProfileUnderPqcOnly(pqcOnly, pqcCas, p, { caId, spaceId });
    const cpId = (p: any): string => p.id || p.certProfileId;

    // Only the newest load writes, so a slow answer for a scope already left is dropped.
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/cert-profiles${caQuery()}`)
            .then((data) => { if (current()) setProfiles(Array.isArray(data) ? data : (data.items || data.profiles || [])); })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };
    const del = useProfileDelete('cert', (id) => `/api/v1/admin/cert-profiles/${id}`, StepUpOps.DeleteCertProfile, load);

    // Reload on every scope switch, including between two spaces; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    /** Resolve parent profile name from ID */
    const resolveParentName = (id: string | undefined | null) => {
        if (!id) return undefined;
        const p = profiles.find((pr) => cpId(pr) === id);
        return p ? p.name : id;
    };

    // A key usage none of the allowed keys can carry is left out; one only some can carry has an asterisk.
    const fittedUsages = (p: any) => fittedKeyUsages(canonicalizeUsages(parseListField(p.keyUsages), KEY_USAGE_OPTIONS), p.allowedKeyAlgorithms, !!p.isCaProfile, keyUsageLabel);
    const ekus = (p: any) => canonicalizeUsages(parseListField(p.extendedKeyUsages), ekuCatalog.options, ekuCatalog.aliases).map(ekuCatalog.label);
    const usages = (p: any) => usagesText(fittedKeyUsagesText(fittedUsages(p)) ? [fittedKeyUsagesText(fittedUsages(p))] : [], ekus(p));
    const usagesCell = (p: any) => {
        const ku = fittedUsages(p);
        const eku = ekus(p);
        if (ku.length === 0 && eku.length === 0) return <>-</>;
        return <><KeyUsageText usages={ku} />{ku.length > 0 && eku.length > 0 && ', '}{eku.join(', ')}</>;
    };

    const columns: DataTableColumn<any>[] = [
        {
            key: 'name', header: 'Name', ...CERT_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name,
            render: (p) => (
                <span className="flex items-center gap-2 min-w-0">
                    <span className="text-ink font-medium truncate">{p.name}</span>
                    {p.inheritanceEnabled && p.inheritsFromId && (
                        <span className="px-2 py-0.5 text-[10px] rounded bg-accent-soft text-accent-ink border border-accent/40 shrink-0">Inherits: {resolveParentName(p.inheritsFromId)}</span>
                    )}
                    <UnusedTag profile={p} />
                </span>
            ),
        },
        { key: 'type', header: 'Type', ...CERT_PROFILE_COLUMN_SIZES.type, truncate: false, exportValue: (p) => (p.isCaProfile ? 'CA' : 'Leaf'), render: (p) => <Tag label={p.isCaProfile ? 'CA' : 'Leaf'} /> },
        // Usages and Keys wrap rather than cut off: a profile's whole list is the point of the column.
        { key: 'usages', header: 'Usages', ...CERT_PROFILE_COLUMN_SIZES.usages, truncate: false, exportValue: usages, render: (p) => <span className="text-xs text-ink-muted">{usagesCell(p)}</span> },
        {
            key: 'keys', header: 'Keys', ...CERT_PROFILE_COLUMN_SIZES.keys, truncate: false,
            exportValue: (p) => (underPqcOnly(p) ? keyFamiliesUnderPqcOnlyText(p.allowedKeyAlgorithms) : keyFamiliesText(p.allowedKeyAlgorithms)),
            render: (p) => {
                if (!underPqcOnly(p)) return <span className="text-xs text-ink-muted">{keyFamiliesText(p.allowedKeyAlgorithms)}</span>;
                const { any, usable, refused } = keyFamiliesUnderPqcOnly(p.allowedKeyAlgorithms);
                return (
                    <span className="text-xs" title={keyFamiliesUnderPqcOnlyText(p.allowedKeyAlgorithms)}>
                        <span className="text-ink-muted">{any ? 'Any post-quantum' : usable.length > 0 ? usable.join(', ') : 'No post-quantum key'}</span>
                        {refused.length > 0 && <span className="block text-ink-faint">{refused.join(', ')} {PQC_ONLY_REFUSED}</span>}
                    </span>
                );
            },
        },
        // CT only while some profile submits to CT logs; a column of dashes says nothing.
        ...(anyRowHas(profiles, (p) => !!p.ctEnabled)
            ? [{ key: 'ct', header: 'CT', ...CERT_PROFILE_COLUMN_SIZES.ct, truncate: false, exportValue: (p: any) => (p.ctEnabled ? 'Yes' : 'No'), render: (p: any) => p.ctEnabled ? <Tag label="CT" /> : <span className="text-xs text-ink-muted">-</span> }]
            : []),
        { key: 'validity', header: 'Validity', ...CERT_PROFILE_COLUMN_SIZES.validity, exportValue: (p) => periodRangeText(p.validityPeriodMin, p.validityPeriodMax), render: (p) => <span className="text-xs text-ink-muted">{periodRangeText(p.validityPeriodMin, p.validityPeriodMax) || '-'}</span> },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => del.ask(rows[0], cpId(rows[0])), enabledFor: (p) => mayChangeProfile(isInstanceWideCertProfile(p), systemCertProfileManage) },
    ];

    const drawer = (p: any) => (
        <div className="text-sm">
            <DetailField label="Name" value={p.name} />
            <DetailField label="Description" value={p.description} />
            <DetailField label="Type" value={p.isCaProfile ? 'CA Profile' : 'Leaf Profile'} />
            <DetailField label="Usages" value={usagesCell(p)} />
            <div className="py-1"><span className="text-xs text-ink-muted">Keys and signatures</span><KeyPolicySummary algorithms={p.allowedKeyAlgorithms} sizes={p.allowedKeySizes} signatures={p.allowedSignatureAlgorithms} pqcOnly={underPqcOnly(p)} /></div>
            <DetailField label="Validity Min" value={periodText(p.validityPeriodMin)} />
            <DetailField label="Validity Max" value={periodText(p.validityPeriodMax)} />
            <DetailField label="CT Enabled" value={p.ctEnabled ? 'Yes' : 'No'} />
            <DetailField label="Expiry Warning" value={expiryWarningText(p)} />
            <DetailField label="Expiry Alert" value={expiryAlertText(p)} />
            {p.inheritsFromId && <DetailField label="Inherits From" value={`${resolveParentName(p.inheritsFromId)}${p.inheritanceEnabled ? '' : ' (inheritance off)'}`} />}
            <DetailField label="CA Scope" value={<CaScopeName caId={p.certificateAuthorityId} fallback="System-wide" />} />
            {certProfileInUse(p) && <DetailField label="System Use" value={certProfileUseText(p)} />}
            <DrawerUsedBy type="cert" id={cpId(p)} />
            <p className="text-[11px] text-ink-muted pt-3">Open the full page to view all rules or edit.</p>
        </div>
    );

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="cert" />}
                tableId="cert-profiles"
                title="Certificate Profiles"
                findable
                rows={profiles}
                rowKey={(p) => p.id || p.certProfileId || p.name}
                loading={loading}
                error={error}
                empty="No certificate profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="cert-profiles"
                renderDrawer={drawer}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/cert/${cpId(p)}`}
            />
            </TablePage>
            {del.modal}
        </div>
    );
};

/* ─── Signing Profiles Tab ─── */
const SigningProfilesTab: React.FC<{ header: React.ReactNode }> = ({ header }) => {
    const { can } = useAuth();
    const systemCaManage = can(Capabilities.CaManage);
    // Extended key usages come from the OID catalog, not a hardcoded list — see useEkuCatalog.
    const ekuCatalog = useEkuCatalog();
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [authorities, setAuthorities] = useState<any[]>([]);
    // A signing profile belongs to the CA whose certificate it issues under; a CA or space scope
    // keeps the ones issued by a CA it covers (and any with no issuer yet). The server narrows the
    // list to the scope by that rule (caId or spaceId), and the list is still filtered here: the
    // server places a profile by the CAs the database holds, this by the CAs the caller is shown
    // (the authorities list and the scope's own CAs), and what is shown stays the narrower of the two.
    const { inScope, caQuery, scope } = useScope();
    const currentScope = scopeKey(scope);
    const visibleProfiles = rowsInScope(profiles, (p) => p.issuerId, authorities, inScope, { keepUnbound: true });
    const spId = (p: any): string => p.id || p.signingProfileId;

    // The profiles and the CAs that resolve their issuers arrive together, so a narrowed list
    // never shows before the CAs it is narrowed by. Only the newest load writes.
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>(`/api/v1/admin/signing-profiles${caQuery()}`),
            apiGet<any>('/api/v1/admin/authorities').catch(() => null),
        ])
            .then(([data, cas]) => {
                if (!current()) return;
                setProfiles(Array.isArray(data) ? data : (data.items || data.profiles || []));
                if (cas) setAuthorities(Array.isArray(cas) ? cas : (cas.items || cas.authorities || []));
            })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };
    const del = useProfileDelete('signing', (id) => `/api/v1/admin/signing-profiles/${id}`, StepUpOps.DeleteSigningProfile, load);

    // Reload on every scope switch, including between two spaces; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const { state: pqcOnly } = usePqcOnlyState();
    const pqcCas = usePqcCaRows();
    const underPqcOnly = (p: any): boolean => signingProfilePqcView(pqcOnly, pqcCas, p.issuerId, null).inScope;
    const algorithmsText = (p: any): string => {
        if (!underPqcOnly(p)) return parseListField(p.allowedAlgorithms).join(', ') || 'unrestricted';
        const { usable, refused } = algorithmsUnderPqcOnly(p.allowedAlgorithms);
        return refused ? `${usable}; ${refused}` : usable;
    };

    /** Resolve authority name from ID */
    const authorityName = (issuerId: string | undefined) => {
        if (!issuerId) return undefined;
        const auth = authorities.find((a) => a.certificateId === issuerId || a.id === issuerId);
        return auth ? auth.name || auth.commonName || issuerId : issuerId;
    };

    const columns: DataTableColumn<any>[] = [
        {
            key: 'name', header: 'Name', ...SIGNING_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name,
            render: (p) => (
                <span className="flex items-center gap-2 min-w-0">
                    <span className="text-ink font-medium truncate">{p.name}</span>
                    {p.isDefault && <Tag label="Default" tone="accent" />}
                    <UnusedTag profile={p} />
                </span>
            ),
        },
        { key: 'issuer', header: 'Issuer', ...SIGNING_PROFILE_COLUMN_SIZES.issuer, exportValue: (p) => authorityName(p.issuerId) || '', render: (p) => <span className="text-xs text-ink-muted truncate">{authorityName(p.issuerId) || '-'}</span> },
        { key: 'algorithms', header: 'Algorithms', ...SIGNING_PROFILE_COLUMN_SIZES.algorithms, exportValue: algorithmsText, render: (p) => {
            if (!underPqcOnly(p)) return <span className="text-xs text-ink-muted truncate">{algorithmsText(p)}</span>;
            const { usable, refused } = algorithmsUnderPqcOnly(p.allowedAlgorithms);
            return (
                <span className="text-xs text-ink-muted truncate" title={algorithmsText(p)}>
                    {usable}{refused && <span className="block truncate text-ink-faint">{refused}</span>}
                </span>
            );
        } },
        // Max Path only while some profile sets one.
        ...(anyRowHas(visibleProfiles, (p) => p.maxPathLength != null)
            ? [{ key: 'maxPath', header: 'Max Path', ...SIGNING_PROFILE_COLUMN_SIZES.maxPath, exportValue: (p: any) => (p.maxPathLength != null ? String(p.maxPathLength) : ''), render: (p: any) => <span className="text-xs text-ink-muted">{p.maxPathLength != null ? p.maxPathLength : '-'}</span> }]
            : []),
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => del.ask(rows[0], spId(rows[0])), enabledFor: (p) => mayChangeProfile(isUnboundSigningProfile(p), systemCaManage) },
    ];

    const drawer = (p: any) => (
        <div className="text-sm">
            <DetailField label="Name" value={p.name} />
            <DetailField label="Description" value={p.description} />
            <DetailField label="Default" value={p.isDefault ? 'Yes' : 'No'} />
            <DetailField label="Issuer" value={authorityName(p.issuerId)} />
            <div className="py-1"><span className="text-xs text-ink-muted">Allowed Algorithms</span><AlgorithmSummary items={p.allowedAlgorithms} pqcOnly={underPqcOnly(p)} /></div>
            <div className="py-1"><span className="text-xs text-ink-muted">Allowed EKUs</span><CeilingList noun="EKU" raw={parseListField(p.allowedEKUs ?? p.allowedEkus)} items={canonicalizeUsages(parseListField(p.allowedEKUs ?? p.allowedEkus), ekuCatalog.options, ekuCatalog.aliases).map(ekuCatalog.label)} /></div>
            <DetailField label="Max Path Length" value={p.maxPathLength != null ? String(p.maxPathLength) : undefined} />
            <DrawerUsedBy type="signing" id={spId(p)} />
            <p className="text-[11px] text-ink-muted pt-3">Open the full page for all settings or to edit.</p>
        </div>
    );

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="signing" />}
                tableId="signing-profiles"
                title="Signing Profiles"
                findable
                rows={visibleProfiles}
                rowKey={(p) => p.id || p.signingProfileId || p.name}
                loading={loading}
                error={error}
                empty="No signing profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="signing-profiles"
                renderDrawer={drawer}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/signing/${spId(p)}`}
            />
            </TablePage>
            {del.modal}
        </div>
    );
};

/* ─── SSH Signing Profiles Tab ─── */
const SshSigningProfilesTab: React.FC<{ newDisabled: string | null; header: React.ReactNode }> = ({ newDisabled, header }) => {
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [caKeys, setCaKeys] = useState<any[]>([]);
    // An SSH signing profile belongs to the SSH CA its key belongs to; a CA scope keeps that CA's
    // profiles and any with no key yet. The server narrows the list to the scope by that rule
    // (caId), and the list is still filtered here: the server places a profile by the keys the
    // database holds, this by the keys the caller can list, and what is shown stays the narrower
    // of the two.
    const { inScope, cas, caQuery, scope } = useScope();
    const currentScope = scopeKey(scope);
    const visibleProfiles = rowsInScope(profiles, (p) => sshSigningProfileCaRef(p, caKeys), cas, inScope, { keepUnbound: true });

    // The profiles and the keys that place them arrive together, so a narrowed list never shows
    // before the keys it is narrowed by. Only the newest load writes.
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>(`/api/v1/admin/ssh/profiles/signing${caQuery()}`),
            apiGet<any>('/api/v1/admin/ssh/ca-keys').catch(() => null),
        ])
            .then(([data, keys]) => {
                if (!current()) return;
                setProfiles(Array.isArray(data) ? data : []);
                if (keys) setCaKeys(Array.isArray(keys) ? keys : []);
            })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };
    const del = useProfileDelete('ssh-signing', (id) => `/api/v1/admin/ssh/profiles/signing/${id}`, StepUpOps.DeleteSshProfile, load);

    // Reload on every scope switch; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const caKeyName = (id: string) => caKeys.find(k => k.id === id)?.name || id;

    const columns: DataTableColumn<any>[] = [
        { key: 'name', header: 'Name', ...SSH_SIGNING_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name, render: (p) => <span className="text-ink font-medium truncate">{p.name}</span> },
        {
            key: 'allows', header: 'Allows', ...SSH_SIGNING_PROFILE_COLUMN_SIZES.allows, truncate: false,
            exportValue: (p) => [p.allowUserCerts ? 'User' : null, p.allowHostCerts ? 'Host' : null].filter(Boolean).join(', '),
            render: (p) => (
                <span className="flex gap-1">
                    {p.allowUserCerts && <Tag label="User" />}
                    {p.allowHostCerts && <Tag label="Host" />}
                    {!p.allowUserCerts && !p.allowHostCerts && <span className="text-xs text-ink-muted">-</span>}
                </span>
            ),
        },
        { key: 'caKey', header: 'CA Key', ...SSH_SIGNING_PROFILE_COLUMN_SIZES.caKey, exportValue: (p) => caKeyName(p.sshCaKeyId), render: (p) => <span className="text-xs text-ink-muted truncate">{caKeyName(p.sshCaKeyId)}</span> },
        { key: 'validity', header: 'Max Validity', ...SSH_SIGNING_PROFILE_COLUMN_SIZES.validity, exportValue: (p) => hoursText(p.maxValidityHours), render: (p) => <span className="text-xs text-ink-muted">{hoursText(p.maxValidityHours)}</span> },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => del.ask(rows[0], rows[0].id) },
    ];

    const drawer = (p: any) => (
        <div className="text-sm">
            <DetailField label="Name" value={p.name} />
            <DetailField label="Description" value={p.description} />
            <DetailField label="SSH CA Key" value={caKeyName(p.sshCaKeyId)} />
            <DetailField label="Max Validity" value={hoursText(p.maxValidityHours)} />
            <DetailField label="Allow User Certs" value={p.allowUserCerts ? 'Yes' : 'No'} />
            <DetailField label="Allow Host Certs" value={p.allowHostCerts ? 'Yes' : 'No'} />
            <DetailField label="Force Command" value={p.forceCommand || 'None'} />
            <div className="py-1"><span className="text-xs text-ink-muted">Default Extensions</span><BadgeList items={p.defaultExtensions} /></div>
            <DrawerUsedBy type="ssh-signing" id={p.id} />
            <p className="text-[11px] text-ink-muted pt-3">Open the full page to view all settings or edit.</p>
        </div>
    );

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="ssh-signing" disabledReason={newDisabled} />}
                tableId="ssh-signing-profiles"
                title="SSH Signing Profiles"
                findable
                rows={visibleProfiles}
                rowKey={(p) => p.id}
                loading={loading}
                error={error}
                empty="No SSH signing profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="ssh-signing-profiles"
                renderDrawer={drawer}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/ssh-signing/${p.id}`}
            />
            </TablePage>
            {del.modal}
        </div>
    );
};

/* ─── SSH Cert Profiles Tab ─── */
const SshCertProfilesTab: React.FC<{ newDisabled: string | null; header: React.ReactNode }> = ({ newDisabled, header }) => {
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // An SSH cert profile names no CA, so a CA scope keeps every one, as it keeps unbound
    // certificate profiles; a space scope shows the SSH sentence instead (see SshScoped). The
    // scope goes to the server, which applies that rule. Only the newest load writes.
    const { caQuery, scope } = useScope();
    const currentScope = scopeKey(scope);
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/ssh/profiles/cert${caQuery()}`)
            .then((data) => { if (current()) setProfiles(Array.isArray(data) ? data : []); })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };
    const del = useProfileDelete('ssh-cert', (id) => `/api/v1/admin/ssh/profiles/cert/${id}`, StepUpOps.DeleteSshProfile, load);

    // Reload on every scope switch; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const columns: DataTableColumn<any>[] = [
        { key: 'name', header: 'Name', ...SSH_CERT_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name, render: (p) => <span className="text-ink font-medium truncate">{p.name}</span> },
        { key: 'certificateType', header: 'Type', ...SSH_CERT_PROFILE_COLUMN_SIZES.certificateType, truncate: false, headerTitle: 'The certificate type the profile is for: user, host, or either.', exportValue: (p) => profileTypeLabel(p.certificateType), render: (p) => <Tag label={profileTypeLabel(p.certificateType)} /> },
        { key: 'maxPrincipals', header: 'Most login names', ...SSH_CERT_PROFILE_COLUMN_SIZES.maxPrincipals, exportValue: (p) => (p.maxPrincipals ?? ''), render: (p) => <span className="text-xs text-ink-muted">{p.maxPrincipals}</span> },
        { key: 'validity', header: 'Max Validity', ...SSH_CERT_PROFILE_COLUMN_SIZES.validity, exportValue: (p) => hoursText(p.maxValidityHours), render: (p) => <span className="text-xs text-ink-muted">{hoursText(p.maxValidityHours)}</span> },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => del.ask(rows[0], rows[0].id) },
    ];

    const drawer = (p: any) => (
        <div className="text-sm">
            <DetailField label="Name" value={p.name} />
            <DetailField label="Description" value={p.description} />
            <DetailField label="Certificate type" value={profileTypeLabel(p.certificateType)} />
            <DetailField label="Most login names" value={String(p.maxPrincipals)} />
            <DetailField label="Max Validity" value={hoursText(p.maxValidityHours)} />
            <div className="py-1"><span className="text-xs text-ink-muted">Allowed Extensions</span><CeilingList items={p.allowedExtensions} noun="extension" /></div>
            <div className="py-1"><span className="text-xs text-ink-muted">Required Extensions</span><BadgeList items={p.requiredExtensions} /></div>
            <DrawerUsedBy type="ssh-cert" id={p.id} />
            <p className="text-[11px] text-ink-muted pt-3">Open the full page to view the login name patterns or edit.</p>
        </div>
    );

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="ssh-cert" disabledReason={newDisabled} />}
                tableId="ssh-cert-profiles"
                title="SSH Cert Profiles"
                findable
                rows={profiles}
                rowKey={(p) => p.id}
                loading={loading}
                error={error}
                empty="No SSH cert profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="ssh-cert-profiles"
                renderDrawer={drawer}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/ssh-cert/${p.id}`}
            />
            </TablePage>
            {del.modal}
        </div>
    );
};

/* ─── SSH Request Profiles Tab ─── */
const SshRequestProfilesTab: React.FC<{ newDisabled: string | null; header: React.ReactNode }> = ({ newDisabled, header }) => {
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [signingProfiles, setSigningProfiles] = useState<any[]>([]);
    const [certProfiles, setCertProfiles] = useState<any[]>([]);
    const [authorities, setAuthorities] = useState<any[]>([]);
    // An SSH request profile belongs to the SSH CA it is bound to; a CA scope keeps that CA's and
    // the "Any CA" ones. The server narrows the list to the scope by exactly that rule (caId): a
    // profile names its CA by id and the scope's CA is one the caller holds, so there is nothing
    // left to filter here.
    const { caQuery, scope } = useScope();
    const currentScope = scopeKey(scope);

    // Only the newest load writes, so a reload after a delete, or for a scope already left,
    // cannot be overtaken by an older one.
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        apiGet<any>(`/api/v1/admin/ssh/profiles/request${caQuery()}`)
            .then((data) => { if (current()) setProfiles(Array.isArray(data) ? data : []); })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };
    const del = useProfileDelete('ssh-request', (id) => `/api/v1/admin/ssh/profiles/request/${id}`, StepUpOps.DeleteSshProfile, load);
    const { can } = useAuth();
    const systemCaManage = can(Capabilities.CaManage);

    // Reload on every scope switch; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    // The names the columns resolve ids to: every profile and CA, whatever the scope.
    useEffect(() => {
        apiGet<any>('/api/v1/admin/ssh/profiles/signing')
            .then((data) => setSigningProfiles(Array.isArray(data) ? data : []))
            .catch(() => {});
        apiGet<any>('/api/v1/admin/ssh/profiles/cert')
            .then((data) => setCertProfiles(Array.isArray(data) ? data : []))
            .catch(() => {});
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => setAuthorities(Array.isArray(data) ? data : (data.items || data.authorities || [])))
            .catch(() => {});
    }, []);

    const caName = (caId: string) => {
        const a = authorities.find((x) => caRowId(x) === caId);
        return a ? (a.name || a.commonName || caId) : caId;
    };

    const columns: DataTableColumn<any>[] = [
        { key: 'name', header: 'Name', ...SSH_REQUEST_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name, render: (p) => <span className="text-ink font-medium truncate">{p.name}</span> },
        { key: 'certificateType', header: 'Type', ...SSH_REQUEST_PROFILE_COLUMN_SIZES.certificateType, truncate: false, headerTitle: 'The certificate type the profile is for: user, host, or either.', exportValue: (p) => profileTypeLabel(p.certificateType), render: (p) => <Tag label={profileTypeLabel(p.certificateType)} /> },
        { key: 'approval', header: 'Approval', ...SSH_REQUEST_PROFILE_COLUMN_SIZES.approval, truncate: false, exportValue: (p) => (p.requireApproval ? 'Required' : 'Auto'), render: (p) => <Tag label={p.requireApproval ? 'Required' : 'Auto'} /> },
        { key: 'caScope', header: 'CA Scope', ...SSH_REQUEST_PROFILE_COLUMN_SIZES.caScope, exportValue: (p) => (p.certificateAuthorityId ? caName(p.certificateAuthorityId) : 'Any CA'), render: (p) => <span className="text-xs text-ink-muted truncate">{p.certificateAuthorityId ? caName(p.certificateAuthorityId) : 'Any CA'}</span> },
        { key: 'validity', header: 'Max Validity', ...SSH_REQUEST_PROFILE_COLUMN_SIZES.validity, exportValue: (p) => hoursText(p.maxValidityHours), render: (p) => <span className="text-xs text-ink-muted">{hoursText(p.maxValidityHours)}</span> },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => del.ask(rows[0], rows[0].id), enabledFor: (p) => mayChangeProfile(isUnboundRequestProfile(p), systemCaManage) },
    ];

    const resolveNames = (idsJson: any, items: any[]) => parseJsonArray(idsJson).map((id) => items.find((i) => i.id === id)?.name || id);

    const drawer = (p: any) => {
        const sps = resolveNames(p.allowedSshSigningProfileIds, signingProfiles);
        const cps = resolveNames(p.allowedSshCertProfileIds, certProfiles);
        return (
            <div className="text-sm">
                <DetailField label="Name" value={p.name} />
                <DetailField label="Description" value={p.description} />
                <DetailField label="CA Scope" value={p.certificateAuthorityId ? caName(p.certificateAuthorityId) : 'Any CA'} />
                <DetailField label="Certificate type" value={profileTypeLabel(p.certificateType)} />
                <DetailField label="Require Approval" value={p.requireApproval ? 'Yes' : 'No'} />
                <DetailField label="Max Validity" value={hoursText(p.maxValidityHours)} />
                <DetailField label="Allowed Signing Profiles" value={sps.length ? sps.join(', ') : 'Any'} />
                <DetailField label="Allowed Cert Profiles" value={cps.length ? cps.join(', ') : 'Any'} />
                <DrawerUsedBy type="ssh-request" id={p.id} />
                <p className="text-[11px] text-ink-muted pt-3">Open the full page to edit.</p>
            </div>
        );
    };

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="ssh-request" disabledReason={newDisabled} />}
                tableId="ssh-request-profiles"
                title="SSH Request Profiles"
                findable
                rows={profiles}
                rowKey={(p) => p.id}
                loading={loading}
                error={error}
                empty="No SSH request profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="ssh-request-profiles"
                renderDrawer={drawer}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/ssh-request/${p.id}`}
            />
            </TablePage>
            {del.modal}
        </div>
    );
};

/**
 * The SSH tab under the console's scope: SSH CAs belong to the instance, so under a scope
 * confined to a space it says so in place of the lists, as the other SSH tabs do. Leaving the
 * space remounts the list, which loads afresh. `header` is the page's heading and tabs, shown
 * above the sentence; the list shows it itself.
 */
const SshScoped: React.FC<{ header: React.ReactNode; children: React.ReactNode }> = ({ header, children }) => {
    const { scope } = useScope();
    const sentence = sshScopeSentence(scope);
    return sentence ? <>{header}<SshScopeSentence text={sentence} /></> : <>{children}</>;
};

/** The second tab row (Certificate, Signing, Request): smaller than the X.509 / SSH row above it, as a panel's own tabs are. */
const subTabButton = (active: boolean) =>
    `px-3 py-1.5 text-xs font-medium transition-colors border-b-2 whitespace-nowrap ${active ? 'text-accent-ink border-accent' : 'text-ink-muted border-transparent hover:text-ink'}`;

/* ─── Profiles Page ─── */
/// <summary>
/// The Profiles page: X.509 and SSH tabs, and inside each the Certificate, Signing and Request
/// profiles. The address carries both (`?tab=SSH&profile=Signing`); an old address naming one of
/// the six former tabs is rewritten to the new one. While the instance is in PQC Only mode the
/// SSH tab says so and its "+ New" is disabled.
/// </summary>
const ProfileManagement: React.FC = () => {
    const [searchParams, setSearchParams] = useSearchParams();
    const type = profileTypeFromSearch(searchParams);
    const { kind, tab } = PROFILE_TYPES[type];
    const { state: pqcOnly } = usePqcOnlyState();
    const sshBlocked = sshBlockedByPqcOnly(pqcOnly);

    // An old address (?tab=Signing Profiles) is rewritten, so the tabs and the address agree.
    useEffect(() => {
        if (isLegacyProfileSearch(searchParams))
            setSearchParams(profileListSearch(kind, tab), { replace: true });
    }, [searchParams]); // eslint-disable-line react-hooks/exhaustive-deps

    const show = (nextKind: KindTab, nextTab: ProfileKindTab) => setSearchParams(profileListSearch(nextKind, nextTab), { replace: true });
    const newDisabled = sshBlocked ? PQC_ONLY_SSH_PROFILE_REASON : null;
    const shown = profileTypeOf(kind, tab);

    // Each tab is one table card; the heading, the tabs and the PQC Only notice are laid out with
    // it (TablePage), so they move with the centered table.
    const header = (<>
            <div className="space-y-1">
                <h1 className="text-xl font-semibold text-ink">Profiles</h1>
                <p className="text-sm text-ink-muted max-w-3xl">{PROFILES_FIT_TOGETHER}</p>
            </div>

            {/* The kind tabs, and under them, indented and smaller, the profile tabs of that kind. */}
            <div className="space-y-2">
                <KindTabStrip tabs={KIND_TABS} active={kind} onChange={(k) => show(k, tab)} />
                <div data-tour="profiles-tabs" role="tablist" aria-label="Profile type" className="tab-strip ml-4">
                    {PROFILE_KINDS.map((t) => (
                        <button key={t} type="button" role="tab" aria-selected={tab === t} onClick={() => show(kind, t)} className={subTabButton(tab === t)}>{t}</button>
                    ))}
                </div>
            </div>
            {kind === 'SSH' && sshBlocked && <InlineNotice notice={PQC_ONLY_W12} severity="warning" />}
    </>);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {shown === 'cert' && <CertProfilesTab header={header} />}
            {shown === 'signing' && <SigningProfilesTab header={header} />}
            {shown === 'request' && <RequestProfilesTab header={header} />}
            {shown === 'ssh-signing' && <SshScoped header={header}><SshSigningProfilesTab newDisabled={newDisabled} header={header} /></SshScoped>}
            {shown === 'ssh-cert' && <SshScoped header={header}><SshCertProfilesTab newDisabled={newDisabled} header={header} /></SshScoped>}
            {shown === 'ssh-request' && <SshScoped header={header}><SshRequestProfilesTab newDisabled={newDisabled} header={header} /></SshScoped>}
        </div>
    );
};

export default ProfileManagement;
