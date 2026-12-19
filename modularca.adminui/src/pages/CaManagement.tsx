import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { isApiError } from '@shared-auth/api/problem';
import { actionButton } from '@shared/components/actionButtons';
import { apiGet, apiPostWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { scopeLabel } from '../scope';
import { useAuth } from '../context/AuthContext';
import { can, canAtSpace, canUseSshTab, consoleCas, spacesOf } from '../authz';
import { CA_MANAGE_SPACE } from '../gates';
import { KindTabStrip, useKindTabs } from '../components/KindTabs';
import { SshCaKeysTab } from './SshCertificates';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { caKey } from './CaDetail';
import { Capabilities, StepUpOps } from '@shared/generated';
import { FieldHint, InfoButton, InfoField, InfoPanel, inputClass, labelClass } from '@shared/components/forms';
import { NEW_CA_FIELD_EXPLANATIONS } from '../fieldExplanations';
import { CEREMONY_UNKNOWN_HINT, INSTANCE_SCOPE, ceremonyRequiredFor, createCaButtonLabel } from './caCreation';
import { CA_RSA_FLOOR_HINT, CA_RSA_KEY_SIZES } from './tighterDefaults';
import { algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';
import type { DefaultKeyFamilyName } from '@shared/keyFamily';
import { caKeyAlgorithmGroups, hasKeySize, keyAlgorithmHints, newCaKeyDefault, requestedKeySize } from './caKeyChoice';
import { validityNotes } from './caRenewal';
import { type CeremonyRefusal, readCeremonyRefusal } from './ceremonyRefusal';
import { candidateSetKey, reconcileParent } from './caParent';
import { CeremonyRefusalNotice } from '../components/CeremonyRefusalNotice';
import { NameConstraintsEditor, type NameConstraintsValue } from '@shared/components/NameConstraintsEditor';
import { nameConstraintRowsInvalid, nameConstraintRowsToList } from '@shared/generalNames';
import { ocspBadgeTitle, ocspStatus } from './ocspReadiness';
import { listDate } from './listDisplay';
import { advisoriesOf } from './protocolAdvisories';
import { servedProtocolsText } from './caDetailTabs';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { publicBaseUrlProblem, publicBaseUrlWarning } from './serviceUrlRules';
import { isInPqcOnly, pqcChainClassical, pqcOnlyN5, pqcOnlyW6 } from './pqcOnly';
import { isPqcOnlyCaKey } from '@shared/pqcOnly';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import type { CardSpec } from '@shared/cardLayout';
import { CA_COLUMN_SIZES, authoritiesBlockSets } from './listPageLayout';

/** The CA list's space column was keyed 'tenant' before 0.4.0; a stored layout carries over. Remove in 0.5. */
const RENAMED_CA_COLUMNS = { tenant: 'space' };

/** What the Space column and the drawer show for a CA that belongs to no space. */
const INSTANCE_CA_LABEL = 'Instance';
const INSTANCE_CA_TITLE = 'This CA belongs to the instance, not to a space.';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/**
 * Whether a CA can be the parent of a new intermediate, as far as the list tells: a root, and not
 * the system signing CA, which signs keystore entries only. An intermediate's certificate carries
 * path length 0, so a CA under it would not be trusted. The server refuses both; leaving them out
 * of the list spares the failed attempt.
 */
function maySignCa(ca: any): boolean {
    const type = (ca.type || ca.caType || '').toLowerCase();
    return type.includes('root') && (ca.label || '').toLowerCase() !== 'system-signing-ca';
}

function caTypeBadge(ca: any): { status: 'active' | 'pending' | 'disabled'; label: string } {
    const t = (ca.type || ca.caType || '').toLowerCase();
    if (t.includes('root')) return { status: 'active', label: 'Root' };
    if (t.includes('intermediate')) return { status: 'pending', label: 'Intermediate' };
    return { status: 'disabled', label: 'Issuing' };
}

/**
 * The side panel of a CA row: what the row does not show (its OCSP state and why, the protocols
 * it serves, when its CRL is next due), then the CA's identity, and the way to its full page.
 * The CRL is read when the panel opens; a reader who may not see CRLs gets no line for it.
 */
const CaDrawer: React.FC<{ ca: any }> = ({ ca }) => {
    const cert = ca.certificate;
    const [crl, setCrl] = useState<{ nextUpdate?: string | null; crlNumber?: number | null } | null | undefined>(undefined);
    useEffect(() => {
        let active = true;
        if (ca.isSshCa || !ca.id) { setCrl(null); return; }
        apiGet<any[]>('/api/v1/admin/crl-schedules/current', { toast: false })
            .then((rows) => { if (active) setCrl((Array.isArray(rows) ? rows : []).find((r) => r.caId === ca.id && r.keyGeneration == null) ?? null); })
            .catch(() => { if (active) setCrl(null); });
        return () => { active = false; };
    }, [ca.id, ca.isSshCa]);
    const ocsp = ocspStatus(ca.ocspResponder);
    return (
        <div className="text-sm">
            <DetailField label="OCSP" value={ocsp ? (
                <span className="block">
                    <StatusBadge status={ocsp.status} label={ocsp.label} />
                    {ocspBadgeTitle(ca) && <span className="block text-ink-muted mt-1">{ocspBadgeTitle(ca)}</span>}
                </span>
            ) : 'Not served'} />
            <DetailField label="Protocols" value={servedProtocolsText(ca.protocolConfigs, (pc) => advisoriesOf(pc).length > 0)} />
            {crl !== null && <DetailField label="CRL Next Update" value={crl === undefined ? 'Loading…' : crl.nextUpdate ? listDate(crl.nextUpdate) : 'No CRL published yet'} />}
            <DetailField label="Label" value={ca.label} mono />
            <DetailField label="Type" value={caTypeBadge(ca).label} />
            <DetailField label="Status" value={ca.isEnabled ? 'Enabled' : 'Disabled'} />
            <DetailField label="Space" value={ca.spaceId ? ca.spaceName : INSTANCE_CA_LABEL} />
            <DetailField label="Default" value={ca.isDefault ? 'Yes' : 'No'} />
            {ca.keyAlgorithm && <DetailField label="Key Algorithm" value={isCompositeMlDsa(ca.keyAlgorithm) ? `${algorithmDisplay(ca.keyAlgorithm)}, experimental` : algorithmDisplay(ca.keyAlgorithm)} />}
            {cert && <DetailField label="Serial" value={displaySerial(cert.serialNumber)} mono />}
            {cert && <DetailField label="Not After" value={formatDate(cert.notAfter)} />}
            <p className="text-[11px] text-ink-muted pt-3">Open the full page for the certificate, each protocol's profiles and the service certificates.</p>
        </div>
    );
};

/**
 * The X.509 tab of Authorities: the certificate authorities and the form for a new one. `header`
 * is the page's heading and tabs, laid out with the table card so they move with it.
 */
const X509Authorities: React.FC<{ header: React.ReactNode; blockSets: readonly CardSpec[][] }> = ({ header, blockSets }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();

    // CA List state
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // Space state. `adminSpaces` is null until the system-admin space list answers, and stays
    // null when it is forbidden; the choices then come from the caller's own capabilities.
    const [adminSpaces, setAdminSpaces] = useState<any[] | null>(null);
    const [spacesError, setSpacesError] = useState<NoticeInput | null>(null);
    const [instanceCeremony, setInstanceCeremony] = useState<boolean | null>(null);
    const [formSpace, setFormSpace] = useState('');

    // Create CA form state
    const [createExpanded, setCreateExpanded] = useState(false);
    const [formCaType, setFormCaType] = useState<'root' | 'intermediate'>('intermediate');
    const [formCN, setFormCN] = useState('');
    const [formOrg, setFormOrg] = useState('');
    const [formOU, setFormOU] = useState('');
    const [formL, setFormL] = useState('');
    const [formST, setFormST] = useState('');
    const [formC, setFormC] = useState('');
    const [formKeyAlg, setFormKeyAlg] = useState('ECDSA');
    const [formKeySize, setFormKeySize] = useState('384');
    // The instance's default key family: it orders the selector and pre-selects the key until one is chosen.
    const [keyFamily, setKeyFamily] = useState<DefaultKeyFamilyName>('Classical');
    const keyChosen = React.useRef(false);
    const { state: pqcOnly } = usePqcOnlyState();
    const [formValidityYears, setFormValidityYears] = useState('10');
    const [formParentCa, setFormParentCa] = useState('');
    const [formLabel, setFormLabel] = useState('');
    const [formCertProfile, setFormCertProfile] = useState('');
    const [caCertProfiles, setCaCertProfiles] = useState<any[]>([]);
    const [formPublicBaseUrl, setFormPublicBaseUrl] = useState('');
    const [createLoading, setCreateLoading] = useState(false);
    const [createError, setCreateError] = useState<NoticeInput | null>(null);
    // The create was refused because nobody else could approve its ceremony; shown with next steps.
    const [createRefusal, setCreateRefusal] = useState<CeremonyRefusal | null>(null);
    const [createSuccess, setCreateSuccess] = useState<string | null>(null);
    // The two explanations that belong to a row of buttons and not to a labelled field.
    const [caTypeInfoOpen, setCaTypeInfoOpen] = useState(false);
    const caTypeInfoId = React.useId();
    const [ceremonyInfoOpen, setCeremonyInfoOpen] = useState(false);
    const ceremonyInfoId = React.useId();

    // Name constraints, as typed rows; sent as List<string> of TYPE:value.
    const [nameConstraints, setNameConstraints] = useState<NameConstraintsValue>({ permitted: [], excluded: [] });
    const nameConstraintsInvalid = nameConstraintRowsInvalid(nameConstraints.permitted) || nameConstraintRowsInvalid(nameConstraints.excluded);
    const permittedList = nameConstraintRowsToList(nameConstraints.permitted);
    const excludedList = nameConstraintRowsToList(nameConstraints.excluded);

    const flattenCas = (cas: any[]): any[] => {
        const result: any[] = [];
        for (const ca of cas) {
            result.push(ca);
            if (ca.children && ca.children.length > 0) {
                result.push(...flattenCas(ca.children));
            }
        }
        return result;
    };

    const { caId: scopeCaId, spaceId: scopeSpaceId, inScope, scope } = useScope();
    const { capabilities } = useAuth();
    const isSystemAdmin = can(capabilities, Capabilities.SystemManage);
    /** System-scoped ca.manage may create in any space and under any parent, as the server allows. */
    const managesAllSpaces = isSystemAdmin || can(capabilities, Capabilities.CaManage);
    /**
     * The spaces the caller may create a CA in. The space list endpoint is system-admin only, so
     * a system operator's and a space administrator's choices come from their capabilities.
     */
    const creatableSpaces: Array<{ id: string; name: string }> = adminSpaces
        ? adminSpaces.filter(t => t.isEnabled)
        : spacesOf(capabilities).filter(t => canAtSpace(capabilities, Capabilities.CaManage, t.id));
    const canCreateCa = managesAllSpaces || creatableSpaces.length > 0;
    const targetCeremony = ceremonyRequiredFor(formSpace, { instance: instanceCeremony, spaces: adminSpaces ?? [] });

    /** The subtree rooted at the scoped CA, so a single-CA scope shows that CA and what it issued. */
    const subtreeOf = (list: any[], id: string): any | null => {
        for (const ca of list) {
            if ((ca.id || ca.caId) === id) return ca;
            const found = ca.children?.length ? subtreeOf(ca.children, id) : null;
            if (found) return found;
        }
        return null;
    };

    // Only the newest load writes: a slow answer for a scope already left is dropped.
    const authorityLoads = useLatestRequest();
    const caProfileLoads = useLatestRequest();
    const loadAuthorities = () => {
        const current = authorityLoads.begin();
        setLoading(true);
        setError(null);
        apiGet<any>('/api/v1/admin/authorities/hierarchy')
            .then((data) => {
                if (!current()) return;
                const all = Array.isArray(data) ? data : (data.items || data.authorities || []);
                const scoped = scopeCaId ? subtreeOf(all, scopeCaId) : null;
                const items = scopeCaId
                    ? (scoped ? [scoped] : [])
                    : scopeSpaceId ? all.filter((root: any) => inScope(root.id || root.caId)) : all;
                setAuthorities(items);
                const flat = flattenCas(items);
                if (flat.length > 0 && !formParentCa) {
                    setFormParentCa(flat[0].id || flat[0].certificateId || flat[0].name || '');
                }
                setLoading(false);
            })
            .catch((err) => {
                if (!current()) return;
                // A space administrator whose space has no CA yet is refused the list (it needs a
                // CA to be scoped to); there is nothing to list, and the create panel still works.
                if (isApiError(err) && err.status === 403 && consoleCas(capabilities).length === 0) setAuthorities([]);
                else setError(errorNotice(err, 'Failed to load authorities'));
                setLoading(false);
            });
    };

    useEffect(() => {
        if (!managesAllSpaces) return;
        let cancelled = false;
        setSpacesError(null);
        apiGet<any>('/api/v1/admin/spaces')
            .then(data => { if (!cancelled) setAdminSpaces(Array.isArray(data) ? data : data.items || []); })
            .catch((err) => {
                if (cancelled) return;
                setAdminSpaces(null);
                if (!(isApiError(err) && err.status === 403)) setSpacesError(errorNotice(err, 'Failed to load spaces'));
            });
        // The instance's ceremony policy only labels the button; unknown falls back to a hint.
        apiGet<any>('/api/v1/admin/security-policy')
            .then(p => { if (!cancelled) setInstanceCeremony(typeof p?.requireKeyCeremony === 'boolean' ? p.requireKeyCeremony : null); })
            .catch(() => { if (!cancelled) setInstanceCeremony(null); });
        return () => { cancelled = true; };
    }, [managesAllSpaces]);

    // Unanswered or refused, the panel keeps the classical default it starts with. Asked again for
    // the chosen scope, whose PQC Only mode makes the default post-quantum; a classical key already
    // chosen is then replaced, since the server refuses it there.
    useEffect(() => {
        let cancelled = false;
        const query = formSpace === INSTANCE_SCOPE ? '?scope=instance' : formSpace ? `?spaceId=${encodeURIComponent(formSpace)}` : '';
        apiGet<any>(`/api/v1/admin/authorities/key-defaults${query}`)
            .then((answer) => {
                if (cancelled) return;
                const preselected = newCaKeyDefault(answer);
                setKeyFamily(preselected.family);
                if (!keyChosen.current || (answer?.pqcOnly === true && !isPqcOnlyCaKey(formKeyAlg))) {
                    setFormKeyAlg(preselected.algorithm);
                    setFormKeySize(preselected.keySize);
                }
            })
            .catch(() => { /* the classical default stands */ });
        return () => { cancelled = true; };
    }, [formSpace]); // eslint-disable-line react-hooks/exhaustive-deps

    // A space administrator of one space has nothing to choose; a system administrator picks.
    useEffect(() => {
        if (!formSpace && creatableSpaces.length === 1) setFormSpace(creatableSpaces[0].id);
    }, [formSpace, creatableSpaces.length]); // eslint-disable-line react-hooks/exhaustive-deps

    useEffect(() => {
        loadAuthorities();
        const current = caProfileLoads.begin();
        apiGet<any>('/api/v1/admin/cert-profiles?isCaProfile=true')
            .then(data => {
                if (!current()) return;
                const items = Array.isArray(data) ? data : (data.items || []);
                setCaCertProfiles(items);
                if (items.length > 0 && !formCertProfile) setFormCertProfile(items[0].id);
            })
            .catch(() => {});
    }, [scopeCaId, scopeSpaceId]); // eslint-disable-line react-hooks/exhaustive-deps

    const allCasFlat = flattenCas(authorities);
    /**
     * Parents the caller may sign under: any CA for a system-scoped holder, otherwise the chosen
     * space's own CAs and any CA they hold ca.manage on. Mirrors CaCreationAccess on the server.
     */
    const parentKey = (ca: any) => ca.id || ca.certificateId || ca.name;
    const parentCandidates = allCasFlat.filter((ca) => maySignCa(ca)
        && (managesAllSpaces || (!!formSpace && ca.spaceId === formSpace) || can(capabilities, Capabilities.CaManage, ca.id)));

    // Keyed on WHICH CAs are candidates, not how many (see reconcileParent).
    const parentCandidateKeys: string[] = parentCandidates.map(parentKey);
    const parentCandidateSet = candidateSetKey(parentCandidateKeys);
    useEffect(() => {
        const next = reconcileParent(parentCandidateKeys, formParentCa);
        if (next !== formParentCa) setFormParentCa(next);
    }, [formSpace, parentCandidateSet]); // eslint-disable-line react-hooks/exhaustive-deps

    /**
     * The chosen parent's remaining life in years, so the validity field can warn before the
     * server truncates or rejects a child that would outlive its issuer. `null` when no parent
     * applies (a root) or the parent carries no expiry we can read.
     */
    const selectedParent = formCaType === 'intermediate' ? parentCandidates.find((ca) => parentKey(ca) === formParentCa) : undefined;
    const parentNotAfter: string | undefined = selectedParent?.certificate?.notAfter || selectedParent?.notAfter;
    const parentYearsLeft: number | null = parentNotAfter && !Number.isNaN(new Date(parentNotAfter).getTime())
        ? (new Date(parentNotAfter).getTime() - Date.now()) / (365.25 * 24 * 60 * 60 * 1000)
        : null;
    const targetScope = formSpace === INSTANCE_SCOPE ? null : formSpace || undefined;
    const scopeInPqcOnly = targetScope !== undefined && isInPqcOnly(pqcOnly, targetScope);
    const parentInPqcOnly = !!selectedParent && isInPqcOnly(pqcOnly, selectedParent.spaceId ?? null);
    const parentChainClassical = !!selectedParent && (scopeInPqcOnly || parentInPqcOnly)
        && pqcChainClassical(allCasFlat, selectedParent.id || selectedParent.caId);
    const requestedYears = parseInt(formValidityYears, 10);
    const outlivesParent = parentYearsLeft !== null && !Number.isNaN(requestedYears) && requestedYears > parentYearsLeft;

    const handleCreateCa = async () => {
        if (!formSpace) {
            setCreateError('Please select a space.');
            return;
        }
        if (!formCN.trim()) {
            setCreateError('Common Name is required.');
            return;
        }
        if (formCaType === 'intermediate' && !formParentCa) {
            setCreateError('Parent CA is required for intermediate CAs.');
            return;
        }
        // Never sign under a parent the form is not showing.
        if (formCaType === 'intermediate' && !selectedParent) {
            setCreateError('The selected parent CA is not available in the current scope. Choose the parent again.');
            return;
        }
        setCreateLoading(true);
        setCreateError(null);
        setCreateRefusal(null);
        setCreateSuccess(null);

        try {
            const endpoint = formCaType === 'root'
                ? '/api/v1/admin/authorities/create-root'
                : '/api/v1/admin/authorities/create-intermediate';

            // The server refuses a create that names no scope: a space, or the instance explicitly.
            const body: any = {
                ...(formSpace === INSTANCE_SCOPE ? { scope: 'instance' } : { spaceId: formSpace }),
                subjectCN: formCN,
                subjectO: formOrg || undefined,
                subjectOU: formOU || undefined,
                subjectL: formL || undefined,
                subjectST: formST || undefined,
                subjectC: formC || undefined,
                keyAlgorithm: formKeyAlg,
                keySize: requestedKeySize(formKeyAlg, formKeySize),
                validityYears: parseInt(formValidityYears, 10),
                label: formLabel || undefined,
                certProfileId: formCertProfile || undefined,
                publicBaseUrl: formPublicBaseUrl || undefined,
                nameConstraintsPermitted: permittedList.length > 0 ? permittedList : null,
                nameConstraintsExcluded: excludedList.length > 0 ? excludedList : null,
            };

            if (formCaType === 'intermediate') {
                body.parentCaId = formParentCa;
            }

            const result = await apiPostWithMfa<any>(endpoint, body, requireStepUp, StepUpOps.CreateCa);

            if (result?.requiresCeremony) {
                showToast('info', result.message || 'A key ceremony has been created and requires approval before execution.');
                setCreateSuccess(result.message || `Key ceremony created. ${result.requiredApprovals || 0} approval(s) required. View it in Key Ceremonies.`);
                // Don't clear the form — user may want to review what was submitted
                return;
            }

            setCreateSuccess(`${formCaType === 'root' ? 'Root' : 'Intermediate'} CA created successfully. ${result.message || ''}`);
            setFormCN('');
            setFormLabel('');
            setFormOrg('');
            setFormOU('');
            setFormL('');
            setFormST('');
            setFormC('');
            setNameConstraints({ permitted: [], excluded: [] });
            loadAuthorities();
        } catch (err: any) {
            // Nobody else could approve the ceremony: say so here, with the way out.
            const refusal = readCeremonyRefusal(err);
            if (refusal) setCreateRefusal(refusal);
            else setCreateError(errorNotice(err, 'Failed to create CA'));
        } finally {
            setCreateLoading(false);
        }
    };


    const caColumns: DataTableColumn<any>[] = [
        { key: 'type', header: 'Type', ...CA_COLUMN_SIZES.type, card: 'fact', truncate: false, exportValue: (ca) => caTypeBadge(ca).label, render: (ca) => { const b = caTypeBadge(ca); return <Tag label={b.label} />; } },
        { key: 'name', header: 'Name', ...CA_COLUMN_SIZES.name, card: 'title', truncate: false, exportValue: (ca) => ca.name || ca.subjectDN, render: (ca) => <span className="text-ink truncate">{ca.name || ca.subjectDN}</span> },
        { key: 'space', header: 'Space', ...CA_COLUMN_SIZES.space, exportValue: (ca) => (ca.spaceId ? ca.spaceName || '' : INSTANCE_CA_LABEL),
            render: (ca) => (ca.spaceId
                ? <span className="text-xs text-ink-muted truncate">{ca.spaceName || '-'}</span>
                : <span className="text-xs text-ink-faint truncate" title={INSTANCE_CA_TITLE}>{INSTANCE_CA_LABEL}</span>) },
        { key: 'key', header: 'Key', ...CA_COLUMN_SIZES.key, exportValue: (ca) => algorithmDisplay(ca.keyAlgorithm) || '',
            render: (ca) => <span className="text-xs text-ink-muted truncate" title={algorithmDisplay(ca.keyAlgorithm) || undefined}>{algorithmDisplay(ca.keyAlgorithm) || '-'}</span> },
        // Wire name is `isEnabled` (AdminCaController projects ca.IsEnabled). Reading `ca.enabled`
        // meant `undefined !== false` — every CA, including disabled ones, rendered as Enabled.
        { key: 'status', header: 'Status', ...CA_COLUMN_SIZES.status, card: 'status', truncate: false, exportValue: (ca) => (ca.isEnabled ? 'Enabled' : 'Disabled'), render: (ca) => <StatusBadge status={ca.isEnabled ? 'enabled' : 'disabled'} label={ca.isEnabled ? 'Enabled' : 'Disabled'} /> },
        { key: 'ocsp', header: 'OCSP', ...CA_COLUMN_SIZES.ocsp, truncate: false,
            exportValue: (ca) => ocspStatus(ca.ocspResponder)?.label ?? '',
            render: (ca) => {
                const s = ocspStatus(ca.ocspResponder);
                return s
                    ? <span title={ocspBadgeTitle(ca) ?? undefined}><StatusBadge status={s.status} label={s.label} /></span>
                    : <span className="text-xs text-ink-muted">-</span>;
            } },
        { key: 'children', header: 'Children', ...CA_COLUMN_SIZES.children, exportValue: (ca) => (ca.children?.length || 0), render: (ca) => <span className="text-xs text-ink-muted">{ca.children?.length || 0}</span> },
        { key: 'expires', header: 'Expires', ...CA_COLUMN_SIZES.expires, card: 'fact', exportValue: (ca) => formatDate(ca.certificate?.notAfter || ca.notAfter),
            render: (ca) => <span className="text-xs text-ink-muted" title={formatDate(ca.certificate?.notAfter || ca.notAfter)}>{listDate(ca.certificate?.notAfter || ca.notAfter)}</span> },
    ];

    return (
        <div className="space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading, the tabs and the form above it (TablePage). */}
            <TablePage ask={tableAskWidth(caColumns, { open: true, tick: true })} blockSets={blockSets} header={(<>
            {header}
            {canCreateCa && createExpanded && (
            <div className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="px-4 py-3 flex items-center justify-between gap-2 bg-sunken">
                    <h3 className="text-sm font-semibold text-ink">New certificate authority</h3>
                    <button type="button" onClick={() => setCreateExpanded(false)} className={actionButton}>Close</button>
                </div>
                    <div className="p-4 border-t border-line space-y-4">
                        {spacesError && <InlineNotice notice={spacesError} />}
                        {/* Space Selector */}
                        <InfoField label="Space *" name={NEW_CA_FIELD_EXPLANATIONS.space.title} htmlFor="new-ca-space" info={NEW_CA_FIELD_EXPLANATIONS.space.text}>
                            <select id="new-ca-space" value={formSpace} onChange={(e) => setFormSpace(e.target.value)} className={inputClass}>
                                <option value="">-- Select Space --</option>
                                {managesAllSpaces && <option value={INSTANCE_SCOPE}>Instance (no space)</option>}
                                {creatableSpaces.map(t => (
                                    <option key={t.id} value={t.id}>{t.name}</option>
                                ))}
                            </select>
                        </InfoField>
                        {scopeInPqcOnly && <InlineNotice notice={pqcOnlyN5(targetScope === null)} severity="info" />}

                        {/* CA Type Toggle: one (i) for the pair, its explanation under the row. */}
                        <div>
                            <div className="flex items-center gap-2">
                                {isSystemAdmin && (
                                <button
                                    onClick={() => { setFormCaType('root'); setFormValidityYears('25'); }}
                                    className={`px-4 py-1.5 text-xs font-semibold rounded transition-colors ${formCaType === 'root' ? 'bg-accent text-on-accent' : 'bg-sunken text-ink-muted hover:bg-hover'}`}
                                >
                                    Root CA
                                </button>
                                )}
                                <button
                                    onClick={() => { setFormCaType('intermediate'); setFormValidityYears('10'); }}
                                    className={`px-4 py-1.5 text-xs font-semibold rounded transition-colors ${formCaType === 'intermediate' ? 'bg-accent text-on-accent' : 'bg-sunken text-ink-muted hover:bg-hover'}`}
                                >
                                    Intermediate CA
                                </button>
                                <InfoButton name={NEW_CA_FIELD_EXPLANATIONS.caType.title} open={caTypeInfoOpen} onToggle={setCaTypeInfoOpen} panelId={caTypeInfoId} />
                            </div>
                            <InfoPanel id={caTypeInfoId} open={caTypeInfoOpen}>{NEW_CA_FIELD_EXPLANATIONS.caType.text}</InfoPanel>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                            <InfoField label="Common Name *" name={NEW_CA_FIELD_EXPLANATIONS.commonName.title} htmlFor="new-ca-common-name" info={NEW_CA_FIELD_EXPLANATIONS.commonName.text}>
                                <input id="new-ca-common-name" type="text" value={formCN} onChange={(e) => setFormCN(e.target.value)} placeholder={formCaType === 'root' ? 'My Root CA' : 'My Intermediate CA'} className={inputClass} />
                            </InfoField>
                            <div>
                                <label className={labelClass}>Organization</label>
                                <input type="text" value={formOrg} onChange={(e) => setFormOrg(e.target.value)} placeholder="Acme Corp" className={inputClass} />
                            </div>
                            <div>
                                <label className={labelClass}>Organizational Unit</label>
                                <input type="text" value={formOU} onChange={(e) => setFormOU(e.target.value)} placeholder="IT Security" className={inputClass} />
                            </div>
                            <div>
                                <label className={labelClass}>Locality</label>
                                <input type="text" value={formL} onChange={(e) => setFormL(e.target.value)} placeholder="San Francisco" className={inputClass} />
                            </div>
                            <div>
                                <label className={labelClass}>State</label>
                                <input type="text" value={formST} onChange={(e) => setFormST(e.target.value)} placeholder="California" className={inputClass} />
                            </div>
                            <div>
                                <label className={labelClass}>Country</label>
                                <input type="text" value={formC} onChange={(e) => setFormC(e.target.value)} placeholder="US" maxLength={2} className={inputClass} />
                            </div>
                            <InfoField label="Key Algorithm" htmlFor="new-ca-key-algorithm" info={NEW_CA_FIELD_EXPLANATIONS.keyAlgorithm.text}>
                                <select id="new-ca-key-algorithm" value={formKeyAlg} onChange={(e) => {
                                    // The size list changes with the algorithm, so the size follows it.
                                    keyChosen.current = true;
                                    setFormKeyAlg(e.target.value);
                                    if (e.target.value === 'RSA') setFormKeySize(CA_RSA_KEY_SIZES[0].value);
                                    else if (e.target.value === 'ECDSA') setFormKeySize('384');
                                }} className={inputClass}>
                                    {caKeyAlgorithmGroups(keyFamily, scopeInPqcOnly).map((group, i) => {
                                        const options = group.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>);
                                        return group.label
                                            ? <optgroup key={group.label} label={group.label}>{options}</optgroup>
                                            : <React.Fragment key={i}>{options}</React.Fragment>;
                                    })}
                                </select>
                                {keyAlgorithmHints(formKeyAlg).map((hint) => <FieldHint key={hint.text} tone={hint.tone}>{hint.text}</FieldHint>)}
                            </InfoField>
                            {hasKeySize(formKeyAlg) && (
                            <InfoField label="Key Size" htmlFor="new-ca-key-size" info={NEW_CA_FIELD_EXPLANATIONS.keySize.text}>
                                <select id="new-ca-key-size" value={formKeySize} onChange={(e) => setFormKeySize(e.target.value)} className={inputClass}>
                                    {formKeyAlg === 'RSA' ? (
                                        CA_RSA_KEY_SIZES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)
                                    ) : (
                                        <>
                                            <option value="256">P-256</option>
                                            <option value="384">P-384</option>
                                            <option value="521">P-521</option>
                                        </>
                                    )}
                                </select>
                                {formKeyAlg === 'RSA' && <FieldHint>{CA_RSA_FLOOR_HINT}</FieldHint>}
                                {formKeyAlg === 'RSA' && (formKeySize === '7680' || formKeySize === '8192') && (
                                    <p className="text-xs text-warn mt-1">
                                        ⚠ High-compute RSA: key generation may take 30 seconds or more.
                                    </p>
                                )}
                            </InfoField>
                            )}
                            <InfoField label="Validity (Years)" name={NEW_CA_FIELD_EXPLANATIONS.validity.title} htmlFor="new-ca-validity" info={NEW_CA_FIELD_EXPLANATIONS.validity.text}>
                                <input id="new-ca-validity" type="text" inputMode="numeric" value={formValidityYears} onChange={(e) => setFormValidityYears(e.target.value.replace(/\D/g, ''))} className={inputClass} aria-describedby="ca-validity-hint" />
                                {outlivesParent && parentNotAfter ? (
                                    <FieldHint id="ca-validity-hint" tone="warn">
                                        Longer than the parent has left: {selectedParent?.name || selectedParent?.subjectDN || 'the parent CA'} expires {formatDate(parentNotAfter)}, about {parentYearsLeft!.toFixed(1)} years from now. A CA certificate cannot be trusted past its issuer's expiry, so the effective life would be capped there (or the request refused). Shorten the validity or renew the parent first.
                                    </FieldHint>
                                ) : formCaType === 'intermediate' && parentNotAfter ? (
                                    <FieldHint id="ca-validity-hint">Parent expires {formatDate(parentNotAfter)}; this CA must not outlive it.</FieldHint>
                                ) : null}
                                {validityNotes(formCaType !== 'intermediate', requestedYears).map((note) => (
                                    <FieldHint key={note.reason} tone={note.severity === 'warning' ? 'warn' : 'info'}>{note.message}</FieldHint>
                                ))}
                            </InfoField>
                            <InfoField label="Label (permanent; made from the common name if empty)" name={NEW_CA_FIELD_EXPLANATIONS.label.title} htmlFor="new-ca-label" info={NEW_CA_FIELD_EXPLANATIONS.label.text}>
                                <input id="new-ca-label" type="text" value={formLabel} onChange={(e) => setFormLabel(e.target.value)} placeholder="my-intermediate-ca" className={inputClass} />
                            </InfoField>
                            {formCaType === 'intermediate' && (
                                <InfoField label="Parent CA *" name={NEW_CA_FIELD_EXPLANATIONS.parentCa.title} htmlFor="new-ca-parent" info={NEW_CA_FIELD_EXPLANATIONS.parentCa.text}>
                                    <select id="new-ca-parent" value={formParentCa} onChange={(e) => setFormParentCa(e.target.value)} className={inputClass}>
                                        {parentCandidates.length === 0 && <option value="">{formSpace ? 'No CA you may sign under in this space' : 'Select a space first'}</option>}
                                        {parentCandidates.map((ca) => {
                                            const id = parentKey(ca);
                                            return (
                                                <option key={id} value={id}>
                                                    {ca.name || ca.subjectDN}
                                                </option>
                                            );
                                        })}
                                    </select>
                                    {parentChainClassical && <InlineNotice notice={pqcOnlyW6(selectedParent?.name || selectedParent?.subjectDN || 'the parent CA')} severity="warning" className="mt-2" />}
                                </InfoField>
                            )}
                            <div>
                                <label className={labelClass}>CA Certificate Profile</label>
                                <select value={formCertProfile} onChange={(e) => setFormCertProfile(e.target.value)} className={inputClass}>
                                    {caCertProfiles.length === 0 && <option value="">No CA profiles available</option>}
                                    {caCertProfiles.map((p) => (
                                        <option key={p.id} value={p.id}>{p.name}</option>
                                    ))}
                                </select>
                            </div>
                        </div>

                        {/* Public Base URL — CDP/OCSP/AIA endpoints are auto-generated from this */}
                        <div className="border-t border-line pt-4 mt-2">
                            <span className="text-xs font-semibold text-ink-muted">Public Base URL</span>
                            <p className="mt-1 text-xs text-ink-muted">
                                The public host clients will use to fetch CRLs, OCSP responses, and the CA certificate (e.g.
                                <code className="mono"> http://path2.ca.example.com</code>). The program auto-appends the
                                standard short-URL paths at cert-build time to produce the CDP
                                (<code className="mono">/crl/{'{label}'}</code>), OCSP (<code className="mono">/ocsp</code>),
                                and AIA (<code className="mono">/ca/{'{label}'}</code>) extensions. Must be plain HTTP so
                                clients can fetch without a chicken-and-egg TLS validation problem. Leave empty to use
                                the parent CA's base URL or, without one, the one made from this instance's public domain.
                            </p>
                            <div className="mt-2">
                                <label className={labelClass}>Public Base URL</label>
                                <input type="text" value={formPublicBaseUrl} onChange={(e) => setFormPublicBaseUrl(e.target.value)} placeholder="http://path2.ca.example.com" className={inputClass} />
                                {(publicBaseUrlProblem(formPublicBaseUrl) ?? publicBaseUrlWarning(formPublicBaseUrl, 'inherit')) && (
                                    <FieldHint tone="warn">{publicBaseUrlProblem(formPublicBaseUrl) ?? publicBaseUrlWarning(formPublicBaseUrl, 'inherit')}</FieldHint>
                                )}
                            </div>
                        </div>

                        {/* Name Constraints: baked into the CA cert's NameConstraints extension and copied onto
                            the per-CA signing profile. The server checks them the same way before any ceremony. */}
                        <div className="border-t border-line pt-4 mt-2">
                            <span className="text-xs font-semibold text-ink-muted">Name Constraints</span>
                            <p className="mt-1 mb-2 text-xs text-ink-muted">
                                Restricts the names the new CA, and every CA below it, may issue for.
                            </p>
                            <NameConstraintsEditor idPrefix="create-ca-nc" permitted={nameConstraints.permitted} excluded={nameConstraints.excluded}
                                onChange={setNameConstraints} disabled={createLoading} />
                        </div>

                        {/* The (i) beside the button says what a key ceremony is; its explanation opens under the row. */}
                        <div>
                            <div className="flex items-center gap-4 flex-wrap">
                                <span className="inline-flex items-center gap-1">
                                    <button
                                        onClick={handleCreateCa}
                                        disabled={createLoading || !formCN.trim() || !formSpace || nameConstraintsInvalid}
                                        className="px-6 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                                    >
                                        {createCaButtonLabel(formCaType, targetCeremony, createLoading)}
                                    </button>
                                    <InfoButton name={NEW_CA_FIELD_EXPLANATIONS.keyCeremony.title} open={ceremonyInfoOpen} onToggle={setCeremonyInfoOpen} panelId={ceremonyInfoId} />
                                </span>
                                {formSpace && targetCeremony === null && <FieldHint>{CEREMONY_UNKNOWN_HINT}</FieldHint>}
                                {nameConstraintsInvalid && <FieldHint tone="warn">Fix the name constraints marked above to continue.</FieldHint>}
                            </div>
                            <InfoPanel id={ceremonyInfoId} open={ceremonyInfoOpen}>{NEW_CA_FIELD_EXPLANATIONS.keyCeremony.text}</InfoPanel>
                        </div>

                        {createRefusal && <CeremonyRefusalNotice refusal={createRefusal} />}
                        {createError && (
                            <div className="bg-crit-soft border border-crit/40 rounded p-3">
                                <InlineNotice notice={createError} variant="line" />
                            </div>
                        )}
                        {createSuccess && (
                            <div className="bg-ok-soft border border-ok/40 rounded p-3">
                                <p className="text-sm text-ok">{createSuccess}</p>
                            </div>
                        )}
                    </div>
            </div>
            )}
            </>)}>
            {/* A plain wrapper for the crash course to point at. */}
            <div data-tour="authorities-table">
            <DataTable<any>
                width="full"
                tableId="ca-list"
                renamedColumns={RENAMED_CA_COLUMNS}
                title="Certificate Authorities"
                findable
                toolbarAction={canCreateCa ? <NewButton what="certificate authority" open={createExpanded} onClick={() => setCreateExpanded(!createExpanded)} /> : undefined}
                rows={allCasFlat}
                rowKey={caKey}
                loading={loading}
                error={error}
                empty={consoleCas(capabilities).length === 0 && canCreateCa
                    ? 'No certificate authorities yet. Create the first one with + New.'
                    : scopeCaId || scopeSpaceId ? `No certificate authorities in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No certificate authorities found'}
                columns={caColumns}
                selectable
                exportFileName="certificate-authorities"
                renderDrawer={(ca) => <CaDrawer ca={ca} />}
                drawerTitle={(ca) => ca.name || ca.subjectDN}
                detailPath={(ca) => `/authorities/manage/${encodeURIComponent(caKey(ca))}`}
            />
            </div>
            </TablePage>
        </div>
    );
};

/**
 * The Authorities page: the X.509 certificate authorities, and on its SSH tab the SSH CA keys.
 * Each tab is shown only to who can use it: the X.509 tab to who may manage a CA in the scope,
 * the SSH tab to who may list the SSH CA keys or generate one.
 */
const CaManagement: React.FC = () => {
    const { scope, allows } = useScope();
    const { capabilities } = useAuth();
    const { tabs, active, setActive } = useKindTabs({ x509: allows(CA_MANAGE_SPACE), ssh: canUseSshTab(capabilities, 'keys') });
    // Each tab lays the heading and tabs out with its table card, in one block for both tabs, so
    // they keep their place when the tab changes.
    const blockSets = authoritiesBlockSets({ x509: tabs.includes('X.509'), ssh: tabs.includes('SSH') });
    const header = (
        <>
            <h1 className="text-xl font-semibold text-ink">Authorities</h1>
            <KindTabStrip tabs={tabs} active={active} onChange={setActive} />
        </>
    );
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {active === 'X.509' && <X509Authorities header={header} blockSets={blockSets} />}
            {active === 'SSH' && <SshCaKeysTab scope={scope} header={header} blockSets={blockSets} />}
            {active === null && header}
        </div>
    );
};

export default CaManagement;
