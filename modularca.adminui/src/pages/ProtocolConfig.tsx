import React, { useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { copyText } from '@shared/clipboard';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { GatedLink } from '../components/GatedLink';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import ProtocolDefaults from './ProtocolDefaults';
import { PROTOCOL_COLUMN_SIZES, protocolConfigCards } from './protocolConfigLayout';
import { CardLayout } from '@shared/components/CardLayout';
import { issuableCertProfiles, mayEditProtocolDefaults } from './protocolDefaultsModel';
import { useAuth } from '../context/AuthContext';
import { CERT_PROFILE_NOT_ALLOWED_ADVISORY, PROTOCOL_CANNOT_RUN, advisoriesOf, advisoryCode, classicalOnlyNotice, heldWords, protocolAdvisoryTitle, isBlockingAdvisory, openEnrollmentNotice, savedAdvisoryNotes, systemProfileNotice, type ProtocolAdvisory } from './protocolAdvisories';
import {
    ACME_CHALLENGE_OPTIONS, failedProfileLists, initialProtocolConfigState, itemsOf, protocolConfigReducer, saveTarget,
    settleProtocolConfigPage, shownConfigs, type PageList,
} from './protocolConfigLoad';
import {
    caIdOf, cellLabel, cellState, cellWords, defaultsSpace, flattenCas, hiddenProtocols, lacksRequestProfile, linkedProtocol,
    rowOf, takesProfiles, toTableCa, visibleProtocols, type CellState, type TableCa,
} from './protocolTable';
import {
    certProfilesFor, cmpSignerNotice, configRunState, designatedRequestProfileHint, designatedRequestProfiles, formChanged, formFromConfig, formProblem, groupRequestProfiles,
    approvalNotCollectableNotice, lacksRequestProfileInForm, leadCertProfile, missingAddressText, noRequestProfileNotice, pairStateOf, requestBody, requestProfileChoices,
    requestProfileLeads, requestProfilePairNotice, type ProtocolForm, type RequestProfileChoice,
} from './protocolSettingsForm';
import { requestProfileOptionLabel } from './requestProfileLabel';
import { PQC_ONLY_SCEP_DISABLED, isInPqcOnly } from './pqcOnly';

/**
 * The advisory for SCEP on an authority whose key is not RSA, written here for a protocol that
 * has no configuration row yet; a row that exists carries the sentence the server sent instead.
 * The client encrypts its request to the CA certificate with RSA key transport, the only
 * recipient type SCEP defines, so an ECDSA authority cannot serve it.
 */
const scepKeyAdvisory = (keyAlgorithm: string): ProtocolAdvisory => ({
    reason: 'ScepRequiresRsaKey',
    message: `SCEP cannot run on this CA: its key is ${keyAlgorithm}, and a SCEP client encrypts its `
        + 'certification request to the CA certificate using RSA key transport, the only recipient type '
        + 'SCEP defines. Serve SCEP from an RSA authority instead.',
});

/** How a cell's state is drawn: green when on, grey when off, PROTOCOL_CANNOT_RUN's color when on and unable to run. */
const CELL_BADGE: Record<CellState, 'enabled' | 'disabled' | typeof PROTOCOL_CANNOT_RUN.badge> = { on: 'enabled', off: 'disabled', cannotRun: PROTOCOL_CANNOT_RUN.badge };

/**
 * Protocol Configuration: a table of the CAs in the top-bar scope by protocol, where a cell opens
 * that protocol's settings for that CA below the table, and the defaults for CAs created from now
 * on behind their own button. The table's find box narrows the CAs.
 */
const ProtocolConfig: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { caId: scopeCaId, spaceId: scopeSpaceId, inScope, spaces } = useScope();
    const { capabilities } = useAuth();
    const [searchParams] = useSearchParams();
    const { state: pqcOnly } = usePqcOnlyState();
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    // Only the authority list failing leaves nothing to show; a failed profile list is reported
    // inline and locks its picker (see settleProtocolConfigPage).
    const [error, setError] = useState<NoticeInput | null>(null);
    const [configError, setConfigError] = useState<NoticeInput | null>(null);
    // The CA whose settings are open, its load, and the rows that arrived, held together so a
    // response or a save for a CA that is no longer open is dropped (see protocolConfigLoad.ts).
    const [configState, dispatchConfig] = useReducer(protocolConfigReducer, '', initialProtocolConfigState);
    const selectedCaId = configState.selectedCaId;
    const protocolConfigs = shownConfigs(configState);
    const [selectedProtocol, setSelectedProtocol] = useState<string | null>(null);
    const [showDefaults, setShowDefaults] = useState(false);
    // The rows each per-CA load returned, by CA: newer than the hierarchy for a CA opened or saved since.
    const [freshRows, setFreshRows] = useState<Record<string, any[]>>({});
    // Protocols this deployment serves at all. Null until the system says so, and it stays null
    // when the lookup fails, which shows every protocol: a page that hid protocols because one
    // unrelated request failed would read as a system that no longer has them.
    const [systemProtocols, setSystemProtocols] = useState<string[] | null>(null);
    // Each list keeps its failure rather than collapsing to an empty array, so a picker can tell
    // "no profiles" from "the profiles could not be read".
    const [signingProfileList, setSigningProfileList] = useState<PageList>({ ok: true, items: [] });
    const [certProfileList, setCertProfileList] = useState<PageList>({ ok: true, items: [] });
    const [requestProfileList, setRequestProfileList] = useState<PageList>({ ok: true, items: [] });
    const [saving, setSaving] = useState<string | null>(null);
    // The request profile each protocol defaults to, by scope ('' for the instance): the profile
    // designated for that protocol, listed first in its picker. A scope whose defaults the viewer
    // may not read gets an empty map, and the picker lists its profiles in one group.
    const [designatedByScope, setDesignatedByScope] = useState<Record<string, Record<string, string>>>({});
    const panelRef = useRef<HTMLDivElement>(null);

    // Which protocols the system feature flags leave switched on, from this page's own signed-in
    // endpoint: the anonymous instance information names no protocol.
    useEffect(() => {
        apiGet<any>('/api/v1/admin/protocol-configs/system-protocols')
            .then((info) => {
                const enabled = info?.enabledProtocols;
                if (Array.isArray(enabled)) setSystemProtocols(enabled.map((p: string) => String(p).toUpperCase()));
            })
            .catch(() => setSystemProtocols(null));
    }, []);

    useEffect(() => {
        setLoading(true);
        // Settled one by one: only the authority list failing hides the table.
        Promise.allSettled([
            apiGet<any>('/api/v1/admin/authorities/hierarchy'),
            apiGet<any>('/api/v1/admin/signing-profiles'),
            apiGet<any>('/api/v1/admin/cert-profiles'),
            apiGet<any>('/api/v1/admin/request-profiles'),
        ])
            .then((results) => {
                const page = settleProtocolConfigPage(results as [PromiseSettledResult<any>, PromiseSettledResult<any>, PromiseSettledResult<any>, PromiseSettledResult<any>]);
                setSigningProfileList(page.signingProfiles);
                setCertProfileList(page.certProfiles);
                setRequestProfileList(page.requestProfiles);
                if (!page.authorities.ok) setError(errorNotice(page.authorities.error, 'Could not load the certificate authorities.'));
                else setAuthorities(page.authorities.items);
                setLoading(false);
            });
    }, []);

    // Each answer is tagged with the CA it was asked for. The reducer drops one for a CA that is no
    // longer open, and the cleanup drops one this effect has moved on from, so a slow answer for
    // the previous CA can neither paint the form nor end the current load.
    useEffect(() => {
        if (!selectedCaId) return;
        const caId = selectedCaId;
        let cancelled = false;
        apiGet<any>(`/api/v1/admin/protocol-configs/${caId}`)
            .then((data) => {
                if (cancelled) return;
                const configs = Array.isArray(data) ? data : [];
                dispatchConfig({ type: 'loaded', caId, configs });
                setFreshRows((rows) => ({ ...rows, [caId]: configs }));
                setConfigError(null);
            })
            // A failed load must not show the protocol as not configured: that reads as a true
            // state and sends the operator to re-enable things that are fine.
            .catch((err) => {
                if (cancelled) return;
                dispatchConfig({ type: 'failed', caId });
                setConfigError(errorNotice(err, 'Could not load the protocol configuration for this CA.'));
            });
        return () => { cancelled = true; };
    }, [selectedCaId]);

    const allCas = useMemo(() => flattenCas(authorities), [authorities]);
    // The table's rows: the CAs in the top-bar scope. SSH CAs are not in the hierarchy.
    const tableCas = useMemo(
        () => allCas.filter((ca) => inScope(caIdOf(ca))).map((ca) => toTableCa(ca, freshRows[caIdOf(ca)])),
        [allCas, inScope, freshRows]);
    const protocols = visibleProtocols(systemProtocols);
    const hidden = hiddenProtocols(systemProtocols);

    /** Opens a protocol's settings for a CA, below the table. */
    const open = (caId: string, protocol: string) => {
        dispatchConfig({ type: 'select', caId });
        setSelectedProtocol(protocol);
        setShowDefaults(false);
    };
    const close = () => { dispatchConfig({ type: 'select', caId: '' }); setSelectedProtocol(null); };

    // A scope that leaves the open CA out closes its settings.
    useEffect(() => {
        if (selectedCaId && !inScope(selectedCaId)) close();
    }, [inScope]); // eslint-disable-line react-hooks/exhaustive-deps

    // A link that names a protocol (?protocol=MSAE) with the scope on one CA opens it, once.
    const linkOpened = useRef(false);
    useEffect(() => {
        if (linkOpened.current || loading || !scopeCaId) return;
        const protocol = linkedProtocol(searchParams.get('protocol'), protocols);
        if (protocol && tableCas.some((ca) => ca.id === scopeCaId)) { linkOpened.current = true; open(scopeCaId, protocol); }
    });

    // What was opened comes into view, its top at the top of the screen: below a long CA list it
    // would otherwise open out of sight. The chosen cell stays marked in the table.
    useEffect(() => {
        if ((selectedProtocol || showDefaults) && typeof panelRef.current?.scrollIntoView === 'function')
            panelRef.current.scrollIntoView({ block: 'start', behavior: 'smooth' });
    }, [selectedCaId, selectedProtocol, showDefaults]);

    const selectedCa = allCas.find((ca) => caIdOf(ca) === selectedCaId) ?? null;
    const selectedScope: string | null = selectedCa ? String(selectedCa.spaceId ?? '') : null;

    // The protocol defaults of the open CA's scope, once per scope.
    useEffect(() => {
        if (selectedScope === null || designatedByScope[selectedScope]) return;
        const scope = selectedScope;
        // A scope whose defaults the viewer may not read is not asked for; its picker lists its profiles in one group.
        if (!mayEditProtocolDefaults(capabilities, scope || null)) { setDesignatedByScope((m) => ({ ...m, [scope]: {} })); return; }
        apiGet<any>(`/api/v1/admin/protocol-defaults${scope ? `?spaceId=${encodeURIComponent(scope)}` : ''}`)
            .then((data) => setDesignatedByScope((m) => ({ ...m, [scope]: designatedRequestProfiles(data) })))
            .catch(() => setDesignatedByScope((m) => ({ ...m, [scope]: {} })));
    }, [selectedScope]); // eslint-disable-line react-hooks/exhaustive-deps
    const selectedTableCa = tableCas.find((ca) => ca.id === selectedCaId) ?? null;
    const defaults = defaultsSpace({ caId: scopeCaId, spaceId: scopeSpaceId }, tableCas);
    const defaultsSpaceName = defaults.spaceName ?? (defaults.spaceId ? spaces.find((s) => s.id === defaults.spaceId)?.name ?? null : null);
    // Defaults for New CAs is offered only to who may set them for the scope (a CA's own manager may not).
    const mayEditDefaults = mayEditProtocolDefaults(capabilities, defaults.spaceId);

    /**
     * Saves one protocol's form to the CA it was filled from. Refused while a load is in flight or
     * when that CA is no longer the one open, so the settings written are always the settings
     * shown, for the CA shown. The reload after the save is dropped if the CA changed meanwhile.
     */
    const handleSave = async (formCaId: string, protocol: string, form: ProtocolForm) => {
        const caId = saveTarget(configState, formCaId);
        if (!caId) {
            showToast('warning', `Nothing was saved: the ${protocol} settings shown are not loaded for this CA yet. Check them and save again.`);
            return;
        }
        setSaving(`${caId}:${protocol}`);
        try {
            const saved = await apiPutWithMfa<any>(`/api/v1/admin/protocol-configs/${caId}/${protocol}`, requestBody(protocol, form), requireStepUp, StepUpOps.UpdateProtocolConfig, caId);
            const notes = savedAdvisoryNotes(saved);
            if (notes.length > 0) showToast('warning', notes.join(' '));
            else showToast('success', `${protocol} settings saved.`);
            const data = await apiGet<any>(`/api/v1/admin/protocol-configs/${caId}`);
            const configs = Array.isArray(data) ? data : [];
            dispatchConfig({ type: 'loaded', caId, configs });
            setFreshRows((rows) => ({ ...rows, [caId]: configs }));
        } catch (err: any) {
            showToast('error', err.message || `Failed to update ${protocol} config`);
        } finally {
            setSaving(null);
        }
    };

    /** The inline notice for a profile list that failed, titled by which list it was; null when it loaded. */
    const profileListNotice = (name: string, picker: string, list: PageList): NoticeInput | null => {
        if (list.ok) return null;
        const notice = errorNotice(list.error, 'The request failed.');
        if (!notice) return null;
        return {
            ...notice,
            title: `Could not load the ${name}`,
            remediation: notice.remediation
                ?? `The ${picker} picker is locked and keeps each protocol's current choice; every other setting can still be changed and saved. Reload the page to try again.`,
        };
    };
    const listNotices = [
        profileListNotice('signing profiles', 'Signing Profile', signingProfileList),
        profileListNotice('certificate profiles', 'Certificate Profile', certProfileList),
        profileListNotice('request profiles', 'Request Profile', requestProfileList),
    ].filter((n): n is NoticeInput => n !== null);
    const profileFailures = failedProfileLists({ signingProfiles: signingProfileList, certProfiles: certProfileList, requestProfiles: requestProfileList });

    const columns: DataTableColumn<TableCa>[] = [
        { key: 'ca', header: 'CA', ...PROTOCOL_COLUMN_SIZES.ca, card: 'title', sortable: true, exportValue: (ca) => ca.name,
            render: (ca) => <span className="text-ink truncate">{ca.name}</span> },
        { key: 'space', header: 'Space', ...PROTOCOL_COLUMN_SIZES.space, sortable: true, exportValue: (ca) => ca.spaceName,
            render: (ca) => <span className="text-xs text-ink-muted truncate">{ca.spaceName || '-'}</span> },
        ...protocols.map((protocol): DataTableColumn<TableCa> => ({
            key: `protocol-${protocol}`, header: protocol, ...PROTOCOL_COLUMN_SIZES.protocol, truncate: false, card: 'fact',
            headerTitle: `Whether each CA runs ${protocol}. A cell opens its ${protocol} settings.`,
            sortValue: (ca) => ['cannotRun', 'on', 'off'].indexOf(cellState(ca, protocol)), sortable: true,
            exportValue: (ca) => cellWords(ca, protocol),
            render: (ca) => {
                const state = cellState(ca, protocol);
                const pressed = selectedCaId === ca.id && selectedProtocol === protocol;
                const label = cellLabel(ca, protocol);
                return (
                    <button type="button" aria-pressed={pressed} aria-label={label} title={label}
                        onClick={(e) => { e.stopPropagation(); open(ca.id, protocol); }}
                        className={`inline-flex flex-col items-start text-left rounded px-1 py-0.5 focus-visible:outline-2 focus-visible:outline-accent ${pressed ? 'bg-accent-soft ring-2 ring-accent' : 'hover:bg-hover'}`}>
                        <StatusBadge status={CELL_BADGE[state]} label={cellWords(ca, protocol)} />
                        {lacksRequestProfile(rowOf(ca, protocol)) && <span className="text-[10px] text-warn mt-0.5">No request profile</span>}
                    </button>
                );
            },
        })),
    ];

    const settingsCa = selectedTableCa ?? (selectedCa ? toTableCa(selectedCa, freshRows[selectedCaId]) : null);

    const panelOpen = (showDefaults && mayEditDefaults) || (!!selectedProtocol && !!settingsCa);
    const nodes: Record<string, React.ReactNode> = {
        table: (
            <DataTable<TableCa>
                tableId="protocol-configuration" width="full"
                title="CAs by Protocol"
                columns={columns}
                rows={error ? [] : tableCas}
                rowKey={(ca) => ca.id}
                loading={loading}
                error={error}
                findable
                empty={scopeCaId || scopeSpaceId ? 'No CA in this scope. Change the scope in the top bar to see others.' : 'No certificate authorities.'}
                sort={{ key: 'ca', dir: 'asc' }}
                exportFileName="protocol-configuration"
            />
        ),
        panel: (
            <div ref={panelRef}>
                {showDefaults && mayEditDefaults && (
                    <ProtocolDefaults
                        protocols={protocols}
                        spaceId={defaults.spaceId}
                        spaceName={defaultsSpaceName}
                        certProfiles={itemsOf(certProfileList)}
                        certProfilesFailed={!certProfileList.ok}
                        requestProfiles={itemsOf(requestProfileList)}
                        requestProfilesFailed={!requestProfileList.ok}
                        onClose={() => { setShowDefaults(false); setDesignatedByScope({}); }}
                    />
                )}
                {!showDefaults && selectedProtocol && settingsCa && (
                    <ProtocolSettings
                        key={`${selectedCaId}:${selectedProtocol}`}
                        ca={selectedCa}
                        tableCa={settingsCa}
                        protocol={selectedProtocol}
                        loading={configState.loading}
                        loadError={configState.failed ? configError : null}
                        config={(protocolConfigs ?? []).find((pc: any) => String(pc.protocol || '').toUpperCase() === selectedProtocol) ?? null}
                        loaded={!!protocolConfigs && !!configState.loaded}
                        onSave={(form) => handleSave(configState.loaded?.caId ?? '', selectedProtocol, form)}
                        onClose={close}
                        saving={saving === `${selectedCaId}:${selectedProtocol}`}
                        scepBlockedByPqcOnly={selectedProtocol === 'SCEP' && !!selectedCa && isInPqcOnly(pqcOnly, selectedCa.spaceId ?? null)}
                        signingProfiles={selectedCa?.certificateId ? itemsOf(signingProfileList).filter((p: any) => p.issuerId === selectedCa.certificateId) : []}
                        certProfiles={itemsOf(certProfileList)}
                        requestProfiles={requestProfileChoices(itemsOf(requestProfileList) as RequestProfileChoice[], selectedCaId)}
                        designatedRequestProfileIds={selectedScope !== null && designatedByScope[selectedScope]?.[selectedProtocol] ? [designatedByScope[selectedScope][selectedProtocol]] : []}
                        signingProfilesFailed={!signingProfileList.ok}
                        certProfilesFailed={!certProfileList.ok}
                        requestProfilesFailed={!requestProfileList.ok}
                    />
                )}
            </div>
        ),
    };

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* The table and the panel a cell opens, as two cards (protocolConfigLayout.ts); the heading and notices move with them. */}
            <CardLayout header={(<>
                <div className="flex flex-wrap items-center justify-between gap-3">
                    <h1 className="text-xl font-semibold text-ink">Protocol Configuration</h1>
                    {mayEditDefaults && (
                        <button type="button" onClick={() => { setShowDefaults(true); setSelectedProtocol(null); dispatchConfig({ type: 'select', caId: '' }); }}
                            aria-pressed={showDefaults} className={actionButton}>
                            Defaults for New CAs
                        </button>
                    )}
                </div>
                <p className="text-sm text-ink-muted max-w-3xl">
                    Which enrollment protocols each CA in scope serves. Select a cell to open that protocol&apos;s settings for the CA;
                    change the scope in the top bar, or find a CA in the table.
                </p>

                {hidden.length > 0 && protocols.length > 0 && (
                    <p className="text-xs text-ink-muted">
                        Not listed: {hidden.join(', ')}, disabled system-wide under{' '}
                        <GatedLink to="/settings?tab=Features" className="text-accent-ink hover:underline" otherwise="Settings, Features, which a system administrator changes">Settings, Features</GatedLink>.
                        Their configuration is kept and returns when the flag does.
                    </p>
                )}
                {!loading && !error && protocols.length === 0 && (
                    <InlineNotice
                        className="lg:w-1/2"
                        severity="info"
                        notice={{
                            title: 'No enrollment protocols are enabled on this system',
                            detail: 'Every protocol is switched off by its system feature flag, so there is nothing to configure here.',
                            remediation: 'Turn a protocol on under Settings, Features; the configuration it had is still there.',
                        }}
                    />
                )}
                {/* A profile list that failed: the page stays usable, and that list's picker is locked. */}
                {!loading && !error && profileFailures.length > 0 && listNotices.map((n, i) => <InlineNotice key={i} notice={n} className="lg:w-1/2" />)}
            </>)} cards={protocolConfigCards({ protocols: protocols.length, panel: panelOpen }).map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

interface ProtocolSettingsProps {
    /** The CA as the hierarchy reports it: its key, its certificate and its CMP signer. */
    ca: any;
    tableCa: TableCa;
    protocol: string;
    loading: boolean;
    loadError: NoticeInput | null;
    /** The protocol's configuration row on the CA, or null when it has none. */
    config: any;
    /** Whether the CA's configuration has arrived, so a missing row means "not configured". */
    loaded: boolean;
    onSave: (form: ProtocolForm) => void;
    onClose: () => void;
    saving: boolean;
    /** SCEP on a CA in a PQC Only scope: it cannot be turned on there (the server refuses with MCA-POL-004). */
    scepBlockedByPqcOnly: boolean;
    /** The signing profiles that issue from this CA's current certificate. */
    signingProfiles: any[];
    certProfiles: any[];
    /** The request profiles this CA may use: unbound ones and its own. */
    requestProfiles: RequestProfileChoice[];
    /** The request profiles designated for this protocol in the CA's scope, listed first. */
    designatedRequestProfileIds: string[];
    signingProfilesFailed: boolean;
    certProfilesFailed: boolean;
    requestProfilesFailed: boolean;
}

/**
 * One protocol's settings on one CA, in a card of the card layout (protocolConfigLayout.ts): what stops it at the
 * top, then the fields, each with the notice about it beneath, and Update once something changed.
 * The header tag says one state, Cannot run when it is on but blocked, as the table's cell does.
 */
const ProtocolSettings: React.FC<ProtocolSettingsProps> = ({
    ca, tableCa, protocol, loading, loadError, config, loaded, onSave, onClose, saving, scepBlockedByPqcOnly,
    signingProfiles, certProfiles, requestProfiles, designatedRequestProfileIds, signingProfilesFailed, certProfilesFailed, requestProfilesFailed,
}) => {
    const { showToast } = useToast();
    const initial = useMemo(() => formFromConfig(config), [config]);
    const [form, setForm] = useState<ProtocolForm>(initial);
    useEffect(() => { setForm(initial); }, [initial]);
    const set = (patch: Partial<ProtocolForm>) => setForm((f) => ({ ...f, ...patch }));

    const caKeyAlgorithm: string = ca?.keyAlgorithm || '';
    const advisories: ProtocolAdvisory[] = config
        ? advisoriesOf(config)
        : protocol === 'SCEP' && caKeyAlgorithm && caKeyAlgorithm.toUpperCase() !== 'RSA' ? [scepKeyAdvisory(caKeyAlgorithm)] : [];
    const issues = takesProfiles(protocol);
    const changed = formChanged(protocol, form, initial);
    const problem = formProblem(protocol, form);
    const canSave = !saving && !problem && (config ? changed : true);
    const chosenCert = certProfiles.find((p: any) => p.id === form.certProfileId);
    const systemProfile = systemProfileNotice({
        protocol,
        certProfileName: chosenCert?.name ?? (form.certProfileId ? config?.certProfileName : null),
        certProfileInfrastructure: chosenCert ? chosenCert.isInfrastructure === true : config?.certProfileInfrastructure,
    });
    const noRequestProfile = lacksRequestProfileInForm(protocol, form) ? noRequestProfileNotice(protocol) : null;
    // The request profile leads: the picker offers what it allows, and a pair it does not allow is advice, not a block.
    const issuable = issuableCertProfiles(certProfiles);
    const chosenRequest = requestProfiles.find((p) => p.id === form.requestProfileId) ?? null;
    const offeredCerts = certProfilesFor(protocol, issuable, chosenRequest);
    const approvalNotCollectable = form.enabled ? approvalNotCollectableNotice(protocol, chosenRequest) : null;
    const storedPair = form.certProfileId === initial.certProfileId && form.requestProfileId === initial.requestProfileId;
    // One state for the header tag and the notices' words: a protocol that cannot run is never said to issue.
    const runState = configRunState(config);
    const pairNotice = requestProfilePairNotice({
        protocol, certProfileId: form.certProfileId, requestProfile: chosenRequest, certProfiles,
        storedRefusal: storedPair ? config?.certProfileNotAllowed : null,
        stored: config, state: storedPair ? pairStateOf(runState) : 'unsaved',
    });
    // The stored pair's notice, beside Certificate Profile, names the profiles; the top one would repeat it.
    const shownAdvisories = storedPair && pairNotice ? advisories.filter((a) => a.reason !== CERT_PROFILE_NOT_ALLOWED_ADVISORY) : advisories;
    const requestGroups = groupRequestProfiles(requestProfiles, designatedRequestProfileIds);
    const requestOption = (p: RequestProfileChoice) => (
        <option key={p.id} value={p.id}>{requestProfileOptionLabel(p, { thisCa: !!p.certificateAuthorityId })}</option>
    );
    const chooseRequestProfile = (requestProfileId: string) => {
        const next = requestProfiles.find((p) => p.id === requestProfileId) ?? null;
        set({ requestProfileId, certProfileId: certProfilesFailed ? form.certProfileId : leadCertProfile(protocol, form.certProfileId, next, certProfilesFor(protocol, issuable, next)) });
    };
    const heldCert = certProfiles.find((p: any) => p.id === form.certProfileId);
    const cmp = protocol === 'CMP'
        ? cmpSignerNotice({ enabled: form.enabled, signerConfigured: config?.cmpSignerConfigured ?? !!ca?.cmpSigningCertificateId, carriesDigitalSignature: ca?.certificate?.carriesDigitalSignature })
        : null;
    const open = openEnrollmentNotice({ protocol, scepChallengeRequired: form.scepChallengeRequired });
    const address: string | null = config?.clientAddress ?? null;

    const copyAddress = async () => {
        if (address && await copyText(address)) showToast('success', `${protocol} address copied`);
        else showToast('error', 'Could not copy');
    };

    return (
        <section aria-labelledby="protocol-settings-heading" className="bg-raised border border-line rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-line flex flex-wrap items-center gap-x-3 gap-y-2">
                <h2 id="protocol-settings-heading" className="text-sm font-semibold text-ink">{protocol} on {tableCa.name}</h2>
                {loaded && (config
                    ? <StatusBadge status={CELL_BADGE[runState]} label={runState === 'cannotRun' ? heldWords(advisoriesOf(config)) : runState === 'on' ? 'Enabled' : 'Disabled'} />
                    : <StatusBadge status="disabled" label="Not Configured" />)}
                <button type="button" onClick={onClose} className={`${actionButton} ml-auto`}>Close</button>
            </div>
            <div className="p-4 space-y-4">
                {loading && <p className="text-sm text-ink-muted">Loading the protocol configuration...</p>}
                {loadError && <InlineNotice notice={loadError} />}
                {!loading && loaded && (
                    <>
                        {shownAdvisories.map((a) => isBlockingAdvisory(a) ? (
                            <InlineNotice key={a.reason} severity={PROTOCOL_CANNOT_RUN.severity}
                                notice={{ title: protocolAdvisoryTitle(protocol, a), detail: a.message, code: advisoryCode(a.reason) }} />
                        ) : (
                            <InlineNotice key={a.reason} severity="warning" notice={{ title: 'PQC Only applies to this CA', detail: a.message, code: advisoryCode(a.reason) }} />
                        ))}
                        {classicalOnlyNotice(protocol) && <InlineNotice severity="info" notice={classicalOnlyNotice(protocol)} />}

                        <div className="space-y-4">
                            <div>
                                <ToggleField label="Enabled" checked={form.enabled} onChange={(enabled) => set({ enabled })}
                                    disabled={scepBlockedByPqcOnly && !form.enabled && !config?.enabled} />
                                {scepBlockedByPqcOnly && <FieldHint tone="warn">{PQC_ONLY_SCEP_DISABLED}</FieldHint>}
                            </div>

                            {issues && (
                                <>
                                    <div>
                                        <label htmlFor="protocol-signing-profile" className={labelClass}>Signing Profile</label>
                                        {/* Locked while the list is unreadable: the saved choice is kept and sent back unchanged. */}
                                        <select id="protocol-signing-profile" value={form.signingProfileId} onChange={(e) => set({ signingProfileId: e.target.value })}
                                            className={inputClass} disabled={signingProfilesFailed}>
                                            <option value="">Not assigned</option>
                                            {signingProfilesFailed && form.signingProfileId && (
                                                <option value={form.signingProfileId}>{config?.signingProfileName || form.signingProfileId} (profile list unavailable)</option>
                                            )}
                                            {!signingProfilesFailed && form.signingProfileId && !signingProfiles.some((p: any) => p.id === form.signingProfileId) && (
                                                <option value={form.signingProfileId} disabled>{config?.signingProfileName || form.signingProfileId} (not this CA&apos;s; choose another)</option>
                                            )}
                                            {signingProfiles.map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                        </select>
                                    </div>
                                    <div>
                                        <label htmlFor="protocol-request-profile" className={labelClass}>Request Profile</label>
                                        <select id="protocol-request-profile" value={form.requestProfileId} onChange={(e) => chooseRequestProfile(e.target.value)}
                                            className={inputClass} disabled={requestProfilesFailed}>
                                            <option value="">None</option>
                                            {form.requestProfileId && !requestProfiles.some((p) => p.id === form.requestProfileId) && (
                                                <option value={form.requestProfileId}>
                                                    {config?.requestProfileName || form.requestProfileId}{requestProfilesFailed ? ' (profile list unavailable)' : ''}
                                                </option>
                                            )}
                                            {requestGroups.designated.length > 0 ? (
                                                <>
                                                    <optgroup label={`Designated for ${protocol}`}>{requestGroups.designated.map(requestOption)}</optgroup>
                                                    {requestGroups.others.length > 0 && <optgroup label="Other request profiles">{requestGroups.others.map(requestOption)}</optgroup>}
                                                </>
                                            ) : requestGroups.others.map(requestOption)}
                                        </select>
                                        <FieldHint>
                                            {protocol === 'MSAE'
                                                ? 'For requests that name no template; a template names its own.'
                                                : 'Its name rules and approval apply to every request this protocol takes. Choosing one selects its default certificate profile.'}
                                        </FieldHint>
                                        {requestGroups.designated.length > 0 && <FieldHint>{designatedRequestProfileHint(protocol)}</FieldHint>}
                                        {/* Next to the field it is about, and gone as soon as the setting is. */}
                                        {noRequestProfile && <InlineNotice className="mt-2" severity="warning" notice={noRequestProfile} />}
                                        {approvalNotCollectable && <InlineNotice className="mt-2" severity="warning" notice={approvalNotCollectable} />}
                                    </div>
                                    <div>
                                        <label htmlFor="protocol-cert-profile" className={labelClass}>Certificate Profile</label>
                                        <select id="protocol-cert-profile" value={form.certProfileId} onChange={(e) => set({ certProfileId: e.target.value })}
                                            className={inputClass} disabled={certProfilesFailed}>
                                            <option value="">Not assigned</option>
                                            {certProfilesFailed && form.certProfileId && (
                                                <option value={form.certProfileId}>{config?.certProfileName || form.certProfileId} (profile list unavailable)</option>
                                            )}
                                            {/* A profile not offered (infrastructure, or one the request profile does not allow) is kept, marked, until another is chosen. */}
                                            {!certProfilesFailed && heldCert && !offeredCerts.some((p: any) => p.id === heldCert.id) && (
                                                <option value={heldCert.id} disabled>
                                                    {heldCert.name} ({heldCert.isInfrastructure ? 'kept for the system' : 'not allowed by the request profile'}; choose another)
                                                </option>
                                            )}
                                            {offeredCerts.map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                        </select>
                                        {requestProfileLeads(protocol) && chosenRequest && (chosenRequest.designatedCertProfileIds?.length ?? 0) > 0 && (
                                            <FieldHint>Limited to the profiles the request profile allows.</FieldHint>
                                        )}
                                        {systemProfile && (
                                            <InlineNotice className="mt-2" severity="warning"
                                                notice={{ title: `${protocol} issues under a system profile`, detail: systemProfile.message, code: advisoryCode(systemProfile.reason) }} />
                                        )}
                                        {pairNotice && <InlineNotice className="mt-2" severity="warning" notice={pairNotice} />}
                                    </div>
                                </>
                            )}

                            <div>
                                <label htmlFor="protocol-client-address" className={labelClass}>Client Address</label>
                                {address ? (
                                    <div className="flex gap-2">
                                        <input id="protocol-client-address" readOnly value={address} className={`${inputClass} data-mono`} onFocus={(e) => e.currentTarget.select()} />
                                        <button type="button" onClick={copyAddress} className={actionButton} aria-label={`Copy the ${protocol} address`}>Copy</button>
                                    </div>
                                ) : (
                                    <input id="protocol-client-address" readOnly value={missingAddressText(protocol, !!config)} className={`${inputClass} text-ink-muted`} />
                                )}
                                {protocol === 'EST' && address && <FieldHint>A client that authenticates with its certificate uses the EST host name, when one is set.</FieldHint>}
                            </div>

                            <div className="border-t border-line pt-3 space-y-2">
                                <h3 className="label-caps">{protocol} Settings</h3>

                                {protocol === 'EST' && (
                                    <>
                                        <ToggleField label="Require Client Certificate" description="Clients must present a valid certificate for enrollment." checked={form.estRequireClientCert} onChange={(v) => set({ estRequireClientCert: v })} />
                                        <ToggleField label="HTTP Authentication" description="Accept HTTP Basic or bearer authentication for enrollment." checked={form.estHttpAuthEnabled} onChange={(v) => set({ estHttpAuthEnabled: v })} />
                                    </>
                                )}

                                {protocol === 'SCEP' && (
                                    <>
                                        <ToggleField label="Require Challenge Password" description="The CSR must include a challenge password for enrollment." checked={form.scepChallengeRequired} onChange={(v) => set({ scepChallengeRequired: v })} />
                                        {open && <InlineNotice severity="warning" notice={{ title: 'SCEP is open to anyone who can reach it', detail: open.message, code: advisoryCode(open.reason) }} />}
                                    </>
                                )}

                                {protocol === 'CMP' && (
                                    <>
                                        {cmp?.tone === 'warning' && <InlineNotice severity="warning" notice={{ title: cmp.title, detail: cmp.detail }} />}
                                        {cmp?.tone === 'muted' && <p className="text-xs text-ink-muted">{cmp.text}</p>}
                                        <ToggleField label="Require Signature Protection" description="Only signature-based protection is accepted (a client certificate is required). Off, PBMAC (shared secret) is accepted too." checked={form.cmpRequireSignature} onChange={(v) => set({ cmpRequireSignature: v })} />
                                        <FieldHint>
                                            PBMAC shared secrets are issued per client from{' '}
                                            <GatedLink to="/enrollment" className="text-accent-ink hover:underline">Enrollment Credentials</GatedLink>.
                                        </FieldHint>
                                    </>
                                )}

                                {protocol === 'ACME' && (
                                    <>
                                        <ToggleField label="Require External Account Binding" description="Accounts must provide an EAB key when they register (RFC 8555 section 7.3.4)." checked={form.acmeRequireEab} onChange={(v) => set({ acmeRequireEab: v })} />
                                        <ToggleField label="Allow Private Address Validation (HTTP-01)" description="Lets the http-01 validator reach RFC 1918, loopback and link-local addresses, and resolve names through the server's hosts file as well as DNS. Needed for an internal CA; leave it off for a public one." checked={form.acmeAllowPrivateAddressValidation} onChange={(v) => set({ acmeAllowPrivateAddressValidation: v })} />
                                        <fieldset>
                                            <legend className={labelClass}>Allowed Challenge Types</legend>
                                            <div className="flex gap-4 mt-1">
                                                {ACME_CHALLENGE_OPTIONS.map((ct) => (
                                                    <label key={ct} className="flex items-center gap-1.5 text-xs text-ink cursor-pointer">
                                                        <input type="checkbox" checked={form.acmeChallengeTypes.includes(ct)} className="w-3.5 h-3.5 accent-accent"
                                                            onChange={(e) => set({ acmeChallengeTypes: e.target.checked ? [...form.acmeChallengeTypes, ct] : form.acmeChallengeTypes.filter((t) => t !== ct) })} />
                                                        {ct}
                                                    </label>
                                                ))}
                                            </div>
                                        </fieldset>
                                    </>
                                )}

                                {protocol === 'OCSP' && <p className="text-xs text-ink-muted">OCSP responses are always signed, as RFC 6960 requires.</p>}

                                {protocol === 'MSAE' && (
                                    <>
                                        <ToggleField label="Username authentication" description="Accept the WS-Security UsernameToken (and HTTP Basic) a client configured for username authentication sends." checked={form.msaeAllowUsernameToken} onChange={(v) => set({ msaeAllowUsernameToken: v })} />
                                        <ToggleField label="Windows integrated authentication (Kerberos)" description="Accept tickets from the Active Directory forests bound to this CA's space, and challenge credential-less clients with 401. Needs a realm bound on the space page." checked={form.msaeAllowKerberos} onChange={(v) => set({ msaeAllowKerberos: v })} />
                                        <FieldHint>
                                            Authentication is only one prerequisite. <GatedLink to={`/authorities/windows/${tableCa.id}`} className="text-accent-ink hover:underline">Windows Autoenrollment</GatedLink> checks all of them for this CA.
                                        </FieldHint>
                                    </>
                                )}
                            </div>

                            {problem && <FieldHint tone="warn">{problem}</FieldHint>}
                            <div className="flex flex-wrap gap-2">
                                <button type="button" onClick={() => onSave(form)} disabled={!canSave} className={actionButtonPrimary}>
                                    {saving ? 'Saving...' : config ? 'Update' : 'Create Configuration'}
                                </button>
                                {config && changed && <button type="button" onClick={() => setForm(initial)} disabled={saving} className={actionButton}>Discard Changes</button>}
                            </div>
                        </div>
                    </>
                )}
            </div>
        </section>
    );
};

export default ProtocolConfig;
