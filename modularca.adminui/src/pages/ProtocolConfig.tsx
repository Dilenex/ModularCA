import React, { useState, useEffect, useReducer } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link } from 'react-router-dom';
import { Chevron } from '@shared/components/Chevron';
import { apiGet, apiPut, apiPutWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { StepUpOps } from '@shared/generated';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import ProtocolMap from './ProtocolMap';
import ProtocolDefaults from './ProtocolDefaults';
import { defaultsScope, issuableCertProfiles } from './protocolDefaultsModel';
import { NO_SPACE, caIdOf, filterCas, inSpace, spaceOptions, toMapCa } from './protocolMapModel';
import { advisoriesOf, classicalOnlyNotice, isBlockingAdvisory, openEnrollmentNotice, systemProfileNotice, type ProtocolAdvisory } from './protocolAdvisories';
import {
    failedProfileLists, initialProtocolConfigState, itemsOf, protocolConfigReducer, saveTarget, settleProtocolConfigPage,
    shownConfigs, type PageList, ACME_CHALLENGE_OPTIONS, servedChallengeTypes,
} from './protocolConfigLoad';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { PQC_ONLY_SCEP_DISABLED, isInPqcOnly } from './pqcOnly';

// MSAE is Windows autoenrollment (MS-WSTEP over HTTPS). Its own fields are the two authentication
// modes: username (WS-Security UsernameToken / HTTP Basic) and Kerberos, which needs a realm bound
// on the space page.
const PROTOCOLS = ['EST', 'SCEP', 'CMP', 'ACME', 'OCSP', 'MSAE'];

/**
 * The advisory for SCEP on an authority whose key is not RSA, written here for the card of a
 * protocol that has no configuration row yet; a row that exists carries the sentence the server
 * sent instead. Proven live: the client encrypts its request to the CA certificate with RSA key
 * transport, the only recipient type SCEP defines, so an ECDSA authority cannot serve it.
 */
const scepKeyAdvisory = (keyAlgorithm: string): ProtocolAdvisory => ({
    reason: 'ScepRequiresRsaKey',
    message: `SCEP cannot run on this CA: its key is ${keyAlgorithm}, and a SCEP client encrypts its `
        + 'certification request to the CA certificate using RSA key transport, the only recipient type '
        + 'SCEP defines. Serve SCEP from an RSA authority instead.',
});

const ProtocolConfig: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    // The authority list failing leaves nothing to select, so its error replaces the selector. A
    // failed configuration load for one CA does not: that error shows inline below the selector,
    // which stays usable so the operator can switch to another CA. Neither does a failed profile
    // list: it shows inline and locks its picker (see settleProtocolConfigPage).
    const [error, setError] = useState<NoticeInput | null>(null);
    const [configError, setConfigError] = useState<NoticeInput | null>(null);
    const { caId: scopeCaId, spaceId: scopeSpaceId } = useScope();
    const { state: pqcOnly } = usePqcOnlyState();
    // The selected CA, its load, and the rows that arrived, held together so a response or a save
    // for a CA that is no longer selected is dropped (see protocolConfigLoad.ts).
    const [configState, dispatchConfig] = useReducer(protocolConfigReducer, scopeCaId ?? '', initialProtocolConfigState);
    const selectedCaId = configState.selectedCaId;
    const configLoading = configState.loading;
    const protocolConfigs = shownConfigs(configState);
    // Follow the sidebar scope: picking a CA there selects it here too.
    useEffect(() => {
        if (scopeCaId) { dispatchConfig({ type: 'select', caId: scopeCaId }); setExpandedProtocol(null); }
    }, [scopeCaId]);
    // The selected protocol: its node in the map is pressed, and with a CA selected its card is open.
    const [expandedProtocol, setExpandedProtocol] = useState<string | null>(null);
    // The Space dropdown narrows the map's CA column. It follows a space picked in the top-bar
    // scope, as the CA selection follows a CA picked there, and can then be changed here.
    const [spaceFilter, setSpaceFilter] = useState<string>(scopeSpaceId ?? '');
    useEffect(() => { setSpaceFilter(scopeSpaceId ?? ''); }, [scopeSpaceId]);
    const [caFilter, setCaFilter] = useState('');
    // The rows each per-CA load returned, by CA. The map reads every CA's protocols from the
    // authority hierarchy; these are newer than it for a CA that was opened or saved since.
    const [freshRows, setFreshRows] = useState<Record<string, any[]>>({});
    // Protocols this deployment serves at all. Null until the system says so, and it stays null
    // when the lookup fails, which shows every protocol: a page that hid protocols because one
    // unrelated request failed would read as a system that no longer has them.
    const [systemProtocols, setSystemProtocols] = useState<string[] | null>(null);
    // Each list keeps its failure rather than collapsing to an empty array, so a picker can tell
    // "no profiles" from "the profiles could not be read".
    const [signingProfileList, setSigningProfileList] = useState<PageList>({ ok: true, items: [] });
    const [certProfileList, setCertProfileList] = useState<PageList>({ ok: true, items: [] });
    const signingProfiles = itemsOf(signingProfileList);
    const certProfiles = itemsOf(certProfileList);
    const [saving, setSaving] = useState<string | null>(null);

    const flattenCas = (cas: any[]): any[] => {
        const result: any[] = [];
        for (const ca of cas) {
            // Hide the System Signing CA — it never serves enrollment protocols.
            if ((ca.label || '').toLowerCase() === 'system-signing-ca') {
                if (ca.children && ca.children.length > 0) result.push(...flattenCas(ca.children));
                continue;
            }
            result.push(ca);
            if (ca.children && ca.children.length > 0) {
                result.push(...flattenCas(ca.children));
            }
        }
        return result;
    };

    // Which protocols the system feature flags leave switched on, so a protocol disabled
    // system-wide is not offered for configuration here. Read from this page's own signed-in
    // endpoint: the anonymous instance information no longer names any protocol.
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
        // Settled one by one: only the authority list failing hides the selector.
        Promise.allSettled([
            apiGet<any>('/api/v1/admin/authorities/hierarchy'),
            apiGet<any>('/api/v1/admin/signing-profiles'),
            apiGet<any>('/api/v1/admin/cert-profiles'),
        ])
            .then((results) => {
                const page = settleProtocolConfigPage(results);
                setSigningProfileList(page.signingProfiles);
                setCertProfileList(page.certProfiles);
                if (!page.authorities.ok) {
                    setError(errorNotice(page.authorities.error, 'Could not load the certificate authorities.'));
                    setLoading(false);
                    return;
                }
                // No CA is selected for the reader: the page opens on the map's overview of every
                // CA, unless the console scope names a CA.
                setAuthorities(page.authorities.items);
                setLoading(false);
            });
    }, []);

    // Each answer is tagged with the CA it was asked for. The reducer drops one for a CA that is no
    // longer selected, and the cleanup drops one this effect has moved on from, so a slow answer
    // for the previous CA can neither paint the form nor end the current load.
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
            // A failed load must not paint every protocol "Not Configured": that reads as a true
            // state and sends the operator to re-enable things that are fine. No cards are shown.
            .catch((err) => {
                if (cancelled) return;
                dispatchConfig({ type: 'failed', caId });
                setConfigError(errorNotice(err, 'Could not load the protocol configuration for this CA.'));
            });
        return () => { cancelled = true; };
    }, [selectedCaId]);

    const allCasFlat = flattenCas(authorities);
    const selectedCa = allCasFlat.find((ca) => (ca.id || ca.certificateId || ca.name) === selectedCaId) || null;
    const selectedCaInPqcOnly = !!selectedCa && isInPqcOnly(pqcOnly, selectedCa.spaceId ?? null);

    // The map's CAs. The hierarchy has no SSH CAs in it (they are managed under SSH, and these
    // protocols are X.509 only), so there are none to leave out here.
    const mapCas = allCasFlat.map((ca) => toMapCa(ca, freshRows[caIdOf(ca)]));
    const selectedMapCa = mapCas.find((ca) => ca.id === selectedCaId) ?? null;
    const { spaces: spaceChoices, hasUnspaced } = spaceOptions(mapCas);
    const listedCas = filterCas(mapCas, spaceFilter, caFilter);
    // The CA dropdown offers the CAs of the chosen space, and the selected CA whatever its space.
    const dropdownCas = mapCas.filter((ca) => inSpace(ca, spaceFilter) || ca.id === selectedCaId);

    /** Selects a CA, from the map or the dropdown; an empty id deselects. The selected protocol is kept, so its card opens for the new CA. */
    const selectCa = (caId: string) => dispatchConfig({ type: 'select', caId });
    /** Narrows the CAs to one space. A selected CA of another space is deselected with it. */
    const chooseSpace = (value: string) => {
        setSpaceFilter(value);
        if (selectedMapCa && !inSpace(selectedMapCa, value)) selectCa('');
    };
    const clearSelection = () => { selectCa(''); setExpandedProtocol(null); };
    // The scope of the defaults shown for a protocol selected alone: the space the dropdown names, else the instance.
    const defaultsSpaceId = defaultsScope(spaceFilter);
    const caKeyAlgorithm: string = selectedCa?.keyAlgorithm || '';
    // Only the selected CA's own signing profiles: the API refuses any other.
    const caSigningProfiles = selectedCa?.certificateId
        ? signingProfiles.filter((p: any) => p.issuerId === selectedCa.certificateId)
        : [];

    // A protocol disabled system-wide is refused at the edge, so it is not listed here either.
    const visibleProtocols = systemProtocols
        ? PROTOCOLS.filter((p) => systemProtocols.includes(p))
        : PROTOCOLS;
    const hiddenProtocols = PROTOCOLS.filter((p) => !visibleProtocols.includes(p));

    /**
     * What is wrong with this protocol on this CA: the advisories the server attached to a
     * configured row, or the one we can tell without a row, SCEP on a non-RSA authority.
     */
    const advisoriesFor = (protocol: string, config: any): ProtocolAdvisory[] => {
        if (config) return advisoriesOf(config);
        if (protocol === 'SCEP' && caKeyAlgorithm && caKeyAlgorithm.toUpperCase() !== 'RSA')
            return [scepKeyAdvisory(caKeyAlgorithm)];
        return [];
    };

    const getProtocolConfig = (protocol: string): any | null => {
        return (protocolConfigs ?? []).find(
            (pc: any) => (pc.protocol || '').toUpperCase() === protocol.toUpperCase()
        ) || null;
    };

    /**
     * Saves one protocol's form to the CA it was filled from. Refused while a load is in flight or
     * when that CA is no longer the one selected, so the settings written are always the settings
     * shown, for the CA shown. The reload after the save is dropped if the CA changed meanwhile.
     *
     * @param formCaId The CA whose configuration filled the card being saved.
     */
    const handleSave = async (formCaId: string, protocol: string, updates: any) => {
        const caId = saveTarget(configState, formCaId);
        if (!caId) {
            showToast('warning', `Nothing was saved: the ${protocol} settings shown are not loaded for the selected CA yet. Check them and save again.`);
            return;
        }
        setSaving(`${caId}:${protocol}`);
        try {
            const saved = await apiPutWithMfa<any>(`/api/v1/admin/protocol-configs/${caId}/${protocol}`, updates, requireStepUp, StepUpOps.UpdateProtocolConfig, caId);
            const notes: string[] = Array.isArray(saved?.advisories) ? saved.advisories.filter((a: unknown) => typeof a === 'string') : [];
            if (notes.length > 0) showToast('warning', notes.join(' '));
            const data = await apiGet<any>(`/api/v1/admin/protocol-configs/${caId}`);
            const configs = Array.isArray(data) ? data : [];
            dispatchConfig({ type: 'loaded', caId, configs });
            // The map shows the change too.
            setFreshRows((rows) => ({ ...rows, [caId]: configs }));
        } catch (err: any) {
            showToast('error', err.message || `Failed to update ${protocol} config`);
        } finally {
            setSaving(null);
        }
    };

    const selectClass = 'w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent disabled:opacity-60 disabled:cursor-not-allowed';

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
    const signingProfileNotice = profileListNotice('signing profiles', 'Signing Profile', signingProfileList);
    const certProfileNotice = profileListNotice('certificate profiles', 'Certificate Profile', certProfileList);
    const profileFailures = failedProfileLists({ signingProfiles: signingProfileList, certProfiles: certProfileList });

    /**
     * The selected CA's settings: the notices about its load and one card per protocol, as before
     * the map. The map places it: after itself, or inside the CA's row of the narrow list.
     */
    const settings = (
        <>
            {/* A profile list that failed: the page stays usable, and that list's picker is locked. */}
            {!loading && !error && profileFailures.length > 0 && (
                <>
                    {signingProfileNotice && <InlineNotice notice={signingProfileNotice} />}
                    {certProfileNotice && <InlineNotice notice={certProfileNotice} />}
                </>
            )}

            {configLoading && <div className="p-4 text-sm text-ink-muted">Loading protocol configs...</div>}
            {/* Only while the selected CA's load stands failed: selecting another CA clears it. */}
            {configState.failed && configError && <InlineNotice notice={configError} />}

            {/* Protocol Cards */}
            {selectedCaId && !configLoading && visibleProtocols.length === 0 && (
                <InlineNotice
                    severity="info"
                    notice={{
                        title: 'No enrollment protocols are enabled on this system',
                        detail: `${PROTOCOLS.join(', ')} are all switched off by their system feature flags, so there is nothing to configure here.`,
                        remediation: 'Turn a protocol on under Settings \u2192 Features; the configuration it had is still there.',
                    }}
                />
            )}
            {selectedCaId && !configLoading && hiddenProtocols.length > 0 && visibleProtocols.length > 0 && (
                <p className="text-xs text-ink-muted">
                    Not listed: {hiddenProtocols.join(', ')} &mdash; disabled system-wide under{' '}
                    <Link to="/settings" className="text-accent-ink hover:underline">Settings &rarr; Features</Link>.
                    Their configuration is kept and returns when the flag does.
                </p>
            )}
            {selectedCaId && expandedProtocol && hiddenProtocols.includes(expandedProtocol) && (
                <InlineNotice
                    severity="info"
                    notice={{
                        title: `${expandedProtocol} is switched off instance-wide`,
                        detail: `No CA serves ${expandedProtocol} while its system feature flag is off, so its settings are not shown here. Each CA's ${expandedProtocol} configuration is kept and returns when the flag is turned back on under Settings, Features.`,
                    }}
                />
            )}
            {/* Cards only for rows loaded for the selected CA, keyed by that CA so a card's form
                never carries one CA's edits over to another. */}
            {protocolConfigs && configState.loaded && visibleProtocols.map((protocol) => {
                const formCaId = configState.loaded!.caId;
                const config = getProtocolConfig(protocol);
                const expanded = expandedProtocol === protocol;

                return (
                    <ProtocolCard
                        caId={formCaId}
                        key={`${formCaId}:${protocol}`}
                        protocol={protocol}
                        config={config}
                        expanded={expanded}
                        onToggleExpand={() => setExpandedProtocol(expanded ? null : protocol)}
                        onSave={(updates) => handleSave(formCaId, protocol, updates)}
                        saving={saving === `${formCaId}:${protocol}`}
                        advisories={advisoriesFor(protocol, config)}
                        scepBlockedByPqcOnly={protocol === 'SCEP' && selectedCaInPqcOnly}
                        signingProfiles={caSigningProfiles}
                        certProfiles={certProfiles}
                        signingProfilesFailed={!signingProfileList.ok}
                        certProfilesFailed={!certProfileList.ok}
                        labelClass={labelClass}
                        selectClass={selectClass}
                    />
                );
            })}

            {/* A protocol with no CA: what it starts with on a new CA, for the instance or the space the dropdown names. */}
            {!selectedCaId && expandedProtocol && !loading && !error && (
                <ProtocolDefaults
                    protocol={expandedProtocol}
                    spaceId={defaultsSpaceId}
                    spaceName={defaultsSpaceId ? (spaceChoices.find((space) => space.id === defaultsSpaceId)?.name ?? 'the space in scope') : null}
                    certProfiles={certProfiles}
                    certProfilesFailed={!certProfileList.ok}
                    selectClass={selectClass}
                />
            )}
            {/* Under the defaults card the hint is one small line; with nothing selected it is a panel. */}
            {!selectedCaId && !loading && !error && (expandedProtocol ? (
                // Nothing to select when the space and filter leave no CA listed.
                listedCas.length > 0 && <p className="text-xs text-ink-muted">{`Select a CA to see its ${expandedProtocol} settings.`}</p>
            ) : (
                <div className="bg-raised border border-line rounded-lg p-6 text-center">
                    <p className="text-sm text-ink-muted">
                        Select a CA to see its protocol settings, or a protocol to set what it starts with on a new CA.
                    </p>
                </div>
            ))}
        </>
    );

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <h1 className="text-xl font-semibold text-ink">Protocol Configuration</h1>

            {/* What narrows the map, and the plain way to pick a CA for a reader who does not use the drawing. */}
            <div className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-line">
                    <h3 className="text-sm font-semibold text-ink">Select Certificate Authority</h3>
                </div>
                <div className="p-4">
                    {loading && <p className="text-sm text-ink-muted">Loading authorities...</p>}
                    {error && <InlineNotice notice={error} variant="line" />}
                    {!loading && !error && (
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div>
                                <label htmlFor="protocol-space" className={labelClass}>Space</label>
                                <select id="protocol-space" value={spaceFilter} onChange={(e) => chooseSpace(e.target.value)} className={selectClass}>
                                    <option value="">All spaces</option>
                                    {spaceChoices.map((space) => <option key={space.id} value={space.id}>{space.name}</option>)}
                                    {hasUnspaced && <option value={NO_SPACE}>No space</option>}
                                    {/* A space the scope names that holds no CA listed here. */}
                                    {spaceFilter && spaceFilter !== NO_SPACE && !spaceChoices.some((space) => space.id === spaceFilter) && (
                                        <option value={spaceFilter}>The space in scope</option>
                                    )}
                                </select>
                            </div>
                            <div>
                                <label htmlFor="protocol-ca" className={labelClass}>Certificate Authority</label>
                                <select id="protocol-ca" value={selectedCaId} onChange={(e) => selectCa(e.target.value)} className={selectClass}>
                                    <option value="">{mapCas.length === 0 ? 'No CAs available' : 'No CA selected'}</option>
                                    {dropdownCas.map((ca) => <option key={ca.id} value={ca.id}>{ca.name}</option>)}
                                </select>
                            </div>
                            <div>
                                <label htmlFor="protocol-ca-filter" className={labelClass}>Filter CAs</label>
                                <input id="protocol-ca-filter" type="search" value={caFilter} onChange={(e) => setCaFilter(e.target.value)}
                                    placeholder="Name or space" autoComplete="off" className={inputClass} />
                            </div>
                        </div>
                    )}
                </div>
            </div>

            {!loading && !error && (
                <ProtocolMap
                    cas={listedCas}
                    selectedCa={selectedMapCa}
                    protocols={PROTOCOLS}
                    systemProtocols={systemProtocols}
                    selectedProtocol={expandedProtocol}
                    onSelectCa={selectCa}
                    onSelectProtocol={setExpandedProtocol}
                    onOpen={(caId, protocol) => { selectCa(caId); setExpandedProtocol(protocol); }}
                    onClear={clearSelection}
                    settings={settings}
                />
            )}
        </div>
    );
};

interface ProtocolCardProps {
    /** The CA whose card this is; the Windows readiness page is keyed by it. */
    caId: string;
    protocol: string;
    config: any;
    expanded: boolean;
    onToggleExpand: () => void;
    onSave: (updates: any) => void;
    saving: boolean;
    /** Reasons this protocol cannot work on this CA, if any; shown before anything is saved. */
    advisories: ProtocolAdvisory[];
    /** SCEP on a CA in a PQC Only scope: it cannot be turned on there (the server refuses with MCA-POL-004). */
    scepBlockedByPqcOnly?: boolean;
    /** The signing profiles that issue from this CA's current certificate. */
    signingProfiles: any[];
    certProfiles: any[];
    /** The signing-profile list could not be loaded: the picker is locked on the current choice. */
    signingProfilesFailed: boolean;
    /** The certificate-profile list could not be loaded: the picker is locked on the current choice. */
    certProfilesFailed: boolean;
    labelClass: string;
    selectClass: string;
}

const ProtocolCard: React.FC<ProtocolCardProps> = ({
    caId,
    protocol, config, expanded, onToggleExpand, onSave, saving, advisories, scepBlockedByPqcOnly = false,
    signingProfiles, certProfiles, signingProfilesFailed, certProfilesFailed, labelClass, selectClass,
}) => {
    const [form, setForm] = useState<Record<string, any>>({
        enabled: false,
        signingProfileId: '',
        certProfileId: '',
        // EST
        estRequireClientCert: false,
        estHttpAuthEnabled: false,
        // SCEP
        scepChallengeRequired: true,
        // CMP
        cmpRequireSignature: false,
        cmpSignerConfigured: true,
        // ACME
        acmeRequireEab: false,
        acmeAllowedChallengeTypes: '',
        acmeAllowPrivateAddressValidation: false,
        // MSAE
        msaeAllowUsernameToken: true,
        msaeAllowKerberos: false,
    });

    useEffect(() => {
        if (config) {
            setForm({
                enabled: config.enabled ?? false,
                signingProfileId: config.signingProfileId || '',
                certProfileId: config.certProfileId || '',
                estRequireClientCert: config.estRequireClientCert ?? false,
                estHttpAuthEnabled: config.estHttpAuthEnabled ?? false,
                scepChallengeRequired: config.scepChallengeRequired ?? true,
                cmpRequireSignature: config.cmpRequireSignature ?? false,
                cmpSignerConfigured: config.cmpSignerConfigured ?? true,
                acmeRequireEab: config.acmeRequireEab ?? false,
                acmeAllowedChallengeTypes: servedChallengeTypes(config.acmeAllowedChallengeTypes),
                acmeAllowPrivateAddressValidation: config.acmeAllowPrivateAddressValidation ?? false,
                msaeAllowUsernameToken: config.msaeAllowUsernameToken ?? true,
                msaeAllowKerberos: config.msaeAllowKerberos ?? false,
            });
        } else {
            setForm({
                enabled: false, signingProfileId: '', certProfileId: '',
                estRequireClientCert: false, estHttpAuthEnabled: false,
                scepChallengeRequired: true,
                cmpRequireSignature: false, cmpSignerConfigured: true,
                acmeRequireEab: false, acmeAllowedChallengeTypes: '',
                acmeAllowPrivateAddressValidation: false,
                msaeAllowUsernameToken: true, msaeAllowKerberos: false,
            });
        }
    }, [config]);

    const handleSubmit = () => {
        const base: Record<string, any> = {
            enabled: form.enabled,
            signingProfileId: form.signingProfileId || null,
            certProfileId: form.certProfileId || null,
        };
        if (protocol === 'EST') {
            base.estRequireClientCert = form.estRequireClientCert;
            base.estHttpAuthEnabled = form.estHttpAuthEnabled;
        } else if (protocol === 'SCEP') {
            base.scepChallengeRequired = form.scepChallengeRequired;
        } else if (protocol === 'CMP') {
            base.cmpRequireSignature = form.cmpRequireSignature;
        } else if (protocol === 'ACME') {
            base.acmeRequireEab = form.acmeRequireEab;
            // Always the string: '' removes a restriction, where null would leave the stored one.
            base.acmeAllowedChallengeTypes = servedChallengeTypes(form.acmeAllowedChallengeTypes);
            base.acmeAllowPrivateAddressValidation = form.acmeAllowPrivateAddressValidation;
        } else if (protocol === 'MSAE') {
            base.msaeAllowUsernameToken = form.msaeAllowUsernameToken;
            base.msaeAllowKerberos = form.msaeAllowKerberos;
        }
        onSave(base);
    };

    const needsProfiles = protocol !== 'OCSP';

    return (
        <div className="bg-raised border border-line rounded-lg overflow-hidden">
            <button
                onClick={onToggleExpand}
                className="w-full px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-left hover:bg-hover bg-sunken transition-colors"
            >
                <span className="text-ink-muted text-xs"><Chevron open={expanded} className="w-3 h-3" /></span>
                <span className="text-sm font-semibold text-ink">{protocol}</span>
                {config ? (
                    <StatusBadge
                        status={config.enabled ? 'enabled' : 'disabled'}
                        label={config.enabled ? 'Enabled' : 'Disabled'}
                    />
                ) : (
                    <StatusBadge status="disabled" label="Not Configured" />
                )}
                {advisories.some(isBlockingAdvisory) && (
                    <span className={`text-xs font-medium whitespace-nowrap ${config?.enabled ? 'text-crit' : 'text-warn'}`}>Cannot run on this CA</span>
                )}
                {openEnrollmentNotice(config, true) && (
                    <span className="text-xs font-medium text-warn whitespace-nowrap">No challenge password</span>
                )}
                {systemProfileNotice(config) && (
                    <span className="text-xs font-medium text-warn whitespace-nowrap">System profile</span>
                )}
                {config?.signingProfileName && (
                    <span className="text-xs text-ink-muted ml-auto min-w-0 truncate">Signing: {config.signingProfileName}</span>
                )}
            </button>
            {expanded && (
                <div className="p-4 border-t border-line space-y-4">
                    {/* Critical while the protocol is on and so refusing every request; a warning before it is. */}
                    {advisories.map((a) => isBlockingAdvisory(a) ? (
                        <InlineNotice
                            key={a.reason}
                            severity={config?.enabled ? 'error' : 'warning'}
                            notice={{ title: `${protocol} cannot run on this CA`, detail: a.message, code: a.reason }}
                        />
                    ) : (
                        <InlineNotice key={a.reason} severity="warning" notice={{ title: 'PQC Only applies to this CA', detail: a.message, code: a.reason }} />
                    ))}
                    {classicalOnlyNotice(protocol) && <InlineNotice severity="info" notice={classicalOnlyNotice(protocol)} />}
                    {/* Follows the picker, so it goes as soon as another profile is chosen. */}
                    {(() => {
                        const chosen = certProfiles.find((p: any) => p.id === form.certProfileId);
                        const notice = systemProfileNotice({
                            protocol,
                            certProfileName: chosen?.name ?? (form.certProfileId ? config?.certProfileName : null),
                            certProfileInfrastructure: chosen ? chosen.isInfrastructure === true : config?.certProfileInfrastructure,
                        });
                        return notice && (
                            <InlineNotice severity="warning"
                                notice={{ title: `${protocol} issues under a system profile`, detail: notice.message, code: notice.reason }} />
                        );
                    })()}
                    {/* Common fields */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                            <label className={labelClass}>Enabled</label>
                            <select
                                value={form.enabled ? 'true' : 'false'}
                                onChange={(e) => setForm({ ...form, enabled: e.target.value === 'true' })}
                                className={selectClass}
                            >
                                <option value="true" disabled={scepBlockedByPqcOnly && !config?.enabled}>Yes</option>
                                <option value="false">No</option>
                            </select>
                            {scepBlockedByPqcOnly && <FieldHint tone="warn">{PQC_ONLY_SCEP_DISABLED}</FieldHint>}
                        </div>
                        {needsProfiles && (
                            <>
                                <div>
                                    <label className={labelClass}>Signing Profile</label>
                                    {/* Locked while the list is unreadable: the saved choice is kept and sent back unchanged. */}
                                    <select value={form.signingProfileId} onChange={(e) => setForm({ ...form, signingProfileId: e.target.value })} className={selectClass} disabled={signingProfilesFailed}>
                                        <option value="">Not assigned</option>
                                        {signingProfilesFailed && form.signingProfileId && (
                                            <option value={form.signingProfileId}>
                                                {config?.signingProfileName || form.signingProfileId} (profile list unavailable)
                                            </option>
                                        )}
                                        {!signingProfilesFailed && form.signingProfileId && !signingProfiles.some((p: any) => p.id === form.signingProfileId) && (
                                            <option value={form.signingProfileId} disabled>
                                                {config?.signingProfileName || form.signingProfileId} (not this CA's; choose another)
                                            </option>
                                        )}
                                        {signingProfiles.map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                    </select>
                                </div>
                                <div>
                                    <label className={labelClass}>Certificate Profile</label>
                                    <select value={form.certProfileId} onChange={(e) => setForm({ ...form, certProfileId: e.target.value })} className={selectClass} disabled={certProfilesFailed}>
                                        <option value="">Not assigned</option>
                                        {certProfilesFailed && form.certProfileId && (
                                            <option value={form.certProfileId}>
                                                {config?.certProfileName || form.certProfileId} (profile list unavailable)
                                            </option>
                                        )}
                                        {/* An infrastructure profile is not offered; a row that names one keeps it, marked, until another is chosen. */}
                                        {!certProfilesFailed && form.certProfileId && certProfiles.some((p: any) => p.id === form.certProfileId && p.isInfrastructure) && (
                                            <option value={form.certProfileId} disabled>
                                                {certProfiles.find((p: any) => p.id === form.certProfileId)?.name} (kept for the system; choose another)
                                            </option>
                                        )}
                                        {issuableCertProfiles(certProfiles).map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                    </select>
                                </div>
                            </>
                        )}
                    </div>

                    {/* Protocol-specific fields */}
                    <div className="border-t border-line pt-3">
                        <h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wider mb-2">{protocol} Settings</h4>

                        {protocol === 'EST' && (
                            <div className="space-y-2">
                                <ToggleField size="md" labelSide="left" label="Require Client Certificate" description="Clients must present a valid certificate for enrollment" checked={form.estRequireClientCert} onChange={(v) => setForm({ ...form, estRequireClientCert: v })} />
                                <ToggleField size="md" labelSide="left" label="HTTP Authentication" description="Accept HTTP Basic/Digest authentication for enrollment" checked={form.estHttpAuthEnabled} onChange={(v) => setForm({ ...form, estHttpAuthEnabled: v })} />
                            </div>
                        )}

                        {protocol === 'SCEP' && (
                            <div className="space-y-2">
                                <ToggleField size="md" labelSide="left" label="Require Challenge Password" description="CSR must include a challenge password for enrollment" checked={form.scepChallengeRequired} onChange={(v) => setForm({ ...form, scepChallengeRequired: v })} />
                                {(() => {
                                    const open = openEnrollmentNotice({ protocol, scepChallengeRequired: form.scepChallengeRequired });
                                    return open && (
                                        <InlineNotice severity="warning"
                                            notice={{ title: 'SCEP is open to anyone who can reach it', detail: open.message, code: open.reason }} />
                                    );
                                })()}
                            </div>
                        )}

                        {protocol === 'CMP' && (
                            <div className="space-y-3">
                                {form.enabled && !form.cmpSignerConfigured && (
                                    <div className="rounded border border-warn/40 bg-warn-soft p-3">
                                        <p className="text-xs text-warn">
                                            <strong>This CA has no CMP signing certificate.</strong> Signature-protected
                                            responses are signed with the CA certificate, which OpenSSL-based clients reject.
                                            Shared-secret (PBMAC) clients work without it. Issue one from the CA's detail page
                                            under Infrastructure Certificates.
                                        </p>
                                    </div>
                                )}
                                <ToggleField size="md" labelSide="left" label="Require Signature Protection" description="When enabled, only signature-based protection is accepted (client cert required). When disabled, PBMAC (shared secret) is also accepted." checked={form.cmpRequireSignature} onChange={(v) => setForm({ ...form, cmpRequireSignature: v })} />
                                <p className="text-[10px] text-ink-muted mt-1">
                                    PBMAC shared secrets are issued per client from{' '}
                                    <Link to="/enrollment" className="text-accent-ink hover:underline">Enrollment Management</Link>,
                                    which replaced the old single per-CA secret. Generate one there rather than sharing a CA-wide password.
                                </p>
                            </div>
                        )}

                        {protocol === 'ACME' && (
                            <div className="space-y-3">
                                <ToggleField size="md" labelSide="left" label="Require External Account Binding" description="Accounts must provide an EAB key during registration (RFC 8555 \u00A77.3.4)" checked={form.acmeRequireEab} onChange={(v) => setForm({ ...form, acmeRequireEab: v })} />
                                <ToggleField size="md" labelSide="left" label="Allow Private Address Validation (HTTP-01)" description="Permit the http-01 validator to fetch challenges from RFC 1918 / loopback / link-local addresses, and to resolve identifiers via the server's OS hosts file (/etc/hosts or the Windows hosts file) in addition to DNS. Required for internal-only PKI; leave off for public deployments to prevent SSRF." checked={form.acmeAllowPrivateAddressValidation} onChange={(v) => setForm({ ...form, acmeAllowPrivateAddressValidation: v })} />
                                <div>
                                    <label className={labelClass}>Allowed Challenge Types</label>
                                    <div className="flex gap-3 mt-1">
                                        {ACME_CHALLENGE_OPTIONS.map((ct) => {
                                            const types = (form.acmeAllowedChallengeTypes || '').split(',').filter(Boolean);
                                            const checked = types.includes(ct);
                                            return (
                                                <label key={ct} className="flex items-center gap-1.5 text-xs text-ink cursor-pointer">
                                                    <input type="checkbox" checked={checked} onChange={(e) => {
                                                        const next = e.target.checked ? [...types, ct] : types.filter((t: string) => t !== ct);
                                                        setForm({ ...form, acmeAllowedChallengeTypes: next.join(',') });
                                                    }} className="w-3.5 h-3.5 accent-accent" />
                                                    {ct}
                                                </label>
                                            );
                                        })}
                                    </div>
                                    <p className="text-[10px] text-ink-muted mt-1">Leave both unchecked to allow both challenge types.</p>
                                </div>
                            </div>
                        )}

                        {protocol === 'OCSP' && (
                            <p className="text-xs text-ink-muted">
                                OCSP responses are always signed, as RFC 6960 requires.
                            </p>
                        )}

                        {protocol === 'MSAE' && caId && (
                            <p className="text-xs text-ink-muted">
                                Authentication is only one prerequisite. <Link to={`/authorities/windows/${caId}`} className="text-accent-ink hover:underline">Windows Autoenrollment</Link> checks all of them for this CA.
                            </p>
                        )}
                        {protocol === 'MSAE' && (
                            <div className="space-y-2">
                                <ToggleField size="md" labelSide="left" label="Username authentication" description="Accept the WS-Security UsernameToken (and HTTP Basic) a client configured for username authentication sends" checked={form.msaeAllowUsernameToken} onChange={(v) => setForm({ ...form, msaeAllowUsernameToken: v })} />
                                <ToggleField size="md" labelSide="left" label="Windows integrated authentication (Kerberos)" description="Accept tickets from the Active Directory forests bound to this CA's space, and challenge credential-less clients with 401. Needs a realm bound on the space page." checked={form.msaeAllowKerberos} onChange={(v) => setForm({ ...form, msaeAllowKerberos: v })} />
                                {!form.msaeAllowUsernameToken && !form.msaeAllowKerberos && (
                                    <p className="text-xs text-warn">At least one authentication method must stay enabled.</p>
                                )}
                            </div>
                        )}
                    </div>

                    <div className="flex justify-end">
                        <button
                            onClick={handleSubmit}
                            disabled={saving}
                            className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                        >
                            {saving ? 'Saving...' : (config ? 'Update' : 'Create Configuration')}
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ProtocolConfig;
