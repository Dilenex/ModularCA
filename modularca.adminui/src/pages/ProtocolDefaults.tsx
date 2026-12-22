import React, { useEffect, useMemo, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { apiDeleteWithMfa, apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import {
    builtInChoiceLabel, defaultableProfiles, defaultableRequestProfiles, defaultsBody, defaultsFormChanged, defaultsFormOf,
    removeLabel, setAsideNotice, setAsideRequestNotice, sourceLine,
    type DefaultableProfile, type DefaultableRequestProfile, type DefaultsForm, type ProtocolDefault,
} from './protocolDefaultsModel';
import { classicalOnlyNotice } from './protocolAdvisories';
import { approvalNotCollectableNotice, certProfilesFor, leadCertProfile, noRequestProfileNotice, requestProfileLeads, requestProfilePairNotice } from './protocolSettingsForm';
import { requestProfileOptionLabel } from './requestProfileLabel';

/**
 * What each protocol starts with on a CA created from now on, for the instance or for one space:
 * opened by the Defaults for New CAs button on the Protocol Configuration page. A CA that exists
 * is not changed here; its own settings open from its cell in the table.
 */
export interface ProtocolDefaultsProps {
    /** The protocols to offer, in the page's order. */
    protocols: readonly string[];
    /** The space whose defaults these are; null for the instance's. */
    spaceId: string | null;
    /** The space's name, for the words; null for the instance. */
    spaceName: string | null;
    certProfiles: DefaultableProfile[];
    /** The certificate-profile list could not be loaded: the picker is locked on the current choice. */
    certProfilesFailed: boolean;
    requestProfiles: DefaultableRequestProfile[];
    /** The request-profile list could not be loaded: the picker is locked on the current choice. */
    requestProfilesFailed: boolean;
    onClose: () => void;
}

const ProtocolDefaults: React.FC<ProtocolDefaultsProps> = ({
    protocols, spaceId, spaceName, certProfiles, certProfilesFailed, requestProfiles, requestProfilesFailed, onClose,
}) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [protocol, setProtocol] = useState(protocols[0] ?? 'ACME');
    // A protocol switched off instance-wide since is not offered; the first that is takes its place.
    useEffect(() => { if (protocols.length > 0 && !protocols.includes(protocol)) setProtocol(protocols[0]); }, [protocols, protocol]);
    const [items, setItems] = useState<ProtocolDefault[] | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [form, setForm] = useState<DefaultsForm>({ enabled: true, certProfileId: '', requestProfileId: '' });
    const [busy, setBusy] = useState(false);

    const query = spaceId ? `?spaceId=${encodeURIComponent(spaceId)}` : '';
    const item = items?.find((d) => d.protocol === protocol) ?? null;
    const loaded = useMemo(() => (item ? defaultsFormOf(item) : null), [item]);

    // The defaults of the scope. An answer for a scope that is no longer shown is dropped.
    useEffect(() => {
        let cancelled = false;
        setItems(null);
        setError(null);
        apiGet<any>(`/api/v1/admin/protocol-defaults${query}`)
            .then((data) => { if (!cancelled) setItems(Array.isArray(data?.protocols) ? data.protocols : []); })
            .catch((err) => { if (!cancelled) setError(errorNotice(err, 'Could not load the protocol defaults.')); });
        return () => { cancelled = true; };
    }, [query]);

    // The form follows what is stored, for the protocol and scope shown.
    useEffect(() => { if (loaded) setForm(loaded); }, [loaded]);

    // The step-up is asked for the scope, as the server checks it: the space, or the instance.
    const target = spaceId ?? 'instance';

    const save = async () => {
        if (!item) return;
        setBusy(true);
        try {
            const data = await apiPutWithMfa<any>(`/api/v1/admin/protocol-defaults/${protocol}`,
                defaultsBody(spaceId, form, item.takesProfile),
                requireStepUp, StepUpOps.UpdateProtocolConfig, target);
            if (Array.isArray(data?.protocols)) setItems(data.protocols);
            showToast('success', `${protocol} default saved. CAs that already exist are unchanged.`);
        } catch (err: any) {
            showToast('error', err.message || `Failed to save the ${protocol} default`);
        } finally {
            setBusy(false);
        }
    };

    const remove = async () => {
        setBusy(true);
        try {
            await apiDeleteWithMfa(`/api/v1/admin/protocol-defaults/${protocol}${query}`, requireStepUp, StepUpOps.UpdateProtocolConfig, target);
            const data = await apiGet<any>(`/api/v1/admin/protocol-defaults${query}`);
            setItems(Array.isArray(data?.protocols) ? data.protocols : []);
        } catch (err: any) {
            showToast('error', err.message || `Failed to remove the ${protocol} default`);
        } finally {
            setBusy(false);
        }
    };

    const defaultable = defaultableProfiles(certProfiles, spaceId);
    const requestChoices = defaultableRequestProfiles(requestProfiles);
    // The request profile leads: the picker offers what it allows, and the built-in choice follows it.
    const chosenRequest = requestProfiles.find((p) => p.id === form.requestProfileId) ?? null;
    const choices = certProfilesFor(protocol, defaultable, chosenRequest);
    const approvalNotCollectable = item?.takesProfile && form.enabled ? approvalNotCollectableNotice(protocol, chosenRequest) : null;
    const requestChanged = !!loaded && form.requestProfileId !== loaded.requestProfileId;
    const changedLead = requestChanged && requestProfileLeads(protocol)
        ? defaultable.find((p) => p.id === leadCertProfile(protocol, '', chosenRequest, choices))?.name ?? null
        : undefined;
    const heldOutside = !!form.certProfileId && !choices.some((p) => p.id === form.certProfileId);
    const notAllowed = heldOutside && defaultable.some((p) => p.id === form.certProfileId);
    const pairNotice = requestProfilePairNotice({ protocol, certProfileId: form.certProfileId, requestProfile: chosenRequest, certProfiles, where: 'a new CA', state: 'default' });
    const chooseRequestProfile = (requestProfileId: string) => {
        const next = requestProfiles.find((p) => p.id === requestProfileId) ?? null;
        const allowed = certProfilesFor(protocol, defaultable, next);
        // A stored profile the new request profile does not allow gives way to the built-in choice, which follows it.
        const certProfileId = form.certProfileId && !certProfilesFailed && !allowed.some((p) => p.id === form.certProfileId) ? '' : form.certProfileId;
        setForm({ ...form, requestProfileId, certProfileId });
    };
    const removeText = item ? removeLabel(item.source, spaceId) : null;
    const changed = !!loaded && defaultsFormChanged(form, loaded);
    const open = item?.takesProfile && form.enabled && !form.requestProfileId ? noRequestProfileNotice(protocol, 'a new CA') : null;
    const setAside = item ? setAsideNotice(item) : null;
    const requestSetAside = item ? setAsideRequestNotice(item) : null;

    return (
        <section aria-labelledby="protocol-defaults-heading" className="bg-raised border border-line rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
                <h2 id="protocol-defaults-heading" className="text-sm font-semibold text-ink">
                    {spaceId ? `Defaults for new CAs in ${spaceName ?? 'this space'}` : 'Defaults for new CAs of the instance'}
                </h2>
                <button type="button" onClick={onClose} className={actionButton}>Close</button>
            </div>
            <div className="p-4 space-y-4">
                <InlineNotice
                    severity="info"
                    notice={{
                        title: 'Only CAs created from now on',
                        detail: `A new CA starts with these settings. CAs that already exist keep their own: open a cell of the table to change them. A space's defaults replace the instance's there.`,
                    }}
                />
                <div className="space-y-4">
                    <div>
                        <label htmlFor="protocol-default-protocol" className={labelClass}>Protocol</label>
                        <select id="protocol-default-protocol" value={protocol} onChange={(e) => setProtocol(e.target.value)} className={inputClass}>
                            {protocols.map((p) => <option key={p} value={p}>{p}</option>)}
                        </select>
                    </div>
                    {classicalOnlyNotice(protocol) && <InlineNotice severity="info" notice={classicalOnlyNotice(protocol)} />}
                    {error && <InlineNotice notice={error} />}
                    {!error && !item && <p className="text-sm text-ink-muted">Loading the defaults...</p>}
                    {item && (
                        <>
                            <p className="text-xs text-ink-muted">{sourceLine(item.source, spaceName)}</p>
                            {setAside && <InlineNotice severity="warning" notice={setAside} />}
                            {requestSetAside && <InlineNotice severity="warning" notice={requestSetAside} />}
                            <div>
                                <ToggleField label="Enabled on a new CA" checked={form.enabled} onChange={(enabled) => setForm({ ...form, enabled })} />
                                {protocol === 'SCEP' && (
                                    <FieldHint>A new CA whose key is not RSA starts with SCEP off, whatever is set here.</FieldHint>
                                )}
                            </div>
                            {item.takesProfile && (
                                <>
                                    <div>
                                        <label htmlFor="protocol-default-request-profile" className={labelClass}>Request Profile</label>
                                        {/* Locked while the list is unreadable: the stored choice is kept and sent back unchanged. */}
                                        <select id="protocol-default-request-profile" value={form.requestProfileId} disabled={requestProfilesFailed}
                                            onChange={(e) => chooseRequestProfile(e.target.value)} className={inputClass}>
                                            <option value="">None</option>
                                            {form.requestProfileId && !requestChoices.some((p) => p.id === form.requestProfileId) && (
                                                <option value={form.requestProfileId}>
                                                    {item.requestProfileName || form.requestProfileId}{requestProfilesFailed ? ' (profile list unavailable)' : ''}
                                                </option>
                                            )}
                                            {requestChoices.map((p) => <option key={p.id} value={p.id}>{requestProfileOptionLabel(p)}</option>)}
                                        </select>
                                        <FieldHint>Only a request profile bound to no CA can be a default.</FieldHint>
                                    </div>
                                    <div>
                                        <label htmlFor="protocol-default-profile" className={labelClass}>Certificate Profile</label>
                                        {/* Locked while the list is unreadable: the stored choice is kept and sent back unchanged. */}
                                        <select id="protocol-default-profile" value={form.certProfileId} disabled={certProfilesFailed}
                                            onChange={(e) => setForm({ ...form, certProfileId: e.target.value })} className={inputClass}>
                                            <option value="">{builtInChoiceLabel(item, changedLead)}</option>
                                            {heldOutside && (
                                                <option value={form.certProfileId} disabled={notAllowed}>
                                                    {defaultable.find((p) => p.id === form.certProfileId)?.name || item.certProfileName || form.certProfileId}
                                                    {certProfilesFailed ? ' (profile list unavailable)' : notAllowed ? ' (not allowed by the request profile; choose another)' : ''}
                                                </option>
                                            )}
                                            {choices.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                        </select>
                                        <FieldHint>The signing profile is always the new CA&apos;s own. The built-in choice takes the request profile&apos;s default when the new CA can use it.</FieldHint>
                                    </div>
                                    {open && <InlineNotice severity="warning" notice={open} />}
                                    {approvalNotCollectable && <InlineNotice severity="warning" notice={approvalNotCollectable} />}
                                    {pairNotice && <InlineNotice severity="warning" notice={pairNotice} />}
                                </>
                            )}
                            <div className="flex flex-wrap gap-2">
                                <button type="button" onClick={save} disabled={busy || !changed} className={actionButtonPrimary}>{busy ? 'Saving...' : 'Save Default'}</button>
                                {removeText && <button type="button" onClick={remove} disabled={busy} className={actionButton}>{removeText}</button>}
                            </div>
                        </>
                    )}
                </div>
            </div>
        </section>
    );
};

export default ProtocolDefaults;
