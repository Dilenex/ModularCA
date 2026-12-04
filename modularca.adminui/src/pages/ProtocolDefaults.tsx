import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { labelClass } from '@shared/components/forms';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { apiDeleteWithMfa, apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import {
    builtInChoiceLabel, defaultableProfiles, removeLabel, setAsideNotice, sourceLine,
    type DefaultableProfile, type ProtocolDefault,
} from './protocolDefaultsModel';
import { classicalOnlyNotice } from './protocolAdvisories';

/**
 * What one protocol starts with on a CA created from now on, for the instance or for one space:
 * shown under the map on the Protocol Configuration page when a protocol is selected and no CA
 * is. A CA that exists is not changed here; its own settings open when the CA is selected.
 */
export interface ProtocolDefaultsProps {
    protocol: string;
    /** The space whose defaults these are; null for the instance's. */
    spaceId: string | null;
    /** The space's name, for the words; null for the instance. */
    spaceName: string | null;
    certProfiles: DefaultableProfile[];
    /** The certificate-profile list could not be loaded: the picker is locked on the current choice. */
    certProfilesFailed: boolean;
    selectClass: string;
}

const ProtocolDefaults: React.FC<ProtocolDefaultsProps> = ({ protocol, spaceId, spaceName, certProfiles, certProfilesFailed, selectClass }) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [items, setItems] = useState<ProtocolDefault[] | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [form, setForm] = useState({ enabled: true, certProfileId: '' });
    const [busy, setBusy] = useState(false);

    const query = spaceId ? `?spaceId=${encodeURIComponent(spaceId)}` : '';
    const item = items?.find((d) => d.protocol === protocol) ?? null;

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
    useEffect(() => {
        if (item) setForm({ enabled: item.enabled, certProfileId: item.storedCertProfileId ?? '' });
    }, [item]);

    // The step-up is asked for the scope, as the server checks it: the space, or the instance.
    const target = spaceId ?? 'instance';

    const save = async () => {
        setBusy(true);
        try {
            const data = await apiPutWithMfa<any>(`/api/v1/admin/protocol-defaults/${protocol}`,
                { spaceId, enabled: form.enabled, certProfileId: form.certProfileId || null },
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

    const choices = defaultableProfiles(certProfiles, spaceId);
    const removeText = item ? removeLabel(item.source, spaceId) : null;

    return (
        <section aria-labelledby="protocol-defaults-heading" className="bg-raised border border-line rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-line">
                <h3 id="protocol-defaults-heading" className="text-sm font-semibold text-ink">
                    {protocol} defaults for new CAs{spaceName ? ` in ${spaceName}` : ''}
                </h3>
            </div>
            <div className="p-4 space-y-4">
                <InlineNotice
                    severity="info"
                    notice={{
                        title: 'Only CAs created from now on',
                        detail: `A new CA starts with these ${protocol} settings. CAs that already exist keep their own: select a CA to change them. A space's defaults replace the instance's for CAs created in that space.`,
                    }}
                />
                {classicalOnlyNotice(protocol) && <InlineNotice severity="info" notice={classicalOnlyNotice(protocol)} />}
                {error && <InlineNotice notice={error} />}
                {!error && !item && <p className="text-sm text-ink-muted">Loading the defaults...</p>}
                {item && (
                    <>
                        <p className="text-xs text-ink-muted">{sourceLine(item.source, spaceName)}</p>
                        {(() => {
                            const setAside = setAsideNotice(item);
                            return setAside && <InlineNotice severity="warning" notice={setAside} />;
                        })()}
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                                <label htmlFor="protocol-default-enabled" className={labelClass}>Enabled on a new CA</label>
                                <select id="protocol-default-enabled" value={form.enabled ? 'true' : 'false'}
                                    onChange={(e) => setForm({ ...form, enabled: e.target.value === 'true' })} className={selectClass}>
                                    <option value="true">Yes</option>
                                    <option value="false">No</option>
                                </select>
                                {protocol === 'SCEP' && (
                                    <p className="text-[10px] text-ink-muted mt-1">A new CA whose key is not RSA starts with SCEP off, whatever is set here.</p>
                                )}
                            </div>
                            {item.takesProfile && (
                                <div>
                                    <label htmlFor="protocol-default-profile" className={labelClass}>Certificate Profile</label>
                                    {/* Locked while the list is unreadable: the stored choice is kept and sent back unchanged. */}
                                    <select id="protocol-default-profile" value={form.certProfileId} disabled={certProfilesFailed}
                                        onChange={(e) => setForm({ ...form, certProfileId: e.target.value })} className={selectClass}>
                                        <option value="">{builtInChoiceLabel(item)}</option>
                                        {form.certProfileId && !choices.some((p) => p.id === form.certProfileId) && (
                                            <option value={form.certProfileId}>
                                                {item.certProfileName || form.certProfileId}{certProfilesFailed ? ' (profile list unavailable)' : ''}
                                            </option>
                                        )}
                                        {choices.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                    </select>
                                    <p className="text-[10px] text-ink-muted mt-1">The signing profile is always the new CA's own.</p>
                                </div>
                            )}
                        </div>
                        <div className="flex flex-wrap justify-end gap-2">
                            {removeText && <button type="button" onClick={remove} disabled={busy} className={actionButton}>{removeText}</button>}
                            <button type="button" onClick={save} disabled={busy} className={actionButtonPrimary}>{busy ? 'Saving...' : 'Save default'}</button>
                        </div>
                    </>
                )}
            </div>
        </section>
    );
};

export default ProtocolDefaults;
