import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps, type ValidityCeilingBehavior } from '@shared/generated';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from './StepUpMfaContext';
import { ceremonyLink } from '../pages/ceremonyLinks';
import { KEY_CEREMONIES_ANCHOR, USERS_PATH, approverCountHint, requirementWarning } from '../pages/ceremonyRefusal';
import type { InstanceSummary } from '../pages/SpacesAndQuotas';

/** The instance CA policy fields on the security policy row, as this editor sends them. */
interface InstancePolicyForm {
    requireKeyCeremony: boolean;
    ceremonyRequiredApprovals: number;
    maxValidityDays: number;
    validityCeilingBehavior: ValidityCeilingBehavior;
}

const formOf = (i: InstanceSummary): InstancePolicyForm => ({
    requireKeyCeremony: i.requireKeyCeremony !== false,
    ceremonyRequiredApprovals: i.ceremonyRequiredApprovals || 1,
    maxValidityDays: i.maxValidityDays ?? 0,
    validityCeilingBehavior: i.validityCeilingBehavior ?? 'Shorten',
});

const digits = (s: string) => parseInt(s.replace(/\D/g, '') || '0', 10);

/**
 * Spaces Policy, Instance card: the instance CAs' key-ceremony requirement and approvals, and their
 * maximum certificate validity and what happens over it. Saved with PUT /api/v1/admin/security-policy,
 * the endpoint the Settings page used for these fields, sending only these four; the endpoint applies
 * a partial update. A system-super's change applies directly (turning the requirement off asks for
 * the disable-ceremony-requirement step-up); anyone else's change to the ceremony fields opens an
 * InstancePolicyChange ceremony (202). `onSaved` reloads the page's summary.
 */
export const InstancePolicyEditor: React.FC<{ instance: InstanceSummary; onSaved: () => void }> = ({ instance, onSaved }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const { user } = useAuth();
    const [form, setForm] = useState<InstancePolicyForm>(() => formOf(instance));
    const [saving, setSaving] = useState(false);
    /* Accounts other than this one that could approve a key ceremony on an instance CA; null until known. */
    const [approvers, setApprovers] = useState<number | null>(null);

    useEffect(() => { setForm(formOf(instance)); }, [instance]);
    useEffect(() => {
        apiGet<any>('/api/v1/admin/ceremonies/approvers', { toast: false })
            .then((a) => setApprovers(typeof a?.eligibleApprovers === 'number' ? a.eligibleApprovers : null))
            .catch(() => setApprovers(null));
    }, []);

    const saved = formOf(instance);
    const dirty = JSON.stringify(form) !== JSON.stringify(saved);
    const ceremonyDirty = form.requireKeyCeremony !== saved.requireKeyCeremony || form.ceremonyRequiredApprovals !== saved.ceremonyRequiredApprovals;
    const warning = requirementWarning({
        required: form.requireKeyCeremony,
        wasRequired: saved.requireKeyCeremony,
        approvals: form.ceremonyRequiredApprovals,
        eligibleApprovers: approvers,
        scope: 'the instance',
    });
    const approverHint = approverCountHint(approvers);

    const save = async () => {
        setSaving(true);
        try {
            const op = user?.isSuper && saved.requireKeyCeremony && !form.requireKeyCeremony
                ? StepUpOps.DisableCeremonyRequirement : StepUpOps.UpdateConfig;
            const body = { ...form, ceremonyRequiredApprovals: Math.max(1, form.ceremonyRequiredApprovals) };
            const result = await apiPutWithMfa<any>('/api/v1/admin/security-policy', body, requireStepUp, op);
            if (result?.ceremonyId) showToast('info', `Instance policy change ceremony started. Approve it at ${ceremonyLink(result.ceremonyId)}`);
            else showToast('success', 'Instance policy updated');
            onSaved();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save the instance policy');
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className="px-4 py-3 space-y-4">
            <div id={KEY_CEREMONIES_ANCHOR} className="scroll-mt-4 space-y-2">
                <h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Key ceremonies</h4>
                <p className="text-xs text-ink-muted">
                    A key ceremony makes other administrators approve before an instance CA (the system signing CA, SSH CAs) is created,
                    revoked or deleted. Whoever starts one can never approve it, so it needs at least one other administrator.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                        <div className="flex items-center gap-2 pt-2">
                            <input type="checkbox" id="instance-key-ceremony" checked={form.requireKeyCeremony}
                                onChange={(e) => setForm({
                                    ...form,
                                    requireKeyCeremony: e.target.checked,
                                    ...(e.target.checked ? {} : { ceremonyRequiredApprovals: saved.ceremonyRequiredApprovals }),
                                })}
                                className="h-4 w-4 rounded border-line-strong text-accent-ink focus:ring-accent" />
                            <label htmlFor="instance-key-ceremony" className="text-xs text-ink">Require key ceremonies for instance CAs</label>
                        </div>
                        <FieldHint tone={form.requireKeyCeremony ? 'muted' : 'warn'}>Off lets an administrator create, revoke or delete an instance CA directly.</FieldHint>
                    </div>
                    <div>
                        <label htmlFor="instance-ceremony-approvals" className={labelClass}>Approvals required (min 1)</label>
                        <input id="instance-ceremony-approvals" inputMode="numeric" value={form.ceremonyRequiredApprovals}
                            disabled={!form.requireKeyCeremony}
                            onChange={(e) => setForm({ ...form, ceremonyRequiredApprovals: digits(e.target.value) || 1 })}
                            className={inputClass} />
                        <FieldHint>
                            {form.requireKeyCeremony
                                ? 'Approvals from other people for a key ceremony on an instance CA. The initiator is never counted.'
                                : 'Applies once key ceremonies are required.'}
                        </FieldHint>
                        {approverHint && <FieldHint>{approverHint}</FieldHint>}
                    </div>
                </div>
                {warning && (
                    <div role="alert" className="bg-warn-soft border border-warn/40 rounded p-3 text-xs text-warn">
                        {warning}{' '}
                        <Link to={USERS_PATH} className="underline font-medium">Add an administrator</Link>
                    </div>
                )}
                {!user?.isSuper && ceremonyDirty && (
                    <p className="text-[11px] text-ink-muted">
                        Only a system super-administrator changes the key ceremony settings directly. Saving opens a ceremony that another
                        system administrator approves.
                    </p>
                )}
            </div>

            <div className="space-y-2">
                <h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Maximum certificate validity</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                        <label htmlFor="instance-max-validity" className={labelClass}>Max Cert Validity (days, 0 = unlimited)</label>
                        <input id="instance-max-validity" inputMode="numeric" value={form.maxValidityDays}
                            onChange={(e) => setForm({ ...form, maxValidityDays: digits(e.target.value) })} className={inputClass} />
                        <FieldHint>Longest validity a leaf issued by an instance CA may carry.</FieldHint>
                    </div>
                    <div>
                        <label htmlFor="instance-over-ceiling" className={labelClass}>Over the ceiling</label>
                        <select id="instance-over-ceiling" value={form.validityCeilingBehavior}
                            onChange={(e) => setForm({ ...form, validityCeilingBehavior: e.target.value as ValidityCeilingBehavior })} className={inputClass}>
                            <option value="Shorten">Shorten to the ceiling</option>
                            <option value="Refuse">Refuse the request</option>
                        </select>
                        <FieldHint>Refuse applies to admin issuance only; enrollment protocols and automatic renewals always shorten.</FieldHint>
                    </div>
                </div>
            </div>

            <div className="flex items-center gap-3">
                <button type="button" onClick={save} disabled={saving || !dirty}
                    className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                    {saving ? 'Saving...' : 'Save Instance Policy'}
                </button>
                {dirty && (
                    <button type="button" onClick={() => setForm(saved)} disabled={saving} className="text-xs text-ink-muted underline hover:text-ink">
                        Discard changes
                    </button>
                )}
            </div>
        </div>
    );
};

export default InstancePolicyEditor;
