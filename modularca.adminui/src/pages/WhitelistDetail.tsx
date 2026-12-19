import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate } from 'react-router-dom';
import { apiGet, apiPutWithMfa, apiDeleteWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { whitelistCards } from './detailPageLayout';
import { StepUpOps } from '@shared/generated';
import { FieldHint, inputClass as inputCls, labelClass as labelCls } from '@shared/components/forms';
import { ChipListInput } from '@shared/components/ChipListInput';
import { invalidItems } from '@shared/components/chipList';
import { validateIpOrCidr } from '@shared/validators';
import { actionButtonDanger } from '@shared/components/actionButtons';
import { LockoutWarning, useCallerAddress, useLockoutConfirm, useLockoutPreview } from '../components/IpAccessLockout';
import { BUILT_IN_BADGE, PAGE_TITLE, appliesTo, rulePaths, ruleStatus, sendWithLockoutAck } from './ipAccessLists';

interface Whitelist {
    id: string;
    name: string;
    description: string | null;
    scope: string;
    certificateAuthorityId: string | null;
    protocol: string | null;
    cidrs: string[];
    isEnabled: boolean;
    isSystemDefault: boolean;
    createdAt: string;
    updatedAt: string;
}

/** One entry: an address or a CIDR range. The matcher tolerates host bits (10.0.0.1/8). */
const validateCidr = (value: string) => validateIpOrCidr(value);

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/**
 * One IP access list rule (route /whitelists/{id}): view, edit and delete. An edit or a delete
 * that would refuse the caller's own address on the admin console or sign-in is warned about
 * while edited and, refused by the server, offered again behind a "Save anyway" confirmation.
 */
const WhitelistDetail: React.FC = () => {
    const { id } = useParams<{ id: string }>();
    const navigate = useNavigate();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();

    const [wl, setWl] = useState<Whitelist | null>(null);
    const [caName, setCaName] = useState<string>('-');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refresh, setRefresh] = useState(0);

    // edit form
    const [form, setForm] = useState({ name: '', description: '', cidrs: [] as string[], isEnabled: true });
    const [initialForm, setInitialForm] = useState({ name: '', description: '', cidrs: [] as string[], isEnabled: true });
    const [formError, setFormError] = useState<string | null>(null);
    const [confirmDelete, setConfirmDelete] = useState(false);
    const [deleting, setDeleting] = useState(false);
    const { confirmLockout, lockoutModal } = useLockoutConfirm();
    const { caller } = useCallerAddress(refresh);
    const enforcing = caller?.enforcing ?? true;

    // The list endpoint returns everything; find the one entry (robust on refresh/deep-link).
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>('/api/v1/admin/whitelists'),
            apiGet<any>('/api/v1/admin/authorities').catch(() => []),
        ]).then(([wlData, authData]) => {
            if (cancelled) return;
            const items: Whitelist[] = Array.isArray(wlData) ? wlData : (wlData.items || wlData.whitelists || []);
            const found = items.find((w) => w.id === id) || null;
            setWl(found);
            if (found) {
                const seeded = { name: found.name, description: found.description || '', cidrs: found.cidrs || [], isEnabled: found.isEnabled };
                setForm(seeded);
                setInitialForm(seeded);
                if (found.certificateAuthorityId) {
                    const cas = Array.isArray(authData) ? authData : (authData.items || authData.authorities || []);
                    const flat: any[] = [];
                    const flatten = (l: any[]) => { for (const c of l) { flat.push(c); if (c.children) flatten(c.children); } };
                    flatten(cas);
                    const ca = flat.find((a) => a.id === found.certificateAuthorityId || a.certificateId === found.certificateAuthorityId);
                    setCaName(ca ? (ca.label || ca.name || ca.commonName || found.certificateAuthorityId) : found.certificateAuthorityId);
                } else setCaName('-');
            }
            setLoading(false);
        }).catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [id, refresh]);

    const dirty = JSON.stringify(form) !== JSON.stringify(initialForm);
    const invalidCidrs = invalidItems(form.cidrs, validateCidr);
    const updateBody = { name: form.name.trim(), description: form.description.trim() || null, cidrs: form.cidrs, isEnabled: form.isEnabled };
    const editPreview = useLockoutPreview(id && dirty && form.name.trim() && invalidCidrs.length === 0 && form.cidrs.length > 0
        ? { updateId: id, update: updateBody } : null);
    const deletePreview = useLockoutPreview(id && confirmDelete ? { deleteIds: [id] } : null);

    const handleSave = async () => {
        const cidrs = form.cidrs;
        if (!form.name.trim()) { setFormError('Name is required.'); throw new Error('Name is required.'); }
        if (invalidCidrs.length > 0) { const msg = `Fix the CIDRs marked invalid: ${invalidCidrs.join(', ')}`; setFormError(msg); throw new Error(msg); }
        setFormError(null);
        try {
            const body = { ...updateBody, cidrs };
            const outcome = await sendWithLockoutAck(
                (ack) => apiPutWithMfa(`/api/v1/admin/whitelists/${id}`, ack ? { ...body, acknowledgeLockout: true } : body,
                    requireStepUp, StepUpOps.UpdateWhitelist, id!, { toast: false }),
                confirmLockout);
            if (!outcome.sent) throw new Error('Kept editing');
            showToast('success', 'Access list rule updated');
            setRefresh((r) => r + 1);
        } catch (err: any) {
            if (err?.message === 'Kept editing') throw err;
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save');
            throw err;
        }
    };

    const handleCancel = () => { setForm(initialForm); setFormError(null); };

    const doDelete = async () => {
        setDeleting(true);
        const acknowledged = !!deletePreview?.locksOut;
        try {
            const outcome = await sendWithLockoutAck(
                (ack) => apiDeleteWithMfa(`/api/v1/admin/whitelists/${id}${ack ? '?acknowledgeLockout=true' : ''}`,
                    requireStepUp, StepUpOps.DeleteWhitelist, id!, { toast: false }),
                confirmLockout, acknowledged);
            if (!outcome.sent) return;
            showToast('success', 'Access list rule deleted');
            navigate('/whitelists');
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to delete');
        } finally {
            setDeleting(false);
            setConfirmDelete(false);
        }
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return <InlineNotice notice={error} />;
    if (!wl) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Access list rule not found.</p>
            <button onClick={() => navigate('/whitelists')} className="px-3 py-1.5 text-sm bg-sunken rounded hover:bg-hover">Back to {PAGE_TITLE}</button>
        </div>
    );

    const status = ruleStatus(wl.isEnabled, enforcing);
    const statusBadge = (
        <span className={`px-2 py-0.5 text-[11px] rounded border ${status.tone === 'ok'
            ? 'bg-ok-soft text-ok border-ok/40'
            : 'bg-sunken text-ink-muted border-line-strong'}`}>{status.label}</span>
    );

    return (
        <DetailPage
            breadcrumbs={[{ label: PAGE_TITLE, to: '/whitelists' }, { label: wl.name }]}
            title={wl.name}
            status={statusBadge}
            subtitle={<span>{appliesTo(wl)}{wl.isSystemDefault ? ` · ${BUILT_IN_BADGE}` : ''}</span>}
            editable
            onSave={handleSave}
            onCancel={handleCancel}
            saveDisabled={!dirty || !form.name.trim() || invalidCidrs.length > 0}
            actions={!wl.isSystemDefault ? (
                <button onClick={() => setConfirmDelete(true)} className={actionButtonDanger}>Delete</button>
            ) : undefined}
        >
            {(mode) => ({
                cards: detailCards(whitelistCards({ mode }), {
                details: (
                <DetailSection title="Details">
                    <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                        <DetailField label="Name" value={wl.name} />
                        <DetailField label="Status" value={status.label} />
                        <DetailField label="Applies to" value={`${appliesTo(wl)} (scope ${wl.scope})`} />
                        <DetailField label="Protocol" value={wl.protocol || '-'} />
                        <DetailField label="Certificate Authority" value={caName} />
                        <DetailField label={BUILT_IN_BADGE} value={wl.isSystemDefault ? 'Yes, created by setup: it can be edited and disabled, not deleted' : 'No'} />
                        <DetailField label="Description" value={wl.description || '-'} />
                        <DetailField label="Created" value={formatDate(wl.createdAt)} />
                        <DetailField label="Updated" value={formatDate(wl.updatedAt)} />
                    </div>
                    {rulePaths(wl).length > 0 && (
                        <div className="mt-3">
                            <span className="text-xs text-ink-muted">Paths it covers</span>
                            <ul className="mt-1 data-mono text-xs text-ink space-y-0.5">
                                {rulePaths(wl).map((path) => <li key={path}>{path}</li>)}
                            </ul>
                        </div>
                    )}
                    <div className="mt-3">
                        <span className="text-xs text-ink-muted">Addresses ({(wl.cidrs || []).length})</span>
                        <div className="mt-1 max-h-72 overflow-y-auto rounded border border-line bg-sunken p-2 data-mono space-y-0.5">
                            {(wl.cidrs || []).length === 0
                                ? <span className="text-warn">None: this rule blocks every address for what it covers.</span>
                                : (wl.cidrs || []).map((c, i) => <div key={i} className="text-ink">{c}</div>)}
                        </div>
                    </div>
                </DetailSection>
                ),
                form: (
                <DetailSection title="Edit access list rule">
                    <div className="space-y-4 max-w-2xl">
                        <div className="bg-info-soft border border-info/40 rounded p-2 text-xs text-info">
                            What a rule applies to, its CA and its protocol are set when it is created. To change them, create a new rule.
                        </div>
                        <div>
                            <label className={labelCls}>Name *</label>
                            <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
                                autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={inputCls} />
                        </div>
                        <div>
                            <label className={labelCls}>Description</label>
                            <input type="text" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })}
                                autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={inputCls} />
                        </div>
                        <div>
                            <label htmlFor="whitelist-cidrs" className={labelCls}>Addresses (CIDRs)</label>
                            <ChipListInput id="whitelist-cidrs" value={form.cidrs} onChange={(next) => setForm({ ...form, cidrs: next })}
                                validate={validateCidr} caseInsensitive mono aria-describedby="whitelist-cidrs-hint"
                                placeholder="e.g. 10.0.0.0/8, then Enter" />
                            <FieldHint id="whitelist-cidrs-hint">
                                At least one address or range. Use 0.0.0.0/0 and ::/0 together to allow any address.
                            </FieldHint>
                        </div>
                        <label className="flex items-center gap-2 text-sm text-ink">
                            <input type="checkbox" checked={form.isEnabled} onChange={(e) => setForm({ ...form, isEnabled: e.target.checked })} className="h-4 w-4 rounded border-line-strong text-accent-ink focus:ring-accent" />
                            Enabled
                        </label>
                        {invalidCidrs.length > 0 && <FieldHint tone="warn">Save is disabled until the CIDRs marked invalid are fixed or removed.</FieldHint>}
                        <LockoutWarning lockout={editPreview} />
                        {formError && <p className="text-sm text-crit">{formError}</p>}
                    </div>
                </DetailSection>
                ),
                }),
                dialogs: (<>
            <ConfirmModal
                isOpen={confirmDelete}
                title="Delete access list rule"
                message={(
                    <div className="space-y-2">
                        <p>{`Delete the rule "${wl.name}"? This cannot be undone.`}</p>
                        <LockoutWarning lockout={deletePreview} />
                    </div>
                )}
                confirmLabel={deletePreview?.locksOut ? 'Delete anyway' : 'Delete'}
                loading={deleting}
                onConfirm={doDelete}
                onCancel={() => setConfirmDelete(false)}
            />
            {lockoutModal}
                </>),
            })}
        </DetailPage>
    );
};

export default WhitelistDetail;
