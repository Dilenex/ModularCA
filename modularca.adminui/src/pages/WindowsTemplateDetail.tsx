import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa, apiPutWithMfa, apiDeleteWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import { actionButtonDanger } from '@shared/components/actionButtons';
import { copyText } from '@shared/clipboard';
import { Capabilities, StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { windowsTemplateCards } from './detailPageLayout';
import { useStepUp } from '../components/StepUpMfaContext';
import { useAuth } from '../context/AuthContext';
import { formatTimestamp, utcTitle } from './auditLogModel';
import { msaeSetupPath, msaeTemplatePath, msaeTemplatesPath } from './msaeScope';
import {
    emptyTemplateForm, oidReadableByWindows, templateCertProfiles, templateFormComplete, templateFormOf, templateKind,
    templateRequest, templateRequestProfiles, templateSigningProfiles, templateVersion,
    type TemplateCa, type TemplateCertProfile, type TemplateForm, type TemplateRequestProfile, type TemplateRow, type TemplateSigningProfile,
} from './windowsAutoenrollment';

const list = (data: any): any[] => (Array.isArray(data) ? data : (data?.items || []));

/**
 * A certificate template's own page, under Windows Autoenrollment: View shows what Windows
 * clients are offered, Edit changes it. The template keeps its OID through an edit; a change to
 * what it issues raises its minor version on the server, and "Ask every holder to enroll again"
 * raises the major version. With no id in the route (`/authorities/windows/:id/templates/new`) it
 * creates a template for that CA, Cancel beside Create.
 */
const WindowsTemplateDetail: React.FC = () => {
    const { templateId, id: newForCaId } = useParams<{ templateId?: string; id?: string }>();
    const isNew = !templateId;
    const navigate = useNavigate();
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { can } = useAuth();

    const [template, setTemplate] = useState<TemplateRow | null>(null);
    const [loading, setLoading] = useState(!isNew);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    const [saveError, setSaveError] = useState<NoticeInput | null>(null);
    const [form, setForm] = useState<TemplateForm>(emptyTemplateForm(newForCaId ?? ''));
    const [refresh, setRefresh] = useState(0);
    const [confirmDelete, setConfirmDelete] = useState(false);
    const [deleting, setDeleting] = useState(false);
    const [copied, setCopied] = useState(false);

    const [cas, setCas] = useState<TemplateCa[]>([]);
    const [certProfiles, setCertProfiles] = useState<TemplateCertProfile[]>([]);
    const [signingProfiles, setSigningProfiles] = useState<TemplateSigningProfile[]>([]);
    const [requestProfiles, setRequestProfiles] = useState<TemplateRequestProfile[]>([]);

    useEffect(() => {
        if (isNew) return;
        let cancelled = false;
        setLoading(true);
        setLoadError(null);
        apiGet<TemplateRow>(`/api/v1/admin/templates/${templateId}`)
            .then((t) => { if (!cancelled) { setTemplate(t); setForm(templateFormOf(t)); } })
            .catch((err) => { if (!cancelled) setLoadError(errorNotice(err, 'Could not load the template')); })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [templateId, isNew, refresh]);

    useEffect(() => {
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => setCas(list(data).map((a: any) => ({ id: a.id, name: a.name, spaceId: a.spaceId ?? null, certificateId: a.certificateId ?? null }))))
            .catch(() => setCas([]));
        apiGet<any>('/api/v1/admin/cert-profiles').then((d) => setCertProfiles(list(d))).catch(() => setCertProfiles([]));
        apiGet<any>('/api/v1/admin/signing-profiles').then((d) => setSigningProfiles(list(d))).catch(() => setSigningProfiles([]));
        apiGet<any>('/api/v1/admin/request-profiles').then((d) => setRequestProfiles(list(d))).catch(() => setRequestProfiles([]));
    }, []);

    // A template belongs to a CA the viewer manages; the server refuses any other.
    const managedCas = useMemo(() => cas.filter((c) => can(Capabilities.CaManage, c.id)).sort((a, b) => a.name.localeCompare(b.name)), [cas, can]);
    const ca = cas.find((c) => c.id === form.caId) ?? null;
    const signingChoices = templateSigningProfiles(signingProfiles, ca);
    const certChoices = templateCertProfiles(certProfiles, ca);
    const requestChoices = templateRequestProfiles(requestProfiles, ca);

    /** Picking another CA keeps only the profile choices that still fit it. */
    const chooseCa = (caId: string) => {
        const next = cas.find((c) => c.id === caId) ?? null;
        setForm((f) => ({
            ...f, caId,
            signingProfileId: templateSigningProfiles(signingProfiles, next).some((p) => p.id === f.signingProfileId) ? f.signingProfileId : '',
            certProfileId: templateCertProfiles(certProfiles, next).some((p) => p.id === f.certProfileId) ? f.certProfileId : '',
            requestProfileId: templateRequestProfiles(requestProfiles, next).some((p) => p.id === f.requestProfileId) ? f.requestProfileId : '',
        }));
    };

    const backTo = msaeTemplatesPath((template?.caId ?? newForCaId) || form.caId);
    const initial = template ? templateFormOf(template) : emptyTemplateForm(newForCaId ?? '');
    const dirty = JSON.stringify(form) !== JSON.stringify(initial);

    const handleSave = async () => {
        setSaveError(null);
        try {
            if (isNew) {
                const created = await apiPostWithMfa<TemplateRow>('/api/v1/admin/templates', templateRequest(form), requireStepUp, StepUpOps.CreateCertificateTemplate);
                showToast('success', 'Template created');
                navigate(msaeTemplatePath(created.id), { replace: true });
            } else {
                await apiPutWithMfa(`/api/v1/admin/templates/${template!.id}`, templateRequest(form, template!), requireStepUp, StepUpOps.UpdateCertificateTemplate, template!.id);
                showToast('success', 'Template saved');
                setRefresh((r) => r + 1);
            }
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setSaveError(errorNotice(err, isNew ? 'The template was not created' : 'The template was not saved'));
            throw err;
        }
    };

    const handleCancel = () => {
        setSaveError(null);
        if (isNew) navigate(backTo);
        else setForm(initial);
    };

    const doDelete = async () => {
        if (!template) return;
        setDeleting(true);
        try {
            await apiDeleteWithMfa(`/api/v1/admin/templates/${template.id}`, requireStepUp, StepUpOps.DeleteCertificateTemplate, template.id);
            showToast('success', 'Template deleted');
            navigate(msaeTemplatesPath(template.caId));
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setLoadError(errorNotice(err, 'The template was not deleted'));
        } finally {
            setDeleting(false);
            setConfirmDelete(false);
        }
    };

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (!isNew && !template) return <div className="p-6"><InlineNotice notice={loadError ?? 'Template not found.'} /></div>;

    const caName = (template?.caName ?? ca?.name) || 'CA';
    const title = isNew ? 'New template' : template!.name;

    const editForm = (
        <DetailSection title={isNew ? 'New template' : 'Edit template'}>
            <div className="space-y-4 max-w-xl">
                <div>
                    <label className={labelClass} htmlFor="template-ca">Certificate authority</label>
                    <select id="template-ca" className={inputClass} value={form.caId} onChange={(e) => chooseCa(e.target.value)}>
                        <option value="">Choose a CA</option>
                        {managedCas.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                    </select>
                </div>
                <div>
                    <label className={labelClass} htmlFor="template-name">Name</label>
                    <input id="template-name" type="text" className={inputClass} value={form.name} placeholder="e.g. Workstation"
                        onChange={(e) => setForm({ ...form, name: e.target.value })} />
                    <FieldHint>Windows clients see this name in their list of templates.</FieldHint>
                </div>
                <div>
                    <label className={labelClass} htmlFor="template-description">Description</label>
                    <input id="template-description" type="text" className={inputClass} value={form.description} placeholder="Optional"
                        onChange={(e) => setForm({ ...form, description: e.target.value })} />
                </div>
                <fieldset>
                    <legend className={labelClass}>For</legend>
                    <div className="flex items-center gap-4 text-sm text-ink">
                        <label className="inline-flex items-center gap-2">
                            <input type="radio" name="template-kind" checked={form.machine} onChange={() => setForm({ ...form, machine: true })} />
                            Computers
                        </label>
                        <label className="inline-flex items-center gap-2">
                            <input type="radio" name="template-kind" checked={!form.machine} onChange={() => setForm({ ...form, machine: false })} />
                            Users
                        </label>
                    </div>
                    <FieldHint>A computer template is enrolled for by the machine, a user template by each person who signs in.</FieldHint>
                </fieldset>
                <div>
                    <label className={labelClass} htmlFor="template-cert-profile">Certificate profile</label>
                    <select id="template-cert-profile" className={inputClass} value={form.certProfileId} disabled={!ca}
                        onChange={(e) => setForm({ ...form, certProfileId: e.target.value })}>
                        <option value="">{ca ? 'Choose a certificate profile' : 'Choose a CA first'}</option>
                        {certChoices.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                    </select>
                    <FieldHint>Profiles for end-entity certificates in the CA&apos;s scope; CA and infrastructure profiles are left out.</FieldHint>
                </div>
                <div>
                    <label className={labelClass} htmlFor="template-signing-profile">Signing profile</label>
                    <select id="template-signing-profile" className={inputClass} value={form.signingProfileId} disabled={!ca}
                        onChange={(e) => setForm({ ...form, signingProfileId: e.target.value })}>
                        <option value="">{ca ? 'Choose a signing profile' : 'Choose a CA first'}</option>
                        {signingChoices.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                    </select>
                    <FieldHint>Only the signing profiles that issue from this CA.</FieldHint>
                </div>
                <div>
                    <label className={labelClass} htmlFor="template-request-profile">Request profile (optional)</label>
                    <select id="template-request-profile" className={inputClass} value={form.requestProfileId} disabled={!ca}
                        onChange={(e) => setForm({ ...form, requestProfileId: e.target.value })}>
                        <option value="">None</option>
                        {requestChoices.map((p) => <option key={p.id} value={p.id}>{p.name}{p.requireApproval ? ' (requires approval)' : ''}</option>)}
                    </select>
                </div>
                <ToggleField label="Enabled" checked={form.isEnabled} onChange={(v) => setForm({ ...form, isEnabled: v })}
                    description="An enabled template is offered to Windows clients; a disabled one is offered to no one." />
                {isNew ? (
                    <div>
                        <label className={labelClass} htmlFor="template-oid">Template OID (optional)</label>
                        <input id="template-oid" type="text" className={`${inputClass} font-mono`} value={form.oid}
                            placeholder="Generated if blank" onChange={(e) => setForm({ ...form, oid: e.target.value })} />
                        <FieldHint>Set it only to keep the OID of a template moved from AD CS. Windows drops a template whose OID has an arc above 9223372036854775807.</FieldHint>
                    </div>
                ) : (
                    <>
                        <DetailField label="Template OID" value={template!.msaeTemplateOid || 'Given when saved'} mono />
                        <ToggleField label="Ask every holder to enroll again" checked={form.reenroll} onChange={(v) => setForm({ ...form, reenroll: v })}
                            description={`Raises the major version from ${template!.msaeMajorVersion ?? 100}. Each Windows client holding a certificate from this template then enrolls for a new one.`} />
                    </>
                )}
            </div>
        </DetailSection>
    );

    const view = template && (
        <DetailSection title="Template">
            <div className="max-w-xl">
                <DetailField label="Certificate authority" value={template.caName || template.caId} />
                <DetailField label="Name" value={template.name} />
                <DetailField label="Description" value={template.description} />
                <DetailField label="For" value={templateKind(template.msaeMachineType) === 'User' ? 'Users' : 'Computers'} />
                <DetailField label="Certificate profile" value={template.certProfileName || template.certProfileId} />
                <DetailField label="Signing profile" value={template.signingProfileName || template.signingProfileId} />
                <DetailField label="Request profile" value={template.requestProfileName || 'None'} />
                <DetailField label="Offered to Windows" value={!template.isEnabled ? 'No, the template is disabled' : template.msaeTemplateOid ? 'Yes' : 'Not yet; saving the template offers it'} />
                <DetailField label="Template OID" mono value={template.msaeTemplateOid ? (
                    <span className="inline-flex items-center gap-2">
                        <span>{template.msaeTemplateOid}</span>
                        <button type="button" className="px-1.5 py-0.5 text-[11px] rounded border border-line-strong text-ink hover:bg-hover"
                            onClick={async () => { if (await copyText(template.msaeTemplateOid!)) { setCopied(true); window.setTimeout(() => setCopied(false), 1500); } }}>
                            {copied ? 'Copied' : 'Copy'}
                        </button>
                    </span>
                ) : 'Given when saved'} />
                {template.msaeTemplateOid && !oidReadableByWindows(template.msaeTemplateOid) && (
                    <FieldHint tone="warn">Windows cannot read this OID, so no client sees the template.</FieldHint>
                )}
                <DetailField label="Version" value={templateVersion(template)} />
                <DetailField label="Created" value={template.createdAt ? <span title={utcTitle(template.createdAt)}>{formatTimestamp(template.createdAt)}</span> : null} />
            </div>
        </DetailSection>
    );

    return (
        <DetailPage
            breadcrumbs={[
                { label: 'Windows Autoenrollment', to: msaeSetupPath(template?.caId ?? newForCaId ?? '') },
                { label: 'Templates', to: backTo },
                { label: title },
            ]}
            title={title}
            status={template ? <StatusBadge status={template.isEnabled ? 'enabled' : 'disabled'} /> : undefined}
            subtitle={caName}
            backTo={backTo}
            editable={isNew || can(Capabilities.CaManage, template!.caId)}
            initialMode={isNew ? 'edit' : 'view'}
            modeToggle={!isNew}
            saveLabel={isNew ? 'Create' : 'Save'}
            onSave={handleSave}
            onCancel={handleCancel}
            saveDisabled={!templateFormComplete(form) || (!isNew && !dirty)}
            actions={!isNew && can(Capabilities.CaManage, template!.caId)
                ? <button type="button" onClick={() => setConfirmDelete(true)} disabled={deleting} className={actionButtonDanger}>Delete</button>
                : undefined}
        >
            {(mode) => ({
                notices: (<>
                    <InlineNotice notice={loadError} />
                    <InlineNotice notice={saveError} />
                </>),
                cards: detailCards(windowsTemplateCards({ mode }), { form: editForm, template: view }),
                dialogs: (
                <ConfirmModal
                    isOpen={confirmDelete}
                    title="Delete template"
                    message={`Delete "${template?.name ?? ''}"? Windows clients stop seeing it at their next policy refresh, and certificates already issued from it stay valid.`}
                    confirmLabel="Delete"
                    tone="crit"
                    loading={deleting}
                    onConfirm={doDelete}
                    onCancel={() => setConfirmDelete(false)}
                />
                ),
            })}
        </DetailPage>
    );
};

export default WindowsTemplateDetail;
