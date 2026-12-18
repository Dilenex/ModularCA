import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { inputClass } from '@shared/components/forms';
import { Capabilities, StepUpOps } from '@shared/generated';
import { apiGet, apiPostWithMfa, apiPutWithMfa } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from './StepUpMfaContext';
import ConfirmModal from './ConfirmModal';
import { ConstraintPanel } from './ConstraintPanel';
import { listDate, localDay } from '../pages/listDisplay';
import {
    DEFAULT_CHOICE, changedRoles, choicesFor, otherDefaultNames, roleConstraintGroups, roleLabel, savedChoices, sharedConstraintGroup, toRequest,
    type InfrastructureChoices, type InfrastructureProfilesAnswer,
} from '../pages/infrastructureProfiles';
import { offersRevokeReplaced, reissueBody, reissueLabel, serviceState, type ServiceRole } from '../pages/caServiceCertificates';

type ServiceAnswer = Omit<InfrastructureProfilesAnswer, 'roles'> & { roles: ServiceRole[] };

/// <summary>
/// A CA's own service certificates in one table: the OCSP responder, the TSA signer and the CMP
/// signer, each with the certificate the CA points at (linked), the certificate profile it is
/// issued under (a picker, saved for all rows at once behind step-up), its expiry, its state and
/// a Reissue. Reissue confirms first, with "Revoke the replaced certificate" on by default, then
/// issues the new certificate behind step-up, points the CA at it and registers it with the
/// running service. A row whose certificate the CA cannot use (OCSP refusing, revoked, expired)
/// carries the page's one primary Reissue. Below, what each profile gives its certificate.
/// </summary>
const CaServiceCertificatesPanel: React.FC<{ ca: any; caKey: string; onChanged: () => void }> = ({ ca, caKey, onChanged }) => {
    const { requireStepUp } = useStepUp();
    const { can } = useAuth();
    // The reissue endpoint asks for ca.manage at system scope (SystemOperator) and on the CA.
    const mayReissue = can(Capabilities.CaManage) && can(Capabilities.CaManage, ca.id);
    const [answer, setAnswer] = useState<ServiceAnswer | null>(null);
    const [choices, setChoices] = useState<InfrastructureChoices>({});
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    const [saveError, setSaveError] = useState<NoticeInput | null>(null);
    const [saved, setSaved] = useState<string | null>(null);
    const [saving, setSaving] = useState(false);
    const [confirming, setConfirming] = useState<ServiceRole | null>(null);
    const [revokeReplaced, setRevokeReplaced] = useState(true);
    const [reissuing, setReissuing] = useState(false);
    const [result, setResult] = useState<any | null>(null);
    const [reissueError, setReissueError] = useState<NoticeInput | null>(null);

    const load = useCallback(async () => {
        try {
            const data = await apiGet<ServiceAnswer>(`/api/v1/admin/authorities/${ca.id}/infrastructure-profiles`);
            setAnswer(data);
            setChoices(savedChoices(data.roles));
            setLoadError(null);
        } catch (err) {
            setLoadError(errorNotice(err, 'Failed to load the service certificates of this CA'));
        }
    }, [ca.id]);

    useEffect(() => { load(); }, [load]);

    if (loadError) return <InlineNotice notice={loadError} variant="line" />;
    if (!answer) return <p className="text-xs text-ink-muted">Loading service certificates…</p>;

    const changed = changedRoles(answer.roles, choices);
    const ocspProblem: string | null = ca.ocspResponder?.problem ?? null;
    const cert = ca.certificate;

    const save = async () => {
        setSaving(true);
        setSaveError(null);
        setSaved(null);
        try {
            const res = await apiPutWithMfa<any>(
                `/api/v1/admin/authorities/${ca.id}/infrastructure-profiles`,
                toRequest(choices),
                requireStepUp,
                StepUpOps.UpdateCa,
                ca.id,
            );
            setSaved(res?.message ?? 'Saved.');
            await load();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setSaveError(errorNotice(err, 'Save failed'));
        } finally {
            setSaving(false);
        }
    };

    const openConfirm = (role: ServiceRole) => {
        setRevokeReplaced(true);
        setReissueError(null);
        setResult(null);
        setConfirming(role);
    };

    const reissue = async () => {
        if (!confirming) return;
        const role = confirming;
        setReissuing(true);
        try {
            const res = await apiPostWithMfa<any>(
                `/api/v1/admin/authorities/${caKey}/reissue-infrastructure`,
                reissueBody(role.key, offersRevokeReplaced(role) && revokeReplaced),
                requireStepUp,
                StepUpOps.ReissueInfrastructureCerts,
                caKey,
                { toast: false },
            );
            setResult({ ...res, role: roleLabel(role), verb: role.certificate ? 'reissued' : 'issued' });
            setConfirming(null);
            await load();
            onChanged();
        } catch (err: any) {
            // Cancelling the step-up prompt is a deliberate choice, not a failure to report.
            if (err?.message !== 'Step-up MFA cancelled') setReissueError(errorNotice(err, 'Reissue failed'));
            setConfirming(null);
        } finally {
            setReissuing(false);
        }
    };

    const newSerial: string | null = result?.newOcspResponderSerial ?? result?.newTsaSerial ?? result?.newCmpSignerSerial ?? null;

    const columns: DataTableColumn<ServiceRole>[] = [
        {
            key: 'role', header: 'Certificate', defaultWidth: 200, truncate: false, exportValue: (r) => roleLabel(r),
            render: (r) => (
                <span className="flex flex-col">
                    <span className="text-ink">{roleLabel(r)}</span>
                    {r.problem && (choices[r.key] ?? DEFAULT_CHOICE) === (r.chosenProfileId ?? DEFAULT_CHOICE) && <span className="text-xs text-warn whitespace-normal">{r.problem}</span>}
                </span>
            ),
        },
        {
            key: 'serial', header: 'Serial', defaultWidth: 220, exportValue: (r) => r.certificate?.serialNumber ?? '',
            render: (r) => r.certificate
                ? <Link to={`/certificates/${r.certificate.serialNumber}`} className="data-mono text-accent-ink hover:underline">{displaySerial(r.certificate.serialNumber)}</Link>
                : <span className="text-ink-muted">Not issued</span>,
        },
        {
            key: 'profile', header: 'Certificate profile', defaultWidth: 280, truncate: false, exportValue: (r) => r.profileName ?? r.defaultProfileName,
            render: (r) => (
                <select
                    aria-label={`Certificate profile of the ${roleLabel(r)}`}
                    className={inputClass}
                    value={choices[r.key] ?? DEFAULT_CHOICE}
                    onChange={(e) => { setChoices({ ...choices, [r.key]: e.target.value }); setSaved(null); }}
                >
                    <option value={DEFAULT_CHOICE}>Default ({r.defaultProfileName})</option>
                    {choicesFor(r, answer.candidates, otherDefaultNames(r, answer.roles)).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
            ),
        },
        {
            key: 'expires', header: 'Expires', defaultWidth: 180, exportValue: (r) => r.certificate?.notAfter ?? '',
            render: (r) => <span className="text-ink-muted">{r.certificate ? listDate(r.certificate.notAfter) : '-'}</span>,
        },
        {
            key: 'state', header: 'State', defaultWidth: 110, truncate: false, exportValue: (r) => serviceState(r, ocspProblem).label,
            render: (r) => { const s = serviceState(r, ocspProblem); return <StatusBadge status={s.status} label={s.label} />; },
        },
        {
            key: 'actions', header: 'Actions', defaultWidth: 120, truncate: false, exportValue: () => '',
            render: (r) => {
                const unsaved = changed.some((c) => c.key === r.key);
                return (
                    <button type="button"
                        className={serviceState(r, ocspProblem).broken && !unsaved && mayReissue ? actionButtonPrimary : actionButton}
                        disabled={reissuing || unsaved || !mayReissue}
                        title={!mayReissue ? 'A system operator reissues these certificates' : unsaved ? 'Save the certificate profile first: a reissue uses the saved one' : undefined}
                        onClick={() => openConfirm(r)}>
                        {reissueLabel(r)}
                    </button>
                );
            },
        },
    ];

    return (
        <div className="space-y-3">
            <p className="text-xs text-ink-muted max-w-3xl">
                The certificates this CA issues to itself. A reissue points the CA at the new certificate and registers it with the
                running service, live at once with no restart. Reissue them here, never from a certificate's own page.
            </p>

            {/* The CMP signer is the one of the three that is not issued at CA creation, so its absence is a state the operator has to be told about here. */}
            {!ca.cmpSigningCertificateId && cert?.carriesDigitalSignature !== true && (
                <InlineNotice severity="warning" notice={{
                    title: 'No CMP signing certificate',
                    detail: 'CMP responses are signed with the CA certificate, which OpenSSL-based clients reject. Shared-secret clients are unaffected. Issue the CMP signer below.',
                }} />
            )}
            {!ca.cmpSigningCertificateId && cert?.carriesDigitalSignature === true && (
                <p className="text-xs text-ink-muted max-w-3xl">
                    No CMP signing certificate: if CMP is enabled on this CA, its signature-protected responses are signed with the CA's own key.
                    Issue the CMP signer to give CMP a certificate that can be replaced without touching the CA.
                </p>
            )}

            <DataTable<ServiceRole>
                tableId="ca-service-certificates"
                rows={answer.roles}
                rowKey={(r) => r.key}
                columns={columns}
                empty="No service certificate"
                disableExport
            />

            <div className="flex flex-wrap items-center gap-3">
                <button type="button" onClick={save} disabled={saving || changed.length === 0} className={actionButton}>
                    {saving ? 'Saving…' : 'Save Certificate Profiles'}
                </button>
                {changed.length > 0 && (
                    <span className="text-xs text-ink-muted">
                        Saving reissues nothing. Save, then reissue to apply the change to: {changed.map(roleLabel).join(', ')}.
                    </span>
                )}
                {saved && changed.length === 0 && <span className="text-xs text-ok">{saved}</span>}
            </div>
            {saveError && <InlineNotice notice={saveError} variant="line" />}

            {result && (
                <InlineNotice severity="success" notice={{
                    title: `${result.role} ${result.verb}`,
                    detail: [
                        newSerial ? `New certificate ${displaySerial(newSerial)}.` : null,
                        result.supersededRevoked?.length > 0 ? `Revoked as superseded: ${result.supersededRevoked.map(displaySerial).join(', ')}.` : null,
                        'It is live now.',
                    ].filter(Boolean).join(' '),
                }} />
            )}
            {reissueError && <InlineNotice notice={reissueError} />}

            <details className="max-w-3xl">
                <summary className="text-xs text-accent-ink cursor-pointer">What each certificate profile gives its certificate</summary>
                <div className="mt-2 rounded border border-line bg-sunken p-3">
                    <ConstraintPanel
                        groups={[...roleConstraintGroups(answer, choices), sharedConstraintGroup(answer, (iso) => localDay(iso))]}
                        empty="No certificate profile to show."
                    />
                </div>
            </details>

            <ConfirmModal
                isOpen={confirming !== null}
                title={confirming ? `${reissueLabel(confirming)} ${roleLabel(confirming)}` : ''}
                tone="accent"
                confirmLabel={confirming ? reissueLabel(confirming) : 'Reissue'}
                loading={reissuing}
                onCancel={() => setConfirming(null)}
                onConfirm={reissue}
                message={confirming && (
                    <div className="space-y-3">
                        <p className="text-sm text-ink">
                            Issues a new {roleLabel(confirming)} certificate under {confirming.profileName ?? confirming.defaultProfileName}, points
                            this CA at it and registers it with the running service.
                        </p>
                        {offersRevokeReplaced(confirming) && confirming.certificate && (
                            <label className="flex items-start gap-2 text-sm text-ink cursor-pointer">
                                <input type="checkbox" className="mt-0.5" checked={revokeReplaced} onChange={(e) => setRevokeReplaced(e.target.checked)} />
                                <span>
                                    Revoke the replaced certificate ({displaySerial(confirming.certificate.serialNumber)})
                                    <span className="block text-xs text-ink-muted">Leave on unless you have a reason to keep two valid certificates for this CA.</span>
                                </span>
                            </label>
                        )}
                    </div>
                )}
            />
        </div>
    );
};

export default CaServiceCertificatesPanel;
