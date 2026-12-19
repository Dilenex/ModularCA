import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import { apiGet, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { ConfigInput, ConfigToggle, SaveButton, SectionHeader, SettingsMetaContext, cardClass, useSettingsMeta } from './SettingsFields';
import { PAGE_CARD_FIELDS } from '../pages/settingsMeta';
import { instanceEabSummary } from '../pages/acmePage';

interface AcmePolicies {
    externalAccountRequired?: boolean;
    enforceCaa?: boolean;
    termsOfServiceUrl?: string;
}

/**
 * ACME page: the instance's ACME policies (external account binding, CAA, terms of service URL).
 * Read from GET /api/v1/admin/config and saved with PUT /api/v1/admin/config/acme-policies, the
 * endpoints the Settings page used for them; both need a system administrator, so the page shows
 * this card only to one. It is the only section of the ACME page's Settings tab, so it starts open.
 * The external account setting only ever adds a requirement: on, every CA requires an account key;
 * off, each CA's own setting under Protocol Config decides, which the summary says rather than "Off".
 */
export const AcmePoliciesCard: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const meta = useSettingsMeta();
    const [acme, setAcme] = useState<AcmePolicies | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [expanded, setExpanded] = useState(true);
    const [saving, setSaving] = useState(false);

    const load = () => {
        apiGet<any>('/api/v1/admin/config', { toast: false })
            .then((c) => { setAcme(c?.acme ?? {}); setError(null); })
            .catch((err) => setError(errorNotice(err, 'The ACME policies could not be read.')));
    };
    useEffect(load, []);

    const update = (field: keyof AcmePolicies, value: any) => setAcme((current) => ({ ...current, [field]: value }));

    const save = async () => {
        if (!acme) return;
        setSaving(true);
        try {
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/acme-policies', acme, requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'ACME policies updated');
            load();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save the ACME policies');
        } finally {
            setSaving(false);
        }
    };

    return (
        <SettingsMetaContext.Provider value={meta}>
            <div className={cardClass}>
                <SectionHeader fields={PAGE_CARD_FIELDS.acme} title="ACME Policies" expanded={expanded} onToggle={() => setExpanded(!expanded)}
                    description={acme ? `${instanceEabSummary(acme.externalAccountRequired === true)}, CAA: ${acme.enforceCaa ? 'On' : 'Off'}, ToS: ${acme.termsOfServiceUrl ? 'Published' : 'None'}` : 'Loading...'} tag="live" />
                {expanded && (
                    <div className="p-4 border-t border-line space-y-4">
                        {error && <InlineNotice notice={error} />}
                        {acme && (
                            <>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="External Account Required" checked={acme.externalAccountRequired ?? false} path="acme.externalAccountRequired" onChange={(v) => update('externalAccountRequired', v)}
                                        hint="On, every CA requires an account key (EAB) for a new ACME account, whatever its own setting. Off, this setting requires nothing, and each CA's own setting under Protocol Config decides." />
                                    <ConfigToggle label="Enforce CAA" checked={acme.enforceCaa ?? false} path="acme.enforceCaa" onChange={(v) => update('enforceCaa', v)}
                                        hint="Before issuing, the DNS CAA records for each requested name are checked; a record that does not name this CA blocks issuance. Needs working DNS resolution from this host." />
                                </div>
                                <ConfigInput label="Terms of Service URL" value={acme.termsOfServiceUrl} path="acme.termsOfServiceUrl" onChange={(v) => update('termsOfServiceUrl', v)} placeholder="https://ca.example.com/terms (leave empty to publish none)" />
                                <p className="text-xs text-ink-muted">
                                    Setting this advertises the URL in the ACME directory <em>and</em> makes account
                                    registration require agreement. Leave it empty and clients register without agreeing —
                                    per RFC 8555 a server may only demand agreement to terms it actually publishes.
                                </p>
                                <SaveButton saving={saving} onClick={save} label="Save ACME Policies" />
                            </>
                        )}
                    </div>
                )}
            </div>
        </SettingsMetaContext.Provider>
    );
};

export default AcmePoliciesCard;
