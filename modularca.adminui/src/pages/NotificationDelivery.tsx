import React, { useEffect, useState } from 'react';
import { InlineNotice } from '@shared/components/InlineNotice';
import { apiPost, apiPutWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { ChipListInput } from '@shared/components/ChipListInput';
import { listFromValue, listToCsv } from '@shared/components/chipList';
import { validateEmail } from '@shared/validators';
import { actionButton, actionButtonDanger } from '@shared/components/actionButtons';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import {
    AppliesTag, CardFieldsScope, ConfigChips, ConfigInput, ConfigNumber, ConfigSelect, ConfigToggle, FieldBadges, SaveButton, cardClass, listBlocked, secretFieldProps,
} from '../components/SettingsFields';
import { PAGE_CARD_FIELDS, type SettingsIndex, describeField, secretState } from './settingsMeta';
import { alertDeliveryWarning } from './settingsText';
import {
    type DeliveryState, type EndpointDraft, WEBHOOK_EVENT_SUGGESTIONS, draftsFromStored, endpointUrlProblem, endpointsBlockedReason, endpointsBody, endpointsOriginText,
    newDraft, secretNeedsReentry, testEmailBlockedReason, testWebhookBlockedReason,
    OLD_DEFAULT_FROM,
} from './notificationEvents';

const EMAIL_FIELDS = PAGE_CARD_FIELDS.email;
const WEBHOOK_FIELDS = PAGE_CARD_FIELDS.webhook;
const ALERT_FIELDS = PAGE_CARD_FIELDS.alert;

/* These cards hold forms, not tables: the card is capped so its background fits the form, and
   stays full width below the cap. */
const formCardClass = `${cardClass} max-w-4xl`;

const CardHeader: React.FC<{ title: string; fields: readonly string[]; description?: string }> = ({ title, fields, description }) => (
    <div className="px-4 py-3 flex items-center gap-2 bg-sunken border-b border-line">
        <h2 className="text-sm leading-5 font-semibold text-ink">{title}</h2>
        {description && <span className="text-xs leading-4 text-ink-muted ml-2">{description}</span>}
        <span className="ml-auto flex items-center"><AppliesTag fields={fields} /></span>
    </div>
);

const ResultLine: React.FC<{ result: { ok: boolean; text: string } | null }> = ({ result }) =>
    result ? <InlineNotice notice={result.text} severity={result.ok ? 'success' : 'error'} variant="line" /> : null;

const cancelled = (err: any) => err?.message === 'Step-up MFA cancelled';

/* ------------------------------------------------------------------ */
/* Email                                                               */
/* ------------------------------------------------------------------ */

const TestEmailControl: React.FC<{ delivery: DeliveryState | null; dirty: boolean }> = ({ delivery, dirty }) => {
    const [sending, setSending] = useState(false);
    const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
    const blocked = testEmailBlockedReason(delivery);
    const send = async () => {
        setSending(true);
        setResult(null);
        try {
            const data = await apiPost<any>('/api/v1/admin/notifications/test', {});
            setResult({ ok: true, text: data?.message || 'Test email sent to the admin recipients.' });
        } catch (err: any) {
            setResult({ ok: false, text: err?.message || 'The test email could not be sent.' });
        } finally {
            setSending(false);
        }
    };
    return (
        <div className="pt-4 border-t border-line space-y-2">
            <div className="flex flex-wrap items-center gap-3">
                <button type="button" onClick={send} disabled={sending || !!blocked} className={actionButton}>{sending ? 'Sending...' : 'Send Test Email'}</button>
                <span className="text-xs text-ink-muted">
                    {blocked ?? (dirty ? 'Uses the saved settings, not the unsaved changes above.' : 'Sends one message to the admin recipients with the saved settings.')}
                </span>
            </div>
            <ResultLine result={result} />
        </div>
    );
};

const EmailCard: React.FC<{ config: any; delivery: DeliveryState | null; onSaved: () => void }> = ({ config, delivery, onSaved }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [email, setEmail] = useState<any>(config.email ?? {});
    const [saving, setSaving] = useState(false);
    useEffect(() => setEmail(config.email ?? {}), [config]);
    const update = (field: string, value: any) => setEmail((e: any) => ({ ...e, [field]: value }));
    const dirty = JSON.stringify(email) !== JSON.stringify(config.email ?? {});
    const blocked = listBlocked([['Admin Recipients', email.adminRecipients, validateEmail]]);

    // The body is the section as read, edited: what the Settings card sent (EmailConfigUpdateRequest).
    const save = async () => {
        setSaving(true);
        try {
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/email', email, requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'Email settings saved');
            onSaved();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'Failed to save');
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className={formCardClass}>
            <CardHeader title="Email" fields={EMAIL_FIELDS} description={email.enabled ? `${email.authMethod || 'Password'}, ${email.smtpHost || 'no SMTP server'}` : 'Off'} />
            <CardFieldsScope fields={EMAIL_FIELDS}>
            <div className="p-4 space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <ConfigToggle label="Enabled" checked={!!email.enabled} path="email.enabled" onChange={(v) => update('enabled', v)}
                        hint="Expiry notices, alerts and approval mail go out over SMTP. Off means none is sent by email." />
                    <ConfigInput label="SMTP Host" value={email.smtpHost} path="email.smtpHost" onChange={(v) => update('smtpHost', v)} placeholder="smtp.example.com" />
                    <ConfigNumber label="SMTP Port" value={email.smtpPort} path="email.smtpPort" onChange={(v) => update('smtpPort', v)} fallback={587}
                        hint="587 for submission with STARTTLS, 465 for implicit TLS, 25 for unauthenticated relay." />
                    <ConfigToggle label="Use TLS" checked={!!email.useTls} path="email.useTls" onChange={(v) => update('useTls', v)}
                        hintTone={email.useTls ? 'muted' : 'warn'}
                        hint="Encrypts the connection to the mail server. Off sends the credentials and every message in clear text." />
                    <ConfigSelect label="Auth Method" value={email.authMethod || 'Password'} options={['Password', 'OAuth2Token', 'OAuth2ClientCredentials']} path="email.authMethod" onChange={(v) => update('authMethod', v)}
                        hint="Password: username and password. OAuth2Token: a token you obtained elsewhere, which expires and must be replaced by hand. OAuth2ClientCredentials: tokens are fetched automatically from the token URL." />
                    <ConfigInput label="Username" value={email.username} path="email.username" onChange={(v) => update('username', v)} />
                    {(email.authMethod === 'Password' || !email.authMethod) && (
                        <ConfigInput label="Password" value={email.password} path="email.password" onChange={(v) => update('password', v)} type="password"
                            hint="Shown as dots when one is stored; the console never receives it. Leave it as it is to keep it." />
                    )}
                    {email.authMethod === 'OAuth2Token' && (
                        <ConfigInput label="OAuth2 Access Token" value={email.oAuth2AccessToken} path="email.oAuth2AccessToken" onChange={(v) => update('oAuth2AccessToken', v)} type="password"
                            hint="Sent as-is with each message. Mail stops when it expires." />
                    )}
                    {email.authMethod === 'OAuth2ClientCredentials' && (
                        <>
                            <ConfigInput label="OAuth2 Client ID" value={email.oAuth2ClientId} path="email.oAuth2ClientId" onChange={(v) => update('oAuth2ClientId', v)} />
                            <ConfigInput label="OAuth2 Client Secret" value={email.oAuth2ClientSecret} path="email.oAuth2ClientSecret" onChange={(v) => update('oAuth2ClientSecret', v)} type="password" />
                            <ConfigInput label="OAuth2 Token URL" value={email.oAuth2TokenUrl} path="email.oAuth2TokenUrl" onChange={(v) => update('oAuth2TokenUrl', v)} placeholder="https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
                                hint="Token endpoint tokens are fetched from. Google: https://oauth2.googleapis.com/token" />
                            <ConfigInput label="OAuth2 Scopes" value={email.oAuth2Scopes} path="email.oAuth2Scopes" onChange={(v) => update('oAuth2Scopes', v)} placeholder="https://outlook.office365.com/.default"
                                hint="Space-separated. Empty defaults to the Microsoft 365 SMTP scope. Google: https://mail.google.com/" />
                        </>
                    )}
                    <ConfigInput label="From Address" value={email.fromAddress} path="email.fromAddress" onChange={(v) => update('fromAddress', v)} placeholder="pki@your-domain.example"
                        hint={String(email.fromAddress ?? '').trim() === OLD_DEFAULT_FROM
                            ? <span className="text-warn">This is the example address earlier versions filled in. Set one of your own: most mail servers refuse it.</span>
                            : 'Required: with none, no email is sent. Must be an address the mail server allows this account to send as, or messages are rejected.'} />
                    <ConfigInput label="From Name" value={email.fromName} path="email.fromName" onChange={(v) => update('fromName', v)} />
                    <div className="md:col-span-2">
                        <ConfigChips label="Admin Recipients" value={listFromValue(email.adminRecipients)} path="email.adminRecipients" onChange={(v) => update('adminRecipients', listToCsv(v))}
                            validate={validateEmail} caseInsensitive placeholder="admin@example.com"
                            hint="Receive every event without recipients of its own, and system alerts. Empty means those reach nobody by email." />
                    </div>
                </div>
                <SaveButton saving={saving} onClick={save} blockedReason={blocked} label="Save Email" />
                <TestEmailControl delivery={delivery} dirty={dirty} />
            </div>
            </CardFieldsScope>
        </div>
    );
};

/* ------------------------------------------------------------------ */
/* Webhooks                                                            */
/* ------------------------------------------------------------------ */

interface EndpointTest { delivered: boolean; text: string }

const EndpointRow: React.FC<{
    draft: EndpointDraft; position: number; onChange: (d: EndpointDraft) => void; onRemove: () => void;
    canTest: boolean; testing: boolean; onTest: () => void; test?: EndpointTest;
}> = ({ draft, position, onChange, onRemove, canTest, testing, onTest, test }) => {
    const id = React.useId();
    const urlProblem = draft.url ? endpointUrlProblem(draft.url) : null;
    const unchangedSaved = draft.index != null && draft.url.trim() === (draft.originalUrl ?? '').trim();
    return (
        <div className="border border-line rounded p-3 space-y-3">
            <div className="flex items-center gap-2">
                <span className="text-xs font-semibold text-ink-muted">Endpoint {position}</span>
                {draft.index == null && <span className="text-[11px] text-ink-muted">new, not saved</span>}
                <span className="ml-auto flex gap-2">
                    {canTest && (
                        <button type="button" onClick={onTest} disabled={testing || !unchangedSaved} className={actionButton}
                            title={unchangedSaved ? 'Send one test event to this endpoint' : 'Save the endpoint before testing it'}>
                            {testing ? 'Testing...' : 'Test'}
                        </button>
                    )}
                    <button type="button" onClick={onRemove} className={actionButtonDanger}>Remove</button>
                </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="md:col-span-2">
                    <label htmlFor={`${id}-url`} className={labelClass}>URL</label>
                    <input id={`${id}-url`} type="url" value={draft.url} onChange={(e) => onChange({ ...draft, url: e.target.value })} className={inputClass}
                        placeholder="https://hooks.example.com/modularca" autoComplete="off" spellCheck={false} />
                    {urlProblem ? <FieldHint tone="warn">{urlProblem}</FieldHint>
                        : <FieldHint>Events are POSTed here as JSON. https only; a host that resolves to a private, loopback or link-local address is refused at delivery.</FieldHint>}
                </div>
                <div>
                    <label htmlFor={`${id}-secret`} className={labelClass}>
                        Signing Secret <span className="inline-flex items-center h-4 align-top normal-case tracking-normal ml-1">{draft.secretSet && !draft.clearSecret ? <StatusBadge status="enabled" label="Set" /> : <StatusBadge status="disabled" label="Not set" />}</span>
                    </label>
                    <input id={`${id}-secret`} type="password" value={draft.newSecret} disabled={draft.clearSecret}
                        onChange={(e) => onChange({ ...draft, newSecret: e.target.value })} className={inputClass} {...secretFieldProps}
                        placeholder={draft.secretSet ? 'Leave blank to keep the stored secret' : 'Optional'} />
                    {secretNeedsReentry(draft)
                        ? <FieldHint tone="warn">The URL changed: enter the secret again, or clear it, so the stored one is not sent somewhere new.</FieldHint>
                        : <FieldHint>Signs each delivery with HMAC-SHA256 in the X-Webhook-Signature header. Write-only: it is never shown again.</FieldHint>}
                    {draft.secretSet && (
                        <label className="mt-1 flex items-center gap-2 text-xs text-ink">
                            <input type="checkbox" checked={draft.clearSecret} onChange={(e) => onChange({ ...draft, clearSecret: e.target.checked, newSecret: '' })}
                                className="h-4 w-4 rounded border-line-strong text-accent-ink focus:ring-accent" />
                            Clear the stored secret, so deliveries are unsigned
                        </label>
                    )}
                </div>
                <div>
                    <label htmlFor={`${id}-events`} className={labelClass}>Events</label>
                    <ChipListInput id={`${id}-events`} value={draft.events} onChange={(next) => onChange({ ...draft, events: next })}
                        suggestions={WEBHOOK_EVENT_SUGGESTIONS.map((value) => ({ value }))} caseInsensitive mono placeholder="All events" />
                    <FieldHint>Empty takes every event. A name must match exactly, ignoring case; SecurityAlert events carry their type, as SecurityAlert:AutoRenewalFailure.</FieldHint>
                </div>
            </div>
            {test && <InlineNotice notice={test.text} severity={test.delivered ? 'success' : 'error'} variant="line" />}
        </div>
    );
};

const WebhookCard: React.FC<{ config: any; delivery: DeliveryState | null; settingsMeta: SettingsIndex; onSaved: () => void }> = ({ config, delivery, settingsMeta, onSaved }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const stored = config.webhook ?? {};
    const [webhook, setWebhook] = useState<any>({ enabled: !!stored.enabled, maxRetries: stored.maxRetries, retryDelaySeconds: stored.retryDelaySeconds });
    const [drafts, setDrafts] = useState<EndpointDraft[]>(draftsFromStored(stored.endpoints));
    const [saving, setSaving] = useState(false);
    const [confirmRemoval, setConfirmRemoval] = useState(false);
    const [tests, setTests] = useState<Record<number, EndpointTest>>({});
    const [testing, setTesting] = useState<number | 'all' | null>(null);
    const [testSummary, setTestSummary] = useState<{ ok: boolean; text: string } | null>(null);

    useEffect(() => {
        const s = config.webhook ?? {};
        setWebhook({ enabled: !!s.enabled, maxRetries: s.maxRetries, retryDelaySeconds: s.retryDelaySeconds });
        setDrafts(draftsFromStored(s.endpoints));
        setTests({});
    }, [config]);

    const storedCount = (stored.endpoints ?? []).length;
    const removed = storedCount - new Set(drafts.filter((d) => d.index != null).map((d) => d.index)).size;
    const blocked = endpointsBlockedReason(drafts);
    const endpointsMeta = describeField(settingsMeta, 'webhook.endpoints');
    const origin = endpointsOriginText(secretState(endpointsMeta, null), storedCount);

    const save = async () => {
        setConfirmRemoval(false);
        setSaving(true);
        try {
            const body = { enabled: webhook.enabled, maxRetries: webhook.maxRetries, retryDelaySeconds: webhook.retryDelaySeconds, endpoints: endpointsBody(drafts) };
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/webhook', body, requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'Webhook settings saved');
            onSaved();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'Failed to save');
        } finally {
            setSaving(false);
        }
    };

    const runTest = async (index: number | null) => {
        setTesting(index ?? 'all');
        setTestSummary(null);
        try {
            const data = await apiPost<any>(`/api/v1/admin/notifications/test-webhook${index != null ? `?index=${index}` : ''}`, {});
            const next: Record<number, EndpointTest> = index == null ? {} : { ...tests };
            for (const r of data?.results ?? []) {
                next[r.index] = r.delivered
                    ? { delivered: true, text: `Delivered to ${r.host} (${r.statusCode}).` }
                    : { delivered: false, text: `Not delivered to ${r.host}: ${r.problem}` };
            }
            setTests(next);
            if (index == null) setTestSummary({ ok: (data?.results ?? []).every((r: any) => r.delivered), text: data?.message || 'Test sent.' });
        } catch (err: any) {
            setTestSummary({ ok: false, text: err?.message || 'The test could not be sent.' });
        } finally {
            setTesting(null);
        }
    };

    const savedTestBlocked = testWebhookBlockedReason(delivery);
    // Results come back by stored position; a row shows the result for the endpoint it was read as.
    const testFor = (d: EndpointDraft) => (d.index != null ? tests[d.index] : undefined);

    return (
        <div className={formCardClass}>
            <CardHeader title="Webhooks" fields={WEBHOOK_FIELDS}
                description={stored.enabled ? `On, ${storedCount} endpoint${storedCount === 1 ? '' : 's'}` : 'Off'} />
            <CardFieldsScope fields={WEBHOOK_FIELDS}>
            <div className="p-4 space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <ConfigToggle label="Enabled" checked={!!webhook.enabled} path="webhook.enabled" onChange={(v) => setWebhook({ ...webhook, enabled: v })}
                        hint="Events are POSTed to the endpoints below. Off means no delivery is attempted." />
                    <div />
                    <ConfigNumber label="Max Retries" value={webhook.maxRetries} path="webhook.maxRetries" onChange={(v) => setWebhook({ ...webhook, maxRetries: v })} fallback={3}
                        hint="Further attempts after a failed delivery before the event is dropped." />
                    <ConfigNumber label="Retry Delay Seconds" value={webhook.retryDelaySeconds} path="webhook.retryDelaySeconds" onChange={(v) => setWebhook({ ...webhook, retryDelaySeconds: v })} fallback={5}
                        hint="Wait before the first retry; each later retry waits twice as long." />
                </div>

                <div className="space-y-2">
                    <div className="flex items-center gap-2">
                        <h3 className="label-caps">Endpoints<FieldBadges path="webhook.endpoints" /></h3>
                        {origin && <span className="text-[11px] text-ink-muted">{origin}</span>}
                    </div>
                    {drafts.length === 0 && <p className="text-xs text-ink-muted">No endpoint is set.</p>}
                    {drafts.map((d, i) => (
                        <EndpointRow key={`${d.index ?? 'new'}-${i}`} draft={d} position={i + 1}
                            onChange={(next) => setDrafts(drafts.map((x, j) => (j === i ? next : x)))}
                            onRemove={() => setDrafts(drafts.filter((_, j) => j !== i))}
                            canTest={!savedTestBlocked} testing={testing != null && (testing === 'all' || testing === d.index)} onTest={() => d.index != null && runTest(d.index)} test={testFor(d)} />
                    ))}
                    <button type="button" onClick={() => setDrafts([...drafts, newDraft()])} className={actionButton}>Add Endpoint</button>
                </div>

                <SaveButton saving={saving} onClick={() => (removed > 0 ? setConfirmRemoval(true) : save())} blockedReason={blocked} label="Save Webhooks" />

                <div className="pt-4 border-t border-line space-y-2">
                    <div className="flex flex-wrap items-center gap-3">
                        <button type="button" onClick={() => runTest(null)} disabled={testing != null || !!savedTestBlocked} className={actionButton}>
                            {testing === 'all' ? 'Sending...' : 'Send Test Webhook'}
                        </button>
                        <span className="text-xs text-ink-muted">
                            {savedTestBlocked ?? 'Sends one test event to each saved endpoint, whatever events it takes, and shows each result.'}
                        </span>
                    </div>
                    <ResultLine result={testSummary} />
                </div>
            </div>
            </CardFieldsScope>
            <ConfirmModal isOpen={confirmRemoval} title="Remove webhook endpoints"
                message={`Saving removes ${removed} endpoint${removed === 1 ? '' : 's'} and ${removed === 1 ? 'its' : 'their'} signing secret${removed === 1 ? '' : 's'}. Events stop being posted there at once.`}
                confirmLabel="Save and remove" tone="warn" loading={saving} onConfirm={save} onCancel={() => setConfirmRemoval(false)} />
        </div>
    );
};

/* ------------------------------------------------------------------ */
/* Read-only, for a system operator                                    */
/* ------------------------------------------------------------------ */

const ReadOnlyDelivery: React.FC<{ delivery: DeliveryState | null }> = ({ delivery }) => {
    const email: any = delivery?.email ?? {};
    const endpoints = delivery?.webhook?.endpoints ?? [];
    const [testing, setTesting] = useState(false);
    const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
    const testWebhooks = async () => {
        setTesting(true);
        setResult(null);
        try {
            const data = await apiPost<any>('/api/v1/admin/notifications/test-webhook', {});
            const failed = (data?.results ?? []).filter((r: any) => !r.delivered);
            setResult({ ok: failed.length === 0, text: [data?.message, ...failed.map((r: any) => `Endpoint ${r.index + 1} (${r.host}): ${r.problem}`)].filter(Boolean).join(' ') });
        } catch (err: any) {
            setResult({ ok: false, text: err?.message || 'The test could not be sent.' });
        } finally {
            setTesting(false);
        }
    };
    return (
        <div className="space-y-4">
            <InlineNotice severity="info" notice="Delivery settings are changed by a system administrator. You can see them here and send the tests, which use the saved settings." />
            <div className={formCardClass}>
                <CardHeader title="Email" fields={[]} description={email.enabled ? 'On' : 'Off'} />
                <div className="p-4 grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                    <DetailField label="Email" value={<StatusBadge status={email.enabled ? 'enabled' : 'disabled'} />} />
                    <DetailField label="SMTP Host" value={email.smtpHost || '-'} />
                    <DetailField label="SMTP Port" value={email.smtpPort ?? '-'} />
                    <DetailField label="TLS" value={<StatusBadge status={email.useTls ? 'enabled' : 'disabled'} />} />
                    <DetailField label="From Address" value={email.fromAddress || '-'} />
                    <DetailField label="Admin Recipients" value={listFromValue(email.adminRecipients).join(', ') || '-'} />
                </div>
                <div className="px-4 pb-4"><TestEmailControl delivery={delivery} dirty={false} /></div>
            </div>
            <div className={formCardClass}>
                <CardHeader title="Webhooks" fields={[]} description={delivery?.webhook?.enabled ? `On, ${endpoints.length} endpoint${endpoints.length === 1 ? '' : 's'}` : 'Off'} />
                <div className="p-4 space-y-3 text-sm">
                    <DetailField label="Webhooks" value={<StatusBadge status={delivery?.webhook?.enabled ? 'enabled' : 'disabled'} />} />
                    {endpoints.map((e, i) => (
                        <DetailField key={i} label={`Endpoint ${i + 1}`} value={e.events?.length ? `Takes ${e.events.join(', ')}` : 'Takes every event'} />
                    ))}
                    <div className="pt-3 border-t border-line flex flex-wrap items-center gap-3">
                        <button type="button" onClick={testWebhooks} disabled={testing || !!testWebhookBlockedReason(delivery)} className={actionButton}>{testing ? 'Sending...' : 'Send Test Webhook'}</button>
                        <span className="text-xs text-ink-muted">{testWebhookBlockedReason(delivery) ?? 'Sends one test event to each endpoint and shows each result.'}</span>
                    </div>
                    <ResultLine result={result} />
                </div>
            </div>
        </div>
    );
};

/** The Delivery tab: email and webhook settings, each saved by itself with step-up MFA, and their tests. */
export const DeliveryTab: React.FC<{ isAdmin: boolean; config: any | null; delivery: DeliveryState | null; settingsMeta: SettingsIndex; onSaved: () => void }> = ({ isAdmin, config, delivery, settingsMeta, onSaved }) => {
    if (!isAdmin) return <ReadOnlyDelivery delivery={delivery} />;
    if (!config) return <div className="p-4 text-sm text-ink-muted">Loading...</div>;
    return (
        <div className="space-y-4">
            <EmailCard config={config} delivery={delivery} onSaved={onSaved} />
            <WebhookCard config={config} delivery={delivery} settingsMeta={settingsMeta} onSaved={onSaved} />
        </div>
    );
};

/* ------------------------------------------------------------------ */
/* Security alerts                                                     */
/* ------------------------------------------------------------------ */

/** The Security alerts tab: whether alerts are raised, from what severity, and how often one repeats. System administrators only. */
export const SecurityAlertsTab: React.FC<{ config: any | null; onSaved: () => void }> = ({ config, onSaved }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [alert, setAlert] = useState<any>(config?.alert ?? {});
    const [saving, setSaving] = useState(false);
    useEffect(() => setAlert(config?.alert ?? {}), [config]);
    if (!config) return <div className="p-4 text-sm text-ink-muted">Loading...</div>;
    const update = (field: string, value: any) => setAlert((a: any) => ({ ...a, [field]: value }));
    const warning = alertDeliveryWarning({ ...config, alert });

    // The body is the section as read, edited: what the Settings card sent (AlertUpdateRequest).
    const save = async () => {
        setSaving(true);
        try {
            const result = await apiPutWithMfa<any>('/api/v1/admin/config/alert', alert, requireStepUp, StepUpOps.UpdateConfig);
            showToast('success', result?.message || 'Alert settings saved');
            onSaved();
        } catch (err: any) {
            if (!cancelled(err)) showToast('error', err?.message || 'Failed to save');
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className={formCardClass}>
            <CardHeader title="Security alerts" fields={ALERT_FIELDS} description={alert.enabled ? `Min severity: ${alert.minimumSeverity || 'Warning'}` : 'Off'} />
            <CardFieldsScope fields={ALERT_FIELDS}>
            <div className="p-4 space-y-4">
                <p className="text-xs text-ink-muted max-w-3xl">
                    Alerts for risky operations and failures (stale backups, failing jobs, configuration changes, expiring CA certificates). They are sent
                    as SecurityAlert events: by email while the Security alerts event is on (on the Events tab, with its own recipients if set), and to
                    webhook endpoints that take them.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <ConfigToggle label="Enabled" checked={!!alert.enabled} path="alert.enabled" onChange={(v) => update('enabled', v)}
                        hint="Off means alerts are only written to the log." />
                    <ConfigSelect label="Minimum Severity" value={alert.minimumSeverity || 'Warning'} options={['Critical', 'Warning', 'Info']} path="alert.minimumSeverity" onChange={(v) => update('minimumSeverity', v)}
                        hint="Alerts below this severity are not sent. Info includes routine events and is noisy; Critical alone would drop backup and scheduler warnings until they escalate." />
                    <ConfigNumber label="Cooldown Minutes" value={alert.cooldownMinutes} path="alert.cooldownMinutes" onChange={(v) => update('cooldownMinutes', v)} fallback={5}
                        hint="Repeat alerts of the same type within this window are suppressed, counted for each CA apart, so a flapping condition sends one message rather than hundreds." />
                </div>
                {warning && <InlineNotice severity="warning" notice={warning} />}
                <SaveButton saving={saving} onClick={save} label="Save Security Alerts" />
            </div>
            </CardFieldsScope>
        </div>
    );
};
