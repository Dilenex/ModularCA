import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { StepUpOps } from '@shared/generated';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { apiBlobWithMfa, apiGet } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import {
    KEY_CMS_NOTICE, NO_KEM_RECIPIENT, type KemRecipientCandidate, type KeyDeliveryForm,
    cmsFileName, keyCmsBody, offersKeyCms, recipientLabel, settleRecipient,
} from '../pages/keyCmsDelivery';

/**
 * The one download of a server-generated private key: certificate, chain and key as a single
 * PKCS#12 under a password the holder types here. The CA holds the key only until this
 * succeeds and deletes it in the same save that records the delivery, so the panel shows the
 * password form while the key is held and the certificate exists, and "Key delivered on ..."
 * afterwards. Rendered by the request form's success panel, the user's My Requests rows and the
 * admin request detail page, against the request endpoints of the API each page talks to.
 *
 * Step-up MFA is required, as for certificate export; the first attempt answers 403 with the
 * step-up sentinel and `apiBlobWithMfa` retries with the token the modal obtains.
 *
 * Where the page passes the `key-cms` route and the recipient list, the holder may instead have
 * the key encrypted to one of their own ML-KEM certificates (pages/keyCmsDelivery.ts). Either
 * form is the one delivery.
 */
export interface HeldKeyDownloadProps {
    /** POST endpoint answering `application/x-pkcs12`: the request's `pkcs12` route. */
    endpoint: string;
    /** POST endpoint answering `application/cms`: the request's `key-cms` route. */
    cmsEndpoint?: string;
    /** GET endpoint listing the caller's certificates the key may be encrypted to. */
    recipientsEndpoint?: string;
    /** The request id, which is also the step-up target. */
    requestId: string;
    /** File name for the download, without the extension. */
    fileName: string;
    /** Whether the CA still holds the key. */
    keyHeld: boolean;
    /** When the key was delivered, if it was; shown instead of the form. */
    deliveredAt?: string | null;
    /** Whether the certificate exists; without it there is nothing to download yet. */
    issued: boolean;
    /** Called after a successful download, so the page can refresh what it shows. */
    onDelivered?: (deliveredAt: string) => void;
    className?: string;
}

const MIN_PASSWORD = 8;

function formatDeliveredAt(value: string): string {
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? value : d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function saveBlob(blob: Blob, filename: string) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

export const HeldKeyDownload: React.FC<HeldKeyDownloadProps> = ({ endpoint, cmsEndpoint, recipientsEndpoint, requestId, fileName, keyHeld, deliveredAt, issued, onDelivered, className = '' }) => {
    const { requireStepUp } = useStepUp();
    const [password, setPassword] = useState('');
    const [confirm, setConfirm] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<NoticeInput | null>(null);
    // Set locally on success so the panel flips without waiting for the page to reload.
    const [delivered, setDelivered] = useState<string | null>(null);
    const [form, setForm] = useState<KeyDeliveryForm>('pkcs12');
    const [recipients, setRecipients] = useState<KemRecipientCandidate[] | null>(null);
    const [recipient, setRecipient] = useState('');
    const cmsOffered = offersKeyCms(cmsEndpoint, recipientsEndpoint);

    // The recipients are asked for once, when the holder first chooses the encrypted form.
    useEffect(() => {
        if (form !== 'cms' || recipients !== null || !recipientsEndpoint) return;
        let cancelled = false;
        apiGet<KemRecipientCandidate[]>(recipientsEndpoint)
            .then((list) => {
                if (cancelled) return;
                setRecipients(list);
                setRecipient((current) => settleRecipient(current, list));
            })
            .catch((err) => { if (!cancelled) { setRecipients([]); setError(errorNotice(err, 'Could not list your ML-KEM certificates')); } });
        return () => { cancelled = true; };
    }, [form, recipients, recipientsEndpoint]);

    const shownDeliveredAt = delivered || deliveredAt || null;
    if (shownDeliveredAt) {
        return (
            <p className={`text-xs text-ink-muted ${className}`}>
                Key delivered on {formatDeliveredAt(shownDeliveredAt)}. The CA no longer holds it.
            </p>
        );
    }
    if (!keyHeld || !issued) return null;

    const tooShort = password.length > 0 && password.length < MIN_PASSWORD;
    const mismatch = confirm.length > 0 && confirm !== password;
    const canDownload = !busy && password.length >= MIN_PASSWORD && confirm === password;

    const download = async () => {
        if (!canDownload) return;
        setBusy(true);
        setError(null);
        try {
            const resp = await apiBlobWithMfa(
                endpoint,
                { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) },
                requireStepUp,
                StepUpOps.ExportCert,
                requestId,
            );
            saveBlob(await resp.blob(), `${fileName}.pfx`);
            const now = new Date().toISOString();
            setPassword('');
            setConfirm('');
            setDelivered(now);
            onDelivered?.(now);
        } catch (err: any) {
            setError(errorNotice(err, 'The download failed'));
        } finally {
            setBusy(false);
        }
    };

    const canDownloadCms = !busy && !!recipient && !!recipients?.some((r) => r.serialNumber === recipient);

    const downloadCms = async () => {
        if (!canDownloadCms || !cmsEndpoint) return;
        setBusy(true);
        setError(null);
        try {
            const resp = await apiBlobWithMfa(
                cmsEndpoint,
                { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(keyCmsBody(recipient)) },
                requireStepUp,
                StepUpOps.ExportCert,
                requestId,
            );
            saveBlob(await resp.blob(), cmsFileName(fileName));
            const now = new Date().toISOString();
            setDelivered(now);
            onDelivered?.(now);
        } catch (err: any) {
            setError(errorNotice(err, 'The download failed'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <div className={`space-y-2 ${className}`}>
            <p className="text-xs text-ink">
                {cmsOffered
                    ? 'The certificate is issued and the CA still holds its private key. Take it once, in one of two forms; the key is deleted from the CA the moment the file is delivered, so keep the file.'
                    : 'The certificate is issued and the CA still holds its private key. Choose a password for the .pfx; the key is deleted from the CA the moment the file is delivered, so keep the file.'}
            </p>
            {cmsOffered && (
                <div role="radiogroup" aria-label="Delivery form" className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink">
                    <label className="inline-flex items-center gap-1.5">
                        <input type="radio" name={`key-form-${requestId}`} checked={form === 'pkcs12'} onChange={() => setForm('pkcs12')} disabled={busy} />
                        Password-protected .pfx
                    </label>
                    <label className="inline-flex items-center gap-1.5">
                        <input type="radio" name={`key-form-${requestId}`} checked={form === 'cms'} onChange={() => setForm('cms')} disabled={busy} />
                        Encrypt to my ML-KEM certificate
                    </label>
                </div>
            )}
            {form === 'cms' && cmsOffered ? (
                <div className="space-y-2 max-w-xl">
                    <InlineNotice notice={KEY_CMS_NOTICE} severity="info" />
                    {recipients === null && <p className="text-xs text-ink-muted">Listing your ML-KEM certificates…</p>}
                    {recipients !== null && recipients.length === 0 && <FieldHint>{NO_KEM_RECIPIENT}</FieldHint>}
                    {recipients !== null && recipients.length > 0 && (
                        <div>
                            <label htmlFor={`kem-recipient-${requestId}`} className={labelClass}>Your ML-KEM certificate</label>
                            <select id={`kem-recipient-${requestId}`} value={recipient} onChange={(e) => setRecipient(e.target.value)} disabled={busy} className={inputClass}>
                                {recipients.map((r) => <option key={r.serialNumber} value={r.serialNumber}>{recipientLabel(r)}</option>)}
                            </select>
                        </div>
                    )}
                    <button type="button" onClick={downloadCms} disabled={!canDownloadCms}
                        className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
                        {busy ? 'Preparing…' : 'Download encrypted key (.p7m)'}
                    </button>
                    <FieldHint>The file holds the private key only; download the certificate and its chain as you would any certificate.</FieldHint>
                </div>
            ) : (
            <>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-xl">
                <div>
                    <label htmlFor={`pfx-password-${requestId}`} className={labelClass}>PKCS#12 password</label>
                    <input id={`pfx-password-${requestId}`} type="password" autoComplete="new-password" value={password}
                        onChange={(e) => setPassword(e.target.value)} disabled={busy} className={inputClass} />
                    {tooShort && <FieldHint tone="warn">At least {MIN_PASSWORD} characters.</FieldHint>}
                </div>
                <div>
                    <label htmlFor={`pfx-confirm-${requestId}`} className={labelClass}>Confirm password</label>
                    <input id={`pfx-confirm-${requestId}`} type="password" autoComplete="new-password" value={confirm}
                        onChange={(e) => setConfirm(e.target.value)} disabled={busy} className={inputClass} />
                    {mismatch && <FieldHint tone="warn">The passwords do not match.</FieldHint>}
                </div>
            </div>
            <button type="button" onClick={download} disabled={!canDownload}
                className="px-4 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
                {busy ? 'Preparing…' : 'Download certificate and key (.pfx)'}
            </button>
            </>
            )}
            {error && (
                <div className="bg-crit-soft border border-crit/40 rounded p-3">
                    <InlineNotice notice={error} variant="line" />
                </div>
            )}
        </div>
    );
};

export default HeldKeyDownload;
