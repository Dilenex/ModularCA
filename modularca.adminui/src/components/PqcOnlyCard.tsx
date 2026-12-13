import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { labelClass } from '@shared/components/forms';
import { useToast } from '@shared/context/ToastContext';
import { StepUpOps, type PqcOnlyImpact, type PqcOnlyState } from '@shared/generated';
import { apiPost, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { ceremonyLink, ceremonyPath } from '../pages/ceremonyLinks';
import {
    PQC_ONLY_N1, PQC_ONLY_N10, PQC_ONLY_N11, PQC_ONLY_PREVIEW_CHANGED, acknowledgedAfterStale, allAcknowledged, pqcOnlyC4, pqcOnlyDate, pqcOnlyN3,
    pqcOnlyPath, pqcOnlyPreviewPath, pqcOnlyReasonLabel, pqcOnlyW2, stalePreviewOf,
} from '../pages/pqcOnly';

const date = (iso: string | null | undefined) => pqcOnlyDate(iso);

/** One list of the preview: a heading with its full count, then a left-packed table of the first items. */
const ImpactTable: React.FC<{ title: string; count: number; shown: number; headers: string[]; rows: React.ReactNode[][] }> = ({ title, count, shown, headers, rows }) => {
    if (count === 0) return null;
    return (
        <div className="space-y-1">
            <h4 className="text-xs font-semibold text-ink">{title} <span className="font-normal text-ink-muted">({count}{count > shown ? `, the first ${shown} shown` : ''})</span></h4>
            <div className="overflow-x-auto border border-line rounded">
                <table className="text-xs">
                    <thead className="bg-sunken text-ink-muted">
                        <tr>{headers.map((h) => <th key={h} scope="col" className="px-2 py-1 text-left font-semibold whitespace-nowrap">{h}</th>)}</tr>
                    </thead>
                    <tbody>
                        {rows.map((r, i) => (
                            <tr key={i} className="border-t border-line">
                                {r.map((c, j) => <td key={j} className="px-2 py-1 text-ink align-top">{c}</td>)}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
};

/** Every list of a PQC Only impact preview. */
export const PqcOnlyImpactView: React.FC<{ impact: PqcOnlyImpact }> = ({ impact }) => (
    <div className="space-y-3">
        <ImpactTable title="CAs with classical keys: stop issuing, not renewed" count={impact.classicalCaCount} shown={impact.classicalCas.length}
            headers={['CA', 'Key', 'Enabled', 'Expires', 'OCSP responder expires', 'Live certificates']}
            rows={impact.classicalCas.map((c) => [c.name, c.key, c.isEnabled ? 'Yes' : 'No', date(c.notAfter), c.ocspResponderNotAfter ? date(c.ocspResponderNotAfter) : 'No responder', c.liveCertificates])} />
        <ImpactTable title="Post-quantum CAs under a classical CA: stop issuing" count={impact.classicalChainCaCount} shown={impact.classicalChainCas.length}
            headers={['CA', 'Key', 'Classical CA above', 'Expires', 'OCSP responder expires', 'Live certificates']}
            rows={impact.classicalChainCas.map((c) => [c.name, c.key, c.classicalAbove ?? '-', date(c.notAfter), c.ocspResponderNotAfter ? date(c.ocspResponderNotAfter) : 'No responder', c.liveCertificates])} />
        <ImpactTable title="Profiles with no post-quantum key" count={impact.profileCount} shown={impact.profiles.length}
            headers={['Profile', 'Kind', 'Key algorithms']}
            rows={impact.profiles.map((p) => [p.name, p.kind, p.keyAlgorithms.join(', ')])} />
        <ImpactTable title="Enabled protocols" count={impact.protocolCount} shown={impact.protocols.length}
            headers={['CA', 'Protocol', 'What happens']}
            rows={impact.protocols.map((p) => [p.caName, p.protocol, p.effect])} />
        <ImpactTable title="Pending requests refused at issuance" count={impact.pendingRequestCount} shown={impact.pendingRequests.length}
            headers={['Subject', 'Key', 'CA']}
            rows={impact.pendingRequests.map((r) => [r.subject || '-', r.keyAlgorithm, r.caName])} />
        <ImpactTable title="CA-creation ceremonies that will fail" count={impact.ceremonyCount} shown={impact.ceremonies.length}
            headers={['Ceremony', 'Status', 'New CA', 'Key', 'Why']}
            rows={impact.ceremonies.map((c) => [<Link key={c.ceremonyId} to={ceremonyPath(c.ceremonyId)} className="underline">{c.operationType}</Link>, c.status, c.subjectCn, c.keyAlgorithm, c.reason])} />
        <ImpactTable title="Automatic renewals due within 90 days that will fail" count={impact.autoRenewalCount} shown={impact.autoRenewals.length}
            headers={['Subject', 'Serial', 'Expires', 'CA', 'Why']}
            rows={impact.autoRenewals.map((r) => [r.subject, <span key={r.serialNumber} className="data-mono">{r.serialNumber}</span>, date(r.notAfter), r.caName, r.reason])} />
        <ImpactTable title="SSH CAs: stop signing" count={impact.sshCas.length} shown={impact.sshCas.length}
            headers={['SSH CA', 'Key type', 'Enabled']}
            rows={impact.sshCas.map((s) => [s.name, s.keyType, s.isEnabled ? 'Yes' : 'No'])} />
        {impact.consoleCertificate && (
            <div className="space-y-1">
                <InlineNotice notice={PQC_ONLY_N11} severity="info" />
                <dl className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs">
                    <div><dt className={labelClass}>Subject</dt><dd className="text-ink break-all">{impact.consoleCertificate.subject}</dd></div>
                    <div><dt className={labelClass}>Key</dt><dd className="text-ink">{impact.consoleCertificate.key}</dd></div>
                    <div><dt className={labelClass}>Issued by</dt><dd className="text-ink">{impact.consoleCertificate.caName ?? '-'}</dd></div>
                    <div><dt className={labelClass}>Expires</dt><dd className="text-ink">{date(impact.consoleCertificate.notAfter)}</dd></div>
                </dl>
            </div>
        )}
        {!impact.autoRenewalEnabled && (
            <p className="text-xs text-ink-muted">Automatic renewal is off for this instance, so no renewal is listed.</p>
        )}
    </div>
);

/**
 * The PQC Only card of one scope: the instance's (`spaceId` null) on Settings, a space's on its
 * page. Anyone who may read the state sees it and its notices; only a system administrator
 * (`canChange`) previews and switches it. Turning on asks for every reason code of the preview to
 * be ticked, then a step-up bound to the scope; turning off asks for a step-up and answers with a
 * ceremony unless the caller is a system-super. When the preview went stale before turning on,
 * the server's current one replaces it and its new reason codes are left to tick.
 */
export const PqcOnlyCard: React.FC<{ spaceId: string | null; onChanged?: (state: PqcOnlyState) => void }> = ({ spaceId, onChanged }) => {
    const { state, reload } = usePqcOnlyState();
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [impact, setImpact] = useState<PqcOnlyImpact | null>(null);
    const [acknowledged, setAcknowledged] = useState<string[]>([]);
    const [turningOff, setTurningOff] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [stale, setStale] = useState<string[] | null>(null);

    if (!state) return null;
    const instance = spaceId === null;
    const space = instance ? null : state.spaces.find((s) => s.spaceId === spaceId) ?? null;
    if (!instance && !space) return null;

    const own = instance ? state.instanceSince ?? null : space!.ownSince ?? null;
    const since = instance ? state.instanceSince ?? null : space!.since ?? null;
    const inherited = !instance && !!state.instanceSince;
    const turnOffCeremony = instance ? state.instanceTurnOffCeremonyId : space!.turnOffCeremonyId;

    const preview = async () => {
        setBusy(true); setError(null); setStale(null); setAcknowledged([]);
        try { setImpact(await apiPost<PqcOnlyImpact>(pqcOnlyPreviewPath(spaceId), {}, { toast: false })); }
        catch (err) { setError(errorNotice(err, 'The preview could not be read.')); }
        finally { setBusy(false); }
    };

    const change = async (on: boolean) => {
        setBusy(true); setError(null); setStale(null);
        try {
            // Errors and the stale-preview answer are shown in the card, so the client does not toast them as well.
            const result = await apiPutWithMfa<any>(pqcOnlyPath(spaceId), { on, acknowledge: on ? acknowledged : [] },
                requireStepUp, StepUpOps.ChangePqcOnly, spaceId ?? undefined, { toast: false });
            if (result?.ceremonyId) showToast('info', `A ceremony to turn PQC Only off was started. Approve it at ${ceremonyLink(result.ceremonyId)}`);
            else showToast('success', on ? 'PQC Only is on' : 'PQC Only is off');
            setImpact(null); setTurningOff(false); setAcknowledged([]); setStale(null);
            if (result && !result.ceremonyId && onChanged) onChanged(result as PqcOnlyState);
            reload();
        } catch (err: any) {
            const fresh = on ? stalePreviewOf(err) : null;
            if (fresh) {
                setImpact(fresh.impact);
                setAcknowledged((prev) => acknowledgedAfterStale(fresh.impact, fresh.missing, prev));
                setStale(fresh.missing);
            } else if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, on ? 'PQC Only was not turned on.' : 'PQC Only was not turned off.'));
        } finally {
            setBusy(false);
        }
    };

    const toggleAck = (code: string, on: boolean) =>
        setAcknowledged((prev) => (on ? [...prev.filter((c) => c !== code), code] : prev.filter((c) => c !== code)));

    const source = !since ? 'Off' : instance ? 'This instance' : space!.source === 'instance' ? 'The instance' : space!.source === 'both' ? 'This space and the instance' : 'This space';

    return (
        <div className="bg-raised border border-line rounded-lg p-4 space-y-4">
            <div className="flex items-start justify-between gap-3">
                <div>
                    <h3 className="text-sm font-semibold text-ink">PQC Only</h3>
                    <p className="text-xs text-ink-muted mt-1">
                        {instance
                            ? 'Whether the instance and every space issue only post-quantum certificates from post-quantum CAs.'
                            : 'Whether this space issues only post-quantum certificates from post-quantum CAs.'}
                    </p>
                </div>
                <StatusBadge status={since ? 'active' : 'disabled'} label={since ? 'On' : 'Off'} />
            </div>

            {since && (
                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div><dt className={labelClass}>Since</dt><dd className="text-ink">{date(since)}</dd></div>
                    <div><dt className={labelClass}>Set by</dt><dd className="text-ink">{source}</dd></div>
                </dl>
            )}

            {!since && <InlineNotice notice={instance ? PQC_ONLY_N10 : PQC_ONLY_N1} severity="info" />}
            {inherited && <InlineNotice notice={pqcOnlyN3(date(state.instanceSince))} severity="info" />}
            {turnOffCeremony && (
                <p className="text-xs text-ink">
                    A ceremony to turn PQC Only off is waiting for approval: <Link to={ceremonyPath(turnOffCeremony)} className="underline">open it</Link>. The mode stays on until it is executed.
                </p>
            )}
            {error && <InlineNotice notice={error} />}

            {state.canChange && !own && !impact && (
                <div>
                    <button type="button" onClick={preview} disabled={busy} className={actionButton}>{busy ? 'Reading...' : 'Preview turning on'}</button>
                </div>
            )}

            {state.canChange && !own && impact && (
                <div className="space-y-3 border-t border-line pt-3">
                    {impact.alreadyInMode
                        ? <p className="text-xs text-ink-muted">This space is already in PQC Only through the instance. Turning on its own flag keeps it in the mode if the instance leaves it, and changes nothing now.</p>
                        : <InlineNotice notice={pqcOnlyW2(impact, instance)} severity="warning" />}
                    {stale && <InlineNotice notice={{ detail: PQC_ONLY_PREVIEW_CHANGED, items: stale.map(pqcOnlyReasonLabel) }} severity="warning" />}
                    <PqcOnlyImpactView impact={impact} />
                    {impact.reasons.length > 0 && (
                        <fieldset className="space-y-1">
                            <legend className={labelClass}>Acknowledge each of these to turn PQC Only on</legend>
                            {impact.reasons.map((code) => (
                                <label key={code} className="flex items-center gap-2 text-xs text-ink">
                                    <input type="checkbox" checked={acknowledged.includes(code)} onChange={(e) => toggleAck(code, e.target.checked)}
                                        className="h-4 w-4 rounded border-line-strong" />
                                    {pqcOnlyReasonLabel(code)}
                                </label>
                            ))}
                        </fieldset>
                    )}
                    <div className="flex flex-wrap gap-2">
                        <button type="button" onClick={() => change(true)} disabled={busy || !allAcknowledged(impact, acknowledged)} className={actionButtonPrimary}>
                            {busy ? 'Turning on...' : 'Turn PQC Only on'}
                        </button>
                        <button type="button" onClick={() => { setImpact(null); setAcknowledged([]); setStale(null); }} disabled={busy} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}

            {state.canChange && own && !inherited && !turnOffCeremony && !turningOff && (
                <div>
                    <button type="button" onClick={() => setTurningOff(true)} className={actionButtonDanger}>Turn off</button>
                </div>
            )}

            {state.canChange && own && !inherited && turningOff && (
                <div className="space-y-3 border-t border-line pt-3">
                    <InlineNotice notice={pqcOnlyC4(instance, state.canTurnOffDirectly)} severity="error" />
                    <div className="flex flex-wrap gap-2">
                        <button type="button" onClick={() => change(false)} disabled={busy} className={actionButtonDanger}>
                            {busy ? 'Sending...' : state.canTurnOffDirectly ? 'Turn PQC Only off' : 'Start the ceremony'}
                        </button>
                        <button type="button" onClick={() => setTurningOff(false)} disabled={busy} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default PqcOnlyCard;
