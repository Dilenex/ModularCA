import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { Capabilities, StepUpOps } from '@shared/generated';
import { apiBlob, apiGet, apiPostWithMfa, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { useAuth } from '../context/AuthContext';
import { can as canOn, canAtSpace } from '../authz';
import ConfirmModal from './ConfirmModal';
import CaCrossCertificatesPanel from './CaCrossCertificatesPanel';
import CaKeyOutcomeNotice from './CaKeyOutcomeNotice';
import { advisoryBox } from '../pages/caLifecycle';
import { isHighComputeSlhDsa } from '@shared/slhDsa';
import { isHighComputeComposite } from '@shared/compositeMlDsa';
import { hasKeySize, keyAlgorithmHints, requestedKeySize } from '../pages/caKeyChoice';
import { isRootCa } from '../pages/caRenewal';
import { localDay } from '../pages/listDisplay';
import {
    RECERTIFY_NOTICE, RETIRE_KEY_WARNING, ROOT_LINKS_NOTICE, ROOT_REKEY_WARNING, SYSTEM_KEY_REKEY_WARNING, admitsSystemKey, advisoriesToAcknowledge, allLinks,
    caKeyOutcome, canRetire, finalCrlSummary, generationBadge, isSystemSigningCa, linkBadge, linkFileName, linkKindLabel, linkYearsProblem, recertifyRefusal,
    rekeyActions, rekeyAlgorithmGroups, rekeyAlgorithmUnder, rekeyKeySize, rekeyKeySizeDefault, rekeyKeySizes, rekeyRefusal, rekeyYearsProblem, retirementCounts, showsFinalCrlColumn,
    systemKeyMoveNotice, systemKeyMovePending, OLD_CHAINS_ACKNOWLEDGE, oldChainsWarning, retireDisabled, retireRequestBody, retirementValidBelow,
    type CaKeyGenerationRow, type CaKeyOutcome, type CaLinkRow, type RekeyAdvisory, type RetirementPlan,
} from '../pages/caKeys';

const day = (value: string | null | undefined): string => localDay(value);

function downloadPem(pem: string, filename: string) {
    const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

const isHighComputeKey = (algorithm: string): boolean => isHighComputeSlhDsa(algorithm) || isHighComputeComposite(algorithm);

type Pending = { kind: 'activate' | 'abort' | 'reconcile' | 'recertify' } | { kind: 'withdraw'; link: CaLinkRow } | null;

/// <summary>
/// The keys a CA has had (its key generations) and the re-key actions: stage a new key, activate
/// it, abort it, reconcile a re-key that stopped, and retire a key a re-key replaced (dry run,
/// then a critical confirm, opening the RetireCaKey ceremony where one is required), each behind
/// step-up. A retired key shows its last CRL's number and nextUpdate, in a column that appears
/// once a key has one. Dates are the reader's local days. For a root it also lists
/// the link certificates with their downloads, withdrawal and whether chains carry NewWithOld,
/// the rollover bundle, its cross-certificates with other roots (CaCrossCertificatesPanel), and
/// the subordinate CAs left to re-certify; for an intermediate it offers re-certification by the
/// parent's new key. With `pqcOnly` (the CA's scope is in PQC Only mode) the new-key selector
/// offers post-quantum algorithms only. The controls follow the server's rights: a system
/// administrator for a root or an instance CA, ca.manage across the space for an intermediate;
/// a manager of the CA the server would refuse is told why. What an action answered (a ceremony
/// opened, a report) stays shown while the page reloads around the panel.
/// </summary>
const CaKeysPanel: React.FC<{ ca: any; onChanged: () => void; pqcOnly?: boolean }> = ({ ca, onChanged, pqcOnly = false }) => {
    const { requireStepUp } = useStepUp();
    const { can, capabilities } = useAuth();
    const isRoot = isRootCa(ca);
    const systemCa = isSystemSigningCa(ca);
    const withLinks = isRoot && !systemCa;
    const isSystemAdmin = can(Capabilities.SystemManage);
    const managesCa = can(Capabilities.CaManage, ca.id);
    const refusal = rekeyRefusal(ca, isSystemAdmin, !!ca.spaceId && canAtSpace(capabilities, Capabilities.CaManage, ca.spaceId));
    const mayManage = managesCa && !refusal;
    const mayRecertify = managesCa && !recertifyRefusal(ca, isSystemAdmin,
        ca.spaceId ? canAtSpace(capabilities, Capabilities.CaManage, ca.spaceId) : canOn(capabilities, Capabilities.CaManage));

    const [rows, setRows] = useState<CaKeyGenerationRow[] | null>(null);
    const [children, setChildren] = useState<any[]>([]);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [outcome, setOutcome] = useState<CaKeyOutcome | null>(null);
    const [busy, setBusy] = useState(false);
    const [pending, setPending] = useState<Pending>(null);

    const [open, setOpen] = useState(false);
    const [algorithm, setAlgorithm] = useState('ECDSA');
    const [keySize, setKeySize] = useState('384');
    const [years, setYears] = useState<number | ''>(isRoot ? 20 : 5);
    const [activateOnExecute, setActivateOnExecute] = useState(false);
    const [issueOldWithNew, setIssueOldWithNew] = useState(true);
    const [linkYears, setLinkYears] = useState<number | ''>(1);
    const [advisories, setAdvisories] = useState<RekeyAdvisory[]>([]);
    const [acknowledged, setAcknowledged] = useState<string[]>([]);
    const [retirement, setRetirement] = useState<RetirementPlan | null>(null);
    const [oldChainsAcknowledged, setOldChainsAcknowledged] = useState(false);

    const load = useCallback(() => {
        apiGet<CaKeyGenerationRow[]>(`/api/v1/admin/authorities/${ca.id}/keys`, { toast: false })
            .then((data) => { setRows(Array.isArray(data) ? data : []); setLoadError(null); })
            .catch((err) => setLoadError(errorNotice(err, 'Failed to load the CA\'s keys')));
        apiGet<any[]>(`/api/v1/admin/authorities/${ca.id}/children-to-recertify`, { toast: false })
            .then((data) => setChildren(Array.isArray(data) ? data : []))
            .catch(() => setChildren([]));
    }, [ca.id]);

    useEffect(() => { load(); }, [load]);
    useEffect(() => { setAlgorithm((held) => rekeyAlgorithmUnder(pqcOnly, held)); }, [pqcOnly]);

    // Errors are shown in the panel, so the client does not toast them as well.
    const quiet = { toast: false } as const;

    const done = (res: any) => {
        const answer = caKeyOutcome(res);
        setOutcome(answer);
        load();
        if (answer?.tone !== 'ceremony') onChanged();
    };

    const run = async (what: string, call: () => Promise<any>) => {
        setBusy(true);
        setError(null);
        setOutcome(null);
        try {
            const res = await call();
            done(res);
            return res;
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, what));
            return null;
        } finally {
            setBusy(false);
        }
    };

    const stage = async () => {
        setBusy(true);
        setError(null);
        setOutcome(null);
        try {
            const res = await apiPostWithMfa<any>(`/api/v1/admin/authorities/${ca.id}/rekey`, {
                keyAlgorithm: algorithm,
                keySize: hasKeySize(algorithm) ? requestedKeySize(algorithm, shownKeySize) : 0,
                validityYears: years,
                activateOnExecute,
                acknowledge: acknowledged,
                ...(withLinks ? { issueOldWithNew, linkValidityYears: linkYears } : {}),
            }, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet);
            setAdvisories([]);
            setOpen(false);
            done(res);
        } catch (err: any) {
            const toAcknowledge = advisoriesToAcknowledge(err);
            if (toAcknowledge.length > 0) setAdvisories(toAcknowledge);
            else if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, 'The new key was not staged'));
        } finally {
            setBusy(false);
        }
    };

    const confirm = async () => {
        const p = pending;
        setPending(null);
        if (!p) return;
        const base = `/api/v1/admin/authorities/${ca.id}`;
        if (p.kind === 'activate') await run('The new key was not activated', () => apiPostWithMfa(`${base}/rekey/activate`, undefined, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
        if (p.kind === 'abort') await run('The re-key was not abandoned', () => apiPostWithMfa(`${base}/rekey/abort`, undefined, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
        if (p.kind === 'reconcile') await run('The re-key was not reconciled', () => apiPostWithMfa(`${base}/rekey/reconcile`, undefined, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
        if (p.kind === 'recertify') await run('The CA was not re-certified', () => apiPostWithMfa(`${base}/recertify`, {}, requireStepUp, StepUpOps.RenewCaCertificate, ca.id, quiet));
        if (p.kind === 'withdraw') await run('The link certificate was not withdrawn', () => apiPostWithMfa(`${base}/links/${p.link.certificateId}/withdraw`, undefined, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
    };

    const planRetirement = async (generation: number) => {
        setBusy(true);
        setError(null);
        setOutcome(null);
        setOldChainsAcknowledged(false);
        try {
            setRetirement(await apiGet<RetirementPlan>(`/api/v1/admin/authorities/${ca.id}/keys/${generation}/retirement`, { toast: false }));
        } catch (err) {
            setError(errorNotice(err, 'The retirement could not be planned'));
        } finally {
            setBusy(false);
        }
    };

    const retire = async () => {
        const plan = retirement;
        const acknowledged = oldChainsAcknowledged;
        setRetirement(null);
        setOldChainsAcknowledged(false);
        if (!plan) return;
        await run('The key was not retired', () =>
            apiPostWithMfa(`/api/v1/admin/authorities/${ca.id}/keys/${plan.generation}/retire`, retireRequestBody(plan, acknowledged), requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
    };

    const setLinkInChains = (generation: number, value: boolean) =>
        run('The setting was not saved', () => apiPutWithMfa(`/api/v1/admin/authorities/${ca.id}/keys/${generation}/link-in-chains`, { linkInChains: value }, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));

    const downloadBundle = async () => {
        try {
            const resp = await apiBlob(`/api/v1/admin/authorities/${ca.id}/rollover-bundle`, { headers: { Accept: 'application/x-pem-file' } });
            downloadPem(await resp.text(), `${(ca.label || 'ca').replace(/[^A-Za-z0-9._-]+/g, '-')}-rollover.pem`);
        } catch (err) {
            setError(errorNotice(err, 'The rollover bundle was not downloaded'));
        }
    };

    const shownKeySize = rekeyKeySize(algorithm, keySize);
    const actions = rekeyActions(rows ?? []);
    const links = allLinks(rows ?? []);
    const active = (rows ?? []).find((r) => r.state === 'Active');
    const movePending = systemKeyMovePending(rows ?? []);
    const yearsProblem = rekeyYearsProblem(years) ?? (withLinks ? linkYearsProblem(linkYears) : null)
        ?? (systemCa && !admitsSystemKey(algorithm) ? 'The system key is never a Composite ML-DSA key: the keystore files and the journal do not take one.' : null);
    const unacknowledged = advisories.filter((a) => a.severity !== 'notice' && !acknowledged.includes(a.reason));

    const columns: DataTableColumn<CaKeyGenerationRow>[] = [
        { key: 'generation', header: 'Key', exportValue: (r) => String(r.generation), render: (r) => <span className="text-ink">Generation {r.generation}{r.isSystemKey ? ' (system key)' : ''}</span> },
        { key: 'state', header: 'State', truncate: false, exportValue: (r) => generationBadge(r.state).label, render: (r) => { const b = generationBadge(r.state); return <StatusBadge status={b.status} label={b.label} />; } },
        { key: 'algorithm', header: 'Algorithm', exportValue: (r) => r.keyAlgorithm, render: (r) => <span className="text-ink">{r.keyAlgorithm}</span> },
        { key: 'keyId', header: 'Key id', exportValue: (r) => r.keyId, render: (r) => <span className="data-mono text-ink-muted" title={r.keyId}>{r.keyId.slice(0, 16)}…</span> },
        { key: 'serial', header: 'Certificate', exportValue: (r) => r.headSerialNumber ?? '', render: (r) => <span className="data-mono text-ink">{r.headSerialNumber ? displaySerial(r.headSerialNumber) : '-'}</span> },
        { key: 'activated', header: 'Activated', exportValue: (r) => day(r.activatedAt), render: (r) => <span className="text-ink-muted">{day(r.activatedAt)}</span> },
        ...(showsFinalCrlColumn(rows ?? []) ? [{ key: 'finalCrl', header: 'Last CRL', exportValue: (r: CaKeyGenerationRow) => finalCrlSummary(r) ?? '', render: (r: CaKeyGenerationRow) => <span className="text-ink-muted">{finalCrlSummary(r) ?? '-'}</span> }] : []),
        {
            key: 'actions', header: 'Actions', truncate: false, exportValue: () => '', render: (r) => mayManage && canRetire(r) && !systemCa
                ? <button type="button" className={actionButtonDanger} disabled={busy} onClick={() => planRetirement(r.generation)}>Retire</button>
                : null,
        },
    ];

    const linkColumns: DataTableColumn<CaLinkRow>[] = [
        { key: 'kind', header: 'Link', exportValue: (l) => linkKindLabel(l.kind), render: (l) => <span className="text-ink" title={linkKindLabel(l.kind)}>{linkKindLabel(l.kind)}</span> },
        { key: 'status', header: 'Status', truncate: false, exportValue: (l) => linkBadge(l).label, render: (l) => { const b = linkBadge(l); return <StatusBadge status={b.status} label={b.label} />; } },
        { key: 'serial', header: 'Serial', exportValue: (l) => displaySerial(l.serialNumber), render: (l) => <span className="data-mono text-ink">{displaySerial(l.serialNumber)}</span> },
        { key: 'notAfter', header: 'Valid until', exportValue: (l) => day(l.notAfter), render: (l) => <span className="text-ink">{day(l.notAfter)}</span> },
        {
            key: 'actions', header: 'Certificate', truncate: false, exportValue: () => '', render: (l) => (
                <span className="flex flex-nowrap items-center gap-2 whitespace-nowrap">
                    <button type="button" className={actionButton} onClick={() => downloadPem(l.pem, linkFileName(ca, l))}>Download PEM</button>
                    {mayManage && !l.withdrawnAt && <button type="button" className={actionButtonDanger} disabled={busy} onClick={() => setPending({ kind: 'withdraw', link: l })}>Withdraw</button>}
                </span>
            ),
        },
    ];

    const confirmText: Record<string, { title: string; label: string; body: string }> = {
        activate: { title: 'Activate the new key', label: 'Activate', body: 'The new key becomes the CA\'s active key. The earlier key then signs only CRLs and OCSP answers for what it issued. This is not undone.' },
        abort: { title: 'Abandon the re-key', label: 'Abandon', body: 'The new key will sign nothing, and its certificate (and a root\'s link certificates) are revoked. The CA keeps issuing with its key.' },
        reconcile: { title: 'Reconcile the re-key', label: 'Reconcile', body: 'Completes a re-key that stopped part way, from what the signer already did. Nothing changes when there is nothing to complete.' },
        recertify: { title: 'Re-certify this CA', label: 'Re-certify', body: 'The parent\'s active key signs a certificate over this CA\'s key, ending when the current one ends. The current certificate stays valid and is not revoked.' },
        withdraw: { title: 'Withdraw the link certificate', label: 'Withdraw', body: 'The link is revoked and no longer served. Clients that relied on it to reach the other root key stop doing so. Nothing else is revoked.' },
    };
    const shown = pending ? confirmText[pending.kind] : null;

    return (
        <div className="space-y-3">
            <p className="text-xs text-ink-muted max-w-3xl">
                The keys this CA has had. A re-key stages a new key that signs nothing until it is activated; the earlier key then answers only for revocation of what it issued.
            </p>
            {loadError && <InlineNotice notice={loadError} />}
            {rows && (
                <DataTable<CaKeyGenerationRow>
                    tableId="ca-key-generations" width="full"
                    rows={rows}
                    rowKey={(r) => String(r.generation)}
                    empty="No key generation recorded yet"
                    disableExport
                    columns={columns}
                />
            )}

            {movePending && <p className={`rounded border p-3 text-xs max-w-3xl ${advisoryBox('notice').box} ${advisoryBox('notice').text}`}>{systemKeyMoveNotice(movePending.generation)}</p>}

            {isRoot && links.length > 0 && (
                <div className="space-y-2">
                    <p className={`rounded border p-3 text-xs max-w-3xl ${advisoryBox('notice').box} ${advisoryBox('notice').text}`}>{ROOT_LINKS_NOTICE}</p>
                    <DataTable<CaLinkRow>
                        tableId="ca-link-certificates" width="full"
                        rows={links}
                        rowKey={(l) => l.certificateId}
                        empty="No link certificate"
                        disableExport
                        columns={linkColumns}
                    />
                    <div className="flex flex-wrap items-center gap-2">
                        <button type="button" className={actionButton} onClick={downloadBundle}>Download rollover bundle</button>
                        {mayManage && active && (rows ?? []).length > 1 && (
                            <label className="flex items-center gap-2 text-xs text-ink cursor-pointer">
                                <input type="checkbox" checked={active.linkInChains !== false} disabled={busy}
                                    onChange={(e) => setLinkInChains(active.generation, e.target.checked)} />
                                Enrollment chains carry NewWithOld while generation {active.generation} is active
                            </label>
                        )}
                    </div>
                </div>
            )}

            {withLinks && <CaCrossCertificatesPanel ca={ca} onChanged={onChanged} />}

            {children.length > 0 && (
                <div className={`rounded border p-3 text-xs max-w-3xl space-y-1 ${advisoryBox('warn').box}`}>
                    <p className={advisoryBox('warn').text}>These subordinate CAs still chain to an earlier key of this CA. Re-certify each from its own page.</p>
                    <ul className="list-disc pl-5">
                        {children.map((c) => <li key={c.caId}><Link to={`/authorities/manage/${c.caId}`} className="text-accent-ink underline">{c.name}</Link></li>)}
                    </ul>
                </div>
            )}

            <CaKeyOutcomeNotice outcome={outcome} />
            {error && <InlineNotice notice={error} />}

            {(mayManage || (mayRecertify && !isRoot)) && (
                <div className="flex flex-wrap items-center gap-2">
                    {mayManage && actions.stage && !open && !movePending && <button type="button" className={actionButton} disabled={busy} onClick={() => { setOpen(true); setAdvisories([]); setAcknowledged([]); }}>Stage a new key</button>}
                    {mayManage && actions.activate && <button type="button" className={actionButtonPrimary} disabled={busy} onClick={() => setPending({ kind: 'activate' })}>Activate the new key</button>}
                    {mayManage && actions.reconcile && <button type="button" className={actionButton} disabled={busy} onClick={() => setPending({ kind: 'reconcile' })}>Reconcile</button>}
                    {mayRecertify && !isRoot && <button type="button" className={actionButton} disabled={busy} onClick={() => setPending({ kind: 'recertify' })}>Re-certify</button>}
                    {mayManage && actions.abort && <button type="button" className={actionButtonDanger} disabled={busy} onClick={() => setPending({ kind: 'abort' })}>Abandon the re-key</button>}
                </div>
            )}
            {mayRecertify && !isRoot && <p className="text-xs text-ink-muted max-w-3xl">{RECERTIFY_NOTICE}</p>}
            {managesCa && refusal && <p className="text-xs text-ink-muted max-w-3xl">{refusal}</p>}

            {mayManage && open && (
                <div className="space-y-3 max-w-3xl">
                    {systemCa
                        ? <p className={`rounded border p-3 text-xs ${advisoryBox('crit').box} ${advisoryBox('crit').text}`}>{SYSTEM_KEY_REKEY_WARNING}</p>
                        : isRoot && <div className="rounded border border-warn/40 bg-warn-soft p-3"><p className="text-xs text-warn">{ROOT_REKEY_WARNING}</p></div>}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <div>
                            <label className={labelClass} htmlFor="ca-rekey-algorithm">New key</label>
                            <select id="ca-rekey-algorithm" className={inputClass} value={algorithm} onChange={(e) => { setAlgorithm(e.target.value); setKeySize(rekeyKeySizeDefault(e.target.value)); }}>
                                {rekeyAlgorithmGroups(pqcOnly, systemCa).map((group, i) => group.label
                                    ? <optgroup key={group.label} label={group.label}>{group.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</optgroup>
                                    : <React.Fragment key={i}>{group.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</React.Fragment>)}
                            </select>
                        </div>
                        {hasKeySize(algorithm) && (
                            <div>
                                <label className={labelClass} htmlFor="ca-rekey-size">{algorithm === 'RSA' ? 'Key size (bits)' : 'Curve size'}</label>
                                <select id="ca-rekey-size" className={inputClass} value={shownKeySize} onChange={(e) => setKeySize(e.target.value)}>
                                    {rekeyKeySizes(algorithm).map((s) => <option key={s} value={s}>{s}</option>)}
                                </select>
                            </div>
                        )}
                        <div>
                            <label className={labelClass} htmlFor="ca-rekey-years">Validity (years from today)</label>
                            <input id="ca-rekey-years" type="text" inputMode="numeric" className={inputClass} value={years}
                                onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); setYears(v === '' ? '' : parseInt(v, 10)); }} />
                        </div>
                    </div>
                    {keyAlgorithmHints(algorithm).map((hint) => <FieldHint key={hint.text} tone={hint.tone === 'warn' ? 'warn' : 'muted'}>{hint.text}</FieldHint>)}
                    {withLinks && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                            <div>
                                <label className={labelClass} htmlFor="ca-rekey-link-years">Link certificates valid (years)</label>
                                <input id="ca-rekey-link-years" type="text" inputMode="numeric" className={inputClass} value={linkYears}
                                    onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); setLinkYears(v === '' ? '' : parseInt(v, 10)); }} />
                                <FieldHint>From 1 to 3, shortened to the current root certificate and to the earlier algorithm's sunset date.</FieldHint>
                            </div>
                            <label className="flex items-start gap-2 text-xs text-ink cursor-pointer mt-5">
                                <input type="checkbox" className="mt-0.5" checked={issueOldWithNew} onChange={(e) => setIssueOldWithNew(e.target.checked)} />
                                Also sign OldWithNew, so clients that trust only the new root accept what the earlier key signed
                            </label>
                        </div>
                    )}
                    <label className="flex items-start gap-2 text-xs text-ink cursor-pointer">
                        <input type="checkbox" className="mt-0.5" checked={activateOnExecute} onChange={(e) => setActivateOnExecute(e.target.checked)} />
                        Activate the new key as soon as it is staged
                    </label>
                    {yearsProblem && <FieldHint tone="warn">{yearsProblem}</FieldHint>}
                    {advisories.map((a) => a.severity === 'notice' ? (
                        <p key={a.reason} className={`rounded border p-3 text-xs ${advisoryBox('notice').box} ${advisoryBox('notice').text}`}>{a.message}</p>
                    ) : (
                        <div key={a.reason} className="rounded border border-warn/40 bg-warn-soft p-3 space-y-2">
                            <p className="text-xs text-warn">{a.message}</p>
                            <label className="flex items-start gap-2 text-xs text-ink cursor-pointer">
                                <input type="checkbox" className="mt-0.5" checked={acknowledged.includes(a.reason)}
                                    onChange={(e) => setAcknowledged(e.target.checked ? [...acknowledged, a.reason] : acknowledged.filter((r) => r !== a.reason))} />
                                I have read this and want to go ahead.
                            </label>
                        </div>
                    ))}
                    <div className="flex items-center gap-2">
                        <button type="button" className={actionButtonPrimary} disabled={busy || !!yearsProblem || unacknowledged.length > 0} onClick={stage}>
                            {busy ? 'Staging…' : `Stage the new key${isHighComputeKey(algorithm) ? ' (high compute)' : ''}`}
                        </button>
                        <button type="button" className={actionButton} disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
                    </div>
                </div>
            )}

            <ConfirmModal
                isOpen={!!shown}
                title={shown?.title ?? ''}
                tone={pending?.kind === 'abort' || pending?.kind === 'withdraw' ? 'crit' : 'warn'}
                confirmLabel={shown?.label}
                loading={busy}
                message={<p>{shown?.body}</p>}
                onConfirm={confirm}
                onCancel={() => setPending(null)}
            />

            <ConfirmModal
                isOpen={!!retirement}
                title={retirement ? `Retire key generation ${retirement.generation}` : ''}
                tone="crit"
                confirmLabel={retirement?.requiresCeremony ? 'Open the ceremony' : 'Retire the key'}
                confirmDisabled={retirement ? retireDisabled(retirement, oldChainsAcknowledged) : true}
                loading={busy}
                message={retirement && (
                    <div className="space-y-2">
                        <p className={`rounded border p-3 text-xs ${advisoryBox('crit').box} ${advisoryBox('crit').text}`}>{RETIRE_KEY_WARNING}</p>
                        <p>{retirementCounts(retirement)}</p>
                        {retirement.finalCrlNextUpdate && <p>Its last CRL stays valid until {day(retirement.finalCrlNextUpdate)}.</p>}
                        {retirement.ocspResponderNotAfter && <p>Its OCSP responder keeps answering until {day(retirement.ocspResponderNotAfter)}.</p>}
                        {retirement.blocking.map((b) => <p key={b} className={`rounded border p-3 text-xs ${advisoryBox('warn').box} ${advisoryBox('warn').text}`}>{b}</p>)}
                        {retirement.blocking.length === 0 && retirementValidBelow(retirement) > 0 && (
                            <div className={`rounded border p-3 space-y-2 ${advisoryBox('warn').box}`}>
                                <p className={`text-xs ${advisoryBox('warn').text}`}>{oldChainsWarning(retirementValidBelow(retirement))}</p>
                                <label className="flex items-start gap-2 text-xs text-ink cursor-pointer">
                                    <input type="checkbox" className="mt-0.5" checked={oldChainsAcknowledged} onChange={(e) => setOldChainsAcknowledged(e.target.checked)} />
                                    {OLD_CHAINS_ACKNOWLEDGE}
                                </label>
                            </div>
                        )}
                        {retirement.requiresCeremony && <p>This CA's scope requires a key ceremony: approvers decide before the key is retired.</p>}
                    </div>
                )}
                onConfirm={retire}
                onCancel={() => { setRetirement(null); setOldChainsAcknowledged(false); }}
            />
        </div>
    );
};

export default CaKeysPanel;
