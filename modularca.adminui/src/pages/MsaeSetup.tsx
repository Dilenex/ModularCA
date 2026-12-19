import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useParams, useNavigate } from 'react-router-dom';
import { apiGet, apiBlob, apiPutWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { scopeKey } from '../scope';
import { msaeScopeFollow, msaeSelectedCa, msaeTabPath, type MsaeTab } from './msaeScope';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import type { NoticeInput } from '@shared/notifications/notice';
import { Capabilities, StepUpOps, type MsaeReadiness, type MsaeReadinessStep } from '@shared/generated';
import { copyText } from '@shared/clipboard';
import { inputClass, labelClass } from '@shared/components/forms';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { Chevron } from '@shared/components/Chevron';
import { utcTitle } from './auditLogModel';
import {
    ACTION_LABEL, RECENT_ENROLLMENTS, actionBody, blockingConditions, checkSteps, clientDetails, clientDetailsOpenByDefault, consoleDateTime, fixReachable, isDone,
    nextStepKey, readinessSummary, recentEnrollments, stepAction, stepTag,
    type MsaeAuditItem, type RecentEnrollment, type StepAction,
} from './windowsAutoenrollment';
import WindowsTemplates from './WindowsTemplates';
import { msaeSetupCards, msaeBlockSets } from './windowsAutoenrollmentLayout';
import { CardLayout } from '@shared/components/CardLayout';

/**
 * Windows autoenrollment for one CA, in two tabs.
 *
 * Setup is a checklist: the preconditions live on several pages with a dependency order the
 * console never states, so this page asks the server for all of them at once
 * (`/api/v1/admin/msae/{caId}/readiness`). A done step takes one line; the next one stands out
 * and carries the page's one bright button. Turning Windows autoenrollment on for the CA and
 * allowing Kerberos are done in place, through the protocol settings API with step-up, sending
 * only the field that changes. Below: what clients are given, collapsed until the CA is ready,
 * the setup kit, and the CA's recent enrollments for a viewer who may read the audit log. These
 * are cards of the card layout (windowsAutoenrollmentLayout.ts): on a wide page what clients are
 * given sits beside the checklist.
 *
 * Templates lists the CA's templates; each has its own page.
 *
 * The CA is named in the URL, so a link opens the CA it names. Picking a CA in the scope
 * switcher moves the page to that CA (see msaeScope.ts).
 */

// Color is status only: green done, amber worth checking or blocked; a step to do, or waiting on
// one, is neutral. The words come from stepTag, which names the step a waiting one waits on.
const STATE_STYLE: Record<string, { pill: string; label: string }> = {
    Pass: { pill: 'bg-ok-soft text-ok', label: 'Done' },
    Warn: { pill: 'bg-warn-soft text-warn', label: 'Check' },
    Fail: { pill: 'bg-sunken text-ink border border-line', label: 'To do' },
    Skip: { pill: 'bg-sunken text-ink-muted border border-line', label: 'Waits on an earlier step' },
    Blocked: { pill: 'bg-warn-soft text-warn', label: 'Blocked' },
};

const Copy: React.FC<{ value: string; label: string }> = ({ value, label }) => {
    const [done, setDone] = useState(false);
    return (
        <button type="button" aria-label={`Copy ${label}`} onClick={async () => { if (await copyText(value)) { setDone(true); window.setTimeout(() => setDone(false), 1500); } }}
            className="px-1.5 py-0.5 text-[11px] rounded border border-line-strong text-ink hover:bg-hover">
            {done ? 'Copied' : 'Copy'}
        </button>
    );
};

const flattenCas = (cas: any[]): any[] => {
    const out: any[] = [];
    for (const ca of cas) {
        if ((ca.label || '').toLowerCase() !== 'system-signing-ca' && !ca.isSshCa) out.push(ca);
        if (ca.children?.length) out.push(...flattenCas(ca.children));
    }
    return out;
};

/** A done step, or one waiting on an earlier step: one line. */
const DoneStep: React.FC<{ step: MsaeReadinessStep; index: number; tag: string }> = ({ step, index, tag }) => {
    const style = STATE_STYLE[step.state as string] ?? STATE_STYLE.Skip;
    return (
        <li className="flex items-center gap-3 px-3 py-1.5 text-sm" title={step.detail}>
            <span className="w-5 shrink-0 text-xs text-ink-muted tabular-nums text-right">{index + 1}</span>
            <span className="text-ink-muted min-w-0 truncate">{step.title}</span>
            <span className={`ml-auto shrink-0 px-2 py-0.5 rounded-full text-[11px] font-semibold ${style.pill}`}>{tag || style.label}</span>
        </li>
    );
};

/** A step still to do or worth checking. The next one stands out and carries the bright button. */
const OpenStep: React.FC<{
    step: MsaeReadinessStep;
    index: number;
    next: boolean;
    action: StepAction | null;
    acting: boolean;
    onAction: (action: StepAction) => void;
    fixReachable: boolean;
}> = ({ step, index, next, action, acting, onAction, fixReachable: reachable }) => {
    const style = STATE_STYLE[step.state as string] ?? STATE_STYLE.Skip;
    const button = next ? actionButtonPrimary : actionButton;
    return (
        <li className={`rounded-lg border bg-raised p-4 ${next ? 'border-accent ring-1 ring-accent/40' : 'border-line'}`} aria-current={next ? 'step' : undefined}>
            <div className="flex items-start gap-3">
                <span className={`mt-0.5 w-6 h-6 shrink-0 rounded-full text-xs font-semibold flex items-center justify-center tabular-nums ${next ? 'bg-accent text-on-accent' : 'bg-sunken text-ink'}`}>{index + 1}</span>
                <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold text-ink">{step.title}</h3>
                        <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${style.pill}`}>{style.label}</span>
                        {next && <span className="text-[11px] font-semibold text-accent-ink">Next</span>}
                    </div>
                    <p className="mt-1 text-sm text-ink">{step.detail}</p>
                    {step.items.length > 0 && (
                        <ul className="mt-2 space-y-1 text-xs text-ink-muted list-disc pl-4">
                            {step.items.map((item, i) => <li key={i} className="break-words">{item}</li>)}
                        </ul>
                    )}
                    {step.fix && !action && !reachable && (
                        <p className="mt-2 text-xs text-ink-muted">A system administrator does this.</p>
                    )}
                </div>
                {/* One line of buttons: the step's action, and where it is set as an outlined second button. */}
                <div className="shrink-0 flex flex-wrap items-center justify-end gap-2">
                    {action && (
                        <button type="button" disabled={acting} onClick={() => onAction(action)} className={`${button} disabled:opacity-50`}>
                            {acting ? 'Saving…' : ACTION_LABEL[action]}
                        </button>
                    )}
                    {step.fix && reachable && (
                        <Link to={step.fix.path} className={action ? actionButton : button}>{step.fix.label}</Link>
                    )}
                </div>
            </div>
        </li>
    );
};

/** A condition set elsewhere that stops enrollment while it holds: no number, no Next, and the way to where it is set. */
const BlockedCondition: React.FC<{ step: MsaeReadinessStep; fixReachable: boolean }> = ({ step, fixReachable: reachable }) => (
    <li className="rounded-lg border border-warn/40 bg-raised p-4">
        <div className="flex items-start gap-3">
            <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="text-sm font-semibold text-ink">{step.title}</h3>
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${STATE_STYLE.Blocked.pill}`}>{STATE_STYLE.Blocked.label}</span>
                </div>
                <p className="mt-1 text-sm text-ink">{step.detail}</p>
                {step.fix && !reachable && <p className="mt-2 text-xs text-ink-muted">A system administrator does this.</p>}
            </div>
            {step.fix && reachable && (
                <div className="shrink-0"><Link to={step.fix.path} className={actionButton}>{step.fix.label}</Link></div>
            )}
        </div>
    </li>
);

const MsaeSetup: React.FC<{ tab?: MsaeTab }> = ({ tab = 'setup' }) => {
    const { id } = useParams<{ id?: string }>();
    const navigate = useNavigate();
    const { search } = useLocation();
    const { scope } = useScope();
    const { can } = useAuth();
    const { requireStepUp } = useStepUp();
    const [authorities, setAuthorities] = useState<any[]>([]);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    const [readiness, setReadiness] = useState<MsaeReadiness | null>(null);
    const [checking, setChecking] = useState(false);
    const [checkError, setCheckError] = useState<NoticeInput | null>(null);
    const [acting, setActing] = useState<StepAction | null>(null);

    useEffect(() => {
        apiGet<any>('/api/v1/admin/authorities/hierarchy')
            .then((data) => { setAuthorities(flattenCas(Array.isArray(data) ? data : (data.items || data.authorities || []))); setLoadError(null); })
            .catch((err) => setLoadError(errorNotice(err, 'Could not load the certificate authorities')));
    }, []);

    // Pick the CA: the route's, else the scoped one, else the first the operator can see.
    const selectedId = useMemo(() => msaeSelectedCa(id, scope, authorities), [id, scope, authorities]);
    const selectedName = authorities.find((c) => c.id === selectedId)?.name ?? readiness?.caName ?? '';

    // Every move between CAs keeps the query string, which is where the scope lives, and the tab.
    const goToCa = useCallback((caId: string, replace: boolean) => {
        navigate({ pathname: msaeTabPath(caId, tab), search }, { replace });
    }, [navigate, search, tab]);

    useEffect(() => {
        if (!id && selectedId) goToCa(selectedId, true);
    }, [id, selectedId, goToCa]);

    // Follow the scope switcher: picking a CA there moves this page to that CA. Only a change of
    // scope does it, so a link naming another CA, and the picker below, are left alone.
    const currentScope = scopeKey(scope);
    const followedScope = useRef(currentScope);
    useEffect(() => {
        const target = msaeScopeFollow(followedScope.current, scope, id);
        followedScope.current = currentScope;
        if (target) goToCa(target, true);
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    // Only the newest readiness load writes: a slow answer for a CA already left (or an earlier
    // "Check again") is dropped, so the steps shown are always the selected CA's.
    const readinessLoads = useLatestRequest();
    const check = useCallback(() => {
        const current = readinessLoads.begin();
        if (!selectedId || tab !== 'setup') { setChecking(false); return; }
        setChecking(true);
        apiGet<MsaeReadiness>(`/api/v1/admin/msae/${selectedId}/readiness`)
            .then((r) => { if (current()) { setReadiness(r); setCheckError(null); } })
            .catch((err) => { if (current()) { setReadiness(null); setCheckError(errorNotice(err, 'Could not evaluate this CA')); } })
            .finally(() => { if (current()) setChecking(false); });
    }, [selectedId, readinessLoads, tab]);

    // A different CA drops the previous one's readiness at once, then evaluates the new one.
    useEffect(() => {
        setReadiness(null);
        setCheckError(null);
        check();
    }, [check]);

    // The CA's recent Windows enrollments, for a viewer who may read its audit log.
    const mayReadAudit = !!selectedId && can(Capabilities.AuditView, selectedId);
    const [recent, setRecent] = useState<RecentEnrollment[] | null>(null);
    const [recentError, setRecentError] = useState<NoticeInput | null>(null);
    const recentLoads = useLatestRequest();
    const loadRecent = useCallback(() => {
        const current = recentLoads.begin();
        setRecent(null);
        setRecentError(null);
        if (!mayReadAudit || tab !== 'setup') return;
        apiGet<{ items?: MsaeAuditItem[] }>(`/api/v1/admin/audit/msae?caId=${encodeURIComponent(selectedId)}&pageSize=${RECENT_ENROLLMENTS * 3}`)
            .then((r) => { if (current()) setRecent(recentEnrollments(r?.items ?? [])); })
            .catch((err) => { if (current()) setRecentError(errorNotice(err, 'Could not load the recent enrollments')); });
    }, [mayReadAudit, selectedId, recentLoads, tab]);
    useEffect(() => { loadRecent(); }, [loadRecent]);

    const runAction = async (action: StepAction) => {
        if (!readiness) return;
        setActing(action);
        setCheckError(null);
        try {
            await apiPutWithMfa(`/api/v1/admin/protocol-configs/${readiness.caId}/MSAE`, actionBody(action), requireStepUp, StepUpOps.UpdateProtocolConfig, readiness.caId);
            check();
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setCheckError(errorNotice(err, action === 'enable-msae' ? 'Windows autoenrollment was not turned on' : 'Kerberos was not allowed'));
        } finally {
            setActing(null);
        }
    };

    const [kitBusy, setKitBusy] = useState<string | null>(null);
    const downloadKit = async (realmId: string, realmName: string) => {
        if (!readiness) return;
        setKitBusy(realmId);
        try {
            const blob = await (await apiBlob(`/api/v1/admin/msae/${readiness.caId}/setup-kit?realmId=${encodeURIComponent(realmId)}`)).blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = `modularca-${readiness.caLabel}-${realmName.toLowerCase()}-setup.zip`;
            document.body.appendChild(a); a.click(); a.remove();
            URL.revokeObjectURL(url);
        } catch (err) {
            setCheckError(errorNotice(err, 'Could not build the setup kit'));
        } finally {
            setKitBusy(null);
        }
    };

    const steps = readiness ? checkSteps(readiness.steps) : [];
    const next = readiness ? nextStepKey(readiness.steps) : null;
    const blocked = readiness ? blockingConditions(readiness.steps) : [];
    const details = readiness ? clientDetails(readiness.steps) : [];
    const clientStep = readiness?.steps.find((s) => s.state === 'Info');
    const isSystemAdmin = can(Capabilities.SystemManage);
    // Collapsed until the CA is ready (clientDetailsOpenByDefault); a hand that opens or closes it wins until the CA changes.
    const [detailsOpenByHand, setDetailsOpenByHand] = useState<boolean | null>(null);
    useEffect(() => { setDetailsOpenByHand(null); }, [selectedId]);
    const detailsOpen = detailsOpenByHand ?? (readiness ? clientDetailsOpenByDefault(readiness) : false);

    const tabLink = (t: MsaeTab, label: string) => (
        <Link to={{ pathname: selectedId ? msaeTabPath(selectedId, t) : '/authorities/windows', search }}
            aria-current={tab === t ? 'page' : undefined}
            className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${tab === t ? 'text-accent-ink border-accent' : 'text-ink-muted border-transparent hover:text-ink'}`}>
            {label}
        </Link>
    );

    // The heading, the CA picker, the tabs and the readiness line move with the cards of the tab shown
    // (windowsAutoenrollmentLayout.ts).
    const header = (<>
        <div>
            <h1 className="text-xl font-semibold text-ink">Windows Autoenrollment</h1>
            <p className="mt-1 text-sm text-ink-muted">
                What a domain-joined Windows machine needs before it can enroll from this CA on its own, and the templates it is offered.
            </p>
        </div>

        <InlineNotice notice={loadError} />

        <div className="flex items-end gap-3 flex-wrap">
            <div className="min-w-[16rem]">
                <label className={labelClass} htmlFor="msae-setup-ca">Certificate authority</label>
                <select id="msae-setup-ca" className={inputClass} value={selectedId} onChange={(e) => goToCa(e.target.value, false)}>
                    {authorities.map((ca) => <option key={ca.id} value={ca.id}>{ca.name}</option>)}
                </select>
            </div>
            {tab === 'setup' && (
                <>
                    <button type="button" onClick={() => { check(); loadRecent(); }} disabled={checking || !selectedId} className={`${actionButton} disabled:opacity-50`}>
                        {checking ? 'Checking…' : 'Check again'}
                    </button>
                    {readiness && <span className="text-xs text-ink-muted pb-2" title={utcTitle(readiness.evaluatedAt)}>Checked {consoleDateTime(readiness.evaluatedAt)}</span>}
                </>
            )}
        </div>

        <nav className="tab-strip" aria-label="Windows autoenrollment">
            {tabLink('setup', 'Setup')}
            {tabLink('templates', 'Templates')}
        </nav>

        {tab === 'setup' && <InlineNotice notice={checkError} />}
        {tab === 'setup' && readiness && (
            <div className={`rounded-lg border px-4 py-3 ${readiness.ready ? 'border-ok/40 bg-ok-soft' : 'border-warn/40 bg-warn-soft'}`}>
                <p className="text-sm font-semibold text-ink">{readinessSummary(readiness)}</p>
            </div>
        )}
    </>);

    if (tab === 'templates') {
        return (
            <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
                {selectedId ? <WindowsTemplates caId={selectedId} caName={selectedName} header={header} blockSets={msaeBlockSets({ recent: mayReadAudit })} /> : header}
            </div>
        );
    }

    const nodes: Record<string, React.ReactNode> = readiness ? {
        checklist: (
            <div className="space-y-2 min-w-0">
                {blocked.length > 0 && (
                    <ul className="space-y-2" aria-label="Blocked by">
                        {blocked.map((step) => <BlockedCondition key={step.key} step={step} fixReachable={!step.fix || fixReachable(step.fix.path, isSystemAdmin)} />)}
                    </ul>
                )}

                <ol className="space-y-2">
                    {steps.map((step, i) => isDone(step) && step.key !== next
                        ? <DoneStep key={step.key} step={step} index={i} tag={stepTag(step, steps)} />
                        : <OpenStep key={step.key} step={step} index={i} next={step.key === next}
                            action={stepAction(step, readiness)} acting={acting !== null && acting === stepAction(step, readiness)} onAction={runAction}
                            fixReachable={!step.fix || fixReachable(step.fix.path, isSystemAdmin)} />)}
                </ol>
            </div>
        ),
        client: (
            <section className="rounded-lg border border-line bg-raised p-4 space-y-3" aria-labelledby="msae-client-details">
                <h2 id="msae-client-details" className="text-sm font-semibold text-ink">
                    <button type="button" aria-expanded={detailsOpen} aria-controls="msae-client-details-body" onClick={() => setDetailsOpenByHand(!detailsOpen)}
                        className="flex items-center gap-2 text-left hover:text-accent-ink">
                        <Chevron open={detailsOpen} className="w-3 h-3 text-ink-muted" />
                        {clientStep?.title ?? 'Clients point at this policy service'}
                    </button>
                </h2>
                {detailsOpen ? (
                    <div id="msae-client-details-body" className="space-y-3">
                        {clientStep && <p className="text-xs text-ink-muted">{clientStep.detail}</p>}
                        <dl className="grid gap-x-3 gap-y-1 text-xs text-ink sm:grid-cols-[auto_1fr_auto] items-center">
                            {details.map((d, i) => (
                                <React.Fragment key={i}>
                                    <dt className="font-medium">{d.label}</dt>
                                    <dd className={d.copy ? 'font-mono break-all' : 'break-words'}>{d.value}</dd>
                                    <span>{d.copy ? <Copy value={d.value} label={d.label} /> : null}</span>
                                </React.Fragment>
                            ))}
                        </dl>
                    </div>
                ) : (
                    <p className="text-xs text-ink-muted">The policy server address and id to give clients, for once the steps above are done.</p>
                )}
                {readiness.realms.length > 0 && (
                    <div className="border-t border-line pt-3">
                        <h3 className="text-xs font-semibold text-ink">Setup kit for the domain administrator</h3>
                        <p className="mt-1 text-xs text-ink-muted">
                            A zip with the service-account script, the Group Policy push for this policy server, the root certificate of this CA&apos;s chain, a client self-check and a readme. It holds no secret.
                        </p>
                        <ul className="mt-2 space-y-2">
                            {readiness.realms.map((r) => (
                                <li key={r.id} className="flex items-center justify-between gap-3 flex-wrap text-sm">
                                    <span><span className="font-mono">{r.realm}</span> <span className="text-xs text-ink-muted">({r.dnsDomain}, {r.servicePrincipal})</span></span>
                                    <button type="button" disabled={kitBusy !== null} onClick={() => downloadKit(r.id, r.realm)} className={`${actionButton} disabled:opacity-50`}>
                                        {kitBusy === r.id ? 'Building…' : 'Download setup kit'}
                                    </button>
                                </li>
                            ))}
                        </ul>
                    </div>
                )}
            </section>
        ),
        recent: (
            <section className="space-y-2" aria-labelledby="msae-recent">
                <div className="flex items-baseline justify-between gap-3 flex-wrap">
                    <h2 id="msae-recent" className="text-sm font-semibold text-ink">Recent enrollments</h2>
                    <Link to={`/audit?tab=MSAE&ca=${encodeURIComponent(readiness.caLabel)}`} className="text-xs text-accent-ink hover:underline">Open the audit log</Link>
                </div>
                <InlineNotice notice={recentError} />
                {recent && recent.length === 0 && (
                    <p className="text-sm text-ink-muted">No Windows client has asked this CA for a certificate yet. Run a policy refresh on a domain member to try it.</p>
                )}
                {recent && recent.length > 0 && (
                    <div className="overflow-x-auto rounded-lg border border-line">
                        <table className="w-full text-sm">
                            <thead className="bg-sunken text-left">
                                <tr>
                                    <th className="px-3 py-2 label-caps">When</th>
                                    <th className="px-3 py-2 label-caps">Outcome</th>
                                    <th className="px-3 py-2 label-caps">Template</th>
                                    <th className="px-3 py-2 label-caps">Requester</th>
                                    <th className="px-3 py-2 label-caps">Reason</th>
                                </tr>
                            </thead>
                            <tbody>
                                {recent.map((r) => (
                                    <tr key={r.id} className="border-t border-line">
                                        <td className="px-3 py-1.5 whitespace-nowrap text-xs" title={utcTitle(r.when)}>{consoleDateTime(r.when)}</td>
                                        <td className="px-3 py-1.5">
                                            <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${r.accepted ? 'bg-ok-soft text-ok' : 'bg-crit-soft text-crit'}`}>{r.accepted ? 'Accepted' : 'Refused'}</span>
                                        </td>
                                        <td className="px-3 py-1.5 text-xs">{r.template}</td>
                                        <td className="px-3 py-1.5 text-xs break-all">{r.requester}</td>
                                        <td className="px-3 py-1.5 text-xs">{r.reason || '-'}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </section>
        ),
    } : {};

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={header} blockSets={msaeBlockSets({ recent: mayReadAudit })} cards={msaeSetupCards({ readiness: !!readiness, recent: mayReadAudit })
                .map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

export default MsaeSetup;
