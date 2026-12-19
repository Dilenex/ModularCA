import React, { useEffect, useMemo, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { inputClass, labelClass } from '@shared/components/forms';
import { apiGet } from '../api/client';
import { evaluationText, stepText, testTargets, type EvaluationAnswer } from '../pages/ipAccessLists';

const CUSTOM = '__custom__';

/**
 * Tests one address against one request path with the live rules, through
 * GET /api/v1/admin/whitelists/evaluate, which runs the matcher the middleware runs. Changes
 * nothing and is not audited. Its fields go side by side when its card is wide enough.
 */
export const IpAccessTestBox: React.FC<{
    defaultAddress?: string | null;
    caLabels: string[];
    caName: (id: string | null | undefined) => string;
    refresh: number;
}> = ({ defaultAddress, caLabels, caName, refresh }) => {
    const targets = useMemo(() => testTargets(caLabels), [caLabels]);
    const [address, setAddress] = useState('');
    const [target, setTarget] = useState(targets[0].path);
    const [customPath, setCustomPath] = useState('/');
    const [answer, setAnswer] = useState<EvaluationAnswer | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [busy, setBusy] = useState(false);

    useEffect(() => { if (!address && defaultAddress) setAddress(defaultAddress); }, [defaultAddress]); // eslint-disable-line react-hooks/exhaustive-deps
    // A saved change makes an earlier answer stale.
    useEffect(() => { setAnswer(null); }, [refresh]);

    const path = target === CUSTOM ? customPath.trim() : target;

    const run = async () => {
        setBusy(true);
        setError(null);
        try {
            const q = new URLSearchParams({ address: address.trim(), path });
            setAnswer(await apiGet<EvaluationAnswer>(`/api/v1/admin/whitelists/evaluate?${q}`, { toast: false }));
        } catch (err) {
            setAnswer(null);
            setError(errorNotice(err, 'The address could not be tested.'));
        } finally {
            setBusy(false);
        }
    };

    const verdict = answer ? evaluationText(answer) : null;

    return (
        <div data-tour="ip-access-test" className="@container bg-raised border border-line rounded-lg p-4 space-y-3">
            <div>
                <h2 className="text-sm font-semibold text-ink">Test an address</h2>
                <p className="text-xs text-ink-muted mt-0.5">Runs the live rules for one address and one path, the way a request is checked. It changes nothing.</p>
            </div>
            <div className="grid grid-cols-1 @2xl:grid-cols-3 gap-3 items-end">
                <div>
                    <label htmlFor="ip-test-address" className={labelClass}>Address</label>
                    <input id="ip-test-address" type="text" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="192.0.2.10 or 2001:db8::10"
                        autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={`${inputClass} font-mono`} />
                </div>
                <div>
                    <label htmlFor="ip-test-target" className={labelClass}>Request to</label>
                    <select id="ip-test-target" value={target} onChange={(e) => setTarget(e.target.value)} className={inputClass}>
                        {targets.map((t) => <option key={t.path} value={t.path}>{t.label} ({t.path})</option>)}
                        <option value={CUSTOM}>Another path...</option>
                    </select>
                </div>
                {target === CUSTOM ? (
                    <div>
                        <label htmlFor="ip-test-path" className={labelClass}>Path</label>
                        <input id="ip-test-path" type="text" value={customPath} onChange={(e) => setCustomPath(e.target.value)} placeholder="/acme/my-ca/directory"
                            autoComplete="off" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" className={`${inputClass} font-mono`} />
                    </div>
                ) : <div className="hidden @2xl:block" />}
            </div>
            <div>
                <button type="button" onClick={run} disabled={busy || !address.trim() || !path}
                    className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                    {busy ? 'Testing...' : 'Test'}
                </button>
            </div>
            {error && <InlineNotice notice={error} />}
            {answer && verdict && (
                <div className="border-t border-line pt-3 space-y-2 text-sm">
                    <div className="flex items-center gap-2 flex-wrap">
                        <span className={`px-2 py-0.5 text-[11px] font-medium rounded border ${verdict.allowed ? 'bg-ok-soft text-ok border-ok/40' : 'bg-crit-soft text-crit border-crit/40'}`}>
                            {verdict.headline}
                        </span>
                        <span className="font-mono text-ink">{answer.address}</span>
                        <span className="text-ink-muted">to</span>
                        <span className="font-mono text-ink break-all">{answer.path}</span>
                    </div>
                    <p className="text-ink">{verdict.reason}</p>
                    {answer.steps.length > 0 && (
                        <div>
                            <div className="label-caps mb-1">Rules looked for, in order</div>
                            <ol className="list-decimal list-inside space-y-0.5 text-xs text-ink-muted">
                                {answer.steps.map((s, i) => (
                                    <li key={i} className={s.matched ? 'text-ink font-medium' : ''}>{stepText(s, caName)}</li>
                                ))}
                            </ol>
                        </div>
                    )}
                </div>
            )}
        </div>
    );
};
