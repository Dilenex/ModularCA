import React, { useId, useMemo, useRef, useState } from 'react';
import { apiGet } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { Capabilities } from '@shared/generated';
import { filterControlClass } from '@shared/components/FilterBar';
import { chainLine, formatTimestamp, integrityPendingLine, integritySummary, moreBreaksLine, type ChainReport, type IntegrityLineTone } from './auditLogModel';
import { filterActionGroups, groupActionNames } from './auditActionGroups';
import { actionPlainName } from './auditActionNames';

/* ── integrity line ─────────────────────────────────────────────────────── */

const CACHE_KEY = 'audit:integrity';

type IntegrityState =
    | { kind: 'idle' }
    | { kind: 'running' }
    | { kind: 'done'; chains: ChainReport[]; checkedAt: string }
    | { kind: 'error'; message: string }
    | { kind: 'hidden' };

const TONE_BLOCK: Record<IntegrityLineTone, string> = {
    neutral: '',
    info: 'px-3 py-2 rounded-md border bg-info-soft border-info/40',
    warn: 'px-3 py-2 rounded-md border bg-warn-soft border-warn/40',
    crit: 'px-3 py-2 rounded-md border bg-crit-soft border-crit/40',
};
const TONE_TEXT: Record<IntegrityLineTone, string> = { neutral: 'text-ink-muted', info: 'text-info', warn: 'text-warn', crit: 'text-crit' };

function readCachedResult(): IntegrityState | null {
    try {
        const raw = sessionStorage.getItem(CACHE_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed?.chains) && typeof parsed?.checkedAt === 'string' ? { kind: 'done', chains: parsed.chains, checkedAt: parsed.checkedAt } : null;
    } catch {
        return null;
    }
}

/**
 * The audit chain's integrity, above the tabs. Verification reads every hashed record of every
 * chain and recomputes its hash (GET verify/chains, with no limit), so it runs only when the reader
 * asks, never on load or on the table's auto-refresh; the last result is kept for the browser
 * session with the time it was checked. Shown only to a caller the verify endpoints admit (system.manage); a
 * refusal hides the line rather than showing an error.
 */
export const IntegrityLine: React.FC = () => {
    const { can } = useAuth();
    const [state, setState] = useState<IntegrityState>(() => readCachedResult() ?? { kind: 'idle' });
    if (!can(Capabilities.SystemManage) || state.kind === 'hidden') return null;

    const verify = async () => {
        setState({ kind: 'running' });
        try {
            const chains = await apiGet<ChainReport[]>('/api/v1/admin/audit/verify/chains');
            const done = { kind: 'done' as const, chains: Array.isArray(chains) ? chains : [], checkedAt: new Date().toISOString() };
            try { sessionStorage.setItem(CACHE_KEY, JSON.stringify({ chains: done.chains, checkedAt: done.checkedAt })); } catch { /* storage full or off */ }
            setState(done);
        } catch (err: any) {
            if (err?.status === 401 || err?.status === 403) setState({ kind: 'hidden' });
            else setState({ kind: 'error', message: err?.message || 'The request failed.' });
        }
    };

    const { tone, text } = state.kind === 'done' ? integritySummary(state.chains, state.checkedAt) : integrityPendingLine(state);

    return (
        <div role={tone === 'crit' ? 'alert' : 'status'} className={TONE_BLOCK[tone]}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                <p className={`flex-1 min-w-[16rem] text-sm ${TONE_TEXT[tone]}`}>{text}</p>
                <button type="button" onClick={verify} disabled={state.kind === 'running'}
                    className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-50 transition-colors">
                    {state.kind === 'running' ? 'Verifying…' : state.kind === 'done' ? 'Verify again (high compute)' : 'Verify now (high compute)'}
                </button>
            </div>
            {state.kind === 'done' && state.chains.length > 0 && (
                <details className="mt-1 text-xs text-ink">
                    <summary className="cursor-pointer text-ink-muted hover:text-ink select-none">Details: {state.chains.length} chain{state.chains.length === 1 ? '' : 's'}, checked {formatTimestamp(state.checkedAt)}</summary>
                    <ul className="mt-1 space-y-1 list-disc list-outside pl-4">
                        {state.chains.map((c, i) => (
                            <li key={c.chainId ?? `chain-${i}`} className="break-words">
                                {chainLine(c)}
                                {c.tailIssue && <div className="text-crit">{c.tailIssue}</div>}
                                {(c.breaks ?? []).slice(0, 10).map((b) => (
                                    <div key={b.recordId + b.issue} className="text-crit">
                                        <span className="data-mono">{b.recordId}</span> at {formatTimestamp(b.timestamp)}: {b.issue}
                                    </div>
                                ))}
                                {moreBreaksLine(c, 10) && <div className="text-ink-muted">{moreBreaksLine(c, 10)}</div>}
                            </li>
                        ))}
                    </ul>
                </details>
            )}
        </div>
    );
};

/* ── action picker ──────────────────────────────────────────────────────── */

/**
 * The Action filter: the server's action names in groups, narrowed as the reader types by the
 * plain name or the code name. Each option shows the plain name with the code name beside it;
 * the code name is what it sends, as auditors search and export by it.
 */
export const ActionPicker: React.FC<{ value: string; names: readonly string[]; onChange: (name: string) => void }> = ({ value, names, onChange }) => {
    const listId = useId();
    const [open, setOpen] = useState(false);
    const [text, setText] = useState('');
    const [active, setActive] = useState(0);
    const inputRef = useRef<HTMLInputElement>(null);
    const groups = useMemo(() => groupActionNames(names), [names]);
    const shown = useMemo(() => filterActionGroups(groups, text), [groups, text]);
    // "Any" first, then the names in group order: the keyboard walks this list.
    const flat = useMemo(() => ['', ...shown.flatMap((g) => g.names)], [shown]);

    const choose = (name: string) => {
        onChange(name);
        setOpen(false);
        setText('');
        inputRef.current?.blur();
    };
    const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
        if (e.key === 'ArrowDown') { e.preventDefault(); setOpen(true); setActive((i) => Math.min(flat.length - 1, i + 1)); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((i) => Math.max(0, i - 1)); }
        else if (e.key === 'Enter') { if (open) { e.preventDefault(); choose(flat[Math.min(active, flat.length - 1)] ?? ''); } }
        else if (e.key === 'Escape') { setOpen(false); setText(''); }
    };
    const optionClass = (name: string) => {
        const i = flat.indexOf(name);
        return `px-2 py-1 cursor-pointer rounded text-xs ${i === active ? 'bg-hover text-ink' : 'text-ink-muted hover:bg-hover hover:text-ink'} ${name === value ? 'font-semibold' : ''}`;
    };

    return (
        <div className="relative">
            <input ref={inputRef} type="text" role="combobox" aria-expanded={open} aria-controls={listId} aria-autocomplete="list"
                value={open ? text : value ? actionPlainName(value) : ''} placeholder={open ? 'Type to narrow' : 'Any action'} title={value || undefined}
                onFocus={() => { setOpen(true); setText(''); setActive(Math.max(0, flat.indexOf(value))); }}
                onBlur={() => { setOpen(false); setText(''); }}
                onChange={(e) => { setText(e.target.value); setActive(e.target.value ? 1 : 0); }}
                onKeyDown={onKeyDown}
                className={`${filterControlClass} w-56`} />
            {open && (
                <ul id={listId} role="listbox" className="absolute left-0 mt-1 z-20 w-72 max-h-80 overflow-auto bg-raised border border-line rounded shadow-lg p-1">
                    <li role="option" aria-selected={value === ''} onMouseDown={(e) => { e.preventDefault(); choose(''); }}
                        className={`px-2 py-1 cursor-pointer rounded text-xs ${active === 0 ? 'bg-hover text-ink' : 'text-ink-muted hover:bg-hover hover:text-ink'}`}>Any action</li>
                    {shown.map((g) => (
                        <li key={g.label} role="presentation">
                            <div className="px-2 pt-2 pb-0.5 label-caps">{g.label}</div>
                            <ul role="group" aria-label={g.label}>
                                {g.names.map((n) => (
                                    <li key={n} role="option" aria-selected={n === value} onMouseDown={(e) => { e.preventDefault(); choose(n); }} className={optionClass(n)}>
                                        {actionPlainName(n)} <span className="data-mono text-[11px] text-ink-faint">{n}</span>
                                    </li>
                                ))}
                            </ul>
                        </li>
                    ))}
                    {shown.length === 0 && <li className="px-2 py-1 text-xs text-ink-muted">No action matches.</li>}
                </ul>
            )}
        </div>
    );
};
