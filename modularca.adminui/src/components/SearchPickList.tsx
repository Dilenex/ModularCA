import React, { useId, useState } from 'react';
import { inputClass, labelClass } from '@shared/components/forms';
import { checkboxInputClass } from '@shared/components/CheckboxList';
import { pickSections, togglePick, type PickOption } from './pickList';

/**
 * A labelled search box over a scrollable list of options in sections, each with a checkbox. An
 * option with a refusal is listed, greyed, with the reason, and cannot be ticked. `empty` is what
 * shows when there are no options at all; a search that matches none says so itself.
 */
const SearchPickList: React.FC<{
    label: string;
    options: readonly PickOption[];
    selected: readonly string[];
    onChange: (next: string[]) => void;
    empty: string;
    placeholder?: string;
}> = ({ label, options, selected, onChange, empty, placeholder }) => {
    const [query, setQuery] = useState('');
    const id = useId();
    const sections = pickSections(options, query);
    return (
        <div>
            <label htmlFor={id} className={labelClass}>{label}{selected.length > 0 ? ` (${selected.length} chosen)` : ''}</label>
            <input id={id} type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={placeholder}
                autoComplete="off" className={inputClass} />
            <div className="mt-2 max-h-56 overflow-y-auto rounded border border-line bg-ground divide-y divide-line" role="group" aria-label={label}>
                {options.length === 0 && <p className="px-3 py-2 text-xs text-ink-muted">{empty}</p>}
                {options.length > 0 && sections.length === 0 && <p className="px-3 py-2 text-xs text-ink-muted">Nothing matches "{query}".</p>}
                {sections.map((s) => (
                    <div key={s.section} className="py-1">
                        <div className="px-3 py-1 label-caps text-ink-muted">{s.section}</div>
                        {s.options.map((o) => {
                            const off = !!o.refusal;
                            return (
                                <label key={o.id} className={`flex items-start gap-2 px-3 py-1.5 text-sm ${off ? 'cursor-not-allowed opacity-60' : 'cursor-pointer hover:bg-hover'}`}>
                                    <input type="checkbox" className={checkboxInputClass} disabled={off}
                                        checked={selected.includes(o.id)} onChange={() => onChange(togglePick(selected, o.id))} />
                                    <span className="min-w-0">
                                        <span className="text-ink">{o.label}</span>
                                        {o.detail && <span className="ml-2 text-xs text-ink-muted">{o.detail}</span>}
                                        {o.refusal && <span className="block text-xs text-ink-muted">{o.refusal}</span>}
                                    </span>
                                </label>
                            );
                        })}
                    </div>
                ))}
            </div>
        </div>
    );
};

export default SearchPickList;
