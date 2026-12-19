/**
 * The searchable pick list the user and group pages choose groups and users with: options in
 * sections, narrowed by a search, each perhaps refused with a reason. No React, so the web tests
 * cover it.
 */

export interface PickOption {
    id: string;
    label: string;
    /** A second line: an email, or where a group applies. */
    detail?: string | null;
    /** The section the option is listed under, e.g. "Instance", "Space A", "CA web". */
    section: string;
    /** Why it cannot be chosen; the option is shown but not selectable. */
    refusal?: string | null;
}

/** Whether `option` matches `query`: every word of the query appears in its label, detail or section. */
export function pickMatches(option: PickOption, query: string): boolean {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length === 0) return true;
    const text = `${option.label} ${option.detail ?? ''} ${option.section}`.toLowerCase();
    return words.every((w) => text.includes(w));
}

/** The options matching `query`, by section in first-seen order. */
export function pickSections(options: readonly PickOption[], query: string): Array<{ section: string; options: PickOption[] }> {
    const out: Array<{ section: string; options: PickOption[] }> = [];
    for (const o of options) {
        if (!pickMatches(o, query)) continue;
        let s = out.find((x) => x.section === o.section);
        if (!s) { s = { section: o.section, options: [] }; out.push(s); }
        s.options.push(o);
    }
    return out;
}

/** `selected` with `id` toggled. */
export function togglePick(selected: readonly string[], id: string): string[] {
    return selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id];
}
