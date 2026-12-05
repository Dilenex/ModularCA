/**
 * The map on the Protocol Configuration page: which CA runs which protocol.
 *
 * Everything here is arithmetic and wording, with no React and no DOM, so it can be tested: the
 * state of one CA-and-protocol relationship, the words for it, the CA column's filtering, order
 * and paging, and the path of a curve between two measured boxes. ProtocolMap.tsx draws from it.
 *
 * Where the facts come from. The authority hierarchy the page already loads carries every CA's
 * protocol rows, so the map costs no request of its own. The server leaves out the rows of a
 * protocol that is switched off instance-wide (AdminCaController.GetHierarchy and
 * AdminProtocolConfigController.GetByCa both do), so for such a protocol a missing row does not
 * say "not enabled": it says nothing, and the map calls it `unreported`. The `notServed` state
 * (enabled for the CA, off instance-wide) appears as soon as a row for an off protocol is
 * reported; no server does that today. Each row carries `advisories`, the server's reasons the
 * protocol cannot serve a request on that CA (ProtocolRunnability.Blockers, the rule System
 * Health and the endpoints' refusals share); an enabled row with any is `cannotRun`, not served.
 */

/** A reason the server gives for a protocol that cannot serve a request on a CA. */
import { PQC_ONLY_MSAE_ADVISORY } from './protocolAdvisories';
export interface RowBlocker {
    reason: string;
    message: string;
}

/** One protocol row of a CA, as the hierarchy and the per-CA configuration endpoint report it. */
export interface ProtocolRow {
    protocol: string;
    enabled: boolean;
    /** Why it cannot serve a request on the CA; absent when nothing is known to stop it. */
    blockers?: RowBlocker[];
}

/** A CA as the map needs it. */
export interface MapCa {
    id: string;
    name: string;
    /** Null for a CA that belongs to no space. */
    spaceId: string | null;
    spaceName: string;
    rows: ProtocolRow[];
}

/** The value of the Space dropdown that means "CAs that belong to no space". */
export const NO_SPACE = '__none__';

/**
 * - `served`: enabled for the CA, switched on instance-wide, and nothing known stops it.
 * - `cannotRun`: enabled for the CA and switched on instance-wide, but the server says it cannot
 *   serve a request there (the CA's key, a missing profile or setting, a disabled CA, and so on).
 * - `notServed`: enabled for the CA, but the protocol is switched off instance-wide.
 * - `off`: not enabled for the CA.
 * - `unreported`: the protocol is off instance-wide and the server reports no row for it, so
 *   whether this CA has it enabled is not known here.
 */
export type RelationState = 'served' | 'cannotRun' | 'notServed' | 'off' | 'unreported';

/** A box measured in the map's own coordinates. */
export interface Box {
    top: number;
    left: number;
    width: number;
    height: number;
}

/* ─── Reading the page's data ─── */

/** The id the page uses for a CA of the hierarchy. */
export const caIdOf = (ca: any): string => String(ca?.id || ca?.certificateId || ca?.name || '');

/**
 * A CA of the hierarchy as the map needs it. `fresh` is the rows the per-CA endpoint returned
 * since the hierarchy was loaded (after a save, say); they win over the hierarchy's own.
 */
export function toMapCa(ca: any, fresh?: any[] | null): MapCa {
    const source: any[] = Array.isArray(fresh) ? fresh : Array.isArray(ca?.protocolConfigs) ? ca.protocolConfigs : [];
    return {
        id: caIdOf(ca),
        name: String(ca?.name || ca?.certificate?.subjectDN || ca?.subjectDN || ca?.label || caIdOf(ca)),
        spaceId: ca?.spaceId ? String(ca.spaceId) : null,
        spaceName: String(ca?.spaceName || ''),
        rows: source
            .filter((row) => row && typeof row.protocol === 'string')
            .map((row) => {
                const blockers: RowBlocker[] = Array.isArray(row.advisories)
                    ? row.advisories.filter((a: any) => a && typeof a.reason === 'string' && typeof a.message === 'string' && a.reason !== PQC_ONLY_MSAE_ADVISORY)
                        .map((a: any) => ({ reason: a.reason, message: a.message }))
                    : [];
                return { protocol: row.protocol.toUpperCase(), enabled: row.enabled === true, ...(blockers.length > 0 ? { blockers } : {}) };
            }),
    };
}

/* ─── One relationship ─── */

/** Whether a protocol is switched on instance-wide. A list that could not be read (null) hides nothing. */
export function systemServes(protocol: string, systemProtocols: string[] | null): boolean {
    return systemProtocols === null || systemProtocols.includes(protocol.toUpperCase());
}

/** The state of one CA's relationship with one protocol. */
export function relationState(rows: ProtocolRow[], protocol: string, systemProtocols: string[] | null): RelationState {
    const row = rows.find((r) => r.protocol.toUpperCase() === protocol.toUpperCase());
    const on = systemServes(protocol, systemProtocols);
    if (row?.enabled) {
        if (!on) return 'notServed';
        return (row.blockers?.length ?? 0) > 0 ? 'cannotRun' : 'served';
    }
    if (!on && !row) return 'unreported';
    return 'off';
}

/** The first reason the server gives for the protocol not running on the CA, or null when it gives none. */
export function blockerOf(rows: ProtocolRow[], protocol: string): RowBlocker | null {
    const row = rows.find((r) => r.protocol.toUpperCase() === protocol.toUpperCase());
    return row?.blockers?.[0] ?? null;
}

/** Whether a CA has the protocol enabled, served or not: what "uses" means in the map. */
export const isEnabledState = (state: RelationState): boolean => state === 'served' || state === 'cannotRun' || state === 'notServed';

/** A few words for a chip or a node. */
export const RELATION_SHORT: Record<RelationState, string> = {
    served: 'On',
    cannotRun: 'Cannot run',
    notServed: 'Not served',
    off: 'Off',
    unreported: 'Off instance-wide',
};

/** The same in a phrase, for a sentence a screen reader gets. */
export const RELATION_LONG: Record<RelationState, string> = {
    served: 'Enabled and served',
    cannotRun: 'Enabled but cannot run on this CA',
    notServed: 'Enabled but not served, switched off instance-wide',
    off: 'Not enabled',
    unreported: 'Not reported while switched off instance-wide',
};

/**
 * How a relationship is drawn: a solid curve when served, a dotted one when enabled but unable
 * to run, a dashed one when enabled but not served, and no curve otherwise. The line style, and
 * not the color, is what tells them apart.
 */
export function curveStyle(state: RelationState): { dash: string | null } | null {
    if (state === 'served') return { dash: null };
    if (state === 'cannotRun') return { dash: '1 4' };
    if (state === 'notServed') return { dash: '6 5' };
    return null;
}

/** Each protocol with its state for one CA, in the order given. */
export function relationsOf(ca: MapCa, protocols: readonly string[], systemProtocols: string[] | null): { protocol: string; state: RelationState }[] {
    return protocols.map((protocol) => ({ protocol, state: relationState(ca.rows, protocol, systemProtocols) }));
}

/**
 * A CA's protocols and their states in words: what its button says to a screen reader, so the
 * whole map can be read without the curves.
 */
export function caSummary(ca: MapCa, protocols: readonly string[], systemProtocols: string[] | null): string {
    const relations = relationsOf(ca, protocols, systemProtocols);
    const order: RelationState[] = ['served', 'cannotRun', 'notServed', 'off', 'unreported'];
    return order
        .map((state) => ({ state, names: relations.filter((r) => r.state === state).map((r) => r.protocol) }))
        .filter((group) => group.names.length > 0)
        .map((group) => `${RELATION_LONG[group.state]}: ${group.names.join(', ')}.`)
        .join(' ');
}

/* ─── The CA column ─── */

/** The spaces the CAs belong to, by name, with whether any CA belongs to none. */
export function spaceOptions(cas: MapCa[]): { spaces: { id: string; name: string }[]; hasUnspaced: boolean } {
    const seen = new Map<string, string>();
    for (const ca of cas) if (ca.spaceId && !seen.has(ca.spaceId)) seen.set(ca.spaceId, ca.spaceName || ca.spaceId);
    const spaces = [...seen].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
    return { spaces, hasUnspaced: cas.some((ca) => !ca.spaceId) };
}

/** Whether a CA belongs to the space the dropdown names; an empty value names every space. */
export function inSpace(ca: MapCa, spaceFilter: string): boolean {
    if (!spaceFilter) return true;
    if (spaceFilter === NO_SPACE) return !ca.spaceId;
    return ca.spaceId === spaceFilter;
}

/** The CAs of one space whose name, or whose space's name, contains the text. Order is kept. */
export function filterCas(cas: MapCa[], spaceFilter: string, text: string): MapCa[] {
    const needle = text.trim().toLowerCase();
    return cas.filter((ca) => inSpace(ca, spaceFilter)
        && (!needle || ca.name.toLowerCase().includes(needle) || ca.spaceName.toLowerCase().includes(needle)));
}

/** How many of the CAs have the protocol enabled, served or not. */
export function usageCount(cas: MapCa[], protocol: string, systemProtocols: string[] | null): number {
    return cas.filter((ca) => isEnabledState(relationState(ca.rows, protocol, systemProtocols))).length;
}

/** How many of the CAs have the protocol enabled but cannot run it. */
export function cannotRunCount(cas: MapCa[], protocol: string, systemProtocols: string[] | null): number {
    return cas.filter((ca) => relationState(ca.rows, protocol, systemProtocols) === 'cannotRun').length;
}

/**
 * The column's order for a selected protocol: the CAs that have it enabled first, then the rest,
 * each part in the order it had.
 */
export function orderForProtocol(cas: MapCa[], protocol: string | null, systemProtocols: string[] | null): MapCa[] {
    if (!protocol) return cas;
    const uses = (ca: MapCa) => isEnabledState(relationState(ca.rows, protocol, systemProtocols));
    return [...cas.filter(uses), ...cas.filter((ca) => !uses(ca))];
}

/**
 * The protocol the column is ordered by. It is the selected protocol while no CA is selected,
 * and stays so when a CA is then picked from the reordered column, so the column does not jump
 * back under the pointer. Picking another protocol with a CA selected returns the usual order.
 */
export function nextOrderBy(previous: string | null, selectedCaId: string, selectedProtocol: string | null): string | null {
    if (!selectedProtocol) return null;
    if (!selectedCaId) return selectedProtocol;
    return previous === selectedProtocol ? previous : null;
}

/**
 * Whether the selected CA is shown a second time above the column. Selecting a CA never moves
 * its row; the copy appears only once that row is out of view, because the column was moved to
 * another group or a filter left the CA out. Never before the column has been measured.
 */
export function pinsSelected(selectedCaId: string, rowsInView: readonly string[], measured: boolean): boolean {
    return !!selectedCaId && measured && !rowsInView.includes(selectedCaId);
}

/** The list a phone shows: the filtered CAs, with the selected one kept in even when a filter would drop it. */
export function withSelected(cas: MapCa[], selected: MapCa | null): MapCa[] {
    if (!selected || cas.some((ca) => ca.id === selected.id)) return cas;
    return [selected, ...cas];
}

/** "12 of 40 CAs use SCEP", and what to say instead when the protocol is off instance-wide. */
export function usageLine(count: number, total: number, protocol: string, served: boolean): string {
    if (total === 0) return `No CA is listed, so none uses ${protocol}.`;
    const of = `${count} of ${total} ${total === 1 ? 'CA' : 'CAs'}`;
    if (!served) {
        return count === 0
            ? `${protocol} is switched off instance-wide, so no CA serves it. Which CAs have it enabled is not reported while it is off.`
            : `${of} ${count === 1 ? 'has' : 'have'} ${protocol} enabled, but it is switched off instance-wide and not served.`;
    }
    if (count === 0) return `None of the ${total} ${total === 1 ? 'CA' : 'CAs'} listed uses ${protocol}.`;
    return `${of} ${count === 1 ? 'uses' : 'use'} ${protocol}${count < total ? '; they are listed first' : ''}.`;
}

/* ─── Paging the column ─── */

/** How many rows fit in the column at once: the size of a group. At least one. */
export function groupSize(viewHeight: number, rowHeight: number): number {
    if (!(rowHeight > 0) || !(viewHeight > 0)) return 1;
    return Math.max(1, Math.floor((viewHeight + 0.5) / rowHeight));
}

/** Whether the row at `index` begins a group, and so is a place the column snaps to. */
export const isGroupStart = (index: number, perGroup: number): boolean => index % Math.max(1, perGroup) === 0;

/** The rows in view, 1-based and inclusive; both 0 when there are none. */
export function viewWindow(scrollTop: number, rowHeight: number, viewHeight: number, total: number): { first: number; last: number } {
    if (total <= 0) return { first: 0, last: 0 };
    if (!(rowHeight > 0)) return { first: 1, last: total };
    const perGroup = groupSize(viewHeight, rowHeight);
    const first = Math.min(Math.max(0, Math.round(scrollTop / rowHeight)), Math.max(0, total - perGroup));
    return { first: first + 1, last: Math.min(total, first + perGroup) };
}

/** "CAs 9–16 of 40". */
export function positionLine(view: { first: number; last: number }, total: number): string {
    if (total <= 0) return 'No CAs';
    if (view.first === view.last) return `CA ${view.first} of ${total}`;
    return `CAs ${view.first}–${view.last} of ${total}`;
}

/** Where the column scrolls to so the group holding the row at `index` starts at its top. */
export function groupScrollTop(index: number, perGroup: number, rowHeight: number): number {
    const size = Math.max(1, perGroup);
    return Math.floor(Math.max(0, index) / size) * size * rowHeight;
}

/**
 * Where the previous or next button scrolls the column to: the start of the neighboring group,
 * or null when there is none that way. The browser clamps the last group to the end of the list.
 */
export function pageScrollTop(scrollTop: number, rowHeight: number, viewHeight: number, total: number, direction: -1 | 1): number | null {
    if (!(rowHeight > 0) || total <= 0) return null;
    const perGroup = groupSize(viewHeight, rowHeight);
    const maxFirst = Math.max(0, total - perGroup);
    const first = Math.min(Math.max(0, Math.round(scrollTop / rowHeight)), maxFirst);
    if (direction === 1) {
        if (first >= maxFirst) return null;
        return Math.min((Math.floor(first / perGroup) + 1) * perGroup, maxFirst) * rowHeight;
    }
    if (first <= 0) return null;
    // From the clamped end of the list, "previous" is the start of the group the top row is in.
    const onBoundary = first % perGroup === 0;
    return (onBoundary ? first - perGroup : Math.floor(first / perGroup) * perGroup) * rowHeight;
}

/* ─── Drawing ─── */

/** Whether a row is in view: its middle lies inside the column's visible part. */
export function isBoxInView(box: Box, view: Box): boolean {
    const middle = box.top + box.height / 2;
    return middle >= view.top && middle <= view.top + view.height;
}

const round = (n: number): number => Math.round(n * 10) / 10;

/**
 * The curve from a CA to a protocol: a cubic Bezier from the middle of the CA's right edge to
 * the middle of the protocol's left edge, leaving and arriving level.
 */
export function curvePath(from: Box, to: Box): string {
    const x1 = from.left + from.width;
    const y1 = from.top + from.height / 2;
    const x2 = to.left;
    const y2 = to.top + to.height / 2;
    const bend = Math.max(24, (x2 - x1) / 2);
    return `M ${round(x1)} ${round(y1)} C ${round(x1 + bend)} ${round(y1)}, ${round(x2 - bend)} ${round(y2)}, ${round(x2)} ${round(y2)}`;
}

/** How strongly a curve is drawn: faint in the overview, strong on the selection, faded beside it. */
export type Emphasis = 'overview' | 'strong' | 'faded';

/**
 * A selected CA emphasizes its own curves. With no CA selected, a selected protocol emphasizes
 * the curves that end on it. With nothing selected every curve is the faint overview.
 */
export function curveEmphasis(selectedCaId: string, selectedProtocol: string | null, caId: string, protocol: string): Emphasis {
    if (selectedCaId) return caId === selectedCaId ? 'strong' : 'faded';
    if (selectedProtocol) return protocol === selectedProtocol ? 'strong' : 'faded';
    return 'overview';
}

/* ─── What is announced ─── */

/** The sentence announced when the selection changes. */
export function selectionAnnouncement(args: {
    ca: MapCa | null;
    protocol: string | null;
    protocols: readonly string[];
    systemProtocols: string[] | null;
    /** The CAs the usage count is taken over. */
    listed: MapCa[];
}): string {
    const { ca, protocol, protocols, systemProtocols, listed } = args;
    if (ca && protocol) {
        if (!systemServes(protocol, systemProtocols))
            return `${protocol} is switched off instance-wide, so its settings for ${ca.name} are not shown.`;
        const blocker = relationState(ca.rows, protocol, systemProtocols) === 'cannotRun' ? blockerOf(ca.rows, protocol) : null;
        return blocker
            ? `${protocol} settings for ${ca.name} are open below. It cannot run there: ${blocker.message}`
            : `${protocol} settings for ${ca.name} are open below.`;
    }
    if (ca) return `${ca.name} selected. ${caSummary(ca, protocols, systemProtocols)} Select a protocol to open its settings.`;
    if (protocol) {
        const stuck = cannotRunCount(listed, protocol, systemProtocols);
        const cannot = stuck === 0 ? '' : ` ${stuck} of them cannot run it.`;
        return `${protocol} selected. ${usageLine(usageCount(listed, protocol, systemProtocols), listed.length, protocol, systemServes(protocol, systemProtocols))}${cannot} Its defaults for new CAs are below; select a CA to open that CA's ${protocol} settings.`;
    }
    return 'Nothing is selected: the map shows the protocols of every CA listed.';
}
