import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { CardLayout, type CardLayoutCard } from '@shared/components/CardLayout';
import type { CardSpec } from '@shared/cardLayout';

export type DetailMode = 'view' | 'edit';

export interface Breadcrumb {
    label: string;
    to?: string;
}

/**
 * A detail page's body on the card layout (CardLayout): the sections as cards, each with the width
 * its content asks for, and what moves with them above.
 */
export interface DetailBody {
    /** Under the title row and moving with the cards: short notices, a summary, a tab strip. */
    notices?: React.ReactNode;
    /** The page's sections, in listed order. */
    cards: readonly CardLayoutCard[];
    /**
     * Where the body shows one of several card sets in turn (tabs): every set, this one included,
     * so the header keeps one place on every tab (CardLayout's `blockSets`). Left out, the body's
     * own cards.
     */
    blockSets?: readonly (readonly CardSpec[])[];
    /** Dialogs and anything else that is not laid out, rendered outside the page's padding. */
    dialogs?: React.ReactNode;
}

/** A card's declaration, without its content. */
const specOf = (c: CardLayoutCard): CardSpec => ({ id: c.id, ask: c.ask, static: c.static, table: c.table, lead: c.lead });

/** The cards of a body from their declarations (a page's layout module) and each card's content by id. */
export function detailCards(specs: readonly CardSpec[], content: Readonly<Record<string, React.ReactNode>>): CardLayoutCard[] {
    return specs.map((c) => ({ id: c.id, ask: c.ask, static: c.static, table: c.table, lead: c.lead, content: content[c.id] }));
}

export interface DetailPageProps {
    /** Breadcrumb trail; the last item is the current page (usually no `to`). */
    breadcrumbs: Breadcrumb[];
    title: React.ReactNode;
    /** Status badge(s) shown beside the title. */
    status?: React.ReactNode;
    /** Secondary identity line under the title. */
    subtitle?: React.ReactNode;
    /** Right-aligned action bar (download / revoke …). */
    actions?: React.ReactNode;
    /**
     * The Walkthrough button, at the end of the title row after the status: inside the content's
     * width, where every page puts it, not in the right-aligned action bar.
     */
    tour?: React.ReactNode;
    /** Explicit Back target; falls back to browser history. */
    backTo?: string;
    /** When false (default), the entry is read-only: no View/Edit toggle is shown and Edit cannot be entered. */
    editable?: boolean;
    /** Starting mode when editable. Default 'view'. */
    initialMode?: DetailMode;
    /** Unified save handler. When provided, a single Save button appears in Edit mode (next to a
     *  Cancel). Should persist all pending changes; resolve on success (the page returns to View) and
     *  reject on failure (the page stays in Edit). */
    onSave?: () => void | Promise<void>;
    /** Discard pending changes. Called by Cancel and whenever Edit is left (View toggle). */
    onCancel?: () => void;
    /** Grey out Save (e.g. nothing changed, or a validation error). */
    saveDisabled?: boolean;
    /** Label for the Save button, e.g. 'Create' on a page for a new entry. */
    saveLabel?: string;
    /** When false, the View/Edit toggle is hidden even on an editable entry; a new entry has nothing to view yet. */
    modeToggle?: boolean;
    /** Body renderer: receives the active mode and a `setMode` helper (e.g. to return to view after save) and returns the cards. */
    children: (mode: DetailMode, api: { setMode: (m: DetailMode) => void }) => DetailBody;
}

/**
 * Consistent shell for a single-entity detail route: breadcrumb + Back, an identity header with
 * status, a View/Edit toggle, and an action bar, then the body's sections as cards on the card
 * layout. The breadcrumb, the title row and the body's notices are the layout's header, so they
 * start where the cards do and move with them when the cards are centered. View and edit (and a
 * body's tabs, `blockSets`) are one block, so the header keeps its place when either changes. A read-only entry
 * (`editable` false) shows no toggle, since there is nothing to switch to, so the same shell
 * serves both kinds of page.
 */
export const DetailPage: React.FC<DetailPageProps> = ({
    breadcrumbs, title, status, subtitle, actions, tour, backTo, editable = false, initialMode = 'view',
    onSave, onCancel, saveDisabled, saveLabel = 'Save', modeToggle = true, children,
}) => {
    const navigate = useNavigate();
    const [mode, setMode] = useState<DetailMode>(editable ? initialMode : 'view');
    const [saving, setSaving] = useState(false);
    const activeMode: DetailMode = editable ? mode : 'view';
    // Leaving edit always discards pending changes (Cancel button, or clicking the View toggle).
    const leaveEdit = () => { if (activeMode === 'edit') onCancel?.(); setMode('view'); };
    // Guarded setter handed to the body: can't switch to edit on a read-only entry.
    const setModeSafe = (m: DetailMode) => { if (m === 'edit' && !editable) return; if (m === 'view') leaveEdit(); else setMode('edit'); };

    const handleSave = async () => {
        if (!onSave || saveDisabled || saving) return;
        setSaving(true);
        try { await onSave(); setMode('view'); }
        catch { /* keep editing on failure — the handler surfaces the error */ }
        finally { setSaving(false); }
    };

    const segBtn = (m: DetailMode, label: string) => (
        <button
            onClick={() => { if (m === 'view') leaveEdit(); else setMode('edit'); }}
            className={`px-3 py-1 text-xs font-medium transition-colors ${activeMode === m
                ? 'bg-accent text-on-accent'
                : 'bg-raised text-ink hover:bg-hover'}`}>
            {label}
        </button>
    );

    const body = children(activeMode, { setMode: setModeSafe });
    // View and edit are one block: the other mode's cards are asked for too, only for their
    // declarations, so the header keeps its place when the mode changes. Only where the toggle
    // offers both: a new entry has nothing to view yet.
    const setsOf = (b: DetailBody): readonly (readonly CardSpec[])[] => b.blockSets ?? [b.cards.map(specOf)];
    const blockSets = editable && modeToggle
        ? [...setsOf(body), ...setsOf(children(activeMode === 'edit' ? 'view' : 'edit', { setMode: setModeSafe }))]
        : setsOf(body);
    const header = (<>
            <div className="flex items-center gap-2 text-xs text-ink-muted">
                <button onClick={() => (backTo ? navigate(backTo) : navigate(-1))}
                    className="px-2 py-1 rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">‹ Back</button>
                <nav className="flex items-center gap-1 min-w-0">
                    {breadcrumbs.map((b, i) => (
                        <span key={i} className="flex items-center gap-1 min-w-0">
                            {i > 0 && <span className="text-ink-faint">/</span>}
                            {b.to ? <Link to={b.to} className="hover:underline truncate">{b.label}</Link>
                                : <span className="text-ink truncate">{b.label}</span>}
                        </span>
                    ))}
                </nav>
            </div>

            <div className="flex items-start justify-between gap-4 flex-wrap">
                <div className="min-w-0">
                    <div className="flex items-center gap-3 flex-wrap">
                        <h1 className="text-xl font-semibold text-ink">{title}</h1>
                        {status}
                        {tour}
                    </div>
                    {subtitle && <div className="text-sm text-ink-muted mt-1">{subtitle}</div>}
                </div>
                {(actions || (modeToggle && editable)) && <div className="flex items-center gap-2 flex-wrap">
                    {/* View/Edit toggle, only where there is something to edit. */}
                    {modeToggle && editable && (
                        <div className="inline-flex rounded border border-line-strong overflow-hidden">
                            {segBtn('view', 'View')}
                            {segBtn('edit', 'Edit')}
                        </div>
                    )}
                    {actions}
                </div>}
            </div>

            {body.notices}
        </>);

    return (<>
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={header} cards={body.cards} blockSets={blockSets} />
            {/* Unified Save / Cancel — pinned at the bottom of the page in Edit mode when a save
                handler is wired. Sticky so it stays reachable on long forms. */}
            {editable && activeMode === 'edit' && onSave && (
                <div className="sticky bottom-0 -mx-3 sm:-mx-6 px-3 sm:px-6 py-3 flex items-center justify-end gap-2 border-t border-line bg-ground/95 backdrop-blur supports-[backdrop-filter]:bg-ground/80">
                    <button onClick={leaveEdit} disabled={saving}
                        title="Discard changes and return to view"
                        className="px-4 py-2 text-sm font-medium bg-raised border border-line-strong text-ink rounded hover:bg-hover disabled:opacity-40 transition-colors">
                        Cancel
                    </button>
                    <button onClick={handleSave} disabled={saveDisabled || saving}
                        title={saveDisabled ? 'No unsaved changes' : 'Save all changes'}
                        className="px-4 py-2 text-sm font-medium bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
                        {saving ? 'Saving…' : saveLabel}
                    </button>
                </div>
            )}
        </div>
        {body.dialogs}
    </>);
};

/** A labelled section card for use inside a DetailPage body. Its body is a container, so a field grid inside can go by the card's width. */
export const DetailSection: React.FC<{ title?: string; children: React.ReactNode }> = ({ title, children }) => (
    <div className="bg-raised border border-line rounded-lg overflow-hidden">
        {title && (
            <div className="px-4 py-3 border-b border-line">
                <h3 className="text-sm font-semibold text-ink">{title}</h3>
            </div>
        )}
        <div className="p-4 @container">{children}</div>
    </div>
);

export default DetailPage;
