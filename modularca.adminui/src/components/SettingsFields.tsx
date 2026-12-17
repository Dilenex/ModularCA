import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Chevron } from '@shared/components/Chevron';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { ChipListInput, type ChipSuggestion } from '@shared/components/ChipListInput';
import { invalidItems, listFromValue } from '@shared/components/chipList';
import type { Validator } from '@shared/validators';
import { apiGet } from '../api/client';
import { type SettingsIndex, describeField, fieldBadgesUnderCard, fieldLocked, fieldsApply, indexSettings } from '../pages/settingsMeta';

/*
 * The form pieces of the Settings page, shared with the pages that edit a settings section of
 * their own (ACME, Backup & Restore). A field names its setting with `path`, and says beside its
 * label whether a saved change is live or waits for a restart, as GET /api/v1/admin/settings
 * describes it.
 */

/** The card frame every settings section uses. */
export const cardClass = 'bg-raised border border-line rounded-lg overflow-hidden';

/* Where each setting is kept and when a change to it takes effect. Empty until loaded, and for a
   field the server does not describe: such a field shows nothing, which is better than a guess. */
export const SettingsMetaContext = React.createContext<SettingsIndex>(new Map());

/** Reads the settings descriptions once, for a page outside Settings; an empty index when they cannot be read. */
export function useSettingsMeta(): SettingsIndex {
    const [index, setIndex] = useState<SettingsIndex>(new Map());
    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/settings', { toast: false })
            .then((d) => { if (!cancelled) setIndex(indexSettings(d?.settings)); })
            .catch(() => { if (!cancelled) setIndex(new Map()); });
        return () => { cancelled = true; };
    }, []);
    return index;
}

export const badgeTone = {
    ok: 'bg-ok-soft text-ok border-ok/40',
    warn: 'bg-warn-soft text-warn border-warn/40',
    neutral: 'bg-sunken text-ink-muted border-line-strong',
} as const;

/* A small tag: 16px tall, the line height of a field label, so it sits centered in the label's line
   without making it taller. */
const tagClass = 'inline-flex items-center px-1.5 py-0.5 text-[10px] leading-none font-semibold rounded border';

/** When the card around a field already says its changes are live or wait for a restart; null when it does not. */
export const CardAppliesContext = React.createContext<'live' | 'restart' | null>(null);

/** The fields of one card, whose header shows the Live or Restart tag once (AppliesTag), so the fields do not repeat it. */
export const CardFieldsScope: React.FC<{ fields: readonly string[]; children: React.ReactNode }> = ({ fields, children }) => {
    const applies = fieldsApply(React.useContext(SettingsMetaContext), fields);
    return <CardAppliesContext.Provider value={applies === 'live' || applies === 'restart' ? applies : null}>{children}</CardAppliesContext.Provider>;
};

export const FieldBadges: React.FC<{ path?: string }> = ({ path }) => {
    const badges = fieldBadgesUnderCard(describeField(React.useContext(SettingsMetaContext), path), React.useContext(CardAppliesContext));
    if (badges.length === 0) return null;
    return (
        <span className="inline-flex items-center gap-1 ml-2 h-4 align-top normal-case tracking-normal">
            {badges.map((b) => (
                <span key={b.label} title={b.title} className={`${tagClass} ${badgeTone[b.tone]}`}>{b.label}</span>
            ))}
        </span>
    );
};

/** Whether the field's setting is decided by an environment variable, so it cannot be changed here. */
const useLocked = (path?: string) => fieldLocked(describeField(React.useContext(SettingsMetaContext), path));

/** A service secret's input: no browser fill, and password managers (1Password, LastPass, Bitwarden) leave it alone. */
export const secretFieldProps = {
    autoComplete: 'new-password',
    'data-1p-ignore': true,
    'data-lpignore': 'true',
    'data-bwignore': true,
    'data-form-type': 'other',
} as const;

/* Every primitive takes `hint`: what the value does, or what saving it causes, shown under the
   control. The label names the setting; the hint says what happens when you change it.
   A password-type field here is always a service secret (bind password, SMTP, API keys), never
   the operator's own sign-in, so the browser is told not to fill in the saved console password. */
export const ConfigInput: React.FC<{ label: string; value: any; onChange: (v: string) => void; type?: string; placeholder?: string; hint?: React.ReactNode; disabled?: boolean; path?: string }> = ({ label, value, onChange, type = 'text', placeholder, hint, disabled, path }) => {
    const locked = useLocked(path);
    return (
        <div>
            <label className={labelClass}>{label}<FieldBadges path={path} /></label>
            <input type={type} value={value ?? ''} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className={inputClass} disabled={disabled || locked}
                {...(type === 'password' ? secretFieldProps : {})} />
            {hint && <FieldHint>{hint}</FieldHint>}
        </div>
    );
};

export const ConfigTextarea: React.FC<{ label: string; value: any; onChange: (v: string) => void; placeholder?: string; rows?: number; hint?: React.ReactNode; path?: string }> = ({ label, value, onChange, placeholder, rows = 6, hint, path }) => (
    <div>
        <label className={labelClass}>{label}<FieldBadges path={path} /></label>
        <textarea
            value={value ?? ''}
            onChange={(e) => onChange(e.target.value)}
            placeholder={placeholder}
            rows={rows}
            className={`${inputClass} data-mono resize-y`}
        />
        {hint && <FieldHint>{hint}</FieldHint>}
    </div>
);

export const ConfigNumber: React.FC<{ label: string; value: any; onChange: (v: number | string) => void; fallback?: number; hint?: React.ReactNode; disabled?: boolean; path?: string }> = ({ label, value, onChange, fallback = 0, hint, disabled, path }) => {
    const locked = useLocked(path);
    return (
        <div>
            <label className={labelClass}>{label}<FieldBadges path={path} /></label>
            <input type="text" inputMode="numeric" value={value ?? ''} onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); onChange(v === '' ? '' : parseInt(v)); }} onBlur={() => { if (!value && value !== 0) onChange(fallback); }} className={inputClass} disabled={disabled || locked} />
            {hint && <FieldHint>{hint}</FieldHint>}
        </div>
    );
};

/**
 * The on/off switch every settings toggle uses, the Features tab's included. Name it with
 * `labelledBy` (the id of its visible label) or `label`.
 */
export const Switch: React.FC<{ checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; labelledBy?: string; describedBy?: string; label?: string }> = ({ checked, onChange, disabled, labelledBy, describedBy, label }) => (
    <button type="button" role="switch" aria-checked={checked} aria-labelledby={labelledBy} aria-describedby={describedBy} aria-label={labelledBy ? undefined : label}
        disabled={disabled} onClick={() => onChange(!checked)}
        className={`relative shrink-0 w-11 h-6 rounded-full transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${checked ? 'bg-accent' : 'bg-ink-faint'}`}>
        <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full transition-transform ${checked ? 'translate-x-5' : 'translate-x-0'}`} />
    </button>
);

/* The switch sits beside its label, both packed left, with the hint under the label; the label
   starts at the top of the cell, level with a neighboring field's label. */
export const ConfigToggle: React.FC<{ label: React.ReactNode; checked: boolean; onChange: (v: boolean) => void; hint?: React.ReactNode; hintTone?: 'muted' | 'warn'; disabled?: boolean; path?: string }> = ({ label, checked, onChange, hint, hintTone, disabled: disabledProp, path }) => {
    const disabled = useLocked(path) || disabledProp;
    const id = React.useId();
    return (
    <div className="flex items-start gap-3">
        <Switch checked={checked} onChange={onChange} disabled={disabled} labelledBy={`${id}-label`} describedBy={hint ? `${id}-hint` : undefined} />
        <div className="min-w-0">
            <label id={`${id}-label`} className="block text-xs leading-4 text-ink-muted pt-1">{label}<FieldBadges path={path} /></label>
            {hint && <FieldHint id={`${id}-hint`} tone={hintTone}>{hint}</FieldHint>}
        </div>
    </div>
    );
};

export const ConfigSelect: React.FC<{ label: string; value: string; options: string[]; onChange: (v: string) => void; hint?: React.ReactNode; path?: string }> = ({ label, value, options, onChange, hint, path }) => (
    <div>
        <label className={labelClass}>{label}<FieldBadges path={path} /></label>
        <select value={value} onChange={(e) => onChange(e.target.value)} className={inputClass}>
            {options.map((o) => <option key={o} value={o}>{o}</option>)}
        </select>
        {hint && <FieldHint>{hint}</FieldHint>}
    </div>
);

/* `blockedReason` disables the button and says why underneath it. */
export const SaveButton: React.FC<{ saving: boolean; onClick: () => void; label?: string; disabled?: boolean; blockedReason?: string | null }> = ({ saving, onClick, label, disabled, blockedReason }) => (
    <div>
        <button onClick={onClick} disabled={saving || disabled || !!blockedReason} className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
            {saving ? 'Saving...' : (label || 'Save')}
        </button>
        {blockedReason && <FieldHint tone="warn">{blockedReason}</FieldHint>}
    </div>
);

/* A list setting edited as chips. Invalid entries stay visible and marked; the card's Save is
   blocked on them through `listBlocked`. */
export const ConfigChips: React.FC<{ label: string; value: string[]; onChange: (v: string[]) => void; validate?: Validator; suggestions?: ChipSuggestion[]; placeholder?: string; hint?: React.ReactNode; numeric?: boolean; sort?: 'asc' | 'desc'; mono?: boolean; caseInsensitive?: boolean; path?: string }> = ({ label, hint, path, ...chip }) => {
    const id = React.useId();
    return (
        <div>
            <label htmlFor={id} className={labelClass}>{label}<FieldBadges path={path} /></label>
            <ChipListInput id={id} aria-describedby={hint ? `${id}-hint` : undefined} {...chip} />
            {hint && <FieldHint id={`${id}-hint`}>{hint}</FieldHint>}
        </div>
    );
};

/* Why a card's Save is blocked: the labels of its list fields that hold invalid entries. */
export const listBlocked = (fields: [string, unknown, Validator][]): string | null => {
    const bad = fields.filter(([, value, validate]) => invalidItems(listFromValue(value), validate).length > 0).map(([label]) => label);
    return bad.length ? `Fix the entries marked invalid in ${bad.join(' and ')} before saving.` : null;
};

/* Note shown on cards whose cron schedule is owned by the scheduler job's detail page. The card's
   Save deliberately sends an empty `schedule`, which the backend patch-guards
   (`if (!IsNullOrEmpty) ...`) so a stale settings card can't clobber a cron edited there. */
export const ScheduleMovedNote: React.FC<{ job: string }> = ({ job }) => (
    <p className="text-[11px] text-ink-muted">
        The run schedule (cron) is edited on the{' '}
        <Link to={`/schedules/jobs/${encodeURIComponent(job)}`} className="underline hover:text-ink">{job} job page</Link>
        {' '}(Schedules → open the job → Edit).
    </p>
);

export const LiveTag = () => <span className={`${tagClass} ${badgeTone.ok}`}>Live</span>;
export const RestartTag = () => <span className={`${tagClass} ${badgeTone.warn}`}>Restart</span>;

const ReadOnlyTag = () => <span className={`${tagClass} ${badgeTone.neutral}`}>Read-only</span>;

const MixedTag = () => <span title="Some of these settings take effect at once and some at the next start. Each field says which." className={`${tagClass} ${badgeTone.neutral}`}>Live and restart</span>;

export const tagFor = (applies: 'live' | 'restart' | 'mixed' | 'read-only' | null | undefined) =>
    applies === 'live' ? <LiveTag /> : applies === 'restart' ? <RestartTag /> : applies === 'mixed' ? <MixedTag /> : applies === 'read-only' ? <ReadOnlyTag /> : null;

/* The tag for a group of fields: what the server says of those settings, so a heading cannot
   disagree with the fields under it. */
export const AppliesTag: React.FC<{ fields: readonly string[] }> = ({ fields }) => tagFor(fieldsApply(React.useContext(SettingsMetaContext), fields));

/* `fields` are the settings the card edits (CARD_FIELDS). With them the tag is what those
   settings say; `tag` is what is shown for a card that edits none the server describes. */
export const SectionHeader: React.FC<{ title: string; expanded: boolean; onToggle: () => void; description?: string; tag?: 'live' | 'restart' | 'read-only'; fields?: readonly string[] }> = ({ title, expanded, onToggle, description, tag, fields }) => {
    const described = fieldsApply(React.useContext(SettingsMetaContext), fields);
    const shown = tag === 'read-only' ? tag : described ?? tag;
    return (
        <button onClick={onToggle} className="w-full px-4 py-3 flex items-center gap-2 text-left hover:bg-hover bg-sunken transition-colors">
            <span className="text-ink-muted text-xs"><Chevron open={expanded} className="w-3 h-3" /></span>
            <span className="text-sm font-semibold text-ink">{title}</span>
            {description && <span className="text-xs text-ink-muted ml-2">{description}</span>}
            <span className="ml-auto flex items-center">{tagFor(shown)}</span>
        </button>
    );
};

/** A heading over a group of cards within a settings tab. */
export const GroupHeading: React.FC<{ title: string }> = ({ title }) => (
    <h2 className="text-xs font-semibold text-ink-muted uppercase tracking-wide pt-4 first:pt-0">{title}</h2>
);

/** One line left where a section used to be, saying where it is edited now. */
export const MovedPointer: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <p className="px-4 py-2 text-xs text-ink-muted border border-dashed border-line rounded-lg">{children}</p>
);
