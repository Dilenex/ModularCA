import React from 'react';
import { consoleDateTime } from '../consoleDate';

/**
 * Form field primitives, shared by every SPA.
 *
 * Twenty-one files across adminui and userui each declared their own `inputClass`, in ten distinct
 * variants. They disagreed about the field background (`gray-50/900`, `gray-100/800`,
 * `gray-200/700`), the border weight (`gray-300/700` vs `gray-400/600`), and whether placeholders
 * and disabled states were styled at all — so a form's appearance depended on which file it
 * happened to live in, and a user moving between two pages of the same application saw two
 * different-looking inputs.
 *
 * The values below are the majority spelling of each, so most call sites are unchanged. The
 * placeholder and disabled rules are folded into the base rather than left optional: they are
 * additive, they have no effect on a field that has neither, and their absence was never a
 * decision anyone made.
 */

/**
 * Text inputs, selects and textareas.
 *
 * `w-full` is included — the one call site that deliberately sized its own field is the search box
 * in `MyCertificates`, which composes with `inputClassNarrow`.
 */
export const inputClass =
    'w-full px-3 py-2 bg-raised border border-line-strong ' +
    'rounded text-sm text-ink placeholder-ink-faint ' +
    'focus:outline-none focus:border-accent focus:ring-1 focus:ring-accent ' +
    'disabled:bg-sunken disabled:text-ink-faint disabled:cursor-not-allowed';

/** Same, without `w-full`, for a field sized by its container. */
export const inputClassNarrow = inputClass.replace('w-full ', '');

/**
 * Field labels.
 *
 * `font-semibold` was present in ten of the eighteen label declarations and absent from eight;
 * the majority wins so the label weight stops changing from page to page.
 */
export const labelClass = 'block label-caps mb-1';

/**
 * Helper text under a field: what a value means or what saving it does, visible without hovering.
 *
 * The console carried 157 distinct native `title` tooltips and no hint primitive. Hover text is
 * invisible on touch, delayed, unstyled and unsearchable, so explanations of consequence (what a
 * revocation reason does, that an empty ceiling means unrestricted) were effectively hidden. This
 * is the one place such text should go; pass `id` and reference it from the control's
 * `aria-describedby` so assistive technology reads it too.
 */
export const FieldHint: React.FC<{ id?: string; tone?: 'muted' | 'warn' | 'info'; className?: string; children: React.ReactNode }> = ({ id, tone = 'muted', className = '', children }) => (
    <p id={id} className={`mt-1 text-xs ${tone === 'warn' ? 'text-warn' : tone === 'info' ? 'text-info' : 'text-ink-muted'} ${className}`}>
        {children}
    </p>
);

/**
 * A small (i) that shows an explanation on hover and on keyboard focus.
 *
 * For places where visible helper text would cost too much room, such as the top bar. The text is
 * still in the document (visually hidden until shown) and referenced through `aria-describedby`,
 * so it reads to assistive technology without hovering.
 *
 * Which of the three to use: `FieldHint` inside a form for what to enter, always visible;
 * `InfoField` (or `InfoButton` with `InfoPanel`) inside a form for what a field is for, opened by
 * a click and shown under the field; `InfoTip` only where there is no room to open anything
 * underneath, which so far is the top bar.
 */
export const InfoTip: React.FC<{ text: React.ReactNode; label?: string; className?: string; align?: 'left' | 'right' }> = ({ text, label = 'More information', className = '', align = 'left' }) => {
    const id = React.useId();
    // A touch screen has no hover, and a tap does not focus a button on every phone: there a tap
    // opens the explanation and a second tap, a tap elsewhere, or Escape closes it.
    const [open, setOpen] = React.useState(false);
    const wrapRef = React.useRef<HTMLSpanElement>(null);
    React.useEffect(() => {
        if (!open) return;
        const onDown = (e: PointerEvent) => { if (!wrapRef.current?.contains(e.target as Node)) setOpen(false); };
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
        document.addEventListener('pointerdown', onDown);
        document.addEventListener('keydown', onKey);
        return () => { document.removeEventListener('pointerdown', onDown); document.removeEventListener('keydown', onKey); };
    }, [open]);
    return (
        <span ref={wrapRef} className={`relative inline-flex group ${className}`}>
            <button
                type="button"
                aria-label={label}
                aria-describedby={id}
                aria-expanded={open}
                onClick={(e) => { e.preventDefault(); setOpen((o) => !o); }}
                className="inline-flex items-center justify-center w-4 h-4 rounded-full border border-line-strong text-[10px] leading-none font-semibold text-ink-muted hover:bg-hover focus:outline-none focus-visible:ring-2 focus-visible:ring-accent cursor-help select-none"
            >
                i
            </button>
            <span
                role="tooltip"
                id={id}
                className={`pointer-events-none absolute top-full mt-1.5 z-50 w-72 max-w-[80vw] rounded-md border border-line bg-raised px-3 py-2 text-xs text-left font-normal normal-case tracking-normal text-ink shadow-lg transition-opacity duration-100 group-hover:opacity-100 group-hover:visible group-focus-within:opacity-100 group-focus-within:visible max-md:fixed max-md:top-auto max-md:left-4 max-md:right-4 max-md:mt-6 max-md:w-auto max-md:max-w-none ${open ? 'opacity-100 visible' : 'opacity-0 invisible'} ${align === 'right' ? 'right-0' : 'left-0'}`}
            >
                {text}
            </span>
        </span>
    );
};

/** The label of a field that carries an (i) beside it: `labelClass` without the block layout, which the row supplies. */
const infoLabelClass = 'label-caps min-w-0';

/**
 * The (i) beside a field or an option: a button that opens and closes an explanation shown
 * underneath (`InfoPanel`), for what the field is for and what choosing it decides.
 *
 * It opens on a click, and on Enter and Space as any button does; a second press closes it, and
 * so does Escape while focus is on it. It does not open when the pointer passes over it: an
 * explanation that pushes the form down must not appear unasked. Focus stays on the button. While
 * open the icon is in the accent color; `aria-expanded` carries the same state, so color is not
 * the only signal. The focus ring is the global `:focus-visible` rule.
 *
 * Keep it outside the `<label>`: inside one, a click on it would also focus or toggle the
 * control. The button is 24px square around a 16px icon, so it can be hit on a touch screen
 * without making the label row taller.
 *
 * `name` is the field as the form labels it: the accessible name is "About {name}". `panelId` is
 * the id of the `InfoPanel` this button controls.
 */
export const InfoButton: React.FC<{ name: string; open: boolean; onToggle: (open: boolean) => void; panelId: string; className?: string }> = ({ name, open, onToggle, panelId, className = '' }) => (
    <button
        type="button"
        aria-label={`About ${name}`}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => onToggle(!open)}
        onKeyDown={(e) => {
            // Escape closes this explanation and nothing else: a drawer or dialog around the form stays.
            if (e.key === 'Escape' && open) {
                e.stopPropagation();
                onToggle(false);
            }
        }}
        className={`inline-flex shrink-0 items-center justify-center w-6 h-6 -my-1 rounded-full cursor-pointer select-none ${className}`}
    >
        <span
            aria-hidden="true"
            className={`inline-flex items-center justify-center w-4 h-4 rounded-full border text-[10px] leading-none font-semibold normal-case tracking-normal transition-colors ${open ? 'border-accent bg-accent-soft text-accent-ink' : 'border-line-strong text-ink-muted hover:bg-hover'}`}
        >
            i
        </span>
    </button>
);

/**
 * Where the explanation behind an `InfoButton` appears: a block in the normal flow underneath the
 * field, which pushes what follows down and never covers anything.
 *
 * The text is in the document only while open. The element around it is always there and is a
 * polite live region, so the text is announced when it appears: the explanation is not next to
 * its button in reading order (the control and its hint lie between), so `aria-expanded` alone
 * would leave a screen-reader user to go looking for it, and a live region that is itself added
 * together with its text is announced unreliably. Closed, the region is empty and takes no room;
 * do not make it a direct child of a `space-y-*` or `gap-*` container, where even an empty
 * element is given a gap.
 *
 * The text is 20 to 40 words, as every notice in the console; the test project counts.
 */
export const InfoPanel: React.FC<{ id: string; open: boolean; className?: string; children: React.ReactNode }> = ({ id, open, className = '', children }) => (
    <div id={id} aria-live="polite">
        {open && (
            <p className={`mt-1.5 rounded border border-info/40 bg-info-soft px-3 py-2 text-xs text-ink ${className}`}>
                {children}
            </p>
        )}
    </div>
);

/**
 * A field with an (i): the label with an `InfoButton` beside it, then the control and its hints
 * (the children), then the explanation underneath, with the ids and the open state kept here so
 * a form writes the field once.
 *
 * ```tsx
 * <InfoField label="Request Profile" htmlFor="request-profile" info={text}>
 *     <select id="request-profile" ... />
 *     <FieldHint>...</FieldHint>
 * </InfoField>
 * ```
 *
 * `htmlFor` is the id of the control, which the label points at as before; without it the label
 * is a plain caption, for a value that is shown and not edited. `name` is the field's name for
 * the button ("About {name}") and defaults to `label` when that is a string; give it when the
 * label carries more than the name, such as "Space *". The three layers stay apart: a `FieldHint`
 * says what to enter, this says what the field is for, and neither repeats the other.
 *
 * For an option that is a button or a tab and has no label, use `InfoButton` and `InfoPanel`
 * directly and keep the open state in the form.
 */
export const InfoField: React.FC<{
    label: React.ReactNode;
    /** The explanation: 20 to 40 words. */
    info: React.ReactNode;
    htmlFor?: string;
    name?: string;
    className?: string;
    children: React.ReactNode;
}> = ({ label, info, htmlFor, name, className, children }) => {
    const [open, setOpen] = React.useState(false);
    const panelId = React.useId();
    const about = name ?? (typeof label === 'string' ? label : '');
    return (
        <div className={className}>
            <div className="flex items-center gap-1 mb-1">
                {htmlFor
                    ? <label htmlFor={htmlFor} className={infoLabelClass}>{label}</label>
                    : <span className={infoLabelClass}>{label}</span>}
                <InfoButton name={about} open={open} onToggle={setOpen} panelId={panelId} />
            </div>
            {children}
            <InfoPanel id={panelId} open={open}>{info}</InfoPanel>
        </div>
    );
};

/**
 * Labelled on/off switch.
 *
 * Two copies lived inside adminui alone — `LdapPublisherDetail` and `ProtocolConfig` — which is
 * the same drift this module exists to stop, at a smaller scale. They render the same control at
 * different sizes and with the label on opposite sides, so both layouts survive as props rather
 * than one being imposed on the other: this is a deduplication, not a redesign, and neither page
 * should look different afterwards.
 *
 * ProtocolConfig's copy also declared a `selectClass` prop it never read. Dropped.
 */
export const ToggleField: React.FC<{
    label: string;
    checked: boolean;
    onChange: (v: boolean) => void;
    /** Rendered under the label in both layouts. */
    description?: React.ReactNode;
    /** `sm` is the compact inline switch; `md` is the settings-row switch. */
    size?: 'sm' | 'md';
    /** `right` puts the label after the switch (compact); `left` puts it before (settings row). */
    labelSide?: 'left' | 'right';
    disabled?: boolean;
}> = ({ label, checked, onChange, description, size = 'sm', labelSide = 'right', disabled = false }) => {
    const track = size === 'md' ? 'w-11 h-6' : 'w-8 h-4';
    const knob = size === 'md' ? 'w-5 h-5' : 'w-3 h-3';
    const shift = size === 'md' ? 'translate-x-5' : 'translate-x-4';
    const id = React.useId();
    const descId = description ? `${id}-desc` : undefined;
    const flip = () => { if (!disabled) onChange(!checked); };

    // A real button: reachable by keyboard, announced as a switch, and toggled by the label text
    // as well as the track. The previous div-with-onClick was none of those.
    const toggle = (
        <button
            type="button"
            role="switch"
            aria-checked={checked}
            aria-labelledby={`${id}-label`}
            aria-describedby={descId}
            disabled={disabled}
            onClick={flip}
            className={`relative shrink-0 ${track} rounded-full transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-raised ${disabled ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'} ${checked ? 'bg-accent' : 'bg-ink-faint'}`}
        >
            <span className={`absolute top-0.5 left-0.5 ${knob} rounded-full bg-white transition-transform ${checked ? shift : ''}`} />
        </button>
    );

    const text = (
        <span id={`${id}-label`} onClick={flip} className={`${disabled ? '' : 'cursor-pointer'} ${labelSide === 'left' ? 'text-xs text-ink' : 'text-ink'}`}>{label}</span>
    );
    const desc = description
        ? <p id={descId} className="text-xs text-ink-muted">{description}</p>
        : null;

    if (labelSide === 'left') {
        return (
            <div className="flex items-center justify-between gap-3 py-1">
                <div className="min-w-0">
                    {text}
                    {desc}
                </div>
                {toggle}
            </div>
        );
    }

    return (
        <div className="text-sm">
            <div className="flex items-center gap-2">
                {toggle}
                {text}
            </div>
            {desc && <div className="pl-10">{desc}</div>}
        </div>
    );
};

/**
 * A date-and-time field: the browser's own `datetime-local` control for entry, and under it the
 * value read back as the console writes dates ("Dec 18, 2026, 05:37 PM"), since the control draws
 * in the operating system's format. The value is the control's ("2026-12-18T17:37", local time).
 */
export const DateTimeInput: React.FC<Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type' | 'value'> & { value: string }> = ({ value, className = inputClass, ...rest }) => {
    const readBack = consoleDateTime(value);
    return (
        <>
            <input type="datetime-local" value={value} className={className} {...rest} />
            {readBack && <p className="mt-1 text-xs text-ink-muted tabular-nums">{readBack}</p>}
        </>
    );
};
