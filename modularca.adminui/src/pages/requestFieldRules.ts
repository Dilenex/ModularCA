/**
 * The subject fields of the certificate request form, kept out of React so the rules can be
 * tested: which fields are shown, what each box says while empty, a field's rule in plain words,
 * and when a field's verdict is shown.
 */

/** A subject rule of a request profile, as the request form holds it. */
export interface DnFieldRule {
    field: string;
    requirement: string;
    fixedValue?: string | null;
    regex?: string | null;
    maxLength?: number | null;
    defaultValue?: string | null;
}

/** The full name of each subject field the form offers, for the box's placeholder. */
export const DN_FIELD_NAMES: Readonly<Record<string, string>> = {
    CN: 'Common name',
    O: 'Organization',
    OU: 'Organizational unit',
    L: 'Locality (city)',
    ST: 'State or province',
    C: 'Country (two-letter code)',
};

const requirementIs = (rule: DnFieldRule | undefined, wanted: string): boolean =>
    !!rule && (rule.requirement ?? '').trim().toLowerCase() === wanted;

/** Whether the profile requires the field, and the requester must fill it in. */
export const isRequiredField = (rule: DnFieldRule | undefined): boolean => requirementIs(rule, 'required') && !rule?.fixedValue;

/** Whether the profile forbids the field. */
export const isForbiddenField = (rule: DnFieldRule | undefined): boolean => requirementIs(rule, 'forbidden') && !rule?.fixedValue;

/**
 * The subject fields the form shows. A field the profile forbids is left out while the fields
 * are filled in by hand; it is shown only when a pasted or uploaded CSR carries a value for it,
 * so the requester sees why the request would be refused and can clear it.
 *
 * @param fields The fields the form offers, in order.
 * @param rules The request profile's subject rules.
 * @param csrSubject The subject of the parsed CSR, or null when there is none.
 */
export function visibleDnFields(fields: readonly string[], rules: readonly DnFieldRule[], csrSubject: Readonly<Record<string, string>> | null): string[] {
    return fields.filter((field) => {
        const rule = rules.find((r) => r.field === field);
        if (!isForbiddenField(rule)) return true;
        return !!csrSubject && !!(csrSubject[field] ?? '').trim();
    });
}

/**
 * What a subject field's box says while it is empty: the field's full name, with what the
 * profile fills in when it is left empty, or the value the profile sets.
 *
 * @param field The field's short name (CN, O ...).
 * @param rule The profile's rule for it, if any.
 */
export function dnFieldPlaceholder(field: string, rule: DnFieldRule | undefined): string {
    const name = DN_FIELD_NAMES[field] ?? field;
    if (rule?.fixedValue) return `${name}: ${rule.fixedValue}`;
    if (rule?.defaultValue) return `${name} (${rule.defaultValue} if left empty)`;
    return name;
}

/** Patterns the console knows, in words. The seeded profiles use the first. */
const KNOWN_PATTERNS: ReadonlyArray<{ regex: string; words: string }> = [
    { regex: '^[a-z0-9]([a-z0-9\\-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9\\-]*[a-z0-9])?)*$', words: 'a host name in lower case, such as www.example.com' },
    { regex: '^[a-zA-Z0-9]([a-zA-Z0-9\\-]*[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9\\-]*[a-zA-Z0-9])?)*$', words: 'a host name, such as www.example.com' },
    { regex: '^[A-Z]{2}$', words: 'two capital letters, such as US' },
    { regex: '^[a-zA-Z]{2}$', words: 'two letters, such as US' },
];

/**
 * A pattern in plain words: a pattern the console knows by its meaning, any other as "the
 * pattern the request profile sets". The pattern itself goes in the hover text.
 *
 * @param regex The pattern as the profile stores it.
 */
export function patternInWords(regex: string): string {
    const known = KNOWN_PATTERNS.find((p) => p.regex === regex.trim());
    return known ? known.words : 'the pattern the request profile sets';
}

/** A field's rule as the line under its box says it, and the pattern for the hover text. */
export interface DnRuleWords {
    text: string;
    pattern: string | null;
}

/**
 * A subject field's rule in plain words: whether it is required, set by the profile or not
 * allowed, what it must look like and how long it may be. Null when the profile has no rule for it.
 *
 * @param rule The profile's rule for the field, if any.
 */
export function dnRuleInWords(rule: DnFieldRule | undefined): DnRuleWords | null {
    if (!rule) return null;
    const parts: string[] = [];
    if (rule.fixedValue) parts.push(`Set by the profile to ${rule.fixedValue}.`);
    else if (isForbiddenField(rule)) parts.push('Not allowed by the profile; clear it.');
    else if (isRequiredField(rule)) parts.push('Required.');
    else parts.push('Optional.');
    const pattern = !rule.fixedValue && rule.regex ? rule.regex : null;
    if (pattern) parts.push(`Must be ${patternInWords(pattern)}.`);
    if (!rule.fixedValue && rule.maxLength) parts.push(`Up to ${rule.maxLength} characters.`);
    return { text: parts.join(' '), pattern };
}

/**
 * Whether a field's verdict is shown: only once the requester has left the field, or has tried
 * to submit. Until then a required field is only marked as required.
 *
 * @param touched The requester has left the field, or a parsed CSR filled it in.
 * @param submitAttempted The requester has pressed the submit button.
 */
export const verdictShown = (touched: boolean, submitAttempted: boolean): boolean => touched || submitAttempted;

/** One field's verdict, as the server and the client check report it. */
export interface FieldVerdict {
    field: string;
    status: 'valid' | 'warning' | 'error';
}

/**
 * Whether an error is on show: a subject field the requester has left, or the SAN list once
 * left, or anything once submission was tried. The submit button is held back only by an error
 * the requester can see.
 *
 * @param fieldResults The subject fields' verdicts.
 * @param sanErrors Whether any SAN has an error.
 * @param touched The subject fields the requester has left, or a parsed CSR filled in.
 * @param sansTouched The requester has left the SAN list.
 * @param submitAttempted The requester has pressed the submit button.
 */
export function errorsShown(
    fieldResults: readonly FieldVerdict[], sanErrors: boolean,
    touched: ReadonlySet<string>, sansTouched: boolean, submitAttempted: boolean,
): boolean {
    if (submitAttempted) return fieldResults.some((r) => r.status === 'error') || sanErrors;
    return fieldResults.some((r) => r.status === 'error' && touched.has(r.field)) || (sansTouched && sanErrors);
}

/**
 * The subject fields a parsed CSR filled in: they count as left, so a value the profile refuses
 * is reported at once, while the fields the CSR left empty wait like any other.
 *
 * @param csrSubject The subject of the parsed CSR.
 */
export const fieldsFilledByCsr = (csrSubject: Readonly<Record<string, string>>): Set<string> =>
    new Set(Object.entries(csrSubject).filter(([, v]) => !!(v ?? '').trim()).map(([k]) => k));
