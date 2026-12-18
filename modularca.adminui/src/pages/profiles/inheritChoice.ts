/**
 * The certificate profile form's one parent control, over the two stored fields
 * (InheritsFromId, InheritanceEnabled). Choosing a profile turns inheritance on; None clears both.
 * A stored profile that names a parent with inheritance off is a choice of its own, shown as it
 * is, so opening and saving the form does not change it unasked. No React here, so it is covered
 * by tests/modularca.web.tests.
 */

/** The select value of "None (standalone)". */
export const INHERIT_NONE = '';

const OFF_PREFIX = 'off:';

/** The select value of a stored "inheritance on, no parent", which has no effect; shown so None can clear it. */
export const INHERIT_ON_NO_PARENT = 'on:';

/** The select value of "this parent, named, inheritance off". */
export const inheritOffValue = (parentId: string): string => `${OFF_PREFIX}${parentId}`;

/** The select value for the stored fields. */
export function inheritChoiceValue(inheritsFromId: string, inheritanceEnabled: boolean): string {
    if (!inheritsFromId) return inheritanceEnabled ? INHERIT_ON_NO_PARENT : INHERIT_NONE;
    return inheritanceEnabled ? inheritsFromId : inheritOffValue(inheritsFromId);
}

/** The stored fields for a select value. */
export function inheritChoice(value: string): { inheritsFromId: string; inheritanceEnabled: boolean } {
    if (!value) return { inheritsFromId: '', inheritanceEnabled: false };
    if (value === INHERIT_ON_NO_PARENT) return { inheritsFromId: '', inheritanceEnabled: true };
    if (value.startsWith(OFF_PREFIX)) return { inheritsFromId: value.slice(OFF_PREFIX.length), inheritanceEnabled: false };
    return { inheritsFromId: value, inheritanceEnabled: true };
}
