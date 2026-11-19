/**
 * Audit action names that were respelled, keyed by the retired spelling. Records written before
 * the change keep the retired name, and the server's `actionType` filter matches both whichever
 * is asked for, but its list of actions offers only the current one. Keep in step with
 * `RespelledNames` in ModularCA.Shared/Enums/AuditActionType.cs.
 */
export const RESPELLED_ACTION_NAMES: Readonly<Record<string, string>> = {
    // Respelled in 0.4.6.
    KeyCeremonyCancelled: 'KeyCeremonyCanceled',
};

/**
 * The name the Action filter shows and sends for `name`: the current spelling of a respelled
 * action, so a bookmark that carries the retired one still selects the action in the list, and
 * any other name unchanged.
 */
export function currentActionName(name: string): string {
    return Object.prototype.hasOwnProperty.call(RESPELLED_ACTION_NAMES, name) ? RESPELLED_ACTION_NAMES[name] : name;
}
