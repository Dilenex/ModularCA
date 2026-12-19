import { actionPlainName } from '../pages/auditActionNames';

/*
 * Pure helpers of the Events panel (components/LogPanel), kept free of React so
 * tests/modularca.web.tests can check them.
 */

/**
 * The general audit list the panel reads: the 50 newest rows, leaving out the routine rows when
 * the reader hides them on Audit Logs (the `audit:view` preference), by the server's own rule
 * (`excludeRoutine`, AuditRoutine on the server).
 */
export function generalAuditPath(hideRoutine: boolean): string {
    return `/api/v1/admin/audit?pageSize=50${hideRoutine ? '&excludeRoutine=true' : ''}`;
}

/**
 * What the Action column shows: for the console's own audit (source `App`) the plain name Audit
 * Logs uses, for a protocol's audit its operation as recorded.
 */
export function eventActionLabel(source: string, action: string | null | undefined): string {
    if (!action) return '';
    return source === 'App' ? actionPlainName(action) : action;
}
