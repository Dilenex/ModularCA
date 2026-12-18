import { familyOfAlgorithm } from './keyPolicy';
import { parseListField } from './profileFormCore';

/**
 * The text of the Profiles lists' summary columns: a profile's keys by family, its usages, and
 * whether a column has anything to show. No React here, so it is covered by
 * tests/modularca.web.tests.
 */

/** A certificate profile's keys, by family in stored order: "RSA, ECDSA, ML-DSA"; "Any" for an empty list. */
export function keyFamiliesText(allowedKeyAlgorithms: unknown): string {
    const algorithms = parseListField(allowedKeyAlgorithms);
    if (algorithms.length === 0) return 'Any';
    const families: string[] = [];
    for (const a of algorithms) {
        const label = familyOfAlgorithm(a)?.label ?? a;
        if (!families.includes(label)) families.push(label);
    }
    return families.join(', ');
}

/** Key usages then extended key usages, by their labels, joined; "-" when neither is set. */
export function usagesText(keyUsages: readonly string[], extendedKeyUsages: readonly string[]): string {
    const all = [...keyUsages, ...extendedKeyUsages];
    return all.length > 0 ? all.join(', ') : '-';
}

/** Whether any row has a value for a column, so a column that would be all dashes is left out. */
export const anyRowHas = <Row>(rows: readonly Row[], has: (row: Row) => boolean): boolean => rows.some(has);

/** A request profile's certificate profile column: its default's name, and how many more it allows. */
export function requestCertProfileText(defaultName: string | null | undefined, allowedCount: number, defaultAllowed: boolean): string {
    const others = Math.max(0, allowedCount - (defaultAllowed ? 1 : 0));
    if (!defaultName) return others > 0 ? `${others} allowed` : 'Any';
    return others > 0 ? `${defaultName} + ${others} more` : defaultName;
}
