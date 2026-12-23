import type { PqcOnlyState } from '@shared/generated';
import { isPqcOnlyAlgorithm } from '@shared/pqcOnly';
import { familyOfAlgorithm } from './keyPolicy';
import { parseListField } from './profileFormCore';
import { certProfileOwner, isInPqcOnly } from '../pqcOnly';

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

/** The words beside a classical key family PQC Only refuses, in the list and the side panel. */
export const PQC_ONLY_REFUSED = 'refused by PQC Only';

/**
 * A certificate profile's key families under PQC Only, in stored order: `usable` the post-quantum
 * ones, `refused` the classical ones the mode refuses. `any` when the list is empty, which under
 * the mode means any post-quantum key.
 */
export function keyFamiliesUnderPqcOnly(allowedKeyAlgorithms: unknown): { any: boolean; usable: string[]; refused: string[] } {
    const algorithms = parseListField(allowedKeyAlgorithms);
    const usable: string[] = [];
    const refused: string[] = [];
    for (const a of algorithms) {
        const label = familyOfAlgorithm(a)?.label ?? a;
        const into = isPqcOnlyAlgorithm(a) ? usable : refused;
        if (!usable.includes(label) && !refused.includes(label)) into.push(label);
    }
    return { any: algorithms.length === 0, usable, refused };
}

/** A signing profile's algorithms under PQC Only, each by name: `usable`, and `refused` for the classical ones the mode holds. */
export function algorithmsUnderPqcOnly(allowedAlgorithms: unknown): { usable: string; refused: string } {
    const algorithms = parseListField(allowedAlgorithms);
    const refused = algorithms.filter((a) => !isPqcOnlyAlgorithm(a));
    return {
        usable: algorithms.length === 0 ? 'Any post-quantum' : algorithms.filter(isPqcOnlyAlgorithm).join(', ') || 'No post-quantum key',
        refused: refused.length > 0 ? `${refused.join(', ')} ${PQC_ONLY_REFUSED}` : '',
    };
}

/** The Keys column's text under PQC Only, for the export and the cell's title. */
export function keyFamiliesUnderPqcOnlyText(allowedKeyAlgorithms: unknown): string {
    const { any, usable, refused } = keyFamiliesUnderPqcOnly(allowedKeyAlgorithms);
    const first = any ? 'Any post-quantum' : usable.length > 0 ? usable.join(', ') : 'No post-quantum key';
    return refused.length > 0 ? `${first}; ${refused.join(', ')} ${PQC_ONLY_REFUSED}` : first;
}

/**
 * Whether PQC Only refuses a certificate profile's classical keys where the viewer is looking:
 * the profile's own scope (its CA's space, its own space, or the instance) is in the mode, or the
 * profile is instance-wide and the viewer's scope is a space in the mode, which reads it through
 * the mode. `viewer` is the console's scope: a space id, or a CA id resolved through `cas`.
 */
export function certProfileUnderPqcOnly(
    state: PqcOnlyState | null | undefined,
    cas: ReadonlyArray<{ id?: string; spaceId?: string | null }>,
    profile: { certificateAuthorityId?: string | null; spaceId?: string | null },
    viewer: { spaceId?: string | null; caId?: string | null },
): boolean {
    if (!state) return false;
    const owner = certProfileOwner(profile, cas);
    if (owner !== undefined && isInPqcOnly(state, owner)) return true;
    if (profile.certificateAuthorityId || profile.spaceId) return false;
    const viewerSpace = viewer.spaceId ?? (viewer.caId ? cas.find((c) => c.id === viewer.caId)?.spaceId : null);
    return !!viewerSpace && isInPqcOnly(state, viewerSpace);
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
