import type { ProfileUsageModel, ProfileUserModel } from '@shared/generated';
import { profileDetailPath, type ProfileType } from './profileRoutes';

/**
 * What uses a profile, as the server answers it (GET .../usage, ProfileUsage on the server): the
 * "Used by" list of a profile's page and side panel, and the reason its Delete is disabled. The
 * same answer refuses a delete, so the console never judges "in use" on its own.
 */

/** The usage endpoint of a profile of `type`. */
export function usagePath(type: ProfileType, id: string): string {
    const at = encodeURIComponent(id);
    switch (type) {
        case 'cert': return `/api/v1/admin/cert-profiles/${at}/usage`;
        case 'signing': return `/api/v1/admin/signing-profiles/${at}/usage`;
        case 'request': return `/api/v1/admin/request-profiles/${at}/usage`;
        case 'ssh-signing': return `/api/v1/admin/ssh/profiles/signing/${at}/usage`;
        case 'ssh-cert': return `/api/v1/admin/ssh/profiles/cert/${at}/usage`;
        case 'ssh-request': return `/api/v1/admin/ssh/profiles/request/${at}/usage`;
    }
}

const KIND_LABEL: Record<string, string> = {
    CaCertificate: 'CA certificate',
    IssuingCa: 'Issuing CA',
    Protocol: 'Protocol',
    ProtocolDefault: 'Protocol default',
    Template: 'Template',
    RequestProfile: 'Request profile',
    SigningProfile: 'Signing profile',
    ChildCertProfile: 'Inherits from it',
    ChildSigningProfile: 'Inherits from it',
    ChildRequestProfile: 'Inherits from it',
    SshRequestProfile: 'SSH request profile',
};

/** The short label of a user's kind, for the first column of the Used by list. */
export const userKindLabel = (u: ProfileUserModel): string => KIND_LABEL[u.kind] ?? u.kind;

/**
 * A user in words: "ACME on Issuing CA", "MSAE on Issuing CA (off)", "Issuing CA, OCSP Responder
 * certificate", "Servers (default)". A protocol switched off, for its CA or instance-wide, says so:
 * it issues nothing now, though it still keeps the profile from deletion.
 */
export function userText(u: ProfileUserModel): string {
    const off = u.off ? ' (off)' : '';
    switch (u.kind) {
        case 'CaCertificate': return `${u.name}, ${u.detail ?? 'its own certificate'}`;
        case 'IssuingCa': return `${u.name}, its only signing profile`;
        case 'Protocol': return `${u.detail} on ${u.name}${off}`;
        case 'ProtocolDefault': return `${u.detail} for new CAs of ${u.name}${off}`;
        default: return u.detail ? `${u.name} (${u.detail})` : u.name;
    }
}

/** Where a user is shown in the console, or null when it has no page of its own here. */
export function userLink(u: ProfileUserModel): string | null {
    if (!u.id) return null;
    switch (u.kind) {
        case 'CaCertificate':
        case 'IssuingCa':
        case 'Protocol': return `/authorities/manage/${encodeURIComponent(u.id)}`;
        case 'RequestProfile':
        case 'ChildRequestProfile': return profileDetailPath('request', u.id);
        case 'SigningProfile':
        case 'ChildSigningProfile': return profileDetailPath('signing', u.id);
        case 'ChildCertProfile': return profileDetailPath('cert', u.id);
        case 'SshRequestProfile': return profileDetailPath('ssh-request', u.id);
        default: return null;
    }
}

const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n} ${many}`);

/** The users that are only counted, one line each: hidden ones, open requests, tokens, runs. */
export function countedLines(u: ProfileUsageModel): string[] {
    const out: string[] = [];
    if (u.hiddenUsers > 0) out.push(`${u.hiddenUsers} in spaces you cannot see`);
    if (u.openRequests > 0) out.push(count(u.openRequests, 'request waiting for approval or issuance', 'requests waiting for approval or issuance'));
    if (u.enrollmentTokens > 0) out.push(count(u.enrollmentTokens, 'enrollment credential that can still be used', 'enrollment credentials that can still be used'));
    if (u.bulkReissueRuns > 0) out.push(count(u.bulkReissueRuns, 'bulk reissue run', 'bulk reissue runs'));
    return out;
}

/** The profile's history in one line, or null when it has none. */
export function historyLine(u: ProfileUsageModel): string | null {
    const parts: string[] = [];
    if (u.pastRequests > 0) parts.push(count(u.pastRequests, 'past request', 'past requests'));
    if (u.issuedCertificates > 0) parts.push(count(u.issuedCertificates, 'certificate', 'certificates'));
    if (parts.length === 0) return null;
    const one = u.pastRequests + u.issuedCertificates === 1;
    return `History: ${parts.join(' and ')} ${one ? 'names' : 'name'} it, so it is kept.`;
}

/**
 * The "Unused" mark of a profile list row: the list's `inUse` is false, which the server works
 * out from the same users as Used by (history aside), for every row at once. Most profiles are in
 * use, so only the exception is marked. A feed without `inUse` marks none.
 */
export const listedUnused = (row: { inUse?: boolean | null } | null | undefined): boolean => row?.inUse === false;

/** What the "Unused" mark says when hovered. */
export const UNUSED_TITLE = 'Nothing uses this profile now. Past requests or certificates may still name it; its side panel says so under Used by.';

/** Whether anything uses the profile now (its history aside). */
export const hasLiveUsers = (u: ProfileUsageModel): boolean =>
    u.users.length > 0 || u.hiddenUsers + u.openRequests + u.enrollmentTokens + u.bulkReissueRuns > 0 || !!u.systemPurpose;

/** The reason a Delete is disabled, short enough for its title and the line beside it; null when it may be deleted. */
export function deleteDisabledReason(u: ProfileUsageModel | null | undefined): string | null {
    if (!u?.deleteBlockedReason) return null;
    if (u.systemPurpose) return `Cannot be deleted: ${u.systemPurpose}.`;
    return hasLiveUsers(u)
        ? 'Cannot be deleted while it is used. See Used by.'
        : 'Cannot be deleted: past requests or certificates name it.';
}
