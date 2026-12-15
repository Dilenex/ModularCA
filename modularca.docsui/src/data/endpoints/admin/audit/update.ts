import type { ApiEndpoint } from '../../types';

const auth = { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' };

export const adminSoftwareUpdate: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/update',
        summary: 'The running version, whether the console can install an update here and why not, the staged package, a request waiting for the host helper, and the helper\'s last result.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Software Update',
        headers: [auth],
        responseDescription: 'currentVersion, canApply, reasonCode and reason (not_linux, container, debian_package, not_systemd, unexpected_directory, not_script_install, helper_missing, helper_disabled, updates_unavailable), canStage, releaseKeyFingerprint (the SHA-256 of the built-in release key), staged (version, platform, fileName, uploadedName, sizeBytes, sha256, archiveSha256, archiveLength, signingKeyFingerprint, stagedAt, stagedBy), pendingRequest, lastResult (requestId, fromVersion, toVersion, outcome applied | refused | failed, reason, finishedAt, signatureVerified, log) and maxPackageBytes. A helper result not yet in the audit log is recorded first.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/update/upload',
        summary: 'Upload a signed release package and stage it in place of any staged before. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Software Update',
        requestBody: [
            { name: 'package', type: 'file (multipart/form-data)', required: true, description: 'The release\'s modularca-<version>-linux-x64.tar.gz, which carries its signature at its end. The only part; at most 512 MiB plus its trailer.' },
        ],
        headers: [
            auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to stage-update.' },
        ],
        responseDescription: 'The staged package. A refusal answers { code, error } and keeps nothing: 400 for unsigned, trailing_bytes, trailer_invalid, empty_package, length_mismatch, wrong_key, signature_invalid, hash_mismatch, platform_mismatch, version_invalid, same_version, downgrade, current_version_unknown, package_missing and bad_upload; 413 package_too_large; 409 apply_pending; 503 updates_unavailable; 507 insufficient_space.',
        notes: 'The body is streamed to a file in updates/ and never held in memory. The package is accepted only when its trailer holds the signature of the release key built into the running binary, over the archive\'s length, SHA-256, version and platform; the archive matches; the platform is linux-x64; and the signed version is newer than the running one. The file name is not relied on. No request names another key. Recorded as UpdateStaged or UpdateStagingRefused (with the reason code). A ModularCA ingress passes this path, over HTTPS, up to the node\'s cap; another reverse proxy must allow the request size on it.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/update/staged',
        summary: 'Discard the staged package. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Software Update',
        headers: [
            auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to stage-update.' },
        ],
        responseDescription: '204. 404 nothing_staged; 409 apply_pending while a request waits for the host helper. Recorded as UpdateDiscarded.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/update/apply',
        summary: 'Ask the host helper to install the staged package. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Software Update',
        headers: [
            auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to apply-update.' },
        ],
        responseDescription: '202 { requestId, version }. 422 not_eligible when this install cannot be updated from the console; 404 nothing_staged; 409 apply_pending or staged_invalid when the staged package no longer passes its checks.',
        notes: 'The staged package is checked again from disk, then updates/apply.request is written whole. modularca-update.path starts the root helper, which verifies its own copy with the installed build\'s --verify-package, refuses a version that is not newer, runs the new archive\'s install.sh, and writes updates/last-result.json. The service restarts. Recorded as UpdateRequested, and at the next start as UpdateApplied or UpdateFailed.',
    },
];
