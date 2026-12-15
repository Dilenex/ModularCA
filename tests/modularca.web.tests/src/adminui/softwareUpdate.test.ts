import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    HELPER_NOT_STARTED_MS, UPDATE_SLOW_MS, applyFollowNotice, availabilityNotice, formatBytes, groupFingerprint, hostCommands,
    onUpdateStatus, refusalNotice, shouldPollUpdate, startApplyFollow, type UpdateStatus,
} from '@adminui/pages/softwareUpdateModel';
import type { Notice } from '@shared/notifications/notice';

/**
 * The Software Update page's pure logic: the cyan notice and the host commands when the console
 * cannot install, the colors of a refusal, and how the page follows an update it asked for
 * through the service's restart to the host helper's result.
 */

afterEach(() => vi.unstubAllGlobals());

const words = (n: Notice) => [n.title, n.detail, n.remediation].join(' ').split(/\s+/).filter(Boolean).length;

const status = (over: Partial<UpdateStatus> = {}): UpdateStatus => ({
    currentVersion: '1.1.0', canApply: true, canStage: true, releaseKeyFingerprint: 'ab'.repeat(32), maxPackageBytes: 512 * 1024 * 1024, ...over,
});

describe('when the console cannot install here', () => {
    const reasons: Record<string, string> = {
        not_linux: 'This instance does not run on Linux.',
        container: 'This instance runs in a container: upgrade it by replacing the image.',
        debian_package: "This instance was installed from the Debian package: upgrade it with the release's .deb.",
        not_systemd: 'This instance does not run as a systemd service.',
        unexpected_directory: 'This instance does not run from /opt/modularca, where install.sh puts it.',
        not_script_install: 'This instance was not installed by install.sh.',
        helper_missing: 'The host update helper is not installed; install.sh installs it with the next manual upgrade.',
        helper_disabled: 'The host update helper is turned off on this host.',
        updates_unavailable: 'The updates directory is missing or cannot be written by the service.',
    };

    it('says why in a cyan notice of 20 to 40 words, never red or amber', () => {
        for (const [reasonCode, reason] of Object.entries(reasons)) {
            const notice = availabilityNotice(status({ canApply: false, reasonCode, reason }))!;
            expect(notice.severity, reasonCode).toBe('info');
            expect(words(notice), reasonCode).toBeGreaterThanOrEqual(20);
            expect(words(notice), reasonCode).toBeLessThanOrEqual(40);
        }
        expect(availabilityNotice(status({ canApply: false, canStage: false, reason: reasons.updates_unavailable }))!.severity).toBe('info');
    });

    it('shows no notice when it can', () => {
        expect(availabilityNotice(status())).toBeNull();
    });

    it('gives the exact host commands for each reason', () => {
        expect(hostCommands('helper_disabled')).toEqual(['sudo systemctl enable --now modularca-update.path']);
        expect(hostCommands('not_systemd', '1.2.0')).toEqual(['sudo modularca-apply-update.sh modularca-1.2.0-linux-x64.tar.gz']);
        expect(hostCommands('helper_missing', '1.2.0')).toEqual([
            '/opt/modularca/ModularCA.API --verify-package modularca-1.2.0-linux-x64.tar.gz',
            'tar -xzf modularca-1.2.0-linux-x64.tar.gz && cd modularca-1.2.0-linux-x64 && sudo ./install.sh',
        ]);
        expect(hostCommands('debian_package', '1.2.0')).toEqual(['sudo apt install ./modularca_1.2.0_amd64.deb']);
        expect(hostCommands('container')).toEqual([]);
        expect(hostCommands(null)).toEqual([]);
        expect(hostCommands('helper_disabled').join(' ')).not.toContain('--no-verify-package');
        expect(Object.keys(reasons).flatMap((r) => hostCommands(r)).join(' ')).not.toContain('--no-verify-package');
    });
});

describe('a refused package', () => {
    it('is red only when the package is not what the release key signed', () => {
        for (const code of ['signature_invalid', 'hash_mismatch', 'wrong_key', 'trailing_bytes']) {
            const notice = refusalNotice(code, 'x');
            expect(notice.severity, code).toBe('error');
            expect(notice.remediation, code).toContain('Do not install it');
        }
        for (const code of ['unsigned', 'same_version', 'downgrade', 'package_too_large', 'apply_pending', undefined]) {
            expect(refusalNotice(code, 'x').severity, String(code)).toBe('warning');
        }
    });

    it("keeps the server's sentence and code", () => {
        const notice = refusalNotice('downgrade', '1.0.0 is older than 1.1.0.');
        expect(notice.detail).toBe('1.0.0 is older than 1.1.0.');
        expect(notice.code).toBe('downgrade');
        expect(notice.title).toBe('An older version');
    });
});

describe('following an update', () => {
    const start = () => startApplyFollow('r1', '1.1.0', '1.2.0', 0);

    it('waits for the helper, notices the restart, and ends on the result for its request', () => {
        let s = start();
        expect(shouldPollUpdate(s)).toBe(true);
        s = onUpdateStatus(s, status({ pendingRequest: { requestId: 'r1', fileName: 'f', sha256: 's', version: '1.2.0', requestedBy: 'a', requestedAt: 't' } }));
        expect(s.phase).toBe('waiting');
        s = onUpdateStatus(s, status());
        expect(s.phase).toBe('installing');
        s = onUpdateStatus(s, null);
        expect(s.phase).toBe('restarting');
        // The old process again, or the new one before the helper wrote its result: still restarting.
        s = onUpdateStatus(s, status());
        expect(s.phase).toBe('restarting');
        s = onUpdateStatus(s, status({
            currentVersion: '1.1.0',
            lastResult: { requestId: 'r1', fromVersion: '1.1.0', toVersion: '1.2.0', outcome: 'failed', reason: 'install.sh exited with status 3', finishedAt: 't', log: '' },
        }));
        expect(s.phase).toBe('finished');
        expect(shouldPollUpdate(s)).toBe(false);
        expect(applyFollowNotice(s, 1).severity).toBe('warning');
        expect(applyFollowNotice(s, 1).detail).toContain('1.1.0 still runs');
    });

    it('ends when the new version runs, even before the result is written', () => {
        const s = onUpdateStatus(start(), status({ currentVersion: '1.2.0' }));
        expect(s.phase).toBe('finished');
        expect(applyFollowNotice(s, 1).severity).toBe('success');
        expect(applyFollowNotice(s, 1).title).toContain('1.2.0');
    });

    it("ignores another request's result", () => {
        const s = onUpdateStatus(start(), status({
            lastResult: { requestId: 'older', fromVersion: '1.0.0', toVersion: '1.1.0', outcome: 'applied', reason: '', finishedAt: 't', log: '' },
        }));
        expect(s.phase).toBe('installing');
    });

    it('says when an install skipped the signature check', () => {
        const s = onUpdateStatus(start(), status({
            currentVersion: '1.2.0',
            lastResult: { requestId: 'r1', fromVersion: '1.1.0', toVersion: '1.2.0', outcome: 'applied', reason: '', finishedAt: 't', log: '', signatureVerified: false },
        }));
        expect(applyFollowNotice(s, 1).severity).toBe('warning');
        expect(applyFollowNotice(s, 1).detail).toContain('--no-verify-package');
    });

    it('turns amber when the helper does not start or the update takes long, and stays 20 to 40 words', () => {
        const waiting = start();
        expect(applyFollowNotice(waiting, 1).severity).toBe('info');
        expect(applyFollowNotice(waiting, HELPER_NOT_STARTED_MS + 1).severity).toBe('warning');
        expect(applyFollowNotice({ ...waiting, phase: 'restarting' }, UPDATE_SLOW_MS + 1).severity).toBe('warning');
        for (const phase of ['waiting', 'installing', 'restarting'] as const) {
            for (const at of [1, HELPER_NOT_STARTED_MS + 1, UPDATE_SLOW_MS + 1]) {
                const n = applyFollowNotice({ ...waiting, phase }, at);
                expect(words(n), `${phase} at ${at}`).toBeGreaterThanOrEqual(20);
                expect(words(n), `${phase} at ${at}`).toBeLessThanOrEqual(40);
            }
        }
    });
});

describe('the menu and the page', () => {
    it('lists Software Update under Administration for system administrators, after Web TLS', async () => {
        vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
        const { adminNavSections } = await import('@adminui/nav');
        const admin = adminNavSections.find((s) => s.title === 'Administration')!;
        const names = admin.items.map((i) => i.name);
        const item = admin.items.find((i) => i.path === '/update')!;
        expect(item.name).toBe('Software Update');
        expect(item.gate).toEqual(admin.items.find((i) => i.path === '/backup')!.gate);
        expect(names.indexOf('Software Update')).toBe(names.indexOf('Web TLS Certificate') + 1);
    });

    it('formats sizes and fingerprints for reading', () => {
        expect(formatBytes(536_870_912)).toBe('512.0 MB');
        expect(groupFingerprint('265629edf89e602c55fb4e9c5d6cf6d6')).toBe('265629ed f89e602c 55fb4e9c 5d6cf6d6');
    });
});
