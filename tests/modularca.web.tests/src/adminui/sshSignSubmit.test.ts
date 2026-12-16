import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { sshSignBlocker, type SshSignSubmitState } from '@adminui/pages/sshSignSubmit';

/** A user key ready to sign; each test takes away what it is about. */
const ready = (over: Partial<SshSignSubmitState> = {}): SshSignSubmitState => ({
    signBlocked: false,
    signFor: 'user',
    userChosen: true,
    userState: 'idle',
    loginNamesRead: true,
    mayRequest: true,
    serviceLabel: false,
    requestProfileChosen: true,
    signingProfileChosen: true,
    certProfileChosen: true,
    publicKey: true,
    names: 1,
    problems: 0,
    ...over,
});

describe('sshSignBlocker', () => {
    it('is null when nothing is missing, for each kind of certificate', () => {
        expect(sshSignBlocker(ready())).toBeNull();
        expect(sshSignBlocker(ready({ signFor: 'service', userChosen: false, loginNamesRead: false, serviceLabel: true }))).toBeNull();
        expect(sshSignBlocker(ready({ signFor: 'host', userChosen: false, loginNamesRead: false }))).toBeNull();
    });

    it('names the first thing missing in form order', () => {
        const nothing = ready({
            signBlocked: true, userChosen: false, requestProfileChosen: false, signingProfileChosen: false, certProfileChosen: false,
            publicKey: false, names: 0, problems: 2,
        });
        const steps: Array<[Partial<SshSignSubmitState>, string]> = [
            [{}, 'The chosen CA key cannot sign. The notice above says why.'],
            [{ signBlocked: false }, 'Choose a user.'],
            [{ userChosen: true }, 'Choose a request profile.'],
            [{ requestProfileChosen: true }, 'Choose a signing profile.'],
            [{ signingProfileChosen: true }, 'Choose a certificate profile.'],
            [{ certProfileChosen: true }, 'Paste the public key.'],
            [{ publicKey: true }, 'Tick at least one login name.'],
            [{ names: 1 }, 'Fix the problems listed above.'],
        ];
        let state = nothing;
        for (const [change, expected] of steps) {
            state = { ...state, ...change };
            expect(sshSignBlocker(state)).toBe(expected);
        }
        expect(sshSignBlocker({ ...state, problems: 0 })).toBeNull();
    });

    it('waits for the user\'s login names and says when none can be signed for them', () => {
        expect(sshSignBlocker(ready({ userState: 'loading', loginNamesRead: false }))).toBe('Reading the user\'s login names.');
        expect(sshSignBlocker(ready({ loginNamesRead: false }))).toBe('Reading the user\'s login names.');
        expect(sshSignBlocker(ready({ userState: 'failed', loginNamesRead: false }))).toBe('The user\'s login names could not be read.');
        expect(sshSignBlocker(ready({ userState: 'refused', loginNamesRead: false }))).toBe('No certificate can be signed for this user.');
        expect(sshSignBlocker(ready({ mayRequest: false }))).toBe('No certificate can be signed for this user.');
    });

    it('asks a service identity for its label and typed names, and a host for hostnames', () => {
        const service = ready({ signFor: 'service', userChosen: false, loginNamesRead: false });
        expect(sshSignBlocker(service)).toBe('Type a label for the service identity.');
        expect(sshSignBlocker({ ...service, serviceLabel: true, names: 0 })).toBe('Type at least one login name.');
        expect(sshSignBlocker(ready({ signFor: 'host', userChosen: false, names: 0 }))).toBe('Type at least one hostname.');
    });

    it('disables Sign and writes the line from the same answer in the form', () => {
        const form = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/SshSignKeyForm.tsx'), 'utf8');
        expect(form).toContain('const ready = blocker === null;');
        expect(form).toContain('disabled={signing || !ready}');
        expect(form).toContain('{blocker && !signing && <p className="text-xs text-ink-muted">{blocker}</p>}');
    });
});
