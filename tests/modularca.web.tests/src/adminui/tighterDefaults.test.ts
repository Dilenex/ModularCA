import { describe, expect, it } from 'vitest';
import {
    CA_RSA_KEY_SIZES, MIN_CA_RSA_BITS, MINIMUM_IDLE_MINUTES, RECOMMENDED_SESSION_HOURS, caKeyFindings, hoursPhrase, idleMinimumNote, keyAdvisoriesOf,
    refreshTokenRule, sessionMaximumAdvice, sessionsSummary,
} from '@adminui/pages/tighterDefaults';

describe('sessionsSummary', () => {
    it('leads with the idle timeout, then the maximum, the refresh-token lifetime and the JWT IP binding', () => {
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: 30, maxSessionLifetimeHours: 12 }, 7, 'Off'))
            .toBe('Idle sign-out 30m, session maximum 12h, refresh 7d, JWT IP binding Off');
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: 15, maxSessionLifetimeHours: 336 }, 14, 'Subnet24'))
            .toBe('Idle sign-out 15m, session maximum 14d, refresh 14d, JWT IP binding Subnet24');
    });

    it('says "No idle sign-out" for 0, and the minimum for a value stored under it, as the server applies it', () => {
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: 0, maxSessionLifetimeHours: 12 }, 7, 'Off')).toBe('No idle sign-out, session maximum 12h, refresh 7d, JWT IP binding Off');
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: 3, maxSessionLifetimeHours: 12 }, 7, 'Off')).toMatch(new RegExp(`^Idle sign-out ${MINIMUM_IDLE_MINUTES}m, `));
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: '45', maxSessionLifetimeHours: '36' }, '3', 'Exact')).toBe('Idle sign-out 45m, session maximum 36h, refresh 3d, JWT IP binding Exact');
    });

    it('says when there is no maximum, falls back to the 7-day refresh default, and waits for the security policy', () => {
        expect(sessionsSummary({ sessionIdleTimeoutMinutes: 30, maxSessionLifetimeHours: 0 }, undefined, 'Off')).toBe('Idle sign-out 30m, no session maximum, refresh 7d, JWT IP binding Off');
        expect(sessionsSummary(null, 7, 'Off')).toBe('Loading...');
    });
});

describe('hoursPhrase', () => {
    it('says hours, and days beside them from a day up', () => {
        expect(hoursPhrase(12)).toBe('12 hours');
        expect(hoursPhrase(1)).toBe('1 hour');
        expect(hoursPhrase(24)).toBe('24 hours (1 day)');
        expect(hoursPhrase(336)).toBe('336 hours (14 days)');
        expect(hoursPhrase(36)).toBe('36 hours (1.5 days)');
    });

    it('says no maximum for 0, a negative number and nothing', () => {
        expect(hoursPhrase(0)).toBe('no maximum');
        expect(hoursPhrase(-1)).toBe('no maximum');
        expect(hoursPhrase(undefined)).toBe('no maximum');
        expect(hoursPhrase('')).toBe('no maximum');
    });

    it('reads a number typed into a field', () => {
        expect(hoursPhrase('48')).toBe('48 hours (2 days)');
    });
});

describe('sessionMaximumAdvice', () => {
    it('has nothing to say at 12 hours or less', () => {
        expect(RECOMMENDED_SESSION_HOURS).toBe(12);
        expect(sessionMaximumAdvice(12)).toBeNull();
        expect(sessionMaximumAdvice(8)).toBeNull();
        expect(sessionMaximumAdvice(1)).toBeNull();
    });

    it('offers 12 hours to an install that kept its 14 days, naming what it has', () => {
        const advice = sessionMaximumAdvice(336);
        expect(advice).toContain('NIST SP 800-63B');
        expect(advice).toContain('every 12 hours');
        expect(advice).toContain('336 hours (14 days)');
    });

    it('says an instance with no maximum never asks for a new sign-in', () => {
        expect(sessionMaximumAdvice(0)).toContain('no maximum');
    });
});

describe('refreshTokenRule', () => {
    it('always says the session maximum wins', () => {
        for (const [days, max] of [[7, 12], [7, 336], [30, 336], [7, 0]])
            expect(refreshTokenRule(days, max)).toContain('The maximum session lifetime in Security Policy wins over this setting');
    });

    it('says the setting has no effect while the maximum is the shorter', () => {
        const text = refreshTokenRule(7, 12);
        expect(text).toContain('12 hours');
        expect(text).toContain('has no effect until it is shorter than the maximum');
    });

    it('says which ends an unrefreshed and an active session when the maximum is the longer', () => {
        const text = refreshTokenRule(7, 336);
        expect(text).toContain('a session left unrefreshed ends after 7 days');
        expect(text).toContain('an active one after 336 hours (14 days)');
    });

    it('treats a maximum equal to the token lifetime as the maximum deciding', () => {
        expect(refreshTokenRule(1, 24)).toContain('has no effect');
    });

    it('says only the token lifetime and the idle timeout apply when no maximum is set', () => {
        expect(refreshTokenRule(7, 0)).toContain('No maximum is set');
        expect(refreshTokenRule(7, undefined)).toContain('No maximum is set');
    });
});

describe('CA key notices', () => {
    const advisory = { reason: 'CaRsaKeyBelow3072', message: "This CA's key is RSA 2048." };

    it('reads the notices of one CA, and none from a feed without them', () => {
        expect(keyAdvisoriesOf({ keyAdvisories: [advisory] })).toEqual([advisory]);
        expect(keyAdvisoriesOf({})).toEqual([]);
        expect(keyAdvisoriesOf(null)).toEqual([]);
        expect(keyAdvisoriesOf({ keyAdvisories: 'x' })).toEqual([]);
    });

    it('finds every CA with a notice, children and SSH CA keys included, by name', () => {
        const hierarchy = [
            { id: 'r', name: 'Zeta Root', keyAdvisories: [], children: [
                { id: 'i 1', name: 'Old Issuing', keyAdvisories: [advisory], children: [] },
            ] },
            { id: 'e', name: 'Ecdsa Root', keyAdvisories: [] },
            { id: 'd', name: 'Disabled Rsa', isEnabled: false, keyAdvisories: [advisory] },
        ];
        const sshKeys = [{ id: 's', name: 'Fleet', keyAdvisories: [advisory] }, { id: 't', name: 'New', keyAdvisories: [] }];

        const found = caKeyFindings(hierarchy, sshKeys);

        expect(found.map((f) => f.caName)).toEqual(['Disabled Rsa', 'Fleet (SSH)', 'Old Issuing']);
        expect(found.map((f) => f.link)).toEqual(['/authorities/manage/d', '/authorities/ssh/s', '/authorities/manage/i%201']);
        expect(caKeyFindings([], [])).toEqual([]);
        expect(caKeyFindings(undefined as any)).toEqual([]);
    });

    it('offers no RSA size under 3072 for a new CA', () => {
        expect(MIN_CA_RSA_BITS).toBe(3072);
        expect(CA_RSA_KEY_SIZES.map((s) => s.value)).toEqual(['3072', '4096', '7680', '8192']);
        expect(CA_RSA_KEY_SIZES.every((s) => Number(s.value) >= MIN_CA_RSA_BITS)).toBe(true);
    });
});

describe('idleMinimumNote', () => {
    it('explains a stored 1 to 4 running as 5', () => {
        expect(MINIMUM_IDLE_MINUTES).toBe(5);
        expect(idleMinimumNote(3)).toBe('The stored idle timeout of 3 minutes is below the 5-minute minimum, so 5 minutes is in force. Save 5 or more, or 0, to clear this.');
        expect(idleMinimumNote(1)).toContain('of 1 minute is below');
        expect(idleMinimumNote(4)).not.toBeNull();
    });

    it('says nothing for 0, the minimum and above, or no value', () => {
        for (const value of [0, 5, 30, -2, undefined, null, '']) expect(idleMinimumNote(value)).toBeNull();
    });
});
