import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    CONFIG_CARD_FIELDS, CONFIG_ENDPOINT_SECTIONS, SECURITY_POLICY_CARDS, SECURITY_POLICY_CARD_NAMES, type SecurityPolicyCard, changedRateLimits, configCardBody,
    configSaveScope, disablesCeremonyRequirement, idleTimeoutToApply, rebaseConfig, rebaseFields, securityPolicyBody, securityPolicyCardDirty, securityPolicyCardOf,
} from '@adminui/pages/settingsCardSaves';

/**
 * Each Save on the Settings page writes only its own card's fields. The security policy is one
 * row edited by several cards, so which field belongs to which card is kept in one table, and the
 * page's source is read to check that every field it edits is in that table once.
 */

const stored = {
    id: 'row', maxFailedLoginAttempts: 5, lockoutMinutes: 15, loginResponseDelayMs: 500,
    loginBannerTitle: null, loginBanner: null, requireMtlsOcspCheck: false,
    sessionIdleTimeoutMinutes: 15, maxConcurrentSessions: 3, maxSessionLifetimeHours: 12,
    stepUpTokenTtlSeconds: 90, mfaSessionTtlSeconds: 300, webAuthnChallengeTtlSeconds: 120, requireWebAuthnUserVerification: true,
    stepUpFailureThreshold: 5, stepUpFailureWindowSeconds: 300, allowSystemSuperSelfApproval: false,
    allowCaDirectSigning: false, requireNoCheckExtension: false, requireSignedRequests: false,
    defaultGoodResponseTtlMinutes: 60, defaultRevokedResponseTtlMinutes: 15, maxSingleRequestsPerRequest: 4,
    requireKeyCeremony: true, userQuorum: 1, keystoreScryptN: 65536,
};

describe('the security-policy cards', () => {
    it('put each field on one card only', () => {
        const all = SECURITY_POLICY_CARD_NAMES.flatMap((card) => [...SECURITY_POLICY_CARDS[card]]);
        expect(new Set(all).size).toBe(all.length);
        for (const card of SECURITY_POLICY_CARD_NAMES)
            for (const field of SECURITY_POLICY_CARDS[card]) expect(securityPolicyCardOf(field)).toBe(card);
        // Fields edited elsewhere (Spaces Policy) or not in the console belong to no card here.
        for (const field of ['requireKeyCeremony', 'ceremonyRequiredApprovals', 'userQuorum', 'keystoreScryptN', 'id'])
            expect(securityPolicyCardOf(field)).toBeNull();
    });

    it('send only the card\'s own fields', () => {
        const edited = { ...stored, lockoutMinutes: 30, loginBanner: 'Authorized use only' };
        expect(securityPolicyBody('lockout', edited)).toEqual({ maxFailedLoginAttempts: 5, lockoutMinutes: 30, loginResponseDelayMs: 500 });
        expect(securityPolicyBody('loginBanner', edited)).toEqual({ loginBannerTitle: null, loginBanner: 'Authorized use only' });
        expect(securityPolicyBody('revocationCheck', edited)).toEqual({ requireMtlsOcspCheck: false });
        // A field the server did not return is not sent.
        expect(securityPolicyBody('revocationCheck', { lockoutMinutes: 30 })).toEqual({});
        for (const card of SECURITY_POLICY_CARD_NAMES)
            expect(Object.keys(securityPolicyBody(card, edited)).sort()).toEqual([...SECURITY_POLICY_CARDS[card]].sort());
    });

    it('are unsaved only when one of their own fields differs from the stored row', () => {
        const edited = { ...stored, lockoutMinutes: 30 };
        const dirty = SECURITY_POLICY_CARD_NAMES.filter((card) => securityPolicyCardDirty(card, edited, stored));
        expect(dirty).toEqual(['lockout']);
        expect(securityPolicyCardDirty('lockout', stored, stored)).toBe(false);
        expect(securityPolicyCardDirty('lockout', edited, null)).toBe(false);
        expect(securityPolicyCardDirty('lockout', null, stored)).toBe(false);
        // A number being typed counts as a change.
        expect(securityPolicyCardDirty('sessionLimits', { ...stored, maxConcurrentSessions: '' }, stored)).toBe(true);
    });

    it('after a save, show the stored values on that card and keep unsaved edits on the others', () => {
        const local = { ...stored, lockoutMinutes: 30, stepUpTokenTtlSeconds: 500, loginBanner: 'Draft' };
        // The server clamped the step-up TTL, and another administrator changed the OCSP TTL meanwhile.
        const fresh = { ...stored, stepUpTokenTtlSeconds: 300, defaultGoodResponseTtlMinutes: 120 };
        const after = rebaseFields(local, stored, fresh, SECURITY_POLICY_CARDS.stepUp);
        expect(after.stepUpTokenTtlSeconds).toBe(300);
        expect(after.lockoutMinutes).toBe(30);
        expect(after.loginBanner).toBe('Draft');
        expect(after.defaultGoodResponseTtlMinutes).toBe(120);
        // Against the new stored row, the other cards are still unsaved and the saved one is not.
        const dirty = SECURITY_POLICY_CARD_NAMES.filter((card) => securityPolicyCardDirty(card, after, fresh));
        expect(dirty).toEqual(['lockout', 'loginBanner']);
    });

    it('keep the other cards\' edits when the stored row comes back from a ceremony answer', () => {
        const local = { ...stored, maxConcurrentSessions: 5 };
        const after = rebaseFields(local, stored, { ...stored, requireKeyCeremony: false }, SECURITY_POLICY_CARDS.selfApproval);
        expect(after.maxConcurrentSessions).toBe(5);
        expect(after.requireKeyCeremony).toBe(false);
        expect(rebaseFields(null, null, stored, [])).toBe(stored);
    });

    it('ask for the disable-ceremony-requirement step-up only when a super turns a required ceremony off', () => {
        expect(disablesCeremonyRequirement({ requireKeyCeremony: false }, stored, true)).toBe(true);
        expect(disablesCeremonyRequirement({ requireKeyCeremony: false }, stored, false)).toBe(false);
        expect(disablesCeremonyRequirement({ requireKeyCeremony: false }, { ...stored, requireKeyCeremony: false }, true)).toBe(false);
        expect(disablesCeremonyRequirement({ requireKeyCeremony: false }, null, true)).toBe(true);
        for (const card of SECURITY_POLICY_CARD_NAMES)
            expect(disablesCeremonyRequirement(securityPolicyBody(card, { ...stored, requireKeyCeremony: false }), stored, true)).toBe(false);
    });
});

describe('the Settings page source', () => {
    const source = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8');
    const header = /<SectionHeader [^>]*?expanded=\{expanded === '(\w+)'\}/g;
    const blocks = [...source.matchAll(header)].map((m, i, all) =>
        ({ key: m[1], body: source.slice(m.index!, i + 1 < all.length ? all[i + 1].index : source.length) }));
    const edited = (text: string) => [...text.matchAll(/updateSecurityPolicyField\('(\w+)'/g)].map((m) => m[1]);
    const saves = (text: string) => [...text.matchAll(/securityPolicySave\('(\w+)'/g)].map((m) => m[1] as SecurityPolicyCard);

    it('edits only security-policy fields that belong to exactly one card', () => {
        const fields = [...new Set(edited(source))];
        expect(fields.length).toBeGreaterThan(15);
        for (const field of fields) {
            const owners = SECURITY_POLICY_CARD_NAMES.filter((card) => (SECURITY_POLICY_CARDS[card] as readonly string[]).includes(field));
            expect(owners, field).toHaveLength(1);
        }
    });

    it('has one Save per card, in the card that edits its fields', () => {
        expect(saves(source).sort()).toEqual([...SECURITY_POLICY_CARD_NAMES].sort());
        for (const block of blocks) {
            const cards = saves(block.body);
            const fields = [...new Set(edited(block.body))].sort();
            expect(cards.length, block.key).toBeLessThanOrEqual(1);
            if (cards.length === 0) {
                expect(fields, block.key).toEqual([]);
                continue;
            }
            expect(fields, block.key).toEqual([...SECURITY_POLICY_CARDS[cards[0]]].sort());
        }
        // Every save goes through the per-card button.
        expect(source.match(/handleSaveSecurityPolicy\(/g)?.length).toBe(1);
    });

    it('saves only to config endpoints whose section is known', () => {
        const endpoints = [...new Set([...source.matchAll(/saveSection\('([\w-]+)'/g)].map((m) => m[1]))];
        expect(endpoints.length).toBeGreaterThan(15);
        for (const endpoint of endpoints) expect(CONFIG_ENDPOINT_SECTIONS[endpoint], endpoint).toBeDefined();
    });

    it('no longer says that a Save writes other cards\' fields', () => {
        expect(source).not.toMatch(/wholeRowNote|every security-policy field/);
    });
});

describe('the Rate Limiting card', () => {
    const saved = [
        { protocol: 'ACME', maxRequests: 100, windowMinutes: 1 },
        { protocol: 'EST', maxRequests: 50, windowMinutes: 5 },
    ];

    it('sends only the protocols changed here', () => {
        expect(changedRateLimits(saved, saved)).toEqual({});
        expect(changedRateLimits([saved[0], { ...saved[1], windowMinutes: 10 }], saved)).toEqual({ EST: { maxRequests: 50, windowMinutes: 10 } });
        // A row the snapshot does not hold is sent.
        expect(changedRateLimits([...saved, { protocol: 'SCEP', maxRequests: 10, windowMinutes: 1 }], saved)).toEqual({ SCEP: { maxRequests: 10, windowMinutes: 1 } });
        expect(Object.keys(changedRateLimits(saved, null))).toEqual(['ACME', 'EST']);
    });
});

describe('a config section Save', () => {
    const base = {
        http: { port: 80, corsOrigins: '', trustedProxyCidrs: '' },
        security: { maxPerUsernameLoginFailures: 20, perUsernameLoginFailureWindowMinutes: 30, bindJwtToIp: 'Off', behindReverseProxy: false },
        certPolicy: { enabled: true, minRsaKeySize: 2048, defaultKeyFamily: 'Classical' },
        tokens: { refreshTokenDays: 7 },
    };

    it('says what it wrote', () => {
        expect(configSaveScope('ldap-auth', {})).toEqual({ section: 'ldapAuth', fields: 'all' });
        expect(configSaveScope('security', { behindReverseProxy: true })).toEqual({ section: 'security', fields: ['behindReverseProxy'] });
        expect(configSaveScope('default-key-family', { defaultKeyFamily: 'PostQuantum' })).toEqual({ section: 'certPolicy', fields: ['defaultKeyFamily'] });
        expect(configSaveScope('certificate-policy', base.certPolicy)).toEqual({ section: 'certPolicy', fields: ['enabled', 'minRsaKeySize'] });
        expect(configSaveScope('unknown', {})).toBeNull();
    });

    it('keeps unsaved edits in other cards, the other parts of the same section included', () => {
        const local = {
            ...base,
            security: { ...base.security, maxPerUsernameLoginFailures: 5, behindReverseProxy: true },
            tokens: { refreshTokenDays: 3 },
            certPolicy: { ...base.certPolicy, minRsaKeySize: 3072, defaultKeyFamily: 'PostQuantum' },
        };
        const fresh = { ...base, security: { ...base.security, behindReverseProxy: true } };
        const after = rebaseConfig(local, base, fresh, configSaveScope('security', { behindReverseProxy: true }));
        expect(after.security).toEqual({ ...base.security, maxPerUsernameLoginFailures: 5, behindReverseProxy: true });
        expect(after.tokens).toEqual({ refreshTokenDays: 3 });
        expect(after.certPolicy).toEqual(local.certPolicy);

        // The certificate policy's Save leaves the default key family edit unsaved, and the reverse.
        const policySaved = rebaseConfig(local, base, { ...base, certPolicy: { ...base.certPolicy, minRsaKeySize: 3072 } }, configSaveScope('certificate-policy', local.certPolicy));
        expect(policySaved.certPolicy).toEqual({ enabled: true, minRsaKeySize: 3072, defaultKeyFamily: 'PostQuantum' });
    });

    it('takes the stored values for the section it wrote, and everything stored when there is no scope', () => {
        const local = { ...base, http: { ...base.http, corsOrigins: 'https://typed.example' } };
        const fresh = { ...base, http: { ...base.http, port: 8080 } };
        expect(rebaseConfig(local, base, fresh, configSaveScope('http', local.http)).http).toEqual(fresh.http);
        expect(rebaseConfig(local, base, fresh, null)).toBe(fresh);
        expect(rebaseConfig(null, null, fresh, configSaveScope('http', {}))).toBe(fresh);
    });

    it('sends only its own fields from the cards that share a section, and keeps the other card\'s edits', () => {
        const http = { port: 80, publicPort: 8080, corsOrigins: 'https://a.example', enableCors: true, swaggerEnabled: false, trustedProxyCidrs: '10.0.0.0/8' };
        expect(configCardBody('http', http)).toEqual({ port: 80, publicPort: 8080, corsOrigins: 'https://a.example', enableCors: true, swaggerEnabled: false });
        expect(configCardBody('trustedProxies', http)).toEqual({ trustedProxyCidrs: '10.0.0.0/8' });
        expect(configCardBody('publicDomain', { publicDomain: 'ca.example', publicPort: 443, port: 8443, mode: 'Auto' })).toEqual({ publicDomain: 'ca.example', publicPort: 443 });
        expect(Object.keys(configCardBody('appLog', { minLevel: 'Debug', syslog: { host: 'x' }, eventLog: {}, retentionDays: 30 }))).toEqual(['minLevel', 'retentionDays']);

        const proxies = configCardBody('trustedProxies', http);
        expect(configSaveScope('http', proxies)).toEqual({ section: 'http', fields: ['trustedProxyCidrs'] });
        const base = { http };
        const local = { http: { ...http, port: 81, trustedProxyCidrs: '10.1.0.0/16' } };
        const fresh = { http: { ...http, trustedProxyCidrs: '10.1.0.0/16' } };
        expect(rebaseConfig(local, base, fresh, configSaveScope('http', configCardBody('trustedProxies', local.http))).http).toEqual({ ...fresh.http, port: 81 });
    });

    it('takes the stored syslog part after a syslog Save and keeps an unsaved log level', () => {
        const base = { logging: { minLevel: 'Information', syslog: { host: '' } } };
        const local = { logging: { minLevel: 'Debug', syslog: { host: 'siem' } } };
        const fresh = { logging: { minLevel: 'Information', syslog: { host: 'siem' } } };
        expect(configSaveScope('syslog', { host: 'siem' })).toEqual({ section: 'logging', fields: ['syslog'] });
        expect(rebaseConfig(local, base, fresh, configSaveScope('syslog', { host: 'siem' })).logging).toEqual({ minLevel: 'Debug', syslog: { host: 'siem' } });
    });

    it('is used by the page for every card that shares a section', () => {
        const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8');
        for (const card of Object.keys(CONFIG_CARD_FIELDS)) expect(page, card).toMatch(new RegExp(`configCardBody\\('${card}'`));
        expect(page).not.toMatch(/saveSection\('(http|https|logging)', config\./);
    });
});

describe('a Session Limits save puts the stored idle timeout into force in this browser', () => {
    it('takes the value the server stored, and only from a Session Limits save', () => {
        expect(idleTimeoutToApply('sessionLimits', { sessionIdleTimeoutMinutes: 3, maxConcurrentSessions: 2 })).toBe(3);
        expect(idleTimeoutToApply('sessionLimits', null)).toBeUndefined();
        expect(idleTimeoutToApply('lockout', { sessionIdleTimeoutMinutes: 5 })).toBeUndefined();
    });

    it('the page hands the server\'s answer, not the form, to the client', () => {
        const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8').replace(/\r\n/g, '\n');
        expect(page).toContain('const idleMinutes = idleTimeoutToApply(card, stored);\n            if (idleMinutes !== undefined) authClient.applyIdleTimeout(idleMinutes);');
        expect(page).toMatch(/takeStoredSecurityPolicy\(card, stored\);\n[^\n]*\n\s*const idleMinutes = idleTimeoutToApply\(card, stored\);/);
    });
});
