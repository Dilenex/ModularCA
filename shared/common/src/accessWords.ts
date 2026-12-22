/*
 * The words the product uses for who may do something: the documentation's API reference badges
 * (modularca.docsui/src/components/apiReference.ts accessLabel) and the console's Access Denied
 * panel say it the same way. No React, so the web tests cover it.
 */
import type { Capability } from './generated';

/** The policies whose holders are called by a role's name; the rest are said as a capability and where it is held. */
export const POLICY_ROLE_WORDS: Readonly<Record<string, string>> = {
    SystemAdmin: 'System administrator',
};

/** Where a policy's capability must be held, as a badge says it. */
export const POLICY_SCOPE_WORDS: Readonly<Record<string, string>> = { system: 'at system scope', ca: 'on the CA', some: 'at some scope' };

/** What holding each capability lets an account do, as the end of "an account that may ...". */
export const CAPABILITY_WORDS: Readonly<Record<Capability, string>> = {
    'cert.request': 'request certificates',
    'cert.view': 'view certificates',
    'cert.revoke': 'revoke certificates',
    'cert.reissue': 'reissue certificates',
    'cert.approve': 'approve certificate requests',
    'profile.view': 'view profiles',
    'profile.use': 'use profiles',
    'profile.manage': 'manage profiles',
    'profile.assign': 'assign profiles',
    'token.create': 'create enrollment tokens',
    'token.manage': 'manage enrollment tokens',
    'ca.view': 'view CAs',
    'ca.manage': 'manage CAs',
    'ca.approve': 'approve ceremonies',
    'group.view': 'view groups',
    'group.manage': 'manage groups',
    'user.manage': 'manage user accounts',
    'audit.view': 'read the audit log',
    'backup.manage': 'manage backups',
    'system.manage': 'administer the system',
};

/** The words for a capability, or the capability itself when it has none. */
export function capabilityWords(capability: string): string {
    return (CAPABILITY_WORDS as Record<string, string>)[capability] ?? capability;
}
