import { capabilityWords, POLICY_ROLE_WORDS, POLICY_SCOPE_WORDS } from '@shared/accessWords';
import { Capabilities } from '@shared/generated';
import type { SshTabPlace } from './authz';
import type { Gate } from './gates';
import { scopeLabel, type Scope } from './scope';

/** The right each SSH tab asks for on an SSH CA (see `canUseSshTab` in authz.ts). */
const SSH_TAB_RIGHT: Record<SshTabPlace, string> = {
    keys: Capabilities.CaManage,
    certificates: Capabilities.CertView,
    sign: Capabilities.CertRevoke,
    selfRequest: Capabilities.CertRequest,
    selfCertificates: Capabilities.CertRequest,
};

/**
 * What the Access Denied panel says about a page's gate, in plain words: who may open the page,
 * never the capability's code name. A system-wide administration page reads "Only a system
 * administrator can open this page.", as the documentation's API reference badge calls that
 * holder; any other gate says what the account must be allowed to do, and where, in the same
 * words the badges use for where ("at system scope", "on the CA"). No React, so the web tests
 * cover it.
 */
export function accessDeniedText(gate: Gate, scope: Scope): string {
    if (!gate.scoped && gate.requires === Capabilities.SystemManage && !gate.orRequires)
        return `Only a ${POLICY_ROLE_WORDS.SystemAdmin.toLowerCase()} can open this page.`;
    const what = gate.orRequires
        ? `${capabilityWords(gate.requires)} or ${capabilityWords(gate.orRequires)}`
        : capabilityWords(gate.requires);
    const where = gate.anywhere
        ? `${POLICY_SCOPE_WORDS.system} or on some CA`
        : !gate.scoped
            ? POLICY_SCOPE_WORDS.system
            : scope.kind === 'ca'
                ? `on ${scopeLabel(scope)}`
                : 'on a CA in the selected scope';
    const ssh = gate.ssh ? ` Its SSH tab also opens for an account that may ${capabilityWords(SSH_TAB_RIGHT[gate.ssh])} on an SSH CA.` : '';
    return `Only an account that may ${what} ${where} can open this page.${ssh}`;
}
