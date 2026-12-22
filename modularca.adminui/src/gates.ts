import { Capabilities, type Capability } from '@shared/generated';
import type { SshTabPlace } from './authz';

/**
 * What a page or a sidebar entry requires of the caller.
 *
 * `requires` names a capability; `scoped` says whether it is checked against the selected CA
 * scope (a CA-scoped page such as certificates or profiles) or at system scope (a page that
 * administers the whole installation). One table, used by both the routes in App.tsx and the
 * sidebar in Layout.tsx, so a hidden link and a reachable URL can never disagree.
 *
 * The capability chosen for each gate is the one the page's own API enforces, so the console
 * shows what the server will answer. Role and template names appear nowhere on the client.
 */
export interface Gate {
    requires: Capability;
    scoped?: boolean;
    /**
     * For a scoped gate: whether a space-wide grant over a space with no CA yet also admits. Most
     * CA-scoped pages list through endpoints that need the capability on at least one CA, so
     * only a page that works before the space has a CA sets this.
     */
    spaceWide?: boolean;
    /**
     * For a page that carries an SSH tab beside its X.509 one: the SSH tab whose users are also
     * admitted (see `canUseSshTab` in authz.ts). SSH CAs belong to the instance, so this half of
     * the gate does not follow the scope. The page then shows each tab only to who can use it.
     */
    ssh?: SshTabPlace;
    /** A second capability that admits on the same terms as `requires`, scope and space-wide included. */
    orRequires?: Capability;
    /**
     * Checked at any scope, whatever the console's scope: at system scope or on any CA. For the
     * self-service pages, whose lists the server admits for a holder of the capability anywhere.
     */
    anywhere?: boolean;
}

/** Installation-wide administration: settings, backup, spaces, roles, schedules, TLS. */
export const SYSTEM_ADMIN: Gate = { requires: Capabilities.SystemManage };

/** Running CAs across the installation (SystemOperator on the server): notification delivery. */
export const SYSTEM_OPERATOR: Gate = { requires: Capabilities.CaManage };

/** Managing a CA within the scope: profiles, distribution, protocols. */
export const CA_MANAGE: Gate = { requires: Capabilities.CaManage, scoped: true };

/**
 * Creating a space's CAs: the authorities list, which a space administrator needs before the
 * space has its first CA.
 */
export const CA_MANAGE_SPACE: Gate = { requires: Capabilities.CaManage, scoped: true, spaceWide: true };

/**
 * The Ceremonies page. The ceremony endpoints show a ceremony to a holder of ca.approve across its
 * space (or the instance), and to its initiator while they hold ca.manage there, so an operator
 * of the space reaches the page, a holder of ca.manage alone reaches it for the ceremonies it
 * started, and a space administrator does before the space has its first CA.
 */
export const CEREMONIES: Gate = { requires: Capabilities.CaApprove, orRequires: Capabilities.CaManage, scoped: true, spaceWide: true };

/**
 * The Compliance page. Its endpoints list every finding of the instance, unfiltered by the
 * reader's CAs, so they ask for audit.view at system scope (SystemAuditor on the server); accepting
 * and reopening a finding also ask for ca.manage at system scope.
 */
export const COMPLIANCE: Gate = { requires: Capabilities.AuditView };

/** Reading the audit trail within the scope. */
export const CA_AUDIT: Gate = { requires: Capabilities.AuditView, scoped: true };

/** Seeing certificates and requests within the scope. */
export const CERT_VIEW: Gate = { requires: Capabilities.CertView, scoped: true };

/** Submitting a certificate request within the scope. */
export const CERT_REQUEST: Gate = { requires: Capabilities.CertRequest, scoped: true };

/**
 * The self-service pages that list or make the reader's own requests and certificates: their
 * endpoints ask for cert.request at system scope or on some CA (CaUser on the server).
 */
export const SELF_REQUEST: Gate = { requires: Capabilities.CertRequest, anywhere: true };

/** Managing groups within the scope. */
export const GROUP_MANAGE: Gate = { requires: Capabilities.GroupManage, scoped: true };

/** Managing user accounts, which are installation-wide. */
export const USER_MANAGE: Gate = { requires: Capabilities.UserManage };

/**
 * Managing enrollment credentials within the scope. The enrollment credential endpoints ask for
 * certificate revocation (cert.revoke) where the credential is accepted, so the page does too.
 */
export const ENROLLMENT_CREDENTIALS: Gate = { requires: Capabilities.CertRevoke, scoped: true };

/** The Authorities page: the X.509 authorities for `CA_MANAGE_SPACE`, the SSH CA keys for who may list or generate them. */
export const AUTHORITIES: Gate = { ...CA_MANAGE_SPACE, ssh: 'keys' };

/** The Leaf Certificates page: the X.509 certificates for `CERT_VIEW`, the SSH certificates for who may view them on an SSH CA. */
export const CERTIFICATES: Gate = { ...CERT_VIEW, ssh: 'certificates' };

/** The Request Certificate page: an X.509 request for `CERT_REQUEST`, signing an SSH key for who may sign on an SSH CA. */
export const CERTIFICATE_REQUEST: Gate = { ...CERT_REQUEST, ssh: 'sign' };
