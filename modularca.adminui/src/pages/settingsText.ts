/*
 * What the Settings page says about a few of its sections, worked out from the config it loaded.
 * No React here, so it is covered by tests/modularca.web.tests.
 */

/** The HTTPS certificate mode in plain words, as config.yaml spells it (Https.Mode). */
export function httpsModeLabel(mode: string | null | undefined): string {
    switch (mode) {
        case 'SelfIssued': return 'Self-issued';
        case 'Custom': return 'Your own certificate';
        case 'Pending': return 'Pending: the first certificate is not issued yet';
        default: return mode || 'Not reported';
    }
}

/** The summary in the Certificate Policy header. */
export function certPolicySummary(policy: { enabled?: boolean; minRsaKeySize?: number } | null | undefined, pqcOnly: boolean): string {
    if (!policy?.enabled) return 'Disabled';
    return pqcOnly ? 'Post-quantum only' : `Min RSA ${policy.minRsaKeySize || 2048}`;
}

/** The summary in the Compliance Scan header. */
export function complianceScanSummary(scan: { enabled?: boolean; minRsaKeySize?: number } | null | undefined, pqcOnly: boolean): string {
    if (!scan?.enabled) return 'Disabled';
    return pqcOnly ? 'Post-quantum only' : `Min RSA ${scan.minRsaKeySize || 2048}`;
}

/** The auto-renewal switches that matter for approval. */
export interface AutoRenewalSwitches {
    enabled?: boolean;
    autoApprove?: boolean;
}

export const AUTO_RENEWAL_APPROVAL_WARNING =
    'With Auto Approve on, every renewal this job creates is issued without anyone approving it, unless its profile demands approval. '
    + 'Turn Auto Approve off to queue renewals for approval.';

/**
 * The warning to show while the form would start issuing renewals without approval: Enabled and
 * Auto Approve both on, where the saved settings did not already have both. Null otherwise.
 */
export function autoRenewalApprovalWarning(saved: AutoRenewalSwitches | null | undefined, current: AutoRenewalSwitches | null | undefined): string | null {
    if (!current?.enabled || !current.autoApprove) return null;
    if (saved?.enabled && saved.autoApprove) return null;
    return AUTO_RENEWAL_APPROVAL_WARNING;
}

/** The parts of the config that decide where an alert goes. */
export interface AlertDeliveryConfig {
    alert?: { enabled?: boolean } | null;
    email?: { enabled?: boolean; adminRecipients?: unknown } | null;
    /** `endpoints`, when given, must hold one: webhooks on with no endpoint carry nothing. */
    webhook?: { enabled?: boolean; endpoints?: unknown[] | null } | null;
}

export const ALERTS_ONLY_LOGGED =
    'Alerts are on, but neither email (enabled, with at least one admin recipient) nor webhooks are, so alerts are only written to the log.';

/** Whether mail can carry an alert: email on, and at least one admin recipient. */
function mailReachesSomeone(email: AlertDeliveryConfig['email']): boolean {
    if (!email?.enabled) return false;
    const recipients = email.adminRecipients;
    const list = Array.isArray(recipients) ? recipients : typeof recipients === 'string' ? recipients.split(',') : [];
    return list.some((r) => typeof r === 'string' && r.trim().length > 0);
}

/** The warning for alerts that reach nobody, or null when they are off or have somewhere to go. */
export function alertDeliveryWarning(config: AlertDeliveryConfig | null | undefined): string | null {
    if (!config?.alert?.enabled) return null;
    const webhooksCarry = !!config.webhook?.enabled && (!Array.isArray(config.webhook.endpoints) || config.webhook.endpoints.length > 0);
    if (mailReachesSomeone(config.email) || webhooksCarry) return null;
    return ALERTS_ONLY_LOGGED;
}

/** The plain names of the feature flags, by the key the server stores. */
export const FEATURE_FLAG_TITLES: Readonly<Record<string, string>> = {
    'ACME.Enabled': 'ACME',
    'CMP.Enabled': 'CMP',
    'CRL.Enabled': 'CRL',
    'EST.Enabled': 'EST',
    'EventLog.Enabled': 'Windows Event Log',
    'Metrics.Enabled': 'Prometheus metrics',
    'MSAE.Enabled': 'Windows autoenrollment',
    'OCSP.Enabled': 'OCSP',
    'SCEP.Enabled': 'SCEP',
    'Syslog.Enabled': 'Syslog forwarding',
};

/** A flag's title: its plain name, or the key itself for a flag this console does not know. */
export const featureFlagTitle = (key: string): string => FEATURE_FLAG_TITLES[key] ?? key;

/** The sentence over the feature flags. */
export const FEATURE_FLAGS_INTRO =
    'A flag takes effect as soon as it is switched, except one marked Restart, which takes effect when the service next starts.';
