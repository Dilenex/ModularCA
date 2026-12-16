import { describe, expect, it } from 'vitest';
import {
    ALERTS_ONLY_LOGGED, AUTO_RENEWAL_APPROVAL_WARNING, FEATURE_FLAGS_INTRO, FEATURE_FLAG_TITLES, alertDeliveryWarning, autoRenewalApprovalWarning,
    certPolicySummary, complianceScanSummary, featureFlagTitle, httpsModeLabel,
} from '@adminui/pages/settingsText';

const words = (text: string): number => text.trim().split(/\s+/).length;

describe('the HTTPS mode', () => {
    it('is said in plain words', () => {
        expect(httpsModeLabel('SelfIssued')).toBe('Self-issued');
        expect(httpsModeLabel('Custom')).toBe('Your own certificate');
        expect(httpsModeLabel('Pending')).toContain('not issued yet');
        expect(httpsModeLabel('Other')).toBe('Other');
        expect(httpsModeLabel(undefined)).toBe('Not reported');
    });
});

describe('the Certificate Policy and Compliance Scan summaries', () => {
    it('say Post-quantum only while PQC Only is on, and the RSA minimum otherwise', () => {
        expect(certPolicySummary({ enabled: true, minRsaKeySize: 3072 }, false)).toBe('Min RSA 3072');
        expect(certPolicySummary({ enabled: true }, false)).toBe('Min RSA 2048');
        expect(certPolicySummary({ enabled: true, minRsaKeySize: 3072 }, true)).toBe('Post-quantum only');
        expect(complianceScanSummary({ enabled: true, minRsaKeySize: 2048 }, true)).toBe('Post-quantum only');
        expect(complianceScanSummary({ enabled: true, minRsaKeySize: 4096 }, false)).toBe('Min RSA 4096');
    });

    it('say Disabled for a switched-off section, PQC Only or not', () => {
        expect(certPolicySummary({ enabled: false }, true)).toBe('Disabled');
        expect(complianceScanSummary(null, false)).toBe('Disabled');
    });
});

describe('the auto-renewal approval warning', () => {
    it('shows when the form would issue renewals without approval and the saved settings did not', () => {
        expect(autoRenewalApprovalWarning({ enabled: false, autoApprove: true }, { enabled: true, autoApprove: true })).toBe(AUTO_RENEWAL_APPROVAL_WARNING);
        expect(autoRenewalApprovalWarning({ enabled: true, autoApprove: false }, { enabled: true, autoApprove: true })).toBe(AUTO_RENEWAL_APPROVAL_WARNING);
        expect(autoRenewalApprovalWarning(null, { enabled: true, autoApprove: true })).toBe(AUTO_RENEWAL_APPROVAL_WARNING);
    });

    it('stays quiet when nothing changes that, or when either switch is off', () => {
        expect(autoRenewalApprovalWarning({ enabled: true, autoApprove: true }, { enabled: true, autoApprove: true })).toBeNull();
        expect(autoRenewalApprovalWarning({ enabled: false, autoApprove: true }, { enabled: false, autoApprove: true })).toBeNull();
        expect(autoRenewalApprovalWarning({ enabled: false, autoApprove: false }, { enabled: true, autoApprove: false })).toBeNull();
    });

    it('is a 20 to 40 word notice', () => {
        expect(words(AUTO_RENEWAL_APPROVAL_WARNING)).toBeGreaterThanOrEqual(20);
        expect(words(AUTO_RENEWAL_APPROVAL_WARNING)).toBeLessThanOrEqual(40);
    });
});

describe('the alert delivery check', () => {
    const mail = { enabled: true, adminRecipients: 'ops@example.com' };

    it('warns when alerts are on and neither mail with a recipient nor webhooks are', () => {
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: false, adminRecipients: 'ops@example.com' }, webhook: { enabled: false } })).toBe(ALERTS_ONLY_LOGGED);
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: true, adminRecipients: '' }, webhook: { enabled: false } })).toBe(ALERTS_ONLY_LOGGED);
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: true, adminRecipients: [' '] } })).toBe(ALERTS_ONLY_LOGGED);
        expect(alertDeliveryWarning({ alert: { enabled: true } })).toBe(ALERTS_ONLY_LOGGED);
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: false }, webhook: { enabled: true, endpoints: [] } })).toBe(ALERTS_ONLY_LOGGED);
    });

    it('is quiet when mail or webhooks can carry an alert, or alerts are off', () => {
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: mail, webhook: { enabled: false } })).toBeNull();
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: true, adminRecipients: ['a@example.com'] } })).toBeNull();
        expect(alertDeliveryWarning({ alert: { enabled: true }, email: { enabled: false }, webhook: { enabled: true } })).toBeNull();
        expect(alertDeliveryWarning({ alert: { enabled: false }, email: { enabled: false }, webhook: { enabled: false } })).toBeNull();
        expect(alertDeliveryWarning(null)).toBeNull();
    });

    it('is a 20 to 40 word notice that says the alerts are only logged', () => {
        expect(ALERTS_ONLY_LOGGED).toContain('only written to the log');
        expect(words(ALERTS_ONLY_LOGGED)).toBeGreaterThanOrEqual(20);
        expect(words(ALERTS_ONLY_LOGGED)).toBeLessThanOrEqual(40);
    });
});

describe('the feature flags', () => {
    it('are titled by plain names, with the stored key kept for any flag the console does not know', () => {
        expect(featureFlagTitle('MSAE.Enabled')).toBe('Windows autoenrollment');
        expect(featureFlagTitle('Metrics.Enabled')).toBe('Prometheus metrics');
        expect(featureFlagTitle('Syslog.Enabled')).toBe('Syslog forwarding');
        expect(featureFlagTitle('EventLog.Enabled')).toBe('Windows Event Log');
        expect(featureFlagTitle('Future.Enabled')).toBe('Future.Enabled');
        expect(Object.values(FEATURE_FLAG_TITLES).sort()).toEqual(
            ['ACME', 'CMP', 'CRL', 'EST', 'OCSP', 'Prometheus metrics', 'SCEP', 'Syslog forwarding', 'Windows Event Log', 'Windows autoenrollment'].sort());
    });

    it('have an introduction that does not say every change is live', () => {
        expect(FEATURE_FLAGS_INTRO).toContain('Restart');
        expect(FEATURE_FLAGS_INTRO).not.toMatch(/no restart required/i);
    });
});
