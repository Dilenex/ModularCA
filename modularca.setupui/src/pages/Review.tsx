import React, { useState } from 'react';
import type { OrganizationData } from './Organization';
import type { RootCaData } from './RootCaConfig';
import type { AdminAccountData } from './AdminAccount';
import type { SecurityData } from './SecurityFeatures';
import { EST_AFTER_SETUP_NOTE, cmpAfterSetupNote } from './protocolNotes';
import type { NetworkData } from './NetworkAdvanced';
import type { WebTlsCertificateData } from './WebTlsCertificate';
import { getCsrfToken } from '../utils/csrf';
import { fetchWithCsrfRetry } from '@shared/csrf';
import { COMPOSITE_CA_WARNING } from '@shared/compositeMlDsa';
import { POST_QUANTUM_ROOT_CONSOLE_WARNING, defaultKeyFamilyOf } from '@shared/keyFamily';
import { defaultKeyFamilySummary, qualifyPqcAlgorithm, rootKeyRequest, rootKeySummary, showsConsoleCertificateWarning } from './rootKey';
import { consoleKeyNotice, pqcOnlySummary } from './pqcOnlySetup';
import {
    ISSUING_CA_SKIPPED_NOTICE, type IssuingCaData, caLabelFor, issuingCaRequest, issuingCaSizeWarning, refusalStep,
    rootCertificateUrl, scepKeyNotice, trustRootNotice, validityClampNotice,
} from './issuingCa';
import { isPostQuantumRoot } from './rootKey';
import { ROOT_FINGERPRINT_NOTE, rootFingerprintFrom } from './rootFingerprint';
import { RESTORE_SECRETS_NOTICE } from './restoreSecrets';

interface DatabaseConfig {
    rootHost: string;
    rootPort: number;
    rootUsername: string;
    rootPassword: string;
    appDatabase: string;
    appUsername: string;
    auditDatabase: string;
    auditUsername: string;
    sslMode: string;
    wipeAuditDatabase: boolean;
}

interface ReviewProps {
    database: DatabaseConfig;
    organization: OrganizationData;
    rootCa: RootCaData;
    issuingCa: IssuingCaData;
    /** Opens the root or the Issuing CA step, offered when setup refuses something there. */
    onEditStep?: (step: 'rootCa' | 'issuingCa') => void;
    admin: AdminAccountData;
    security: SecurityData;
    network: NetworkData;
    webTlsCertificate: WebTlsCertificateData;
    /** KC-11: one-time setup token to include in the X-Setup-Token header. */
    setupToken?: string;
    /**
     * Invoked once initialize succeeds so the parent wizard can
     * scrub the cleartext database superuser password and admin password from React state.
     */
    onClearSecrets?: () => void;
}


const Review: React.FC<ReviewProps> = ({ database, organization, rootCa, issuingCa, onEditStep, admin, security, network, webTlsCertificate, setupToken, onClearSecrets }) => {
    const [submitting, setSubmitting] = useState(false);
    const [success, setSuccess] = useState(false);
    const [error, setError] = useState<string | null>(null);
    // What the server says it made; the wizard's own values stand in when the answer lacks them.
    const [made, setMade] = useState<{ rootCaName: string; rootCaLabel: string; rootFingerprint: string | null; issuingCaCreated: boolean } | null>(null);
    const [fingerprintCopied, setFingerprintCopied] = useState(false);

    // Mirrors SystemConfig.HttpsConfig.GetPublicHttpsBaseUrl / GetPublicHttpBaseUrl: the public
    // port falls back to the listener port when unset, and the scheme's default port is omitted.
    // Kept in step with the server by construction — if those rules change, this preview is wrong
    // and the operator is the one who finds out, so it is worth checking both together.
    const httpsPublicPort = network.httpsPublicPort ?? network.httpsBindPort;
    const httpPublicPort = network.httpPublicPort ?? network.httpPort;
    const domain = network.publicDomain.trim();
    const httpsBaseUrl = httpsPublicPort === 443 ? `https://${domain}` : `https://${domain}:${httpsPublicPort}`;
    const httpBaseUrl = httpPublicPort === 80 ? `http://${domain}` : `http://${domain}:${httpPublicPort}`;
    const portsProxied =
        httpsPublicPort !== network.httpsBindPort || httpPublicPort !== network.httpPort;

    const rootKey = rootKeySummary(rootCa.keyAlgorithm, rootCa.keySize || '');
    const issuingKey = rootKeySummary(issuingCa.keyAlgorithm, issuingCa.keySize || '');
    const issuingClamp = validityClampNotice(issuingCa.validityYears, rootCa.validityYears);
    const issuingSizeWarning = issuingCaSizeWarning(issuingCa.keyAlgorithm);
    const scepNotice = scepKeyNotice(security.enableScep, rootCa.pqcOnly, rootCa.keyAlgorithm, issuingCa);
    const issuerName = issuingCa.create ? issuingCa.commonName.trim() : rootCa.commonName.trim();
    const fixStep = error ? refusalStep(error) : null;

    const enabledFeatures = [
        security.enableCrl && 'CRL',
        security.enableOcsp && 'OCSP',
        security.enableAcme && 'ACME',
        security.enableEst && 'EST',
        security.enableScep && 'SCEP',
        security.enableCmp && 'CMP',
        security.enableMsae && 'MSAE',
    ].filter(Boolean);

    const handleInitialize = async () => {
        setSubmitting(true);
        setError(null);

        const payload = {
            // PQC Only for the whole instance from setup; the server refuses what the mode refuses.
            pqcOnly: rootCa.pqcOnly,
            organization: {
                name: organization.orgName.trim(),
                description: organization.orgDescription.trim() || undefined,
            },
            rootCa: {
                commonName: rootCa.commonName.trim(),
                organization: organization.orgName.trim(),
                organizationalUnit: rootCa.organizationalUnit.trim() || undefined,
                locality: rootCa.locality.trim() || undefined,
                state: rootCa.state.trim() || undefined,
                country: rootCa.country.trim() || undefined,
                // #38/#39: the raw size string so SLH-DSA variants (128f/128s/etc) and
                // Ed25519 (no parameter → null) round-trip faithfully. The backend DTO
                // is string? and parses this via SetupKeySizeParser. A Composite ML-DSA
                // root goes as its product name with no size.
                ...rootKeyRequest(rootCa.keyAlgorithm, rootCa.keySize || ''),
                // Carried into CertPolicy.DefaultKeyFamily at the end of setup.
                defaultKeyFamily: defaultKeyFamilyOf(rootCa.defaultKeyFamily),
                validityYears: rootCa.validityYears,
            },
            // Cleared, only create: false goes, and the root signs as it always has.
            issuingCa: issuingCaRequest(issuingCa),
            admin: {
                username: admin.username.trim(),
                email: admin.email.trim() || undefined,
                password: admin.password,
                // Decides whether key ceremonies start on; the server refuses a request without it.
                multipleAdministrators: admin.multipleAdministrators,
            },
            features: {
                enableCrl: security.enableCrl,
                enableOcsp: security.enableOcsp,
                enableAcme: security.enableAcme,
                acmeAllowPrivateAddressValidation: security.enableAcme && security.acmeAllowPrivateAddressValidation,
                enableEst: security.enableEst,
                enableScep: security.enableScep,
                enableCmp: security.enableCmp,
                enableMsae: security.enableMsae,
            },
            security: {
                maxFailedLoginAttempts: security.maxFailedLoginAttempts,
                lockoutMinutes: security.lockoutMinutes,
                swaggerEnabled: security.swaggerEnabled,
                webAuthnEnabled: security.webAuthnEnabled,
                backupEnabled: security.backupEnabled,
                backupSchedule: security.backupSchedule.trim(),
            },
            network: {
                // Public-host fields (publicDomain, httpPort, httpsPort, *PublicPort) are
                // canonical here. SetupWebTlsCertificate carries cert-intrinsic fields only
                // (subject, SANs, key, validity) — bootstrap reads transport from request.Network.
                listenAddress: network.listenAddress.trim(),
                mtlsEnabled: network.mtlsEnabled,
                mtlsAuthSubdomain: network.mtlsAuthSubdomain.trim() || undefined,
                backupOutputPath: network.backupOutputPath.trim(),
                backupRetentionCount: network.backupRetentionCount,
                logLevel: network.logLevel,
                logRetentionDays: network.logRetentionDays,
                publicDomain: network.publicDomain.trim() || null,
                httpPort: network.httpPort,
                httpsPort: network.httpsBindPort,
                httpPublicPort: network.httpPublicPort,
                httpsPublicPort: network.httpsPublicPort,
            },
            webTlsCertificate: {
                commonName: webTlsCertificate.commonName.trim(),
                // O and OU are operator-supplied via the Web TLS step. Empty strings flow
                // through; the backend's rules for the console certificate treat them as
                // Optional and skips emitting empty RDNs into the issued cert. This replaces
                // the previous DTO-default workaround where omission silently inserted
                // "ModularCA" / "IT" into every operator's cert.
                organization: webTlsCertificate.organization.trim(),
                organizationalUnit: webTlsCertificate.organizationalUnit.trim(),
                locality: webTlsCertificate.locality.trim(),
                state: webTlsCertificate.state.trim(),
                country: webTlsCertificate.country.trim().toUpperCase(),
                sans: webTlsCertificate.sans.map(s => s.trim()).filter(Boolean),
                validityDays: webTlsCertificate.validityDays,
                keyAlgorithm: qualifyPqcAlgorithm(webTlsCertificate.keyAlgorithm, webTlsCertificate.keySize),
                keySize: parseInt(webTlsCertificate.keySize) || 256,
            },
            database: {
                rootHost: database.rootHost,
                rootPort: database.rootPort,
                rootUsername: database.rootUsername,
                rootPassword: database.rootPassword,
                appDatabase: database.appDatabase,
                appUsername: database.appUsername,
                auditDatabase: database.auditDatabase,
                auditUsername: database.auditUsername,
                sslMode: database.sslMode,
                wipeAuditDatabase: database.wipeAuditDatabase,
            },
        };

        try {
            const res = await fetchWithCsrfRetry('/api/v1/setup/initialize', () => {
                const headers: Record<string, string> = {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': getCsrfToken(),
                };
                // KC-11: include the one-time setup token
                if (setupToken) {
                    headers['X-Setup-Token'] = setupToken;
                }
                return { method: 'POST', headers, body: JSON.stringify(payload) };
            });

            if (!res.ok) {
                const body = await res.text();
                let message: string;
                try {
                    const parsed = JSON.parse(body);
                    message = parsed.message || parsed.error || parsed.title || body;
                } catch {
                    message = body || `HTTP ${res.status}`;
                }
                throw new Error(message);
            }

            let answer: { rootCaName?: unknown; rootCaLabel?: unknown; rootCaSha256Fingerprint?: unknown; issuingCaName?: unknown } = {};
            try {
                answer = await res.json();
            } catch {
                // The trust notice falls back to the wizard's own values.
            }
            setMade({
                rootCaName: typeof answer.rootCaName === 'string' && answer.rootCaName ? answer.rootCaName : rootCa.commonName.trim(),
                rootCaLabel: typeof answer.rootCaLabel === 'string' && answer.rootCaLabel ? answer.rootCaLabel : caLabelFor(rootCa.commonName.trim()),
                rootFingerprint: rootFingerprintFrom(answer.rootCaSha256Fingerprint),
                issuingCaCreated: 'issuingCaName' in answer ? typeof answer.issuingCaName === 'string' && answer.issuingCaName !== '' : issuingCa.create,
            });
            setSuccess(true);
            // Scrub the cleartext root + admin passwords from
            // wizard state immediately so they don't linger in heap until the
            // tab is closed.
            onClearSecrets?.();
        } catch (err) {
            setError(err instanceof Error ? err.message : 'An unexpected error occurred');
        } finally {
            setSubmitting(false);
        }
    };

    if (success) {
        const trustName = made?.rootCaName ?? rootCa.commonName.trim();
        const trustUrl = rootCertificateUrl(httpBaseUrl, network.httpPort, made?.rootCaLabel ?? caLabelFor(rootCa.commonName.trim()));
        const fingerprint = made?.rootFingerprint ?? null;
        const copyFingerprint = (fp: string) =>
            navigator.clipboard.writeText(fp).then(() => setFingerprintCopied(true)).catch(() => setFingerprintCopied(false));
        return (
            <div className="space-y-6 text-center">
                <div className="bg-ok-soft border border-ok/40 rounded-xl p-8">
                    <div className="flex justify-center mb-4">
                        <div className="w-16 h-16 bg-ok-soft rounded-full flex items-center justify-center">
                            <svg className="w-8 h-8 text-ok" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
                            </svg>
                        </div>
                    </div>
                    <h2 className="text-2xl font-bold text-ok mb-2">Setup Complete!</h2>
                    <p className="text-ok mb-1">ModularCA has been initialized successfully.</p>
                    <p className="text-sm text-ok">
                        Admin username: <span className="font-mono font-semibold">{admin.username}</span>
                    </p>
                </div>
                <div id="trustRootNotice" role="note" className="bg-info-soft border border-info/40 rounded-lg p-4 text-left">
                    <p className="text-sm text-info">{trustRootNotice(trustName, made?.issuingCaCreated ?? issuingCa.create)}</p>
                    {trustUrl && (
                        <a href={trustUrl} className="inline-block mt-2 text-sm text-accent-ink underline hover:no-underline data-mono break-all">
                            {trustUrl}
                        </a>
                    )}
                    {fingerprint && (
                        <div id="rootFingerprint" className="mt-3 bg-ground border border-line rounded p-3 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-ink">SHA-256 fingerprint</span>
                                <button type="button" onClick={() => copyFingerprint(fingerprint)} className="px-2 py-0.5 text-[11px] bg-sunken text-ink rounded hover:bg-hover transition-colors">
                                    {fingerprintCopied ? 'Copied' : 'Copy'}
                                </button>
                            </div>
                            <code className="block data-mono text-ink break-all select-all">{fingerprint}</code>
                            <p className="text-[11px] text-ink-muted">{ROOT_FINGERPRINT_NOTE}</p>
                        </div>
                    )}
                </div>
                <div id="restoreSecretsNotice" role="note" className="bg-warn-soft border border-warn/40 rounded-lg p-4 text-left">
                    <p className="text-sm text-warn">{RESTORE_SECRETS_NOTICE}</p>
                </div>
                <div className="bg-warn-soft border border-warn/40 rounded-lg p-4">
                    <p className="text-warn font-medium">The server is restarting out of setup mode.</p>
                    <p className="text-sm text-warn mt-1">
                        This may take a few moments. If the login page does not load, wait a few seconds and try again.
                        If the server does not restart automatically, you may need to restart it manually.
                    </p>
                </div>
                <a
                    href="/login"
                    className="inline-block px-8 py-3 bg-accent hover:bg-accent-hover text-on-accent font-medium rounded-lg transition-colors"
                >
                    Go to Login
                </a>
            </div>
        );
    }

    return (
        <div className="space-y-6">
            <div>
                <h2 className="text-2xl font-bold text-ink">Review Configuration</h2>
                <p className="text-ink-muted mt-1">
                    Review your settings before initializing ModularCA.
                </p>
            </div>

            {/* Organization */}
            <SummaryCard title="Organization">
                <SummaryRow label="Name" value={organization.orgName} />
                {organization.orgDescription && <SummaryRow label="Description" value={organization.orgDescription} />}
            </SummaryCard>

            {/* Root CA */}
            <SummaryCard title="Root CA">
                <SummaryRow label="Common Name" value={rootCa.commonName} />
                <SummaryRow label="Organization" value={organization.orgName} />
                {rootCa.organizationalUnit && <SummaryRow label="Organizational Unit" value={rootCa.organizationalUnit} />}
                {rootCa.locality && <SummaryRow label="Location" value={rootCa.locality} />}
                {rootCa.state && <SummaryRow label="State" value={rootCa.state} />}
                {rootCa.country && <SummaryRow label="Country" value={rootCa.country} />}
                <SummaryRow label="Key Algorithm" value={rootKey.experimental ? `${rootKey.algorithm}, experimental` : rootKey.algorithm} />
                {rootKey.keySize && <SummaryRow label="Key Size" value={rootKey.keySize} />}
                <SummaryRow label="Validity" value={`${rootCa.validityYears} years`} />
                <SummaryRow label="Default Key Family" value={defaultKeyFamilySummary(rootCa.defaultKeyFamily)} />
                <SummaryRow label="PQC Only" value={pqcOnlySummary(rootCa.pqcOnly)} />
                {rootKey.experimental && <p role="note" className="text-xs text-warn pt-1">{COMPOSITE_CA_WARNING}</p>}
                {showsConsoleCertificateWarning(rootCa.keyAlgorithm, rootCa.defaultKeyFamily) && (
                    <p id="reviewConsoleCertificateWarning" role="note" className="text-xs text-warn pt-1">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</p>
                )}
            </SummaryCard>

            {/* Issuing CA */}
            <SummaryCard title="Issuing CA">
                {issuingCa.create ? (
                    <>
                        <SummaryRow label="Common Name" value={issuingCa.commonName.trim()} />
                        <SummaryRow label="Label" value={caLabelFor(issuingCa.commonName.trim())} />
                        <SummaryRow label="Issued By" value={rootCa.commonName.trim()} />
                        <SummaryRow label="Key Algorithm" value={issuingKey.experimental ? `${issuingKey.algorithm}, experimental` : issuingKey.algorithm} />
                        {issuingKey.keySize && <SummaryRow label="Key Size" value={issuingKey.keySize} />}
                        <SummaryRow label="Validity" value={`${issuingCa.validityYears} years`} />
                        <SummaryRow label="Signs" value="The console's certificate; the default CA for new certificates and enrollment" />
                        {issuingClamp && <p role="note" className="text-xs text-info pt-1">{issuingClamp}</p>}
                        {issuingKey.experimental && <p role="note" className="text-xs text-warn pt-1">{COMPOSITE_CA_WARNING}</p>}
                        {issuingSizeWarning && <p role="note" className="text-xs text-warn pt-1">{issuingSizeWarning}</p>}
                        {isPostQuantumRoot(issuingCa.keyAlgorithm) && !showsConsoleCertificateWarning(rootCa.keyAlgorithm, rootCa.defaultKeyFamily) && (
                            <p role="note" className="text-xs text-warn pt-1">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</p>
                        )}
                    </>
                ) : (
                    <>
                        <SummaryRow label="Create" value="No" />
                        <p id="reviewIssuingCaSkipped" role="note" className="text-xs text-info pt-1">{ISSUING_CA_SKIPPED_NOTICE}</p>
                    </>
                )}
            </SummaryCard>

            {/* Admin Account */}
            <SummaryCard title="Admin Account">
                <SummaryRow label="Username" value={admin.username} />
                {admin.email && <SummaryRow label="Email" value={admin.email} />}
                <SummaryRow label="Password" value={"*".repeat(12)} />
                <SummaryRow label="Administrators" value={admin.multipleAdministrators ? 'Several people' : 'Just me'} />
                <SummaryRow
                    label="Key Ceremonies"
                    value={admin.multipleAdministrators
                        ? 'On: a second administrator approves CA changes'
                        : 'Off: turn on in Settings once a second administrator exists'}
                />
                <SummaryRow
                    label="Self-Approval"
                    value={admin.multipleAdministrators
                        ? 'Off: certificate requests need another approver'
                        : 'On: you may approve your own certificate requests'}
                />
            </SummaryCard>

            {/* Security & Features */}
            <SummaryCard title="Security &amp; Features">
                <SummaryRow label="Enabled Protocols" value={enabledFeatures.length > 0 ? enabledFeatures.join(', ') : 'None'} />
                {security.enableEst && <p role="note" className="text-xs text-warn pt-1">{EST_AFTER_SETUP_NOTE}</p>}
                {security.enableCmp && <p role="note" className="text-xs text-warn pt-1">{cmpAfterSetupNote(issuingCa.create)}</p>}
                {scepNotice && <p role="note" className="text-xs text-info pt-1">{scepNotice}</p>}
                {security.enableAcme && (
                    <SummaryRow
                        label="ACME Clients"
                        value={security.acmeAllowPrivateAddressValidation
                            ? 'Private network: HTTP-01 may reach private addresses'
                            : 'Public addresses: HTTP-01 refuses private addresses'}
                    />
                )}
                <SummaryRow label="Max Failed Logins" value={String(security.maxFailedLoginAttempts)} />
                <SummaryRow label="Lockout Duration" value={`${security.lockoutMinutes} min`} />
                <SummaryRow label="Swagger UI" value={security.swaggerEnabled ? 'Enabled' : 'Disabled'} />
                <SummaryRow label="WebAuthn" value={security.webAuthnEnabled ? 'Enabled' : 'Disabled'} />
                <SummaryRow label="Backup" value={security.backupEnabled ? 'Enabled' : 'Disabled'} />
                <SummaryRow label="Backup Schedule" value={security.backupSchedule} />
            </SummaryCard>

            {/* Network */}
            <SummaryCard title="Network">
                <SummaryRow label="Public Domain" value={network.publicDomain || '(auto-detect)'} />
                <SummaryRow label="HTTPS Bind Port" value={String(network.httpsBindPort)} />
                <SummaryRow label="HTTP Port" value={String(network.httpPort)} />
                <SummaryRow label="Listen Address" value={network.listenAddress} />
                <SummaryRow label="mTLS Login" value={network.mtlsEnabled ? 'Enabled' : 'Disabled'} />
                {network.mtlsEnabled && network.mtlsAuthSubdomain && <SummaryRow label="mTLS Subdomain" value={network.mtlsAuthSubdomain} />}
                <SummaryRow label="Backup Path" value={network.backupOutputPath} />
                <SummaryRow label="Backup Retention" value={`${network.backupRetentionCount} copies`} />
                <SummaryRow label="Log Level" value={network.logLevel} />
                <SummaryRow label="Log Retention" value={`${network.logRetentionDays} days`} />
            </SummaryCard>

            {/* Certificate URLs — the whole reason the public ports exist.

                These are computed exactly as the server computes them (PublicPort ?? Port, with
                443/80 omitted), because the failure this card exists to prevent is invisible
                otherwise: the values get frozen into every certificate's CDP, AIA and OCSP
                extensions at issuance, and a wrong port there is not correctable afterwards
                without reissuing the whole hierarchy. Showing them at the point of decision is
                cheaper than any validation rule, because only the operator knows what the
                network in front of this box actually looks like. */}
            <SummaryCard title="URLs embedded in issued certificates">
                {network.publicDomain.trim() ? (
                    <>
                        <SummaryRow label="Management UI" value={httpsBaseUrl} />
                        <SummaryRow label="CRL / OCSP / AIA" value={httpBaseUrl} />
                        {portsProxied && (
                            <p className="text-xs text-warn mt-2">
                                Public ports differ from the listener ports, which assumes a proxy
                                forwards {network.httpsBindPort}&nbsp;&rarr;&nbsp;{httpsPublicPort} and{' '}
                                {network.httpPort}&nbsp;&rarr;&nbsp;{httpPublicPort}. If nothing does
                                that, clients will not reach these URLs.
                            </p>
                        )}
                    </>
                ) : (
                    <p className="text-xs text-warn">
                        No public domain set, so these URLs are derived at runtime from the request
                        host. Certificates issued before a public domain is configured may carry
                        addresses that clients outside this host cannot resolve.
                    </p>
                )}
            </SummaryCard>

            {/* Web TLS Certificate */}
            <SummaryCard title="Web TLS Certificate">
                <SummaryRow label="Common Name" value={webTlsCertificate.commonName} />
                {webTlsCertificate.organization && <SummaryRow label="Organization" value={webTlsCertificate.organization} />}
                {webTlsCertificate.organizationalUnit && <SummaryRow label="Organizational Unit" value={webTlsCertificate.organizationalUnit} />}
                {webTlsCertificate.locality && <SummaryRow label="Locality" value={webTlsCertificate.locality} />}
                {webTlsCertificate.state && <SummaryRow label="State" value={webTlsCertificate.state} />}
                {webTlsCertificate.country && <SummaryRow label="Country" value={webTlsCertificate.country} />}
                <SummaryRow label="SANs" value={webTlsCertificate.sans.length > 0 ? webTlsCertificate.sans.join(', ') : '(none)'} />
                <SummaryRow label="Validity" value={`${webTlsCertificate.validityDays} days`} />
                <SummaryRow label="Key" value={qualifyPqcAlgorithm(webTlsCertificate.keyAlgorithm, webTlsCertificate.keySize)} />
                <SummaryRow label="Signed By" value={issuingCa.create ? `${issuerName} (Issuing CA)` : `${issuerName} (root CA)`} />
                {rootCa.pqcOnly && (
                    <p id="reviewPqcOnlyConsoleNotice" role="note"
                        className={consoleKeyNotice(webTlsCertificate.keyAlgorithm, false).severity === 'warning' ? 'text-xs text-warn pt-1' : 'text-xs text-info pt-1'}>
                        {consoleKeyNotice(webTlsCertificate.keyAlgorithm, false).text}
                    </p>
                )}
            </SummaryCard>

            {/* Error banner */}
            {error && (
                <div role="alert" className="bg-crit-soft border border-crit/40 rounded-lg p-4">
                    <p className="text-sm text-crit">{error}</p>
                    <div className="flex flex-wrap gap-x-4 gap-y-2 mt-2">
                        {fixStep && onEditStep && (
                            <button
                                onClick={() => onEditStep(fixStep)}
                                className="text-sm text-crit font-medium underline hover:no-underline"
                            >
                                {fixStep === 'issuingCa' ? 'Change the Issuing CA' : 'Change the root CA'}
                            </button>
                        )}
                        <button
                            onClick={() => setError(null)}
                            className="text-sm text-crit underline hover:no-underline"
                        >
                            Try Again
                        </button>
                    </div>
                </div>
            )}

            {/* Initialize button */}
            <div className="pt-2">
                <button
                    onClick={handleInitialize}
                    disabled={submitting}
                    className="w-full py-3 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent font-semibold rounded-lg transition-colors flex items-center justify-center gap-2"
                >
                    {submitting && (
                        <svg className="animate-spin h-5 w-5 text-on-accent" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                        </svg>
                    )}
                    {submitting ? 'Initializing...' : 'Initialize ModularCA'}
                </button>
            </div>
        </div>
    );
};

const SummaryCard: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
    <div className="bg-ground border border-line rounded-lg overflow-hidden">
        <div className="px-4 py-2 bg-raised border-b border-line">
            <h3 className="text-sm font-semibold text-ink">{title}</h3>
        </div>
        <div className="px-4 py-3 space-y-2">
            {children}
        </div>
    </div>
);

const SummaryRow: React.FC<{ label: string; value: string }> = ({ label, value }) => (
    <div className="flex justify-between items-start text-sm gap-4">
        <span className="text-ink-muted shrink-0">{label}</span>
        <span className="text-ink text-right break-all">{value}</span>
    </div>
);

export default Review;
