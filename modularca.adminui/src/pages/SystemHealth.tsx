import { TourHeading } from '../components/tour/WalkthroughButton';
import React, { useState, useEffect, useCallback } from 'react';
import { Chevron } from '@shared/components/Chevron';
import { apiGet, getToken } from '../api/client';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { APP_VERSION } from '../version';
import type { CertificateLifecycleSummaryModel, InstanceModeStatus, ProtocolActivityModel } from '@shared/generated';
import { Link, useLocation } from 'react-router-dom';
import { OCSP_REFUSED_CONSEQUENCE, ocspRows, ocspStatus, type CaOcspRow } from './ocspReadiness';
import { protocolFindings, systemProfileFindings, type ProtocolFinding } from './protocolAdvisories';
import { sshKeyReadiness } from './sshKeyCustody';
import { sshCaKeyPath } from './sshPlaces';
import { caKeyFindings, sessionMaximumAdvice, type CaKeyFinding, type PasswordPolicyGuidance } from './tighterDefaults';
import { advisoryBadgeStatus, advisoryTitle } from './caLifecycle';
import { journalBadge, journalRefusedLinks, journalRestored, journalSummary, type JournalTone } from './journalHealth';
import { InstanceModeCard } from '../components/InstanceModeCard';
import { useScrollToHash } from '../hooks/useScrollToHash';
import { useTour } from '../components/tour/TourProvider';
import { PROTOCOL_ACTIVITY_HOURS, PROTOCOL_LABELS, protocolActivityPath, protocolActivityTiles, readProtocolActivity } from './protocolActivity';
import { listDate } from './listDisplay';
import { INSTANCE_MODE_CHANGED_EVENT, modeName } from './instanceMode';
import {
    NEEDS_ATTENTION_ANCHOR, PROTOCOL_ACTIVITY_ANCHOR, SYSTEM_STATUS_ANCHOR, attentionItems, backupView, cardOfHash, cardStates, certificateLine,
    crlLine, fetched, healthHeadline, healthyCards, keystoreFacts,
    type AttentionTone, type Fetched, type HealthCardId, type HealthHeadline, type HealthInputs, type AttentionItem,
} from './systemHealthModel';

function formatUptime(ms: number): string {
    const seconds = Math.floor(ms / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    const days = Math.floor(hours / 24);
    if (days > 0) return `${days}d ${hours % 24}h ${minutes % 60}m`;
    if (hours > 0) return `${hours}h ${minutes % 60}m`;
    return `${minutes}m ${seconds % 60}s`;
}

/* ─── Health Check Status Indicator ─── */
const HealthDot: React.FC<{ status: string }> = ({ status }) => {
    const color = status === 'healthy' ? 'bg-ok' : status === 'degraded' ? 'bg-warn' : 'bg-crit';
    return <span className={`inline-block w-2.5 h-2.5 rounded-full ${color}`} />;
};

const healthBadgeStatus = (status: string): 'active' | 'expired' | 'revoked' => {
    if (status === 'healthy') return 'active';
    if (status === 'degraded') return 'expired';
    return 'revoked';
};

// /health/ready is the full, authorized readiness payload — the bare /health is a
// minimal anonymous shim with no checks. It needs the bearer token and returns 503
// when degraded/unhealthy, so we read the JSON body of a 503 too (a degraded node still
// has a payload worth showing). Any other refusal is a failed read, never a status.
async function fetchHealthReady(): Promise<any> {
    const token = getToken();
    const res = await fetch('/health/ready', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok && res.status !== 503) throw new Error(`HTTP ${res.status}`);
    return res.json();
}

const Unavailable: React.FC<{ what: string; error: string }> = ({ what, error }) => (
    <div className="text-xs text-crit" role="status">Unavailable: could not load {what} ({error}).</div>
);

const Loading: React.FC = () => <div className="text-sm text-ink-muted">Loading...</div>;

/* ─── Health Checks Card ─── */
const HealthCheckCard: React.FC<{ health: Fetched<any> | null; checkedAt: number; onRefresh: () => void }> = ({ health, checkedAt, onRefresh }) => {
    const data = health?.ok ? health.value : null;
    const sshKeys = sshKeyReadiness(data?.checks?.signer?.sshKeys);

    // The signer's journal: its own row, because its states are more than healthy and degraded.
    const journal = data?.checks?.journal;
    const journalState = journalBadge(journal);
    const journalLine = journalSummary(journal);
    const journalLinks = [...journalRestored(journal), ...journalRefusedLinks(journal)];
    const journalDot: Record<JournalTone, string> = { ok: 'bg-ok', neutral: 'bg-ink-faint', info: 'bg-info', warn: 'bg-warn', crit: 'bg-crit' };
    const keystore = keystoreFacts(data?.checks?.keystore);

    const renderCheckRow = (label: string, check: any) => {
        if (!check) return null;
        const status = check.status || 'unknown';
        return (
            <div className="flex items-center gap-3 py-2 border-b border-line last:border-b-0">
                <HealthDot status={status} />
                <span className="text-sm text-ink min-w-[140px]">{label}</span>
                <StatusBadge status={healthBadgeStatus(status)} label={status} />
                {check.responseTimeMs !== undefined && (
                    <span className="text-xs text-ink-muted">{check.responseTimeMs}ms</span>
                )}
                {check.daysRemaining !== undefined && (
                    <span className={`text-xs ${check.daysRemaining <= 30 ? 'text-warn' : 'text-ink-muted'}`}>
                        {check.daysRemaining}d remaining
                    </span>
                )}
                {check.freeSpaceGb !== undefined && (
                    <span className="text-xs text-ink-muted">{check.freeSpaceGb} GB free</span>
                )}
                {check.error && (
                    <span className="text-xs text-crit truncate max-w-md" title={check.error}>{check.error}</span>
                )}
                {check.warning && (
                    <span className="text-xs text-warn truncate max-w-md" title={check.warning}>{check.warning}</span>
                )}
            </div>
        );
    };

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-ink">Health Checks</h2>
                <div className="flex items-center gap-3">
                    <span className="text-xs text-ink-muted">Auto-refresh 30s</span>
                    <button onClick={onRefresh} className="text-xs text-accent-ink hover:underline transition-colors">Refresh</button>
                </div>
            </div>

            {!health && <div className="text-sm text-ink-muted">Checking...</div>}
            {health && !health.ok && <Unavailable what="the readiness check (/health/ready)" error={health.error} />}

            {data && (
                <div className="space-y-1">
                    <div className="flex items-center gap-2 mb-2 text-xs text-ink-muted">
                        <span>The server reports</span>
                        <StatusBadge status={healthBadgeStatus(data.status)} label={data.status} />
                        {data.totalDurationMs !== undefined && <span>({Math.round(data.totalDurationMs)}ms)</span>}
                    </div>

                    {data.checks?.database && renderCheckRow('Database', data.checks.database)}
                    {data.checks?.auditDatabase && renderCheckRow('Audit Database', data.checks.auditDatabase)}
                    {data.checks?.keystore && renderCheckRow('Keystore', data.checks.keystore)}
                    {data.checks?.signer && renderCheckRow('Signer', data.checks.signer)}
                    {journalState && (
                        <div className="flex items-center gap-3 py-2 border-b border-line last:border-b-0">
                            <span className={`inline-block w-2.5 h-2.5 rounded-full ${journalDot[journalState.tone]}`} />
                            <span className="text-sm text-ink min-w-[140px]">Signer Journal</span>
                            <StatusBadge status={journalState.status} label={journalState.label} />
                            {journalState.hint && <span className="text-xs text-ink-muted">{journalState.hint}</span>}
                        </div>
                    )}
                    {data.checks?.tlsCertificate && renderCheckRow('TLS Certificate', data.checks.tlsCertificate)}
                    {data.checks?.diskSpace && renderCheckRow('Disk Space', data.checks.diskSpace)}

                    {/* TLS Certificate details */}
                    {data.checks?.tlsCertificate?.expiresAt && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs">
                            <span className="text-ink-muted">TLS Cert Expires: </span>
                            <span className={data.checks.tlsCertificate.daysRemaining <= 30 ? 'text-warn font-semibold' : 'text-ink'}>
                                {listDate(data.checks.tlsCertificate.expiresAt)}
                                {data.checks.tlsCertificate.daysRemaining <= 30 && ' -- Renew soon!'}
                            </span>
                        </div>
                    )}

                    {/* Signer details: the signer's own account of its state. Locked means nothing can be issued. */}
                    {data.checks?.signer?.unlocked !== undefined && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs space-y-1">
                            <div>
                                <span className="text-ink-muted">Signer: </span>
                                <span className={data.checks.signer.unlocked ? 'text-ink' : 'text-crit font-semibold'}>
                                    {data.checks.signer.unlocked
                                        ? `unlocked, ${data.checks.signer.keyCount} key(s) on the ${data.checks.signer.backend} backend`
                                        : 'locked -- the keystore did not unlock; enrollment answers 503 until it does'}
                                </span>
                            </div>
                            {sshKeys && (
                                <div>
                                    <span className="text-ink-muted">SSH CA keys: </span>
                                    <span className="text-ink">{sshKeys.summary}</span>
                                    {sshKeys.unknown > 0 && (
                                        <span className="text-ink-muted">; {sshKeys.unknown} could not be checked because the signer is locked or did not answer</span>
                                    )}
                                </div>
                            )}
                            {(journalLine || journalLinks.length > 0) && (
                                <div>
                                    <span className="text-ink-muted">Signer journal: </span>
                                    {journalLine && <span className="text-ink">{journalLine}</span>}
                                    {journalLinks.map((link, i) => (
                                        <React.Fragment key={link.to}>
                                            {(journalLine || i > 0) && <span className="text-ink-muted">; </span>}
                                            <Link to={link.to} className="text-accent-ink hover:underline">{link.text}</Link>
                                        </React.Fragment>
                                    ))}
                                </div>
                            )}
                            {sshKeys?.awaitingImport.map((k) => (
                                <div key={k.id} className="text-warn">
                                    Awaiting import: <Link to={sshCaKeyPath(k.id)} className="font-semibold hover:underline">{k.name}</Link>. {k.reason}
                                </div>
                            ))}
                            {sshKeys?.notHeld.map((k) => (
                                <div key={k.id} className="text-crit">
                                    Not held: <Link to={sshCaKeyPath(k.id)} className="font-semibold hover:underline">{k.name}</Link>. {k.reason}
                                </div>
                            ))}
                        </div>
                    )}

                    {/* Keystore details: each count says what it counts, and where the CAs are managed. */}
                    {keystore.length > 0 && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs space-y-1">
                            {keystore.map((f) => (
                                <div key={f.label}><span className="text-ink-muted">{f.label}: </span><span className="text-ink">{f.value}</span><span className="text-ink-muted">, {f.hint}</span></div>
                            ))}
                            <div className="text-ink-muted">The CAs are managed under <Link to="/authorities/manage" className="text-accent-ink hover:underline">Certificate Authorities</Link>.</div>
                            {data.checks.keystore.expiringCaCerts > 0 && (
                                <div className="text-warn">Warning: {data.checks.keystore.expiringCaCerts} CA cert(s) expiring within 30 days</div>
                            )}
                        </div>
                    )}

                    <div className="text-xs text-ink-muted mt-2">
                        Last checked: {new Date(checkedAt).toLocaleTimeString()}
                    </div>
                </div>
            )}
        </div>
    );
};

/* ─── System Status Card ─── */
const SystemStatusCard: React.FC<{ health: Fetched<any> | null; fetchedAt: number }> = ({ health, fetchedAt }) => {
    // Real server uptime: uptimeSeconds of the last /health/ready answer, ticked locally since then.
    const [now, setNow] = useState(Date.now());
    useEffect(() => {
        const interval = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(interval);
    }, []);

    const seconds = health?.ok && typeof health.value?.uptimeSeconds === 'number' ? health.value.uptimeSeconds : null;
    const uptime = seconds != null ? seconds * 1000 + (now - fetchedAt) : null;
    const uptimeError = !health ? null : !health.ok ? health.error : seconds == null ? 'readiness payload carried no uptime' : null;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">System Status</h2>
            <DetailField label="Application" value={`ModularCA v${APP_VERSION}`} />
            <DetailField label="Server Uptime" value={uptime != null ? formatUptime(uptime) : uptimeError ? `Unavailable: could not load /health/ready (${uptimeError})` : '—'} />
            <DetailField label="Current Time" value={new Date(now).toLocaleString()} />
        </div>
    );
};

/** A count tile is plain; amber is kept for a count that asks for action. */
const countTone = (attention: boolean) => attention ? 'bg-warn-soft text-warn border-warn/40' : 'bg-sunken text-ink border-line';

/* ─── Certificates line ─── */
const CertificatesLine: React.FC<{ certificates: Fetched<CertificateLifecycleSummaryModel> | null }> = ({ certificates }) => (
    <div className="bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs">
        <h2 className="text-sm font-semibold text-ink">Certificates</h2>
        {!certificates && <span className="text-ink-muted">Loading...</span>}
        {certificates && !certificates.ok && <Unavailable what="the certificate counts" error={certificates.error} />}
        {certificates?.ok && (
            <span className={certificates.value.inExpiryWarning > 0 ? 'text-warn' : 'text-ink'}>{certificateLine(certificates.value)}</span>
        )}
        <span className="text-ink-muted">End-entity certificates this instance issued.</span>
        <Link to="/intel/inventory" className="text-accent-ink hover:underline">Certificate Inventory</Link>
    </div>
);

/* ─── Scheduler Status Card ─── */
const SchedulerStatusCard: React.FC<{ schedules: Fetched<any[]> | null; features: Fetched<any[]> | null }> = ({ schedules, features }) => {
    const featureList = features?.ok ? features.value : [];
    const enabledCount = featureList.filter((f) => f.enabled).length;
    const disabledCount = featureList.filter((f) => !f.enabled).length;
    const crl = schedules?.ok ? crlLine(schedules.value) : null;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Schedules and Features</h2>
            {(!schedules || !features) && <Loading />}
            <div className="space-y-2 text-xs">
                {schedules && !schedules.ok && <Unavailable what="CRL schedules" error={schedules.error} />}
                {crl && (
                    <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-ink">{crl.text}</span>
                        {crl.warn && <span className="text-warn">{crl.warn}.</span>}
                        <Link to="/schedules" className="text-accent-ink hover:underline">Schedules</Link>
                    </div>
                )}
                {features && !features.ok && <Unavailable what="feature flags" error={features.error} />}
                {features?.ok && (
                    <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-ink">{enabledCount} features on, {disabledCount} off.</span>
                        <Link to="/settings?tab=Features" className="text-accent-ink hover:underline">Settings</Link>
                    </div>
                )}
            </div>
        </div>
    );
};

/* ─── OCSP Responders Card ─── */
const OcspRespondersCard: React.FC<{ hierarchy: Fetched<any[]> | null }> = ({ hierarchy }) => {
    const rows: Fetched<CaOcspRow[]> | null = hierarchy && (hierarchy.ok ? { ok: true, value: ocspRows(hierarchy.value) } : hierarchy);

    const refusing = rows?.ok ? rows.value.filter((r) => r.problem) : [];

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">OCSP Responders</h2>
            {!rows && <Loading />}
            {rows && !rows.ok && <Unavailable what="OCSP responder state" error={rows.error} />}
            {rows?.ok && rows.value.length === 0 && <div className="text-sm text-ink-muted">No certificate authority serves OCSP.</div>}
            {rows?.ok && rows.value.length > 0 && (
                <div className="space-y-2">
                    {refusing.length > 0 && <p className="text-xs text-crit max-w-3xl">{OCSP_REFUSED_CONSEQUENCE}</p>}
                    {rows.value.map((r) => (
                        <div key={r.id} className="flex items-baseline gap-2 text-xs flex-wrap">
                            <StatusBadge {...ocspStatus(r)!} />
                            <Link to={`/authorities/manage/${encodeURIComponent(r.id)}`} className="text-ink hover:underline">{r.name}</Link>
                            {r.problem && <span className="text-ink-muted">{r.problem}</span>}
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

/* ─── Enrollment Protocols Card ─── */
const ProtocolFindingsCard: React.FC<{ hierarchy: Fetched<any[]> | null }> = ({ hierarchy }) => {
    const findings: Fetched<ProtocolFinding[]> | null = hierarchy && (hierarchy.ok ? { ok: true, value: protocolFindings(hierarchy.value) } : hierarchy);
    // Protocols that run, but issue under a profile the system keeps for its own certificates.
    const systemProfiles = hierarchy?.ok ? systemProfileFindings(hierarchy.value) : [];

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Enrollment Protocols</h2>
            {!findings && <Loading />}
            {findings && !findings.ok && <Unavailable what="protocol configurations" error={findings.error} />}
            {findings?.ok && findings.value.length === 0 && <div className={`text-sm text-ink-muted ${systemProfiles.length > 0 ? 'mb-3' : ''}`}>Every enabled protocol can run on its CA.</div>}
            {findings?.ok && findings.value.length > 0 && (
                <div className="space-y-2">
                    <p className="text-xs text-crit bg-crit-soft border border-crit/40 rounded px-3 py-2 max-w-3xl">
                        These protocols are switched on for a CA but cannot serve a request there, so every client is refused. Each line says why; fix it under <Link to="/authorities/protocols" className="underline hover:no-underline">Protocol Configuration</Link>, or turn the protocol off.
                    </p>
                    {findings.value.map((f) => (
                        <div key={`${f.caId}-${f.protocol}-${f.advisory.reason}`} className="flex items-baseline gap-2 text-xs flex-wrap">
                            <StatusBadge status="revoked" label="Cannot run" />
                            <span className="text-ink font-semibold">{f.protocol}</span>
                            <Link to={`/authorities/manage/${encodeURIComponent(f.caId)}`} className="text-ink hover:underline">{f.caName}</Link>
                            <span className="text-ink-muted">{f.advisory.message}</span>
                        </div>
                    ))}
                </div>
            )}
            {systemProfiles.length > 0 && (
                <div className={`space-y-2 ${findings?.ok && findings.value.length > 0 ? 'mt-4' : ''}`}>
                    <p className="text-xs text-warn max-w-3xl">
                        These protocols issue under a profile the system keeps for its own certificates, chosen before such a choice was refused. Choose a profile for end-entity certificates for each under <Link to="/authorities/protocols" className="underline hover:no-underline">Protocol Configuration</Link>.
                    </p>
                    {systemProfiles.map((f) => (
                        <div key={`${f.caId}-${f.protocol}-system-profile`} className="flex items-baseline gap-2 text-xs flex-wrap">
                            <StatusBadge status="held" label="System profile" />
                            <span className="text-ink font-semibold">{f.protocol}</span>
                            <Link to={`/authorities/manage/${encodeURIComponent(f.caId)}`} className="text-ink hover:underline">{f.caName}</Link>
                            <span className="text-ink-muted">{f.profileName}</span>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

/* ─── Protocol Activity Card ─── */
const ProtocolActivityCard: React.FC<{ activity: Fetched<ProtocolActivityModel> | null }> = ({ activity }) => (
    <div className="bg-raised border border-line rounded-lg p-4">
        <h2 className="text-sm font-semibold text-ink mb-3">Protocol Activity, last {PROTOCOL_ACTIVITY_HOURS} hours</h2>
        {!activity && <Loading />}
        {activity?.ok && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                {protocolActivityTiles(activity.value).map((p) => (
                    <Link key={p.label} to={p.to} title={`Open the ${p.label} audit records of the last ${PROTOCOL_ACTIVITY_HOURS} hours`}
                        className={`block rounded border p-3 text-center transition-colors hover:bg-hover ${countTone(false)}`}>
                        <div className="text-2xl font-bold">{p.count}</div>
                        <div className="text-xs mt-1">{p.label}</div>
                    </Link>
                ))}
            </div>
        )}
        {/* A failed load is reported as such, never as a count of zero, which would read as an idle protocol. */}
        {activity && !activity.ok && (
            <>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                    {PROTOCOL_LABELS.map((label) => (
                        <div key={label} className="rounded border border-dashed border-crit/40 bg-crit-soft p-3 text-center text-crit" title={activity.error}>
                            <div className="text-sm font-semibold">Unavailable</div>
                            <div className="text-xs mt-1">{label}</div>
                        </div>
                    ))}
                </div>
                <div className="mt-3">
                    <Unavailable what="protocol audit counts" error={activity.error} />
                </div>
            </>
        )}
    </div>
);

/* ─── Backups Card ─── */
const BackupsCard: React.FC<{ backups: Fetched<any> | null }> = ({ backups }) => {
    const view = backups?.ok ? backupView(backups.value) : null;
    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Backups</h2>
            {!backups && <Loading />}
            {backups && !backups.ok && <Unavailable what="the backup status" error={backups.error} />}
            {view && (
                <div className="space-y-2 text-xs">
                    <div className="flex items-center gap-2 flex-wrap">
                        <StatusBadge status={view.badge.status} label={view.badge.label} />
                        <span className="text-ink">{view.last}</span>
                        {view.count !== null && view.count > 0 && <span className="text-ink-muted">{view.count} {view.count === 1 ? 'archive' : 'archives'} kept.</span>}
                        <Link to="/backup" className="text-accent-ink hover:underline">Backup &amp; Restore</Link>
                    </div>
                    <p className="text-ink-muted max-w-3xl">{view.where}</p>
                    {view.issues.length > 0 && (
                        <ul className="bg-crit-soft border border-crit/40 rounded px-3 py-2 space-y-1 max-w-3xl">
                            {view.issues.map((issue, i) => (
                                <li key={i} className="text-xs text-crit">{issue}</li>
                            ))}
                        </ul>
                    )}
                </div>
            )}
        </div>
    );
};

/* ─── Security Baseline Card ─── */
/* The three sets of defaults a new install starts with (NIST SP 800-63B sessions and passwords,
   SP 800-57 CA keys), where this instance differs. An install made before 0.4.5 keeps what it has
   stored: this card says so and links to where the change is made; it changes nothing. */
const SecurityBaselineCard: React.FC<{
    hierarchy: Fetched<any[]> | null; securityPolicy: Fetched<any> | null; guidance: Fetched<PasswordPolicyGuidance> | null; sshKeys: Fetched<any[]> | null;
}> = ({ hierarchy, securityPolicy, guidance, sshKeys }) => {
    const loading = !hierarchy || !securityPolicy || !guidance || !sshKeys;
    const sessionAdvice = securityPolicy?.ok ? sessionMaximumAdvice(securityPolicy.value?.maxSessionLifetimeHours) : null;
    const passwordDifferences = guidance?.ok && !guidance.value.nist80063B.meets ? guidance.value.nist80063B.differences : [];
    const blocklistMissing = guidance?.ok && guidance.value.bundledBlocklist.inUse && !guidance.value.bundledBlocklist.available;
    const keys: CaKeyFinding[] = hierarchy?.ok ? caKeyFindings(hierarchy.value, sshKeys?.ok ? sshKeys.value : []) : [];
    const failed = [hierarchy, securityPolicy, guidance, sshKeys].some((r) => r && !r.ok);
    const nothing = !loading && !failed && !sessionAdvice && passwordDifferences.length === 0 && !blocklistMissing && keys.length === 0;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Security Baseline</h2>
            {loading && <Loading />}
            <div className="space-y-1 mb-2">
                {hierarchy && !hierarchy.ok && <Unavailable what="certificate authorities" error={hierarchy.error} />}
                {sshKeys && !sshKeys.ok && <Unavailable what="SSH CA keys" error={sshKeys.error} />}
                {securityPolicy && !securityPolicy.ok && <Unavailable what="the security policy" error={securityPolicy.error} />}
                {guidance && !guidance.ok && <Unavailable what="the password policy guidance" error={guidance.error} />}
            </div>
            {nothing && (
                <div className="text-sm text-ink-muted">
                    Session lifetime, password policy and CA keys are at the baseline a new install starts with (NIST SP 800-63B and SP 800-57), and no CA's certificate or key raises a notice.
                </div>
            )}
            {!loading && !nothing && (
                <div className="space-y-3 text-xs">
                    <p className="text-ink-muted max-w-3xl">
                        Where this instance differs from what a new install starts with, and what its CAs' certificates and keys have to say over time. Nothing here was changed by an upgrade: each setting is as it was stored, and each change is yours to make.
                    </p>
                    {sessionAdvice && (
                        <div>
                            <div className="text-ink font-semibold">Session lifetime</div>
                            <div className="text-ink-muted">{sessionAdvice} <Link to="/settings?tab=Security" className="text-ink underline hover:no-underline">Sessions in Settings</Link></div>
                        </div>
                    )}
                    {(passwordDifferences.length > 0 || blocklistMissing) && (
                        <div>
                            <div className="text-ink font-semibold">Password policy</div>
                            <ul className="list-disc pl-5 text-ink-muted space-y-0.5">
                                {passwordDifferences.map((d) => <li key={d}>{d}</li>)}
                                {blocklistMissing && guidance?.ok && <li className="text-warn">The bundled blocklist is on but {guidance.value.bundledBlocklist.fileName} was not found on this node, so nothing is checked against it.</li>}
                            </ul>
                            {passwordDifferences.length > 0 && (
                                <div className="text-ink-muted mt-1">The NIST SP 800-63B preset sets all of these in one action: <Link to="/settings?tab=Security" className="text-ink underline hover:no-underline">Password Policy in Settings</Link></div>
                            )}
                        </div>
                    )}
                    {keys.length > 0 && (
                        <div className="space-y-1">
                            <div className="text-ink font-semibold">CA keys and certificates</div>
                            {keys.map((f) => (
                                <div key={`${f.link}-${f.advisory.reason}`} className="flex items-baseline gap-2 flex-wrap">
                                    <StatusBadge status={advisoryBadgeStatus(f.advisory)} label={advisoryTitle(f.advisory)} />
                                    <Link to={f.link} className="text-ink hover:underline">{f.caName}</Link>
                                    <span className="text-ink-muted">{f.advisory.message}</span>
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            )}
        </div>
    );
};

/* ─── Needs attention ─── */
const TONE_BADGE: Record<AttentionTone, { status: 'revoked' | 'held' | 'disabled' | 'pending'; label: string }> = {
    crit: { status: 'revoked', label: 'Critical' },
    warn: { status: 'held', label: 'Warning' },
    unknown: { status: 'disabled', label: 'Not known' },
    notice: { status: 'pending', label: 'Notice' },
};

const HEADLINE_DOT: Record<HealthHeadline['tone'], string> = { ok: 'bg-ok', warn: 'bg-warn', crit: 'bg-crit', unknown: 'bg-ink-faint', loading: 'bg-ink-faint' };

const NeedsAttention: React.FC<{ headline: HealthHeadline; items: AttentionItem[]; ready: boolean }> = ({ headline, items, ready }) => (
    <div className="bg-raised border border-line rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-line flex items-center gap-2">
            <span className={`inline-block w-2.5 h-2.5 rounded-full ${HEADLINE_DOT[headline.tone]}`} aria-hidden="true" />
            <h2 className="text-lg font-bold text-ink">{headline.text}</h2>
        </div>
        {items.length === 0 && (
            <div className="px-4 py-3 text-sm text-ink-muted">{ready ? 'Nothing needs attention.' : 'Checking...'}</div>
        )}
        {items.length > 0 && (
            <ul>
                {items.map((item) => (
                    <li key={item.key} className="flex items-baseline gap-2 px-4 py-2 border-b border-line last:border-b-0 text-xs flex-wrap">
                        <StatusBadge {...TONE_BADGE[item.tone]} />
                        <span className="text-ink">{item.text}.</span>
                        <Link to={item.to} className="text-accent-ink hover:underline">{item.linkText}</Link>
                    </li>
                ))}
            </ul>
        )}
    </div>
);

/* ─── System Health Page ─── */
const SystemHealth: React.FC = () => {
    const [health, setHealth] = useState<Fetched<any> | null>(null);
    const [healthAt, setHealthAt] = useState(Date.now());
    const [backups, setBackups] = useState<Fetched<any> | null>(null);
    const [hierarchy, setHierarchy] = useState<Fetched<any[]> | null>(null);
    const [sshKeys, setSshKeys] = useState<Fetched<any[]> | null>(null);
    const [securityPolicy, setSecurityPolicy] = useState<Fetched<any> | null>(null);
    const [guidance, setGuidance] = useState<Fetched<PasswordPolicyGuidance> | null>(null);
    const [crlSchedules, setCrlSchedules] = useState<Fetched<any[]> | null>(null);
    const [features, setFeatures] = useState<Fetched<any[]> | null>(null);
    const [certificates, setCertificates] = useState<Fetched<CertificateLifecycleSummaryModel> | null>(null);
    const [activity, setActivity] = useState<Fetched<ProtocolActivityModel> | null>(null);
    const [mode, setMode] = useState<Fetched<InstanceModeStatus> | null>(null);

    const loadHealth = useCallback(() => {
        fetched(fetchHealthReady()).then((h) => { setHealth(h); setHealthAt(Date.now()); });
    }, []);
    const loadMode = useCallback(() => {
        fetched(apiGet<InstanceModeStatus>('/api/v1/admin/instance-mode', { toast: false })).then(setMode);
    }, []);

    useEffect(() => {
        loadHealth();
        const loadBackups = () => fetched(apiGet<any>('/api/v1/admin/backup/dr-status')).then(setBackups);
        loadBackups();
        const interval = setInterval(() => { loadHealth(); loadBackups(); }, 30000);
        return () => clearInterval(interval);
    }, [loadHealth]);

    useEffect(() => {
        loadMode();
        window.addEventListener(INSTANCE_MODE_CHANGED_EVENT, loadMode);
        return () => window.removeEventListener(INSTANCE_MODE_CHANGED_EVENT, loadMode);
    }, [loadMode]);

    useEffect(() => {
        const list = (d: any, ...keys: string[]): any[] => (Array.isArray(d) ? d : keys.map((k) => d?.[k]).find(Array.isArray) ?? []);
        // One read of the CA hierarchy feeds the OCSP, enrollment-protocol and CA key findings.
        fetched(apiGet<any[]>('/api/v1/admin/authorities/hierarchy').then((d) => list(d))).then(setHierarchy);
        fetched(apiGet<any[]>('/api/v1/admin/ssh/ca-keys', { toast: false }).then((d) => list(d))).then(setSshKeys);
        fetched(apiGet<any>('/api/v1/admin/security-policy', { toast: false })).then(setSecurityPolicy);
        fetched(apiGet<PasswordPolicyGuidance>('/api/v1/admin/password-policy/guidance', { toast: false })).then(setGuidance);
        fetched(apiGet<any>('/api/v1/admin/crl-schedules').then((d) => list(d, 'items', 'schedules'))).then(setCrlSchedules);
        fetched(apiGet<any>('/api/v1/admin/features').then((d) => list(d, 'items', 'features'))).then(setFeatures);
        // The server's counts over every certificate, not the first page of the list endpoint.
        fetched(apiGet<CertificateLifecycleSummaryModel>('/api/v1/admin/certificates/lifecycle-summary')).then(setCertificates);
        // A failed load is reported as such, never as a count of zero.
        fetched(apiGet<unknown>(protocolActivityPath()).then(readProtocolActivity)).then(setActivity);
    }, []);

    const inputs: HealthInputs = { health, hierarchy, sshKeys, securityPolicy, guidance, backups, crlSchedules, features, certificates, activity, mode };
    const items = attentionItems(inputs);
    const states = cardStates(inputs, items);
    const headline = healthHeadline(health, items);
    const ready = Object.values(inputs).every((read) => read !== null);

    // Cards with nothing to say fold into one line. It opens for a link that points into it and
    // while a walkthrough runs, so neither looks for a card that is not on the page.
    const { hash } = useLocation();
    const { active: touring } = useTour();
    const [healthyOpen, setHealthyOpen] = useState<boolean | null>(null);
    useEffect(() => setHealthyOpen(null), [hash]);
    const hashCard = cardOfHash(hash);
    const healthy = healthyCards(states);
    const healthyShown = healthyOpen ?? (touring || (hashCard !== null && states[hashCard] === 'healthy'));
    useScrollToHash(ready);

    // The mode stays at the top while it restricts anything, or while it cannot be read.
    const modeTop = mode !== null && (!mode.ok || modeName(mode.value.mode) !== 'full');
    const modeCard = <div data-tour="health-mode"><InstanceModeCard /></div>;

    const card = (id: HealthCardId) => {
        switch (id) {
            case 'checks': return <div key={id} id="health-checks" className="scroll-mt-4" data-tour="health-checks"><HealthCheckCard health={health} checkedAt={healthAt} onRefresh={loadHealth} /></div>;
            case 'ocsp': return <div key={id} id="ocsp-responders" className="scroll-mt-4" data-tour="health-ocsp"><OcspRespondersCard hierarchy={hierarchy} /></div>;
            case 'protocols': return <div key={id} id="enrollment-protocols" className="scroll-mt-4"><ProtocolFindingsCard hierarchy={hierarchy} /></div>;
            case 'baseline': return <div key={id} id="security-baseline" className="scroll-mt-4" data-tour="health-baseline"><SecurityBaselineCard hierarchy={hierarchy} securityPolicy={securityPolicy} guidance={guidance} sshKeys={sshKeys} /></div>;
            case 'backups': return <div key={id} id="backups" className="scroll-mt-4" data-tour="health-dr"><BackupsCard backups={backups} /></div>;
            case 'certificates': return <div key={id} id="certificate-statistics" className="scroll-mt-4"><CertificatesLine certificates={certificates} /></div>;
            case 'schedules': return <div key={id} id="schedules-and-features" className="scroll-mt-4"><SchedulerStatusCard schedules={crlSchedules} features={features} /></div>;
        }
    };
    const backupLine = backups?.ok ? backupView(backups.value).badge.label.toLowerCase() : null;

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <TourHeading title="System Health" tourId="admin-health" />
            <div id={NEEDS_ATTENTION_ANCHOR} className="scroll-mt-4" data-tour="health-attention">
                <NeedsAttention headline={headline} items={items} ready={ready} />
            </div>
            {modeTop && modeCard}

            {(Object.keys(states) as HealthCardId[]).filter((id) => states[id] !== 'healthy').map(card)}

            {healthy.length > 0 && (
                <div className="bg-raised border border-line rounded-lg overflow-hidden">
                    <button type="button" onClick={() => setHealthyOpen(!healthyShown)} aria-expanded={healthyShown}
                        className="w-full px-4 py-2.5 flex items-center gap-2 text-left hover:bg-hover transition-colors">
                        <span className="text-ink-muted text-xs"><Chevron open={healthyShown} className="w-3 h-3" /></span>
                        <StatusBadge status="active" label="Healthy" />
                        <span className="text-xs text-ink">
                            {healthy.map((c) => (c.id === 'backups' && backupLine ? `${c.label} (${backupLine}, kept on this host only)` : c.label)).join(', ')}
                        </span>
                    </button>
                    {healthyShown && <div className="p-4 border-t border-line space-y-4">{healthy.map((c) => card(c.id))}</div>}
                </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div id={SYSTEM_STATUS_ANCHOR} className="scroll-mt-4"><SystemStatusCard health={health} fetchedAt={healthAt} /></div>
                <div id={PROTOCOL_ACTIVITY_ANCHOR} className="scroll-mt-4"><ProtocolActivityCard activity={activity} /></div>
            </div>
            {!modeTop && modeCard}
        </div>
    );
};

export default SystemHealth;
