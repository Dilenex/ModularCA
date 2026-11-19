import { TourHeading } from '../components/tour/WalkthroughButton';
import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Chevron } from '@shared/components/Chevron';
import { apiGet, apiPost, apiPut, apiDelete, apiPostWithMfa, getToken } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { APP_VERSION } from '../version';
import { StepUpOps } from '@shared/generated';
import type { CertificateLifecycleSummaryModel } from '@shared/generated';
import { Link } from 'react-router-dom';
import { OCSP_REFUSED_CONSEQUENCE, ocspRows, ocspStatus, type CaOcspRow } from './ocspReadiness';
import { protocolFindings, systemProfileFindings, type ProtocolFinding } from './protocolAdvisories';
import { sshKeyReadiness } from './sshKeyCustody';
import { sshCaKeyPath } from './sshPlaces';
import { caKeyFindings, sessionMaximumAdvice, type CaKeyFinding, type PasswordPolicyGuidance } from './tighterDefaults';
import { advisoryBadgeStatus, advisoryTitle } from './caLifecycle';
import { journalBadge, journalRefusedLinks, journalRestored, journalSummary, type JournalTone } from './journalHealth';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function daysUntil(d: string): number {
    return Math.ceil((new Date(d).getTime() - Date.now()) / (1000 * 60 * 60 * 24));
}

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
// when degraded/unhealthy, so we read the JSON body regardless of status code (a
// degraded node still has a payload worth showing).
async function fetchHealthReady(): Promise<any> {
    const token = getToken();
    const res = await fetch('/health/ready', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    return res.json();
}

/* ─── Enhanced Health Check Card ─── */
const HealthCheckCard: React.FC = () => {
    const [health, setHealth] = useState<any>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [lastRefresh, setLastRefresh] = useState<Date>(new Date());

    const fetchHealth = () => {
        setLoading(true);
        fetchHealthReady()
            .then((data) => {
                setHealth(data);
                setError(null);
                setLastRefresh(new Date());
            })
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    };

    useEffect(() => {
        fetchHealth();
        const interval = setInterval(fetchHealth, 30000);
        return () => clearInterval(interval);
    }, []);

    const sshKeys = sshKeyReadiness(health?.checks?.signer?.sshKeys);

    // The signer's journal: its own row, because its states are more than healthy and degraded.
    const journal = health?.checks?.journal;
    const journalState = journalBadge(journal);
    const journalLine = journalSummary(journal);
    const journalLinks = [...journalRestored(journal), ...journalRefusedLinks(journal)];
    const journalDot: Record<JournalTone, string> = { ok: 'bg-ok', neutral: 'bg-ink-faint', info: 'bg-info', warn: 'bg-warn', crit: 'bg-crit' };

    const renderCheckRow = (label: string, check: any) => {
        if (!check) return null;
        const status = check.status || 'unknown';
        return (
            <div className="flex items-center gap-3 py-2 border-b border-line last:border-b-0">
                <HealthDot status={status} />
                <span className="text-sm text-ink min-w-[140px]">{label}</span>
                <StatusBadge status={healthBadgeStatus(status)} label={status} />
                {check.responseTimeMs !== undefined && (
                    <span className="text-xs text-ink-muted ml-auto">{check.responseTimeMs}ms</span>
                )}
                {check.daysRemaining !== undefined && (
                    <span className={`text-xs ml-auto ${check.daysRemaining <= 30 ? 'text-warn' : 'text-ink-muted'}`}>
                        {check.daysRemaining}d remaining
                    </span>
                )}
                {check.freeSpaceGb !== undefined && (
                    <span className="text-xs text-ink-muted ml-auto">{check.freeSpaceGb} GB free</span>
                )}
                {check.error && (
                    <span className="text-xs text-crit ml-auto truncate max-w-[200px]" title={check.error}>{check.error}</span>
                )}
                {check.warning && (
                    <span className="text-xs text-warn ml-auto truncate max-w-[200px]" title={check.warning}>{check.warning}</span>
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
                    <button onClick={fetchHealth} className="text-xs text-accent-ink hover:underline transition-colors">Refresh</button>
                </div>
            </div>

            {loading && !health && <div className="text-sm text-ink-muted">Checking...</div>}
            {error && !health && <InlineNotice notice={error} />}

            {health && (
                <div className="space-y-1">
                    <div className="flex items-center gap-2 mb-3">
                        <HealthDot status={health.status} />
                        <span className="text-lg font-bold text-ink capitalize">{health.status}</span>
                        {health.totalDurationMs !== undefined && (
                            <span className="text-xs text-ink-muted ml-2">({Math.round(health.totalDurationMs)}ms)</span>
                        )}
                    </div>

                    {health.checks?.database && renderCheckRow('Database', health.checks.database)}
                    {health.checks?.auditDatabase && renderCheckRow('Audit Database', health.checks.auditDatabase)}
                    {health.checks?.keystore && renderCheckRow('Keystore', health.checks.keystore)}
                    {health.checks?.signer && renderCheckRow('Signer', health.checks.signer)}
                    {journalState && (
                        <div className="flex items-center gap-3 py-2 border-b border-line last:border-b-0">
                            <span className={`inline-block w-2.5 h-2.5 rounded-full ${journalDot[journalState.tone]}`} />
                            <span className="text-sm text-ink min-w-[140px]">Signer Journal</span>
                            <StatusBadge status={journalState.status} label={journalState.label} />
                            {journalState.hint && <span className="text-xs text-ink-muted ml-auto">{journalState.hint}</span>}
                        </div>
                    )}
                    {health.checks?.tlsCertificate && renderCheckRow('TLS Certificate', health.checks.tlsCertificate)}
                    {health.checks?.diskSpace && renderCheckRow('Disk Space', health.checks.diskSpace)}

                    {/* TLS Certificate details */}
                    {health.checks?.tlsCertificate?.expiresAt && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs">
                            <span className="text-ink-muted">TLS Cert Expires: </span>
                            <span className={health.checks.tlsCertificate.daysRemaining <= 30 ? 'text-warn font-semibold' : 'text-ink'}>
                                {formatDate(health.checks.tlsCertificate.expiresAt)}
                                {health.checks.tlsCertificate.daysRemaining <= 30 && ' -- Renew soon!'}
                            </span>
                        </div>
                    )}

                    {/* Signer details: the signer's own account of its state. Locked means nothing can be issued. */}
                    {health.checks?.signer?.unlocked !== undefined && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs space-y-1">
                            <div>
                                <span className="text-ink-muted">Signer: </span>
                                <span className={health.checks.signer.unlocked ? 'text-ink' : 'text-crit font-semibold'}>
                                    {health.checks.signer.unlocked
                                        ? `unlocked, ${health.checks.signer.keyCount} key(s) on the ${health.checks.signer.backend} backend`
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

                    {/* Keystore details */}
                    {health.checks?.keystore?.caSigners !== undefined && (
                        <div className="mt-2 p-2 bg-sunken rounded text-xs space-y-1">
                            <div><span className="text-ink-muted">CA Signers: </span><span className="text-ink">{health.checks.keystore.caSigners}</span></div>
                            <div><span className="text-ink-muted">Trusted Certs: </span><span className="text-ink">{health.checks.keystore.trustedCerts}</span></div>
                            {health.checks.keystore.expiringCaCerts > 0 && (
                                <div className="text-warn">Warning: {health.checks.keystore.expiringCaCerts} CA cert(s) expiring within 30 days</div>
                            )}
                        </div>
                    )}

                    <div className="text-xs text-ink-muted mt-2">
                        Last checked: {lastRefresh.toLocaleTimeString()}
                    </div>
                </div>
            )}
        </div>
    );
};

/* ─── System Status Card ─── */
const SystemStatusCard: React.FC = () => {
    // Real server uptime: fetched once from /health/ready (uptimeSeconds at fetch
    // time), then ticked locally. Re-reads on mount, so a page refresh shows the
    // actual server uptime instead of restarting a page-local stopwatch.
    const [serverUptimeMs, setServerUptimeMs] = useState<number | null>(null);
    const [uptimeError, setUptimeError] = useState<string | null>(null);
    const [fetchedAt, setFetchedAt] = useState(Date.now());
    const [now, setNow] = useState(Date.now());

    useEffect(() => {
        let active = true;
        fetchHealthReady()
            .then((data) => {
                if (!active) return;
                if (typeof data?.uptimeSeconds === 'number') {
                    setServerUptimeMs(data.uptimeSeconds * 1000);
                    setFetchedAt(Date.now());
                } else {
                    setUptimeError('readiness payload carried no uptime');
                }
            })
            .catch((err: any) => { if (active) setUptimeError(err?.message || 'request failed'); });
        const interval = setInterval(() => setNow(Date.now()), 1000);
        return () => { active = false; clearInterval(interval); };
    }, []);

    const serverUptime = serverUptimeMs != null ? serverUptimeMs + (now - fetchedAt) : null;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">System Status</h2>
            <DetailField label="Application" value={`ModularCA v${APP_VERSION}`} />
            <DetailField label="Server Uptime" value={serverUptime != null ? formatUptime(serverUptime) : uptimeError ? `Unavailable: could not load /health/ready (${uptimeError})` : '—'} />
            <DetailField label="Current Time" value={new Date(now).toLocaleString()} />
        </div>
    );
};

/* ─── Certificate Statistics Card ─── */
const CertStatsCard: React.FC = () => {
    const [stats, setStats] = useState<{ total: number; active: number; revoked: number; expired: number; expiring: number } | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    useEffect(() => {
        // The server's counts over every certificate. Counting the rows of the list endpoint
        // counted its first page, so an instance with more than 25 certificates read "Total 25".
        apiGet<CertificateLifecycleSummaryModel>('/api/v1/admin/certificates/lifecycle-summary')
            .then((s) => setStats({ total: s.total, active: s.active, revoked: s.revoked, expired: s.expired, expiring: s.inExpiryWarning }))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, []);

    const statItems = stats ? [
        { label: 'Total', value: stats.total, color: 'bg-info-soft text-info border-info/40' },
        { label: 'Active', value: stats.active, color: 'bg-ok-soft text-ok border-ok/40' },
        { label: 'Revoked', value: stats.revoked, color: 'bg-crit-soft text-crit border-crit/40' },
        { label: 'Expired', value: stats.expired, color: 'bg-warn-soft text-warn border-warn/40' },
        { label: 'In expiry warning', value: stats.expiring, color: 'bg-warn-soft text-warn border-warn/40' },
    ] : [];

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Certificate Statistics</h2>
            {loading && <div className="text-sm text-ink-muted">Loading...</div>}
            {error && <InlineNotice notice={error} />}
            {stats && (
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                    {statItems.map((s) => (
                        <div key={s.label} className={`rounded border p-3 text-center ${s.color}`}>
                            <div className="text-2xl font-bold">{s.value}</div>
                            <div className="text-xs mt-1">{s.label}</div>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

/**
 * A fetch that failed, kept apart from a fetch that returned nothing. On the page whose job is
 * spotting broken subsystems, a dead endpoint must never read as "zero traffic" or "no
 * schedules"; the caller renders an explicit "Unavailable" state for it instead.
 */
type Fetched<T> = { ok: true; value: T } | { ok: false; error: string };

function fetched<T>(p: Promise<T>): Promise<Fetched<T>> {
    return p.then((value) => ({ ok: true as const, value })).catch((err: any) => ({ ok: false as const, error: err?.message || 'request failed' }));
}

const Unavailable: React.FC<{ what: string; error: string }> = ({ what, error }) => (
    <div className="text-xs text-crit" role="status">Unavailable: could not load {what} ({error}).</div>
);

/* ─── Scheduler Status Card ─── */
const SchedulerStatusCard: React.FC = () => {
    const [schedules, setSchedules] = useState<Fetched<any[]> | null>(null);
    const [features, setFeatures] = useState<Fetched<any[]> | null>(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        Promise.all([
            fetched(apiGet<any>('/api/v1/admin/crl-schedules').then((d) => (Array.isArray(d) ? d : (d.items || d.schedules || [])) as any[])),
            fetched(apiGet<any>('/api/v1/admin/features').then((d) => (Array.isArray(d) ? d : (d.items || d.features || [])) as any[])),
        ]).then(([s, f]) => {
            setSchedules(s);
            setFeatures(f);
        }).finally(() => setLoading(false));
    }, []);

    const featureList = features?.ok ? features.value : [];
    const enabledCount = featureList.filter((f) => f.enabled).length;
    const disabledCount = featureList.filter((f) => !f.enabled).length;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Scheduler Status</h2>
            {loading && <div className="text-sm text-ink-muted">Loading...</div>}
            {!loading && (
                <div className="space-y-3">
                    <div>
                        <span className="text-xs text-ink-muted">CRL Schedules</span>
                        {!schedules || !schedules.ok ? (
                            <div className="mt-1"><Unavailable what="CRL schedules" error={schedules?.error || 'no response'} /></div>
                        ) : schedules.value.length === 0 ? (
                            <div className="text-sm text-ink-muted mt-1">No CRL schedules</div>
                        ) : (
                            <div className="mt-1 space-y-1">
                                {schedules.value.map((s, i) => (
                                    <div key={i} className="flex items-center gap-2 text-xs">
                                        <StatusBadge status={s.enabled ? 'enabled' : 'disabled'} />
                                        <span className="text-ink">{s.name}</span>
                                        <span className="text-ink-muted ml-auto">Last: {formatDate(s.lastGenerated || s.lastRun)}</span>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>
                    <div className="border-t border-line pt-3">
                        <span className="text-xs text-ink-muted">Feature Flags Summary</span>
                        {!features || !features.ok ? (
                            <div className="mt-1"><Unavailable what="feature flags" error={features?.error || 'no response'} /></div>
                        ) : (
                            <div className="flex gap-3 mt-1">
                                <StatusBadge status="enabled" label={`${enabledCount} Enabled`} />
                                <StatusBadge status="disabled" label={`${disabledCount} Disabled`} />
                            </div>
                        )}
                    </div>
                </div>
            )}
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
            {!rows && <div className="text-sm text-ink-muted">Loading...</div>}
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
            {!findings && <div className="text-sm text-ink-muted">Loading...</div>}
            {findings && !findings.ok && <Unavailable what="protocol configurations" error={findings.error} />}
            {findings?.ok && findings.value.length === 0 && <div className={`text-sm text-ink-muted ${systemProfiles.length > 0 ? 'mb-3' : ''}`}>Every enabled protocol can run on its CA.</div>}
            {findings?.ok && findings.value.length > 0 && (
                <div className="space-y-2">
                    <p className="text-xs text-crit max-w-3xl">
                        These protocols are enabled on a CA they cannot run on, so no client can enroll through them there. Turn them off under <Link to="/authorities/protocols" className="underline hover:no-underline">Protocol Configuration</Link>, or serve them from another CA.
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
                        These protocols issue under a profile the system keeps for its own certificates, which a CA created after setup by an earlier build took by mistake. Choose a profile for end-entity certificates for each under <Link to="/authorities/protocols" className="underline hover:no-underline">Protocol Configuration</Link>.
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
const ProtocolActivityCard: React.FC = () => {
    type Counts = { est: Fetched<number>; scep: Fetched<number>; cmp: Fetched<number>; acme: Fetched<number>; msae: Fetched<number> };
    const [counts, setCounts] = useState<Counts | null>(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        // A failed audit endpoint is reported as such, never as a count of zero: on this page a
        // silent zero is indistinguishable from "the protocol is idle", which is the wrong answer.
        const fetchCount = (path: string): Promise<Fetched<number>> =>
            fetched(apiGet<any>(path).then((d) => {
                const items = Array.isArray(d) ? d : (d.items || d.entries || d.logs || []);
                return items.length as number;
            }));

        Promise.all([
            fetchCount('/api/v1/admin/audit/est?pageSize=100'),
            fetchCount('/api/v1/admin/audit/scep?pageSize=100'),
            fetchCount('/api/v1/admin/audit/cmp?pageSize=100'),
            fetchCount('/api/v1/admin/audit/acme?pageSize=100'),
            fetchCount('/api/v1/admin/audit/msae?pageSize=100'),
        ]).then(([est, scep, cmp, acme, msae]) => {
            setCounts({ est, scep, cmp, acme, msae });
        }).finally(() => setLoading(false));
    }, []);

    const protocols = counts ? [
        { label: 'EST', value: counts.est, color: 'bg-series-2/10 text-series-2 border-series-2/40' },
        { label: 'SCEP', value: counts.scep, color: 'bg-series-4/10 text-series-4 border-series-4/40' },
        { label: 'CMP', value: counts.cmp, color: 'bg-series-1/10 text-series-1 border-series-1/40' },
        { label: 'ACME', value: counts.acme, color: 'bg-series-3/10 text-series-3 border-series-3/40' },
        { label: 'MSAE', value: counts.msae, color: 'bg-series-5/10 text-series-5 border-series-5/40' },
    ] : [];
    const failed = protocols.filter((p) => !p.value.ok);

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Protocol Activity</h2>
            {loading && <div className="text-sm text-ink-muted">Loading...</div>}
            {counts && (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    {protocols.map((p) => (
                        p.value.ok ? (
                            <div key={p.label} className={`rounded border p-3 text-center ${p.color}`}>
                                <div className="text-2xl font-bold">{p.value.value}</div>
                                <div className="text-xs mt-1">{p.label}</div>
                            </div>
                        ) : (
                            <div key={p.label} className="rounded border border-dashed border-crit/40 bg-crit-soft p-3 text-center text-crit" title={p.value.error}>
                                <div className="text-sm font-semibold">Unavailable</div>
                                <div className="text-xs mt-1">{p.label}</div>
                            </div>
                        )
                    ))}
                </div>
            )}
            {failed.length > 0 && (
                <div className="mt-3 space-y-0.5">
                    {failed.map((p) => <Unavailable key={p.label} what={`${p.label} audit entries`} error={p.value.ok ? '' : p.value.error} />)}
                </div>
            )}
        </div>
    );
};

/* ─── Disaster Recovery Status Card ─── */
const DrStatusCard: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const [drStatus, setDrStatus] = useState<any>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [lastRefresh, setLastRefresh] = useState<Date>(new Date());
    const [creatingBackup, setCreatingBackup] = useState(false);
    const [backupMsg, setBackupMsg] = useState<string | null>(null);

    const fetchDrStatus = () => {
        setLoading(true);
        apiGet<any>('/api/v1/admin/backup/dr-status')
            .then((data) => {
                setDrStatus(data);
                setError(null);
                setLastRefresh(new Date());
            })
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    };

    useEffect(() => {
        fetchDrStatus();
        const interval = setInterval(fetchDrStatus, 30000);
        return () => clearInterval(interval);
    }, []);

    const handleCreateBackup = async () => {
        setCreatingBackup(true);
        setBackupMsg(null);
        try {
            const result = await apiPostWithMfa('/api/v1/admin/backup', {}, requireStepUp, StepUpOps.CreateBackup);
            setBackupMsg(result.message || 'Backup created successfully');
            fetchDrStatus();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') setBackupMsg(err.message || 'Failed to create backup');
        } finally {
            setCreatingBackup(false);
        }
    };

    const readinessBadge = (readiness: string): { status: 'active' | 'expired' | 'revoked'; color: string } => {
        if (readiness === 'Ready') return { status: 'active', color: 'bg-ok-soft text-ok border-ok/40' };
        if (readiness === 'Warning') return { status: 'expired', color: 'bg-warn-soft text-warn border-warn/40' };
        return { status: 'revoked', color: 'bg-crit-soft text-crit border-crit/40' };
    };

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-ink">Disaster Recovery</h2>
                <div className="flex items-center gap-3">
                    <span className="text-xs text-ink-muted">Auto-refresh 30s</span>
                    <button onClick={fetchDrStatus} className="text-xs text-accent-ink hover:underline transition-colors">Refresh</button>
                </div>
            </div>

            {loading && !drStatus && <div className="text-sm text-ink-muted">Checking DR status...</div>}
            {error && !drStatus && <InlineNotice notice={error} />}

            {drStatus && (
                <div className="space-y-3">
                    {/* Readiness Badge */}
                    <div className="flex items-center gap-3">
                        <span className="text-xs text-ink-muted">DR Readiness:</span>
                        <div className={`px-2.5 py-1 rounded border text-xs font-semibold ${readinessBadge(drStatus.readiness || drStatus.drReadiness || 'Unknown').color}`}>
                            {drStatus.readiness || drStatus.drReadiness || 'Unknown'}
                        </div>
                    </div>

                    {/* Backup Stats */}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div className="bg-sunken rounded p-3">
                            <div className="text-xs text-ink-muted">Last Backup</div>
                            <div className="text-sm text-ink mt-1">
                                {drStatus.lastBackupTimestamp ? formatDate(drStatus.lastBackupTimestamp) : 'Never'}
                            </div>
                        </div>
                        <div className="bg-sunken rounded p-3">
                            <div className="text-xs text-ink-muted">Backup Age</div>
                            <div className={`text-sm mt-1 ${drStatus.lastBackupAgeHours > 24 ? 'text-warn' : 'text-ink'}`}>
                                {typeof drStatus.lastBackupAgeHours === 'number' ? `${drStatus.lastBackupAgeHours}h` : '-'}
                            </div>
                        </div>
                        <div className="bg-sunken rounded p-3">
                            <div className="text-xs text-ink-muted">Backup Count</div>
                            <div className="text-sm text-ink mt-1">{drStatus.backupCount ?? '-'}</div>
                        </div>
                    </div>

                    {/* Issues List */}
                    {drStatus.issues && drStatus.issues.length > 0 && (
                        <div className="bg-crit-soft border border-crit/40 rounded p-3">
                            <div className="text-xs font-semibold text-crit mb-1">Issues</div>
                            <ul className="space-y-1">
                                {drStatus.issues.map((issue: string, i: number) => (
                                    <li key={i} className="text-xs text-crit flex items-start gap-1.5">
                                        <span className="text-crit mt-0.5">--</span>
                                        {issue}
                                    </li>
                                ))}
                            </ul>
                        </div>
                    )}

                    {/* Create Backup Button */}
                    <div className="flex items-center gap-3">
                        <button
                            onClick={handleCreateBackup}
                            disabled={creatingBackup}
                            className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                        >
                            {creatingBackup ? 'Creating...' : 'Create Backup Now'}
                        </button>
                        {backupMsg && (
                            <span className={`text-xs ${backupMsg.includes('Failed') || backupMsg.includes('fail') ? 'text-crit' : 'text-ok'}`}>
                                {backupMsg}
                            </span>
                        )}
                    </div>

                    <div className="text-xs text-ink-muted">
                        Last checked: {lastRefresh.toLocaleTimeString()}
                    </div>
                </div>
            )}
        </div>
    );
};

/* ─── Security Baseline Card ─── */
/* The three sets of defaults a new install starts with (NIST SP 800-63B sessions and passwords,
   SP 800-57 CA keys), where this instance differs. An install made before 0.4.5 keeps what it has
   stored: this card says so and links to where the change is made; it changes nothing. The two
   policies need a system administrator to read, so for anyone else those rows are left out. */
const SecurityBaselineCard: React.FC<{ hierarchy: Fetched<any[]> | null }> = ({ hierarchy }) => {
    const [securityPolicy, setSecurityPolicy] = useState<Fetched<any> | null>(null);
    const [guidance, setGuidance] = useState<Fetched<PasswordPolicyGuidance> | null>(null);
    const [sshKeys, setSshKeys] = useState<Fetched<any[]> | null>(null);

    useEffect(() => {
        fetched(apiGet<any>('/api/v1/admin/security-policy', { toast: false })).then(setSecurityPolicy);
        fetched(apiGet<PasswordPolicyGuidance>('/api/v1/admin/password-policy/guidance', { toast: false })).then(setGuidance);
        fetched(apiGet<any[]>('/api/v1/admin/ssh/ca-keys', { toast: false }).then((d) => (Array.isArray(d) ? d : []))).then(setSshKeys);
    }, []);

    const loading = !hierarchy || !securityPolicy || !guidance || !sshKeys;
    const sessionAdvice = securityPolicy?.ok ? sessionMaximumAdvice(securityPolicy.value?.maxSessionLifetimeHours) : null;
    const passwordDifferences = guidance?.ok && !guidance.value.nist80063B.meets ? guidance.value.nist80063B.differences : [];
    const blocklistMissing = guidance?.ok && guidance.value.bundledBlocklist.inUse && !guidance.value.bundledBlocklist.available;
    const keys: CaKeyFinding[] = hierarchy?.ok ? caKeyFindings(hierarchy.value, sshKeys?.ok ? sshKeys.value : []) : [];
    const nothing = !loading && !sessionAdvice && passwordDifferences.length === 0 && !blocklistMissing && keys.length === 0;

    return (
        <div className="bg-raised border border-line rounded-lg p-4">
            <h2 className="text-sm font-semibold text-ink mb-3">Security Baseline</h2>
            {loading && <div className="text-sm text-ink-muted">Loading...</div>}
            {hierarchy && !hierarchy.ok && <Unavailable what="certificate authorities" error={hierarchy.error} />}
            {nothing && hierarchy?.ok && (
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
                            <div className="text-ink-muted">{sessionAdvice} <Link to="/settings?tab=Security" className="text-ink underline hover:no-underline">Security Policy in Settings</Link></div>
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

/* ─── System Health Page ─── */
const SystemHealth: React.FC = () => {
    // One read of the CA hierarchy feeds both the OCSP and the enrollment-protocol findings.
    const [hierarchy, setHierarchy] = useState<Fetched<any[]> | null>(null);

    useEffect(() => {
        fetched(apiGet<any[]>('/api/v1/admin/authorities/hierarchy').then((d) => (Array.isArray(d) ? d : []))).then(setHierarchy);
    }, []);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <TourHeading title="System Health" tourId="admin-health" />
            {/* The plain wrappers are what the page's walkthrough points at. */}
            <div data-tour="health-checks"><HealthCheckCard /></div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                <div data-tour="health-ocsp"><OcspRespondersCard hierarchy={hierarchy} /></div>
                <ProtocolFindingsCard hierarchy={hierarchy} />
            </div>
            <div data-tour="health-baseline"><SecurityBaselineCard hierarchy={hierarchy} /></div>
            <div data-tour="health-dr"><DrStatusCard /></div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <SystemStatusCard />
                <CertStatsCard />
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <SchedulerStatusCard />
                <ProtocolActivityCard />
            </div>
        </div>
    );
};

export default SystemHealth;
