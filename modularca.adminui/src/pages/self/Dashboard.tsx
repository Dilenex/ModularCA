import { CrashCourseButton, CrashCourseOffer } from '../../components/tour/TourOffer';
import { SELF_CRASH_COURSE } from '../../tours/tourDefinitions';
import React, { useState, useEffect } from 'react';
import { apiGet, apiGetAllPages } from '../../api/client';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { Link } from 'react-router-dom';
import { capitalize, expiryPhrase, expiryState, lifecycleTone, toneTextClass } from '../certLifecycle';
import { CardLayout } from '@shared/components/CardLayout';
import { myRequestStatusLabel } from '../requestOutcome';
import { CounterGrid } from '../../components/CounterGrid';
import { SELF_TILE_IDS, selfDashboardCards } from './selfServiceLayout';
import { InlineNotice } from '@shared/components/InlineNotice';
import { useAuth } from '../../context/AuthContext';
import { NO_REQUESTER_ROLE_NOTICE, holdsRequesterRole } from '../selfService';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function requestStatusType(status: string): 'active' | 'pending' | 'disabled' | 'enabled' {
    switch (status?.toLowerCase()) {
        case 'approved': return 'active';
        case 'pending': return 'pending';
        case 'rejected': return 'disabled';
        case 'issued': return 'enabled';
        default: return 'pending';
    }
}

function certStatus(cert: any): 'active' | 'revoked' | 'expired' {
    if (cert.revoked) return 'revoked';
    if (new Date(cert.notAfter) < new Date()) return 'expired';
    return 'active';
}

// Pull the username from the JWT for an immediate greeting. Deliberately avoids `sub`, which is
// the user's GUID — we want the human-readable username, not the identifier.
function parseUsername(): string | null {
    try {
        const token = localStorage.getItem('authToken');
        if (!token) return null;
        const payload = JSON.parse(atob(token.split('.')[1]));
        return payload.username || payload.unique_name || payload.name || null;
    } catch {
        return null;
    }
}

/**
 * The self-service Dashboard: a welcome, the quick actions, the reader's certificate counts,
 * Expiring Soon while one is in its expiry warning, and Recent Requests, as cards on the
 * Synergy layout. An account that holds no requester role (an auditor) reads a notice instead,
 * and none of the lists the server would refuse it are asked for.
 */
const Dashboard: React.FC = () => {
    const { capabilities, loading: authLoading } = useAuth();
    const requester = holdsRequesterRole(capabilities);
    const [certificates, setCertificates] = useState<any[]>([]);
    const [requests, setRequests] = useState<any[]>([]);
    const [loadingCerts, setLoadingCerts] = useState(true);
    const [loadingRequests, setLoadingRequests] = useState(true);
    const [errorCerts, setErrorCerts] = useState<string | null>(null);
    const [errorRequests, setErrorRequests] = useState<string | null>(null);

    // Seed with the JWT username for an instant, GUID-free greeting; the /me fetch below upgrades
    // it to the user's full name when set.
    const [greetingName, setGreetingName] = useState<string | null>(parseUsername());

    useEffect(() => {
        // Authoritative identity from the whoami endpoint (the SPA's intended source — avoids
        // trusting the JWT body). Greet by "First Last" when set, otherwise the username; never
        // the user's GUID.
        apiGet<{ username: string; firstName?: string; lastName?: string }>('/api/v1/me')
            .then((me) => {
                const fullName = [me.firstName, me.lastName].map((s) => s?.trim()).filter(Boolean).join(' ');
                setGreetingName(fullName || me.username || null);
            })
            .catch(() => { /* keep the JWT username fallback */ });
    }, []);

    useEffect(() => {
        if (authLoading) return;
        if (!requester) { setLoadingCerts(false); setLoadingRequests(false); return; }
        setLoadingCerts(true);
        setLoadingRequests(true);
        setErrorCerts(null);
        setErrorRequests(null);
        // The caller's own certificates: the counts are "yours", not the instance's.
        apiGetAllPages<any>('/api/v1/user/certificates?mine=true')
            .then(({ items }) => setCertificates(items))
            .catch((err) => setErrorCerts(err.message))
            .finally(() => setLoadingCerts(false));

        apiGet<any[]>('/api/v1/user/requests')
            .then((data) => setRequests(Array.isArray(data) ? data : []))
            .catch((err) => setErrorRequests(err.message))
            .finally(() => setLoadingRequests(false));
    }, [authLoading, requester]);

    const activeCerts = certificates.filter(c => certStatus(c) === 'active');
    // In its expiry warning, which the certificate's profile set when it was issued.
    const expiringSoon = certificates.filter(c => certStatus(c) === 'active' && expiryState(c) === 'expiring');
    const revokedCerts = certificates.filter(c => c.revoked);
    const expiringNotReplaced = expiringSoon.filter(c => !c.replaced);

    const recentRequests = requests.slice(0, 5);

    const loading = authLoading || loadingCerts || loadingRequests;
    const showLists = !authLoading && requester;

    // Each card states the width it asks for (selfServiceLayout.ts) and the Synergy layout places
    // it, as on the management Dashboard; the welcome, the offer and the quick actions move with them.
    const nodes: Record<string, React.ReactNode> = {
        'tile-active': (
                    <div className="bg-raised border border-line rounded-lg p-4">
                        <p className="text-xs text-ink-muted uppercase tracking-wider">Active Certificates</p>
                        <p className="text-2xl font-bold text-ok mt-1">{activeCerts.length}</p>
                    </div>
        ),
        'tile-expiring': (
                    <div className="bg-raised border border-line rounded-lg p-4">
                        <p className="text-xs text-ink-muted uppercase tracking-wider">Expiring</p>
                        <p className={`text-2xl font-bold mt-1 ${expiringNotReplaced.length > 0 ? 'text-warn' : 'text-ink-muted'}`}>
                            {expiringSoon.length}
                        </p>
                        {expiringSoon.length > expiringNotReplaced.length && (
                            <p className="text-xs text-ink-muted mt-0.5">{expiringSoon.length - expiringNotReplaced.length} already replaced</p>
                        )}
                    </div>
        ),
        'tile-revoked': (
                    <div className="bg-raised border border-line rounded-lg p-4">
                        <p className="text-xs text-ink-muted uppercase tracking-wider">Revoked</p>
                        <p className={`text-2xl font-bold mt-1 ${revokedCerts.length > 0 ? 'text-crit' : 'text-ink-muted'}`}>
                            {revokedCerts.length}
                        </p>
                    </div>
        ),
        expiring: (
                    <div className={`bg-raised border rounded-lg overflow-hidden ${expiringNotReplaced.length > 0 ? 'border-warn/40' : 'border-line'}`}>
                        <div className="flex items-center justify-between px-4 py-3 border-b border-line">
                            <h2 className="text-sm font-semibold text-ink">Expiring Soon</h2>
                            <Link to="/certificates" className="text-xs text-accent-ink hover:underline">View all</Link>
                        </div>
                        {expiringSoon.map((cert) => {
                            const tone = lifecycleTone(cert, !!cert.replaced);
                            return (
                                <div
                                    key={cert.serialNumber}
                                    className="px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line last:border-b-0"
                                >
                                    <span className={`text-xs font-medium whitespace-nowrap ${toneTextClass(tone)}`}>{capitalize(expiryPhrase(cert.notAfter))}</span>
                                    <span className="text-xs text-ink-muted whitespace-nowrap">{cert.replaced ? 'Replaced' : 'Not replaced'}</span>
                                    <span className="text-sm text-ink truncate flex-1">
                                        {cert.subjectDN || cert.serialNumber}
                                    </span>
                                    <span className="text-xs text-ink-muted flex-shrink-0">
                                        Expires: {formatDate(cert.notAfter)}
                                    </span>
                                </div>
                            );
                        })}
                    </div>
        ),
        requests: (
            <div className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="flex items-center justify-between px-4 py-3 border-b border-line">
                    <h2 className="text-sm font-semibold text-ink">Recent Requests</h2>
                    <Link to="/requests" className="text-xs text-accent-ink hover:underline">View all</Link>
                </div>

                {loadingRequests && <p className="p-4 text-sm text-ink-muted">Loading...</p>}
                {errorRequests && <p className="p-4 text-sm text-crit">Failed to load requests: {errorRequests}</p>}

                {!loadingRequests && !errorRequests && recentRequests.length === 0 && (
                    <div className="p-8 text-center">
                        <p className="text-ink-muted">No certificate requests yet.</p>
                        <Link to="/request" className="text-accent-ink text-sm hover:underline mt-2 inline-block">
                            Submit your first request
                        </Link>
                    </div>
                )}

                {!loadingRequests && !errorRequests && recentRequests.length > 0 && (
                    <div>
                        {recentRequests.map((req) => (
                            <div
                                key={req.id}
                                className="px-4 py-3 flex items-center gap-3 border-b border-line last:border-b-0"
                            >
                                <StatusBadge status={requestStatusType(req.status)} label={myRequestStatusLabel(req.status, req.requiresApproval)} />
                                <span className="text-sm text-ink truncate flex-1">
                                    {req.subjectDN || '(no subject)'}
                                </span>
                                <span className="text-xs text-ink-muted flex-shrink-0">
                                    {formatDate(req.submittedAt)}
                                </span>
                            </div>
                        ))}
                    </div>
                )}
            </div>
        ),
    };
    const tilesShown = showLists && !loadingCerts && !errorCerts;
    const cards = (showLists ? selfDashboardCards({
        expiring: !loadingCerts && !errorCerts && expiringSoon.length > 0,
    }) : []).map((c) => ({ ...c, content: nodes[c.id] }));

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={(<>
            {/* Welcome, and the crash course once its offer below has been answered. */}
            <div className="flex items-start justify-between gap-3 flex-wrap">
                <div>
                    <h1 className="text-xl font-semibold text-ink">
                        {greetingName ? `Welcome, ${greetingName}` : 'Welcome'}
                    </h1>
                    <p className="text-sm text-ink-muted mt-1">
                        Your certificate management dashboard.
                    </p>
                </div>
                <CrashCourseButton tourId={SELF_CRASH_COURSE} />
            </div>

            <CrashCourseOffer tourId={SELF_CRASH_COURSE} />

            {!authLoading && !requester && (
                <InlineNotice severity="info" className="lg:w-1/2" notice={NO_REQUESTER_ROLE_NOTICE} />
            )}

            {/* Quick Actions */}
            {showLists && <div data-tour="self-dashboard-actions" className="flex flex-wrap gap-3">
                <Link
                    to="/request"
                    className="px-4 py-2 text-sm font-medium bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors"
                >
                    Request Certificate
                </Link>
                <Link
                    to="/certificates"
                    className="px-4 py-2 text-sm font-medium bg-sunken text-ink rounded hover:bg-hover transition-colors"
                >
                    View My Certificates
                </Link>
            </div>}

            {loading && <p className="text-sm text-ink-muted">Loading...</p>}

            {showLists && errorCerts && (
                <p className="text-sm text-crit">Failed to load certificates: {errorCerts}</p>
            )}

            {/* The counters: one row of three, or one under another where narrow. */}
            {tilesShown && (
                <CounterGrid count={SELF_TILE_IDS.length} label="Your certificates">
                    {SELF_TILE_IDS.map((id) => <React.Fragment key={id}>{nodes[id]}</React.Fragment>)}
                </CounterGrid>
            )}
            </>)} cards={cards} />
        </div>
    );
};

export default Dashboard;
