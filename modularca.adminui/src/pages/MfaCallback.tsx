import React, { useEffect, useState } from 'react';
import { API_BASE, apiGet } from '../api/client';
import { createDpopProof } from '@shared-auth/api/dpop';
import { csrfHeader } from '@shared/csrf';
import { consumeReturnUrl, homeFor, type PortalUser } from '../portal';
import { useNavigate } from 'react-router-dom';

/**
 * Callback page for mTLS MFA verification. The server redirects here with
 * a one-time authorization code in the query string. This page exchanges
 * the code for JWT tokens via a POST request carrying a DPoP proof (which
 * binds the session to this device's key), stores them in localStorage,
 * and shows a disclaimer recommending TOTP/WebAuthn setup if mTLS is the
 * user's only MFA method.
 */
const MfaCallback: React.FC = () => {
    const navigate = useNavigate();
    const [showDisclaimer, setShowDisclaimer] = useState(false);

    useEffect(() => {
        const queryParams = new URLSearchParams(window.location.search);
        const code = queryParams.get('code');

        if (code) {
            // Exchange one-time authorization code for tokens. The redirect sign-in was a browser
            // navigation and could not prove possession of this device's PoP key; the exchange
            // does, and the server binds the session's refresh token to it.
            const exchangeUrl = `${API_BASE}/auth/mtls/exchange`;
            createDpopProof('POST', exchangeUrl)
            .then(proof => fetch(exchangeUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...csrfHeader(), ...(proof ? { DPoP: proof } : {}) },
                body: JSON.stringify({ code }),
            }))
            .then(r => { if (!r.ok) throw new Error('Exchange failed'); return r.json(); })
            .then(data => {
                // The certificate identified a user who also has TOTP or WebAuthn. Continue on
                // the verify page with the MFA session in navigation state, never in the URL.
                if (data.requiresMfa) {
                    window.history.replaceState(null, '', '/mfa-callback');
                    navigate('/mfa-verify', {
                        replace: true,
                        state: { mfaToken: data.mfaToken, method: data.method, availableMethods: data.availableMethods },
                    });
                    return;
                }

                localStorage.setItem('authToken', data.token);
                localStorage.setItem('expiresAt', data.expiresAt);
                localStorage.setItem('refreshToken', data.refreshToken);
                localStorage.removeItem('mfaSetupRequired');

                // Clear the code from the URL
                window.history.replaceState(null, '', '/mfa-callback');

                // Show the mTLS-only disclaimer (user logged in with cert only)
                setShowDisclaimer(true);
            })
            .catch(() => navigate('/login?error=exchange_failed', { replace: true }));
            return;
        }

        // No valid code parameter — redirect to login
        navigate('/login?error=mfa_failed', { replace: true });
    }, [navigate]);

    if (showDisclaimer) {
        return (
            <div className="flex justify-center items-center min-h-screen bg-ground px-4">
                <div className="bg-raised p-5 sm:p-8 rounded-lg shadow-lg w-full max-w-md border border-line space-y-5">
                    <div className="text-center">
                        <div className="text-ok text-lg font-semibold">Authenticated with Client Certificate</div>
                    </div>

                    <div className="bg-warn-soft border border-warn/40 rounded-lg p-4 space-y-2">
                        <p className="text-warn text-sm font-semibold">Recommendation: Set up TOTP or a Security Key</p>
                        <p className="text-warn text-xs leading-relaxed">
                            Your account currently uses only a client certificate for MFA.
                            Destructive operations (revoking certificates or CAs, changing security settings)
                            require active step-up verification via TOTP or a security key —
                            client certificates alone cannot be used for step-up.
                        </p>
                        <p className="text-warn text-xs leading-relaxed">
                            Without TOTP or WebAuthn configured, you will be unable to perform
                            sensitive operations.
                        </p>
                    </div>

                    <div className="flex gap-3">
                        <button
                            onClick={() => navigate('/mfa-setup', { replace: true })}
                            className="flex-1 bg-accent text-on-accent py-2 rounded hover:bg-accent-hover transition-colors text-sm"
                        >
                            Set Up Now
                        </button>
                        <button
                            onClick={async () => {
                                const me = await apiGet<PortalUser>('/api/v1/me').catch(() => null);
                                window.location.replace(consumeReturnUrl() ?? homeFor(me));
                            }}
                            className="flex-1 bg-sunken text-ink py-2 rounded hover:bg-hover transition-colors text-sm"
                        >
                            Skip for Now
                        </button>
                    </div>
                </div>
            </div>
        );
    }

    return (
        <div className="flex justify-center items-center min-h-screen bg-ground px-4 py-6">
            <div className="text-center space-y-3">
                <div className="text-ink text-lg">Completing authentication...</div>
                <div className="text-ink-muted text-sm">You will be redirected shortly.</div>
            </div>
        </div>
    );
};

export default MfaCallback;
