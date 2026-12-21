import React, { useEffect, useState } from 'react';
import { API_BASE, apiGet, authClient } from '../api/client';
import { createDpopProof } from '@shared-auth/api/dpop';
import { csrfHeader } from '@shared/csrf';
import { consumeReturnUrl, homeFor, signInPathKeepingReturn, type PortalUser } from '../portal';
import { useNavigate } from 'react-router-dom';

/**
 * Callback page for the certificate sign-in redirects. The server redirects here with a one-time
 * authorization code in the query string, bound to a cookie set in this browser when the sign-in
 * started. This page exchanges the code via a POST request carrying a DPoP proof (which binds the
 * session to this device's key). A certificate-first sign-in continues on the verify page; a
 * password-and-certificate sign-in stores its tokens, goes to MFA setup when the session is
 * confined to enrollment, and otherwise recommends an authenticator app or security key, since a
 * certificate never satisfies step-up.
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

                authClient.storeSession(data.token, data.expiresAt, data.refreshToken, data.idleTimeoutMinutes, data.dpopBound);
                // Clear the code from the URL
                window.history.replaceState(null, '', '/mfa-callback');

                // A session confined to enrollment goes straight to MFA setup.
                if (data.mfaSetupRequired) {
                    localStorage.setItem('mfaSetupRequired', 'true');
                    navigate('/mfa-setup', { replace: true });
                    return;
                }
                localStorage.removeItem('mfaSetupRequired');
                setShowDisclaimer(true);
            })
            .catch(() => navigate(signInPathKeepingReturn('/login', 'exchange_failed'), { replace: true }));
            return;
        }

        // No valid code parameter — redirect to login
        navigate(signInPathKeepingReturn('/login', 'mfa_failed'), { replace: true });
    }, [navigate]);

    if (showDisclaimer) {
        return (
            <div className="flex justify-center items-center min-h-screen bg-ground px-4">
                <div className="bg-raised p-5 sm:p-8 rounded-lg shadow-lg w-full max-w-md border border-line space-y-5">
                    <div className="text-center">
                        <div className="text-ok text-lg font-semibold">Signed in with password and client certificate</div>
                    </div>

                    <div className="bg-warn-soft border border-warn/40 rounded-lg p-4 space-y-2">
                        <p className="text-warn text-sm font-semibold">Recommendation: Set up TOTP or a Security Key</p>
                        <p className="text-warn text-xs leading-relaxed">
                            A client certificate never satisfies step-up verification. Sensitive
                            operations, and enrolling another certificate, need an authenticator app
                            or a security key. Without one you cannot perform them.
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
