import React, { Suspense, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useLocation, useParams } from 'react-router-dom';
import Layout from './components/Layout';
import ProtectedRoute from './components/ProtectedRoute';
import ErrorBoundary from './components/ErrorBoundary';
import { StepUpMfaProvider } from './components/StepUpMfaContext';
import { TourProvider } from './components/tour/TourProvider';
import { ThemeProvider } from '@shared/context/ThemeContext';
import { TablePrefsProvider } from '@shared/context/TablePrefsContext';
import { AuthClientProvider } from '@shared-auth/api/AuthClientContext';
import IdleWarning from '@shared-auth/components/IdleWarning';
import { apiGet, apiPut, authClient } from './api/client';
import { ToastProvider } from '@shared/context/ToastContext';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ScrollToTop } from '@shared/components/ScrollToTop';
import TitleManager from './components/TitleManager';
import { PORTAL, BASENAME, LOGIN_PATH } from './portal';
import { ScopeProvider } from './context/ScopeContext';
import { legacySelfSshPath, legacySpacePath, legacySshPath } from './legacyPaths';
import { profileDetailRoute, profileNewRoute } from './pages/profiles/profileRoutes';
import { SELF_SSH_CERTIFICATE_ROUTE, SELF_SSH_CERTIFICATES_PATH, SSH_CA_KEY_ROUTE, SSH_CERTIFICATES_PATH, SSH_CERTIFICATE_ROUTE } from './pages/sshPlaces';
import { SYSTEM_ADMIN, SYSTEM_OPERATOR, CA_MANAGE, CEREMONIES, COMPLIANCE, CA_AUDIT, GROUP_MANAGE, USER_MANAGE, ENROLLMENT_CREDENTIALS, CERT_VIEW, AUTHORITIES, CERTIFICATES, CERTIFICATE_REQUEST } from './gates';

// Auth pages — eagerly loaded (entry points, must render immediately)
import LoginPage from './pages/Login';
import LoginBannerPage from './pages/LoginBanner';
import ClaimPage from './pages/Claim';
import MfaSetupPage from './pages/MfaSetup';
import MfaVerifyPage from './pages/MfaVerify';
import MfaCallbackPage from './pages/MfaCallback';
import { ACCOUNT_SECURITY_PATH } from '@shared-auth/pages/accountTab';

// All other pages — lazily loaded per route
const Dashboard = React.lazy(() => import('./pages/Dashboard'));
const Certificates = React.lazy(() => import('./pages/Certificates'));
const CertificateDetail = React.lazy(() => import('./pages/CertificateDetail'));
const CertificateRequestDetail = React.lazy(() => import('./pages/CertificateRequestDetail'));
const IssueCertificate = React.lazy(() => import('./pages/IssueCertificate'));
const ExpiryCalendar = React.lazy(() => import('./pages/ExpiryCalendar'));
const CertificateRequests = React.lazy(() => import('./pages/CertificateRequests'));
const CaManagement = React.lazy(() => import('./pages/CaManagement'));
const CaDetail = React.lazy(() => import('./pages/CaDetail'));
const ProtocolConfig = React.lazy(() => import('./pages/ProtocolConfig'));
const MsaeSetup = React.lazy(() => import('./pages/MsaeSetup'));
const Distribution = React.lazy(() => import('./pages/Distribution'));
const CrlScheduleDetail = React.lazy(() => import('./pages/CrlScheduleDetail'));
const LdapPublisherDetail = React.lazy(() => import('./pages/LdapPublisherDetail'));
const ProfileManagement = React.lazy(() => import('./pages/ProfileManagement'));
const RequestProfileDetail = React.lazy(() => import('./pages/RequestProfileDetail'));
const CertProfileDetail = React.lazy(() => import('./pages/CertProfileDetail'));
const SigningProfileDetail = React.lazy(() => import('./pages/SigningProfileDetail'));
const SshSigningProfileDetail = React.lazy(() => import('./pages/SshSigningProfileDetail'));
const SshCertProfileDetail = React.lazy(() => import('./pages/SshCertProfileDetail'));
const SshRequestProfileDetail = React.lazy(() => import('./pages/SshRequestProfileDetail'));
const AcmeManagement = React.lazy(() => import('./pages/AcmeManagement'));
const SshCaKeyDetail = React.lazy(() => import('./pages/SshCaKeyDetail'));
const SshCertDetail = React.lazy(() => import('./pages/SshCertDetail'));
const Users = React.lazy(() => import('./pages/Users'));
const UserDetail = React.lazy(() => import('./pages/UserDetail'));
const GroupManagement = React.lazy(() => import('./pages/GroupManagement'));
const GroupDetail = React.lazy(() => import('./pages/GroupDetail'));
const RoleManagement = React.lazy(() => import('./pages/RoleManagement'));
const RoleDetail = React.lazy(() => import('./pages/RoleDetail'));
const EnrollmentManagement = React.lazy(() => import('./pages/EnrollmentManagement'));
const AuditLogs = React.lazy(() => import('./pages/AuditLogs'));
const AuditLogDetail = React.lazy(() => import('./pages/AuditLogDetail'));
const NotificationManagement = React.lazy(() => import('./pages/NotificationManagement'));
const WindowsTemplateDetail = React.lazy(() => import('./pages/WindowsTemplateDetail'));
const TemplatesRedirect = React.lazy(() => import('./pages/WindowsTemplates').then((m) => ({ default: m.TemplatesRedirect })));
const Settings = React.lazy(() => import('./pages/Settings'));
const BackupRestore = React.lazy(() => import('./pages/BackupRestore'));
const WebTlsManagement = React.lazy(() => import('./pages/WebTlsManagement'));
const SoftwareUpdate = React.lazy(() => import('./pages/SoftwareUpdate'));
const SystemHealth = React.lazy(() => import('./pages/SystemHealth'));
// Shared with the other authenticated SPA. Named export, so the lazy import maps it onto
// the `default` shape React.lazy expects — shared/README rule 3 forbids default exports.
const AccountDetail = React.lazy(() =>
    import('@shared-auth/pages/AccountDetail').then((m) => ({ default: m.AccountDetail })));
const CertInventory = React.lazy(() => import('./pages/CertInventory'));
const Compliance = React.lazy(() => import('./pages/Compliance'));
const PostQuantumReadiness = React.lazy(() => import('./pages/PostQuantumReadiness'));
const Ceremonies = React.lazy(() => import('./pages/Ceremonies'));
const SpacesAndQuotas = React.lazy(() => import('./pages/SpacesAndQuotas'));
const SpaceDetail = React.lazy(() => import('./pages/SpaceDetail'));
const Whitelists = React.lazy(() => import('./pages/Whitelists'));
const WhitelistDetail = React.lazy(() => import('./pages/WhitelistDetail'));
const Schedules = React.lazy(() => import('./pages/Schedules'));
const SchedulerJobDetail = React.lazy(() => import('./pages/SchedulerJobDetail'));
const NotFound = React.lazy(() => import('./pages/NotFound'));

// Self-service portal pages (served under /user). They call the /api/v1/user/* endpoints, which
// scope every list to the caller, so they need no role gate beyond being signed in.
const SelfDashboard = React.lazy(() => import('./pages/self/Dashboard'));
const SelfRequestCertificate = React.lazy(() => import('./pages/self/RequestCertificate'));
const SelfMyCertificates = React.lazy(() => import('./pages/self/MyCertificates'));
const SelfSshCertificate = React.lazy(() => import('./pages/self/MySshCertificate'));
const SelfCertificateRequests = React.lazy(() => import('./pages/self/CertificateRequests'));
const SelfCaInformation = React.lazy(() => import('./pages/self/CaInformation'));
const SelfAcmeDirectory = React.lazy(() => import('./pages/self/AcmeDirectory'));

// Page gates come from gates.ts, shared with the sidebar in Layout.tsx, so a hidden link and
// a reachable URL can never disagree.

// The per-CA LDAP route is retired in favor of the unified Distribution page.
// Redirect it (preserving the CA) so old links/bookmarks land on the LDAP tab.
const LdapCaRedirect: React.FC = () => {
    const { caId } = useParams<{ caId: string }>();
    return <Navigate to={`/distribution?tab=ldap${caId ? `&caId=${caId}` : ''}`} replace />;
};

/** `/tenants` and `/tenants/:id`, renamed to spaces in 0.4.0, keep their id and query string. */
const LegacySpaceRedirect: React.FC = () => {
    const { pathname, search } = useLocation();
    return <Navigate to={legacySpacePath(pathname, search) ?? '/spaces'} replace />;
};

/**
 * `/ssh`, `/ssh/ca-keys/:id` and `/ssh/certs/:id`, the SSH CA page folded into tabs in 0.4.2,
 * keep their id and query string.
 */
const LegacySshRedirect: React.FC = () => {
    const { pathname, search } = useLocation();
    return <Navigate to={legacySshPath(pathname, search) ?? SSH_CERTIFICATES_PATH} replace />;
};

/** Self-service `/ssh`, folded into the SSH tab of My Certificates in 0.4.2, keeps its query string. */
const LegacySelfSshRedirect: React.FC = () => {
    const { pathname, search } = useLocation();
    return <Navigate to={legacySelfSshPath(pathname, search) ?? SELF_SSH_CERTIFICATES_PATH} replace />;
};

const PageLoader = () => (
    <div className="flex items-center justify-center h-64">
        <div className="w-6 h-6 border-2 border-accent border-t-transparent rounded-full animate-spin" />
    </div>
);

/**
 * Sends a signed-in user with nothing to do in the management console over to the self-service
 * portal. Before the two apps were merged such a user could log in at /admin and get a
 * dashboard of failing admin calls. Renders nothing until the auth context has hydrated, so a
 * console user is never bounced by a not-yet-loaded profile.
 */
const ConsoleGate: React.FC<{ children: React.ReactNode }> = ({ children }) => {
    const { user, loading, canUseAdminConsole } = useAuth();
    const bounce = !loading && !!user && !canUseAdminConsole;
    useEffect(() => {
        if (bounce) window.location.replace('/user/dashboard');
    }, [bounce]);
    if (bounce) return <PageLoader />;
    return <>{children}</>;
};

/**
 * Legacy sign-in paths under a portal (`/admin/login`, `/user/mfa-setup`, …) go to the
 * site-root page of the same name, query string intact. A full navigation: the target is
 * outside this portal's basename.
 */
const RootAuthRedirect: React.FC<{ to: string }> = ({ to }) => {
    useEffect(() => { window.location.replace(to + window.location.search); }, [to]);
    return null;
};

/** The sign-in pages, mounted at the site root (no basename). */
const AuthRoutes: React.FC = () => (
    <Routes>
        <Route path="/banner" element={<LoginBannerPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/claim" element={<ClaimPage />} />
        <Route path="/mfa-setup" element={<MfaSetupPage />} />
        <Route path="/mfa-verify" element={<MfaVerifyPage />} />
        <Route path="/mfa-callback" element={<MfaCallbackPage />} />
        <Route path="*" element={<Navigate to={LOGIN_PATH} replace />} />
    </Routes>
);

/** Self-service route tree, mounted under the /user basename. */
const UserRoutes: React.FC = () => (
    <Routes>
        <Route path="/" element={<SelfDashboard />} />
        <Route path="/dashboard" element={<SelfDashboard />} />
        <Route path="/request" element={<SelfRequestCertificate />} />
        <Route path="/certificates" element={<SelfMyCertificates />} />
        <Route path={SELF_SSH_CERTIFICATE_ROUTE} element={<SelfSshCertificate />} />
        <Route path="/requests" element={<SelfCertificateRequests />} />
        {/* SSH moved into tabs in 0.4.2; remove this redirect in 0.5. */}
        <Route path="/ssh" element={<LegacySelfSshRedirect />} />
        <Route path="/authorities" element={<SelfCaInformation />} />
        <Route path="/acme" element={<SelfAcmeDirectory />} />
        <Route path="/account" element={<AccountDetail />} />
        {/* Security is a tab inside the account page; keep the old path working. */}
        <Route path="/security" element={<Navigate to={ACCOUNT_SECURITY_PATH} replace />} />
        <Route path="*" element={<NotFound />} />
    </Routes>
);

const App: React.FC = () => {
    return (
        <ErrorBoundary>
            <ThemeProvider>
                {/* Supplies this app's API client to the shared table preference store. */}
                {/* Hands this app's API client to shared pages — see AuthClientContext. */}
                <AuthClientProvider client={authClient}>
                <IdleWarning client={authClient} />
                <TablePrefsProvider transport={{ apiGet, apiPut }}>
                <ToastProvider>
                    <AuthProvider>
                            <Router basename={BASENAME}>
                                <ScrollToTop />
                                <TitleManager />
                                {PORTAL === 'auth' ? <AuthRoutes /> : (
                                <Routes>
                                    <Route path="/banner" element={<RootAuthRedirect to="/banner" />} />
                                    <Route path="/login" element={<RootAuthRedirect to="/login" />} />
                                    <Route path="/claim" element={<RootAuthRedirect to="/claim" />} />
                                    <Route path="/mfa-setup" element={<RootAuthRedirect to="/mfa-setup" />} />
                                    <Route path="/mfa-verify" element={<RootAuthRedirect to="/mfa-verify" />} />
                                    <Route path="/mfa-callback" element={<RootAuthRedirect to="/mfa-callback" />} />
                                    <Route path="/*" element={
                                        <ProtectedRoute>
                                            <ScopeProvider>
                                            <StepUpMfaProvider>
                                            {/* Inside the router and the scope it reads, around the layout it draws over. */}
                                            <TourProvider>
                                                <Layout>
                                                    <Suspense fallback={<PageLoader />}>
                                                        {PORTAL === 'user' ? <UserRoutes /> : (
                                                        <ConsoleGate>
                                                        <Routes>
                                                            {/* Overview */}
                                                            <Route path="/" element={<Dashboard />} />
                                                            <Route path="/dashboard" element={<Dashboard />} />
                                                            <Route path="/health" element={<ProtectedRoute {...SYSTEM_ADMIN}><SystemHealth /></ProtectedRoute>} />

                                                            {/* Certificates */}
                                                            {/* Leaf Certificates and Request Certificate carry an SSH tab, so each also admits who can use that tab. */}
                                                            <Route path="/certificates" element={<ProtectedRoute {...CERTIFICATES}><Certificates /></ProtectedRoute>} />
                                                            <Route path="/certificates/request" element={<ProtectedRoute {...CERTIFICATE_REQUEST}><IssueCertificate /></ProtectedRoute>} />
                                                            {/* Certificate Search merged into the Certificates page (advanced filters). */}
                                                            <Route path="/certificates/search" element={<Navigate to="/certificates?status=all" replace />} />
                                                            <Route path="/certificates/expiry" element={<ProtectedRoute {...CERT_VIEW}><ExpiryCalendar /></ProtectedRoute>} />
                                                            <Route path="/certificates/requests" element={<ProtectedRoute {...CERT_VIEW}><CertificateRequests /></ProtectedRoute>} />
                                                            <Route path="/certificates/requests/:id" element={<ProtectedRoute {...CERT_VIEW}><CertificateRequestDetail /></ProtectedRoute>} />
                                                            {/* An SSH certificate's page has no gate of its own: its API answers 404 for an SSH CA the reader may not view. */}
                                                            <Route path={SSH_CERTIFICATE_ROUTE} element={<SshCertDetail />} />
                                                            <Route path="/certificates/:serial" element={<ProtectedRoute {...CERT_VIEW}><CertificateDetail /></ProtectedRoute>} />

                                                            {/* CA Management */}
                                                            <Route path="/authorities/manage" element={<ProtectedRoute {...AUTHORITIES}><CaManagement /></ProtectedRoute>} />
                                                            <Route path="/authorities/manage/:id" element={<ProtectedRoute {...CA_MANAGE}><CaDetail /></ProtectedRoute>} />
                                                            {/* An SSH CA key's page has no gate of its own, so it stays reachable to a reader who cannot open Authorities. */}
                                                            <Route path={SSH_CA_KEY_ROUTE} element={<SshCaKeyDetail />} />
                                                            <Route path="/authorities/protocols" element={<ProtectedRoute {...CA_MANAGE}><ProtocolConfig /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows" element={<ProtectedRoute {...CA_MANAGE}><MsaeSetup /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows/templates" element={<ProtectedRoute {...CA_MANAGE}><MsaeSetup key="templates" tab="templates" /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows/templates/:templateId" element={<ProtectedRoute {...CA_MANAGE}><WindowsTemplateDetail /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows/:id" element={<ProtectedRoute {...CA_MANAGE}><MsaeSetup /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows/:id/templates" element={<ProtectedRoute {...CA_MANAGE}><MsaeSetup key="templates" tab="templates" /></ProtectedRoute>} />
                                                            <Route path="/authorities/windows/:id/templates/new" element={<ProtectedRoute {...CA_MANAGE}><WindowsTemplateDetail key="new" /></ProtectedRoute>} />
                                                            <Route path="/distribution" element={<ProtectedRoute {...CA_MANAGE}><Distribution /></ProtectedRoute>} />
                                                            <Route path="/distribution/crl/:id" element={<ProtectedRoute {...CA_MANAGE}><CrlScheduleDetail /></ProtectedRoute>} />
                                                            <Route path="/distribution/ldap/:id" element={<ProtectedRoute {...CA_MANAGE}><LdapPublisherDetail /></ProtectedRoute>} />
                                                            {/* CRL Management merged into the Distribution page; redirect old paths. */}
                                                            <Route path="/crl" element={<Navigate to="/distribution" replace />} />
                                                            <Route path="/authorities/:caId/ldap" element={<LdapCaRedirect />} />

                                                            {/* Profiles */}
                                                            <Route path="/profiles" element={<ProtectedRoute {...CA_MANAGE}><ProfileManagement /></ProtectedRoute>} />
                                                            {/* Each /new is listed before its /:id and keyed apart from it, so creating
                                                                remounts the page on the stored profile in view mode. */}
                                                            <Route path={profileNewRoute('request')} element={<ProtectedRoute {...CA_MANAGE}><RequestProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('request')} element={<ProtectedRoute {...CA_MANAGE}><RequestProfileDetail /></ProtectedRoute>} />
                                                            <Route path={profileNewRoute('cert')} element={<ProtectedRoute {...CA_MANAGE}><CertProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('cert')} element={<ProtectedRoute {...CA_MANAGE}><CertProfileDetail /></ProtectedRoute>} />
                                                            <Route path={profileNewRoute('signing')} element={<ProtectedRoute {...CA_MANAGE}><SigningProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('signing')} element={<ProtectedRoute {...CA_MANAGE}><SigningProfileDetail /></ProtectedRoute>} />
                                                            <Route path={profileNewRoute('ssh-signing')} element={<ProtectedRoute {...CA_MANAGE}><SshSigningProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('ssh-signing')} element={<ProtectedRoute {...CA_MANAGE}><SshSigningProfileDetail /></ProtectedRoute>} />
                                                            <Route path={profileNewRoute('ssh-cert')} element={<ProtectedRoute {...CA_MANAGE}><SshCertProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('ssh-cert')} element={<ProtectedRoute {...CA_MANAGE}><SshCertProfileDetail /></ProtectedRoute>} />
                                                            <Route path={profileNewRoute('ssh-request')} element={<ProtectedRoute {...CA_MANAGE}><SshRequestProfileDetail key="new" isNew /></ProtectedRoute>} />
                                                            <Route path={profileDetailRoute('ssh-request')} element={<ProtectedRoute {...CA_MANAGE}><SshRequestProfileDetail /></ProtectedRoute>} />
                                                            {/* Templates moved to a tab of Windows Autoenrollment in 0.4.7. */}
                                                            <Route path="/templates" element={<TemplatesRedirect />} />

                                                            {/* Protocols */}
                                                            <Route path="/acme" element={<ProtectedRoute {...CA_MANAGE}><AcmeManagement /></ProtectedRoute>} />
                                                            {/* The SSH CA page moved into tabs in 0.4.2; remove these redirects in 0.5. */}
                                                            <Route path="/ssh" element={<LegacySshRedirect />} />
                                                            <Route path="/ssh/ca-keys/:id" element={<LegacySshRedirect />} />
                                                            <Route path="/ssh/certs/:id" element={<LegacySshRedirect />} />

                                                            {/* Access Control */}
                                                            <Route path="/users" element={<ProtectedRoute {...USER_MANAGE}><Users /></ProtectedRoute>} />
                                                            <Route path="/users/:id" element={<ProtectedRoute {...USER_MANAGE}><UserDetail /></ProtectedRoute>} />
                                                            <Route path="/groups" element={<ProtectedRoute {...GROUP_MANAGE}><GroupManagement /></ProtectedRoute>} />
                                                            <Route path="/groups/:id" element={<ProtectedRoute {...GROUP_MANAGE}><GroupDetail /></ProtectedRoute>} />
                                                            <Route path="/roles" element={<ProtectedRoute {...SYSTEM_ADMIN}><RoleManagement /></ProtectedRoute>} />
                                                            <Route path="/roles/:id" element={<ProtectedRoute {...SYSTEM_ADMIN}><RoleDetail /></ProtectedRoute>} />
                                                            <Route path="/enrollment" element={<ProtectedRoute {...ENROLLMENT_CREDENTIALS}><EnrollmentManagement /></ProtectedRoute>} />
                                                            <Route path="/ceremonies" element={<ProtectedRoute {...CEREMONIES}><Ceremonies /></ProtectedRoute>} />
                                                            <Route path="/ceremonies/:id" element={<ProtectedRoute {...CEREMONIES}><Ceremonies /></ProtectedRoute>} />
                                                            {/* Quotas merged into Spaces Policy — redirect the old path. */}
                                                            <Route path="/quotas" element={<Navigate to="/spaces" replace />} />

                                                            {/* Intelligence */}
                                                            <Route path="/intel/inventory" element={<ProtectedRoute {...CERT_VIEW}><CertInventory /></ProtectedRoute>} />
                                                            {/* Vulnerabilities merged into Compliance — redirect the old path. */}
                                                            <Route path="/intel/vulnerabilities" element={<Navigate to="/intel/compliance" replace />} />
                                                            <Route path="/intel/compliance" element={<ProtectedRoute {...COMPLIANCE}><Compliance /></ProtectedRoute>} />
                                                            <Route path="/intel/post-quantum" element={<ProtectedRoute {...CERT_VIEW}><PostQuantumReadiness /></ProtectedRoute>} />

                                                            {/* Monitoring */}
                                                            <Route path="/audit" element={<ProtectedRoute {...CA_AUDIT}><AuditLogs /></ProtectedRoute>} />
                                                            <Route path="/audit/:type/:id" element={<ProtectedRoute {...CA_AUDIT}><AuditLogDetail /></ProtectedRoute>} />
                                                            <Route path="/notifications" element={<ProtectedRoute {...SYSTEM_OPERATOR}><NotificationManagement /></ProtectedRoute>} />

                                                            {/* My Account */}
                                                            <Route path="/account" element={<AccountDetail />} />
                                                            {/* Old self-service security route → consolidated into the account page. */}
                                                            <Route path="/security" element={<Navigate to={ACCOUNT_SECURITY_PATH} replace />} />

                                                            {/* Administration */}
                                                            <Route path="/spaces" element={<ProtectedRoute {...SYSTEM_ADMIN}><SpacesAndQuotas /></ProtectedRoute>} />
                                                            <Route path="/spaces/:id" element={<ProtectedRoute {...SYSTEM_ADMIN}><SpaceDetail /></ProtectedRoute>} />
                                                            {/* Renamed in 0.4.0; remove these redirects in 0.5. */}
                                                            <Route path="/tenants" element={<LegacySpaceRedirect />} />
                                                            <Route path="/tenants/:id" element={<LegacySpaceRedirect />} />
                                                            <Route path="/whitelists" element={<ProtectedRoute {...SYSTEM_ADMIN}><Whitelists /></ProtectedRoute>} />
                                                            <Route path="/whitelists/:id" element={<ProtectedRoute {...SYSTEM_ADMIN}><WhitelistDetail /></ProtectedRoute>} />
                                                            <Route path="/settings" element={<ProtectedRoute {...SYSTEM_ADMIN}><Settings /></ProtectedRoute>} />
                                                            <Route path="/backup" element={<ProtectedRoute {...SYSTEM_ADMIN}><BackupRestore /></ProtectedRoute>} />
                                                            <Route path="/schedules" element={<ProtectedRoute {...SYSTEM_ADMIN}><Schedules /></ProtectedRoute>} />
                                                            <Route path="/schedules/jobs/:name" element={<ProtectedRoute {...SYSTEM_ADMIN}><SchedulerJobDetail /></ProtectedRoute>} />
                                                            <Route path="/webtls" element={<ProtectedRoute {...SYSTEM_ADMIN}><WebTlsManagement /></ProtectedRoute>} />
                                                            <Route path="/update" element={<ProtectedRoute {...SYSTEM_ADMIN}><SoftwareUpdate /></ProtectedRoute>} />

                                                            {/* Catch-all 404 — must come last. Renders inside the authenticated
                                                                Layout so the operator keeps the sidebar and scope context
                                                                while seeing the page-not-found message. */}
                                                            <Route path="*" element={<NotFound />} />
                                                        </Routes>
                                                        </ConsoleGate>
                                                        )}
                                                    </Suspense>
                                                </Layout>
                                            </TourProvider>
                                            </StepUpMfaProvider>
                                            </ScopeProvider>
                                        </ProtectedRoute>
                                    } />
                                </Routes>
                                )}
                            </Router>
                    </AuthProvider>
                </ToastProvider>
                </TablePrefsProvider>
                </AuthClientProvider>
            </ThemeProvider>
        </ErrorBoundary>
    );
};

export default App;
