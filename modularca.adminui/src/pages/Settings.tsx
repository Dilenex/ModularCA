import React, { useState, useEffect, useRef } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { CardLayout } from '@shared/components/CardLayout';
import { errorNotice } from '@shared-auth/api/notices';
import { isApiError } from '@shared-auth/api/problem';
import { Link, useSearchParams } from 'react-router-dom';
import { apiGet, apiPutWithMfa, apiPostWithMfa, getToken, forceRefresh, API_BASE, authClient } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useAuth } from '../context/AuthContext';
import { useToast } from '@shared/context/ToastContext';
import { DetailField } from '@shared/components/cards/DetailField';
import { StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';
import { ceremonyLink } from './ceremonyLinks';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import type { ChipSuggestion } from '@shared/components/ChipListInput';
import { listFromValue, listToCsv } from '@shared/components/chipList';
import {
    type Validator, validateAbsoluteFilePath, validateOrigin, validatePathPrefix, validatePositiveInteger,
} from '@shared/validators';
import {
    AppliesTag, ConfigChips, ConfigInput, ConfigNumber, ConfigSelect, ConfigTextarea, ConfigToggle, FieldBadges, GroupHeading, LiveTag, MovedPointer,
    RestartTag, SaveButton, ScheduleMovedNote, SectionHeader, SettingsMetaContext, Switch, badgeTone, cardClass, listBlocked,
} from '../components/SettingsFields';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { isInPqcOnly } from './pqcOnly';
import {
    FEATURE_FLAGS_INTRO, autoRenewalApprovalWarning, certPolicySummary, complianceScanSummary, featureFlagTitle, httpsModeLabel,
} from './settingsText';
import {
    DEPRECATED_ALGORITHM_SUGGESTIONS, FORBIDDEN_ALGORITHMS_HINT, POLICY_SIGNATURE_ALGORITHMS, certExpiryNotificationBody, jwtIpBindingMode,
    policyAlgorithmLabel, validateForbiddenAlgorithm, warningDaysFromConfig,
} from './settingsLists';
import {
    DEFAULT_KEY_FAMILY_OPTIONS, POLICY_PRESETS, POLICY_PRESET_HINT, type PolicyPresetId, type PolicyPresetText, type PresetPreviewCounts,
    applyPolicyPreset, findServerPreset, otherServerPresets, presetBlockedReason, presetEnforcedReason, presetPreviewCounts, presetRemovalNote, presetRemovals,
    presetWarning,
} from './policyPresets';
import { DEFAULT_KEY_FAMILY_HINT, POST_QUANTUM_ROOT_CONSOLE_WARNING, defaultKeyFamilyOf } from '@shared/keyFamily';
import { LdapMappingsEditor, SunsetRulesEditor } from './SettingsTables';
import { ApiKeysPanel } from '../components/ApiKeysPanel';
import { CARD_FIELDS, type SettingsIndex, describeField, indexSettings, secretState } from './settingsMeta';
import { actionButton } from '@shared/components/actionButtons';
import { hsmCardHidden, hsmCardView } from './settingsHsm';
import { caLifecycleBody, caLifecycleProblem, caLifecycleSummary } from './caLifecycle';
import { InstanceModeLine } from '../components/InstanceModeCard';
import { PqcOnlyCard } from '../components/PqcOnlyCard';
import {
    NIST_PASSWORD_PRESET, NIST_PRESET_SUMMARY, RECOMMENDED_SESSION_HOURS, hoursPhrase, idleMinimumNote, refreshTokenRule, sessionMaximumAdvice,
    type PasswordPolicyGuidance,
} from './tighterDefaults';
import {
    type ConfigSaveScope, type SecurityPolicyCard, changedRateLimits, configCardBody, configSaveScope, disablesCeremonyRequirement, idleTimeoutToApply, rebaseConfig, rebaseFields,
    securityPolicyBody, securityPolicyCardDirty, SECURITY_POLICY_CARDS,
} from './settingsCardSaves';
import {
    type LogSinkState, type SinkLine, METRICS_HINT, SINK_FLAGS, SYSLOG_FACILITIES, eventLogLine, eventLogSummary, featureFlagLine, flagChange, metricsLine,
    syslogBody, syslogLine, syslogProblem, syslogSummary,
} from './settingsSinks';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** The line under a sink switch: what is sent now, amber when the switch is on and nothing is. */
const SinkStatus: React.FC<{ line: SinkLine }> = ({ line }) => <FieldHint tone={line.tone}>{line.text}</FieldHint>;

/** Mirrors PasswordPolicyBounds on the server. */
const PASSWORD_MIN_LENGTH_FLOOR = 8;
const PASSWORD_HISTORY_MAX = 24;

const TABS = ['General', 'Security', 'Certificates', 'Integrations', 'Logging', 'Features'] as const;
type Tab = typeof TABS[number];

/** Element id of the Restart card on the General tab. BackupRestore links to
    `/settings#restart-application` after a restore (string repeated there rather than imported,
    so that page does not pull this lazy chunk in). */
const RESTART_ANCHOR = 'restart-application';

// A composite name is shown with what it is made of; every other suggestion is its own label.
const FORBIDDEN_ALGORITHM_SUGGESTIONS: ChipSuggestion[] = POLICY_SIGNATURE_ALGORITHMS.map((value) => ({ value, label: policyAlgorithmLabel(value) }));
const DEPRECATED_SUGGESTIONS: ChipSuggestion[] = DEPRECATED_ALGORITHM_SUGGESTIONS.map((value) => ({ value }));

/** TsaConfig.DefaultPolicyOid on the server: the TSA policy under Dilenex's arc (docs/oid-allocation.md). */
const TSA_DEFAULT_POLICY_OID = '1.3.6.1.4.1.66874.1.5.1';
const validateWarningDay: Validator = (v) => validatePositiveInteger(v, 3650);

/* --- Password policy field metadata: human labels + what each value does --- */
const POLICY_FIELDS: Record<string, { label: string; hint: string }> = {
    minLength: { label: 'Minimum length', hint: 'Shortest password accepted. Length is the single strongest lever. NIST SP 800-63B asks for 15 where the password can be the only factor, and allows 8 where a second factor is always used.' },
    maxLength: { label: 'Maximum length', hint: 'Longest password accepted. 0 means no upper limit. Keep it high; a low cap blocks passphrases.' },
    minUppercase: { label: 'Minimum uppercase letters', hint: 'Exact count required, enforced even when the "at least one uppercase" rule is off. 0 means no count is enforced.' },
    minLowercase: { label: 'Minimum lowercase letters', hint: 'Exact count required, independent of the "at least one lowercase" rule. 0 means no count is enforced.' },
    minDigits: { label: 'Minimum digits', hint: 'Exact count required, independent of the "at least one digit" rule. 0 means no count is enforced.' },
    minSpecial: { label: 'Minimum symbols', hint: 'Exact count of non-alphanumeric characters required. 0 means no count is enforced.' },
    maxAgeDays: { label: 'Maximum password age (days)', hint: 'Users must change their password this many days after setting it; the expiry is stamped at each change. 0 means passwords never expire: nobody is asked to change one, including accounts whose date was stamped while a maximum age was set. NIST SP 800-63B says not to expire passwords on a schedule, only on evidence of compromise.' },
    historyCount: { label: 'Password history', hint: 'A new password may not match any of this many previous ones. 0 keeps no history and allows immediate reuse.' },
    requireUppercase: { label: 'Require at least one uppercase letter', hint: 'Rejects passwords with no A–Z character.' },
    requireLowercase: { label: 'Require at least one lowercase letter', hint: 'Rejects passwords with no a–z character.' },
    requireDigit: { label: 'Require at least one digit', hint: 'Rejects passwords with no 0–9 character.' },
    requireSymbol: { label: 'Require at least one symbol', hint: 'Rejects passwords made only of letters and digits.' },
};

/* --- Config Tab (accepts tab prop to determine which sections to show) --- */
const ConfigTab: React.FC<{ tab: Tab }> = ({ tab }) => {
    const { requireStepUp } = useStepUp();
    const { user } = useAuth();
    const { showToast } = useToast();
    const [config, setConfig] = useState<any>(null);
    const [settingsMeta, setSettingsMeta] = useState<SettingsIndex>(new Map());
    const [settingsStore, setSettingsStore] = useState<{ inUse: boolean; waitingForRestart: string[] }>({ inUse: false, waitingForRestart: [] });
    const [confirmRotateJwt, setConfirmRotateJwt] = useState(false);
    const [rotatingJwt, setRotatingJwt] = useState(false);
    const [rotateJwtError, setRotateJwtError] = useState<string | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [expanded, setExpanded] = useState<string | null>(null);
    const [saving, setSaving] = useState<string | null>(null);
    const [successMsg, setSuccessMsg] = useState<string | null>(null);
    const [restarting, setRestarting] = useState(false);
    const [ldapMappingsInvalid, setLdapMappingsInvalid] = useState(false);
    const [sunsetInvalid, setSunsetInvalid] = useState(false);
    // Certificate Policy presets: the date for the dated one, which preset filled the lists, and what it would stop.
    const [presetDate, setPresetDate] = useState('');
    const [presetFilling, setPresetFilling] = useState<PolicyPresetId | null>(null);
    const [presetFilled, setPresetFilled] = useState<{ id: PolicyPresetId; date: string; removed: number } | null>(null);
    const [presetCounts, setPresetCounts] = useState<PresetPreviewCounts | null>(null);
    const [confirmPolicySave, setConfirmPolicySave] = useState(false);
    /* The startup feature flags the Metrics, Syslog and Event Log cards switch, as stored (null
       until read, or when this account cannot read them), and their unsaved edits. */
    const [flags, setFlags] = useState<Record<string, boolean> | null>(null);
    const [flagEdits, setFlagEdits] = useState<Record<string, boolean>>({});

    // Restarting the server is the most destructive control on this page, and it was the
    // one place in adminui still using a native window.confirm — ConfirmModal is used in
    // thirty others. A native dialog blocks the page, cannot be styled to match, and is
    // dismissed by reflex.
    const [confirmRestart, setConfirmRestart] = useState(false);

    const restartPoll = useRef<ReturnType<typeof setTimeout> | null>(null);
    const restartTimeout = useRef<ReturnType<typeof setTimeout> | null>(null);
    const restartRun = useRef(0);
    const stopRestartPoll = () => {
        restartRun.current++;
        if (restartPoll.current) clearTimeout(restartPoll.current);
        if (restartTimeout.current) clearTimeout(restartTimeout.current);
        restartPoll.current = null;
        restartTimeout.current = null;
    };
    useEffect(() => stopRestartPoll, []);

    // Raw fetch with the current token: no refresh attempt and no 401 logout while the server is down.
    // Returns the process start on the server's clock (ms), null if the server answered without
    // an uptime, 'unauthorized' on a 401, or throws if it did not answer.
    const readServerStart = async (): Promise<number | null | 'unauthorized'> => {
        const token = getToken();
        const res = await fetch(`${API_BASE}/health/ready`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
            cache: 'no-store',
        });
        if (res.status >= 502 && res.status <= 504 && !res.headers.get('content-type')?.includes('json')) throw new Error('gateway');
        if (res.status === 401) return 'unauthorized';
        const body = await res.json().catch(() => null);
        if (typeof body?.uptimeSeconds !== 'number' || typeof body?.timestamp !== 'string') return null;
        const now = Date.parse(body.timestamp.replace(/(\.\d{3})\d+/, '$1'));
        return Number.isNaN(now) ? null : now - body.uptimeSeconds * 1000;
    };

    const doRestart = async () => {
        setConfirmRestart(false);
        setRestarting(true);
        try {
            const first = await readServerStart().catch(() => null);
            const baseline = typeof first === 'number' ? first : null;
            await apiPostWithMfa('/api/v1/admin/config/restart', {}, requireStepUp, StepUpOps.Restart);
            setSuccessMsg('Restart initiated. Waiting for the server to come back...');
            stopRestartPoll();
            const run = restartRun.current;
            let sawDown = false;
            const finish = () => {
                stopRestartPoll();
                setRestarting(false);
                setSuccessMsg('Server restarted successfully');
                load();
            };
            // One request in flight at a time. With a baseline, success is a reply from a process that
            // started after it; without one (no uptime visible to this user), fall back to down-then-up.
            const tick = async () => {
                try {
                    let start = await readServerStart();
                    if (run !== restartRun.current) return;
                    if (start === 'unauthorized') {
                        start = null;
                        // One forced rotation per attempt, whatever the local expiry says (clock skew).
                        // A transient failure keeps the tokens; a definitive rejection ends the session.
                        if (getToken()) {
                            const token = await forceRefresh().catch(() => undefined);
                            if (run !== restartRun.current) return;
                            if (!getToken()) { stopRestartPoll(); return; }
                            if (token) {
                                const retried = await readServerStart();
                                if (run !== restartRun.current) return;
                                start = retried === 'unauthorized' ? null : retried;
                            }
                        }
                    }
                    if (baseline != null ? (start != null && start > baseline + 1000) : sawDown) {
                        finish();
                        return;
                    }
                } catch {
                    if (run !== restartRun.current) return;
                    if (!sawDown) setSuccessMsg('Server is down. Reconnecting...');
                    sawDown = true;
                }
                restartPoll.current = setTimeout(tick, 1000);
            };
            restartPoll.current = setTimeout(tick, 1000);
            restartTimeout.current = setTimeout(() => {
                stopRestartPoll();
                setRestarting(false);
                setSuccessMsg(null);
                showToast('error', sawDown
                    ? 'The server did not come back within 2 minutes. Check the host, then reload this page.'
                    : 'A restarted server was not observed within 2 minutes. Reload this page to check its state.');
            }, 120000);
        } catch (err: any) {
            showToast('error', err.message || 'Failed to restart');
            setRestarting(false);
        }
    };

    /* Password Policy state (inlined into Security tab) */
    const [policy, setPolicy] = useState<any>(null);
    const [policyLoading, setPolicyLoading] = useState(false);
    const [policyError, setPolicyError] = useState<NoticeInput | null>(null);
    const [policySaving, setPolicySaving] = useState(false);
    /* How the stored policy compares with NIST SP 800-63B, and what the bundled blocklist holds.
       Read-only: it decides whether the preset is offered. Null until known. */
    const [policyGuidance, setPolicyGuidance] = useState<PasswordPolicyGuidance | null>(null);
    const [confirmPreset, setConfirmPreset] = useState(false);
    const [presetApplying, setPresetApplying] = useState(false);

    /* Security Policy (DB) state — runtime-tunable session/lockout/MFA/OCSP knobs, shown on the
       Security and Certificates tabs. Loaded from /admin/security-policy; each card saves its own
       fields (settingsCardSaves) with step-up MFA.
       Distinct from the yaml-backed middleware Security section which uses saveSection('security', ...).
       The instance's key ceremony, validity ceiling and user quorum on the same row are edited on
       Spaces Policy. */
    const [securityPolicy, setSecurityPolicy] = useState<any>(null);
    const [securityPolicyLoading, setSecurityPolicyLoading] = useState(false);
    const [securityPolicyError, setSecurityPolicyError] = useState<NoticeInput | null>(null);
    /* The card whose Save is in flight, or null. */
    const [securityPolicySaving, setSecurityPolicySaving] = useState<SecurityPolicyCard | null>(null);
    /* The server's refusal of the idle timeout, shown under that field. */
    const [idleTimeoutRefusal, setIdleTimeoutRefusal] = useState<string | null>(null);
    /* How many system super-administrators exist, to suggest leaving single-administrator
       settings once there are several; null until known. */
    const [systemSuperCount, setSystemSuperCount] = useState<number | null>(null);
    /* Whether PQC Only is on for the instance, for the Certificates tab's summaries and presets. */
    const { state: pqcOnlyState } = usePqcOnlyState();
    const pqcOnly = isInPqcOnly(pqcOnlyState, null);

    /* Snapshots of what the server last returned, for the unsaved-changes guard. Each loader
       stamps its own key; `dirty` is true when any live buffer differs from its snapshot. */
    const saved = useRef<Record<string, string>>({});
    const snap = (key: string, value: any) => { saved.current[key] = JSON.stringify(value); };
    /** What the server last returned under `key`, or null. */
    const savedValue = (key: string): any => { try { return JSON.parse(saved.current[key] ?? 'null'); } catch { return null; } };
    /** The config as the server last returned it, or null. */
    const savedConfig = (): any => savedValue('config');
    const differs = (key: string, value: any) => value != null && saved.current[key] !== undefined && saved.current[key] !== JSON.stringify(value);

    // Where each setting is kept and when a change takes effect. The page works without it:
    // a field then shows no badge, and the cards keep their own tags.
    const loadSettingsMeta = () => {
        apiGet<any>('/api/v1/admin/settings')
            .then((d) => {
                setSettingsMeta(indexSettings(d?.settings));
                setSettingsStore({ inUse: !!d?.storeInUse, waitingForRestart: Array.isArray(d?.waitingForRestart) ? d.waitingForRestart : [] });
            })
            .catch(() => setSettingsMeta(new Map()));
    };

    /* After a section Save, `scope` says what it wrote: that takes the stored values and unsaved
       edits in other cards stay. Without it the stored config replaces the form. */
    const load = (scope: ConfigSaveScope | null = null) => {
        setLoading(true);
        apiGet<any>('/api/v1/admin/config')
            .then((c) => {
                const base = savedConfig();
                setConfig((current: any) => rebaseConfig(current, base, c, scope));
                snap('config', c);
            })
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
        loadSettingsMeta();
    };

    const rotateJwtSecret = async () => {
        setRotatingJwt(true);
        setRotateJwtError(null);
        try {
            await apiPostWithMfa('/api/v1/admin/settings/jwt-secret/rotate', {}, requireStepUp, StepUpOps.RotateJwtSecret);
            loadSettingsMeta();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') setRotateJwtError(err.message);
        } finally {
            setRotatingJwt(false);
            setConfirmRotateJwt(false);
        }
    };

    const loadPolicyGuidance = () => {
        apiGet<PasswordPolicyGuidance>('/api/v1/admin/password-policy/guidance', { toast: false })
            .then(setPolicyGuidance)
            .catch(() => setPolicyGuidance(null));
    };

    const loadPolicy = () => {
        setPolicyLoading(true);
        apiGet<any>('/api/v1/admin/password-policy')
            .then((p) => { setPolicy(p); snap('policy', p); })
            .catch((err) => setPolicyError(errorNotice(err, 'The request failed.')))
            .finally(() => setPolicyLoading(false));
        loadPolicyGuidance();
    };

    const loadSecurityPolicy = () => {
        setSecurityPolicyLoading(true);
        setSecurityPolicyError(null);
        apiGet<any>('/api/v1/admin/security-policy')
            .then((s) => { setSecurityPolicy(s); snap('securityPolicy', s); })
            .catch((err) => setSecurityPolicyError(errorNotice(err, 'The request failed.')))
            .finally(() => setSecurityPolicyLoading(false));
        apiGet<any>('/api/v1/admin/security-policy/administrators', { toast: false })
            .then((a) => setSystemSuperCount(typeof a?.systemSuperCount === 'number' ? a.systemSuperCount : null))
            .catch(() => setSystemSuperCount(null));
    };

    /* Protocol Rate Limits (DB) — multi-row */
    const [rateLimits, setRateLimits] = useState<any[]>([]);
    const [rateLimitsLoading, setRateLimitsLoading] = useState(false);
    const [rateLimitsError, setRateLimitsError] = useState<NoticeInput | null>(null);
    const [rateLimitsSaving, setRateLimitsSaving] = useState(false);
    const loadRateLimits = () => {
        setRateLimitsLoading(true);
        setRateLimitsError(null);
        apiGet<any[]>('/api/v1/admin/rate-limit-policy')
            .then((data) => { const rows = Array.isArray(data) ? data : []; setRateLimits(rows); snap('rateLimits', rows); })
            .catch((err) => setRateLimitsError(errorNotice(err, 'The request failed.')))
            .finally(() => setRateLimitsLoading(false));
    };

    const loadFlags = () => {
        apiGet<any>('/api/v1/admin/features', { toast: false })
            .then((data) => {
                const list: any[] = Array.isArray(data) ? data : (data?.items || data?.features || []);
                const stored: Record<string, boolean> = {};
                for (const f of list) if (typeof f?.name === 'string') stored[f.name] = !!f.enabled;
                setFlags(stored);
                setFlagEdits({});
            })
            .catch(() => setFlags(null));
    };

    useEffect(() => {
        load();
        if (tab === 'General' || tab === 'Logging') loadFlags();
        if (tab === 'Security') {
            loadPolicy();
            loadSecurityPolicy();
            loadRateLimits();
        }
        if (tab === 'Certificates') loadSecurityPolicy();
    }, [tab]);

    // Unsaved-changes guard: the browser asks before a reload / tab close while any field on
    // the page differs from what the server last returned. In-app navigation is not guarded.
    const dirty = differs('config', config) || differs('policy', policy) || differs('securityPolicy', securityPolicy) || differs('rateLimits', rateLimits)
        || Object.keys(flagEdits).some((name) => flags?.[name] !== undefined && flags[name] !== flagEdits[name]);
    useEffect(() => {
        if (!dirty) return;
        const onBeforeUnload = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ''; };
        window.addEventListener('beforeunload', onBeforeUnload);
        return () => window.removeEventListener('beforeunload', onBeforeUnload);
    }, [dirty]);

    // BackupRestore links to /settings#restart-application after a restore; scroll to the
    // card once the General tab has rendered.
    useEffect(() => {
        if (loading || tab !== 'General' || window.location.hash !== `#${RESTART_ANCHOR}`) return;
        document.getElementById(RESTART_ANCHOR)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, [loading, tab]);

    /** Saves one section; true when the server accepted it, false when it failed or the step-up was cancelled. */
    const saveSection = async (endpoint: string, data: any, sectionKey: string): Promise<boolean> => {
        setSaving(sectionKey);
        setSuccessMsg(null);
        try {
            const result = await apiPutWithMfa(`/api/v1/admin/config/${endpoint}`, data, requireStepUp, `update-config`);
            setSuccessMsg(result.message || 'Saved');
            load(configSaveScope(endpoint, data));
            return true;
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save');
            return false;
        } finally {
            setSaving(null);
        }
    };

    /* PUT /config/security applies only the fields present in the body (SecurityUpdateRequest),
       so each sub-card sends just its own fields. Before this, "Save Rate Limit", "Save Binding"
       and "Save Proxy Mode" each wrote the whole section, including unsaved edits on the others. */
    const saveSecurityFields = (fields: string[], sectionKey: string) => {
        const body: Record<string, any> = {};
        for (const f of fields) body[f] = config.security[f];
        return saveSection('security', body, sectionKey);
    };

    /** A startup flag as the card shows it: the unsaved edit, else what is stored; null when it could not be read. */
    const flagValue = (name: string): boolean | null => (name in flagEdits ? flagEdits[name] : flags?.[name] ?? null);
    const storedFlag = (name: string): boolean | null => flags?.[name] ?? null;

    /**
     * Saves a card that holds settings and one startup flag: the settings first, when the card
     * changed any (`body` has fields), then the flag when it changed, through the feature flag
     * endpoint and its own step-up, as the Features tab switches it.
     */
    const saveWithFlag = async (sectionKey: string, endpoint: string | null, body: Record<string, any> | null, flagName: string) => {
        if (endpoint && body && Object.keys(body).length > 0 && !(await saveSection(endpoint, body, sectionKey))) return;
        const change = flagChange(flagName, flagValue(flagName), storedFlag(flagName));
        if (!change) return;
        setSaving(sectionKey);
        try {
            await apiPutWithMfa(`/api/v1/admin/features/${change.name}`, { enabled: change.enabled }, requireStepUp, StepUpOps.UpdateFeatureFlag, change.name);
            setFlags((current) => ({ ...(current ?? {}), [change.name]: change.enabled }));
            setFlagEdits((current) => { const next = { ...current }; delete next[change.name]; return next; });
            setSuccessMsg(`Switched ${change.enabled ? 'on' : 'off'}. It takes effect when the node next starts.`);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save the switch');
        } finally {
            setSaving(null);
        }
    };

    /** A card's switch for a startup flag, beside its label, with what is sent now under it. */
    const flagSwitch = (flagName: string, label: string, line: SinkLine, hint?: string) => {
        const value = flagValue(flagName);
        return (
            <div className="flex items-start gap-3">
                <Switch checked={!!value} disabled={value === null} label={label} onChange={(v) => setFlagEdits((current) => ({ ...current, [flagName]: v }))} />
                <div className="min-w-0">
                    <span className="block text-xs leading-4 text-ink-muted pt-1">{label} <RestartTag /></span>
                    {hint && <FieldHint>{hint}</FieldHint>}
                    {value === null
                        ? <FieldHint>The switch could not be read: reading and changing it needs permission to manage feature flags.</FieldHint>
                        : <SinkStatus line={line} />}
                </div>
            </div>
        );
    };

    /* A preset only fills the two lists; the counts of what it would stop come from reads that exist already. */
    const fillPolicyPreset = async (preset: PolicyPresetText) => {
        setPresetFilling(preset.id);
        try {
            const answer = await apiGet<any>('/api/v1/admin/config/certificate-policy/presets');
            const served = findServerPreset(answer, preset.id);
            if (!served) throw new Error('The server did not return this preset.');
            const others = otherServerPresets(answer, preset.id);
            const removed = presetRemovals(config.certPolicy, served, others);
            setConfig((current: any) => ({ ...current, certPolicy: { ...current.certPolicy, ...applyPolicyPreset(current.certPolicy, served, presetDate, others) } }));
            const [readiness, profiles] = await Promise.all([
                apiGet<any>('/api/v1/admin/post-quantum/readiness').catch(() => null),
                apiGet<any>('/api/v1/admin/cert-profiles').catch(() => null),
            ]);
            setPresetCounts(presetPreviewCounts(readiness, profiles));
            setPresetFilled({ id: preset.id, date: presetDate, removed });
        } catch (err: any) {
            showToast('error', err.message || 'Could not fill in the preset');
        } finally {
            setPresetFilling(null);
        }
    };

    const toggle = (key: string) => setExpanded(expanded === key ? null : key);
    const update = (section: string, field: string, value: any) => {
        setConfig({ ...config, [section]: { ...config[section], [field]: value } });
    };
    const updateSyslog = (field: string, value: any) => {
        setConfig({ ...config, logging: { ...config.logging, syslog: { ...config.logging?.syslog, [field]: value } } });
    };

    if (loading) return <div className="p-4 text-sm text-ink-muted">Loading...</div>;
    if (error) return <InlineNotice notice={error} />;

    // The JWT secret is never sent to the console; this is what can be said of it.
    const jwtSecret = describeField(settingsMeta, 'jwt.secret');
    const jwtSecretState = secretState(jwtSecret, settingsStore.waitingForRestart);
    const jwtSecretLine = jwtSecretState === 'environment' ? 'Supplied by an environment variable on this node'
        : jwtSecretState === 'file' ? "In this host's config.yaml"
        : jwtSecretState ? `Stored, wrapped by the signer. Version ${jwtSecret?.version}, changed ${formatDate(jwtSecret?.updatedAt ?? null)} by ${jwtSecret?.updatedBy || 'unknown'}`
        : '***';
    const jwtRotateBlocked = jwtSecretState === 'environment' ? 'An environment variable supplies the secret on this node. Change it there.'
        : !settingsStore.inUse ? 'The settings have not been moved to the database on this node.'
        : null;
    if (!config) return null;

    /* --- Password Policy helpers --- */
    const handleSavePolicy = async () => {
        setPolicySaving(true);
        try {
            await apiPutWithMfa('/api/v1/admin/password-policy', policy, requireStepUp, StepUpOps.UpdateConfig);
            snap('policy', policy);
            loadPolicyGuidance();
            showToast('success', 'Password policy updated');
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save policy');
        } finally {
            setPolicySaving(false);
        }
    };
    const updatePolicyField = (key: string, value: any) => setPolicy({ ...policy, [key]: value });
    /* One action: the server writes the preset's values over the stored policy and returns the
       result. Unsaved edits in the form are replaced by what was stored. */
    const applyNistPreset = async () => {
        setPresetApplying(true);
        try {
            const stored = await apiPostWithMfa<any>(`/api/v1/admin/password-policy/presets/${NIST_PASSWORD_PRESET}`, {}, requireStepUp, StepUpOps.UpdateConfig);
            setPolicy(stored);
            snap('policy', stored);
            loadPolicyGuidance();
            showToast('success', 'NIST SP 800-63B preset applied to the password policy');
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to apply the preset');
        } finally {
            setPresetApplying(false);
            setConfirmPreset(false);
        }
    };

    /* The bounds the server enforces (AdminPasswordPolicyController), checked before saving.
       MaxLength 0 means "no cap", so the comparisons only apply when a cap is set. A policy no
       password can satisfy locks every user out at their next change. */
    const policyNum = (k: string) => (policy && typeof policy[k] === 'number' ? policy[k] : 0);
    const policyMinsTotal = policyNum('minUppercase') + policyNum('minLowercase') + policyNum('minDigits') + policyNum('minSpecial');
    const policyProblems: string[] = [];
    if (policy && policyNum('minLength') < PASSWORD_MIN_LENGTH_FLOOR)
        policyProblems.push(`Minimum length must be at least ${PASSWORD_MIN_LENGTH_FLOOR}.`);
    if (policy && policyNum('maxLength') > 0 && policyNum('minLength') > policyNum('maxLength'))
        policyProblems.push(`Minimum length (${policyNum('minLength')}) is greater than maximum length (${policyNum('maxLength')}); no password can satisfy both.`);
    if (policy && policyNum('maxLength') > 0 && policyMinsTotal > policyNum('maxLength'))
        policyProblems.push(`The character-class minimums add up to ${policyMinsTotal}, more than the maximum length (${policyNum('maxLength')}).`);
    if (policy && policyNum('historyCount') > PASSWORD_HISTORY_MAX)
        policyProblems.push(`Password history can remember at most ${PASSWORD_HISTORY_MAX} passwords.`);

    /* --- Security Policy (DB) helpers --- */
    /* Takes the stored row: the card just saved shows the stored values, and every other card
       keeps its unsaved edits. */
    const takeStoredSecurityPolicy = (card: SecurityPolicyCard, stored: any) => {
        const base = savedValue('securityPolicy');
        setSecurityPolicy((current: any) => rebaseFields(current, base, stored, SECURITY_POLICY_CARDS[card]));
        snap('securityPolicy', stored);
    };
    /** Saves one card's fields of the security policy, and only those. */
    const handleSaveSecurityPolicy = async (card: SecurityPolicyCard) => {
        setSecurityPolicySaving(card);
        if (card === 'sessionLimits') setIdleTimeoutRefusal(null);
        try {
            const body = securityPolicyBody(card, securityPolicy);
            // A super turning the instance's ceremony requirement off applies it directly, so the
            // server asks for the disable-ceremony-requirement step-up instead (KC-07).
            const op = disablesCeremonyRequirement(body, savedValue('securityPolicy'), !!user?.isSuper)
                ? StepUpOps.DisableCeremonyRequirement : StepUpOps.UpdateConfig;
            const result = await apiPutWithMfa<any>('/api/v1/admin/security-policy', body, requireStepUp, op);
            // 202 + ceremonyId: a non-super change to the instance's key-ceremony policy waits for
            // an InstancePolicyChange ceremony; the rest was saved. The answer carries the stored row.
            const answered = result?.ceremonyId ? result?.policy : result;
            const stored = answered && typeof answered === 'object'
                ? answered
                : await apiGet<any>('/api/v1/admin/security-policy');
            takeStoredSecurityPolicy(card, stored);
            // This browser's tabs follow a changed idle timeout now, not at their next renewal.
            const idleMinutes = idleTimeoutToApply(card, stored);
            if (idleMinutes !== undefined) authClient.applyIdleTimeout(idleMinutes);
            if (result?.ceremonyId) showToast('info', `Instance policy change ceremony started. Approve it at ${ceremonyLink(result.ceremonyId)}`);
            else showToast('success', 'Security policy updated');
        } catch (err: any) {
            if (isApiError(err) && err.problem.parameter === 'sessionIdleTimeoutMinutes') {
                setIdleTimeoutRefusal(err.problem.detail ?? err.message);
            } else if (err.message !== 'Step-up MFA cancelled') {
                showToast('error', err.message || 'Failed to save security policy');
            }
        } finally {
            setSecurityPolicySaving(null);
        }
    };
    const updateSecurityPolicyField = (key: string, value: any) => setSecurityPolicy((current: any) => ({ ...current, [key]: value }));
    /** The Save button of a security-policy card: enabled by that card's own unsaved edits only. */
    const securityPolicySave = (card: SecurityPolicyCard, label: string) => (
        <SaveButton saving={securityPolicySaving === card} onClick={() => handleSaveSecurityPolicy(card)} label={label}
            disabled={securityPolicySaving !== null || !securityPolicyCardDirty(card, securityPolicy, savedValue('securityPolicy'))} />
    );

    /* --- Rate Limits helpers --- */
    const updateRateLimitField = (protocol: string, key: 'maxRequests' | 'windowMinutes', value: any) => {
        setRateLimits(rateLimits.map((r) => r.protocol === protocol ? { ...r, [key]: value } : r));
    };
    /* Only the protocols changed here are sent; the endpoint leaves the others as stored. */
    const rateLimitChanges = changedRateLimits(rateLimits, savedValue('rateLimits'));
    const handleSaveRateLimits = async () => {
        setRateLimitsSaving(true);
        try {
            await apiPutWithMfa('/api/v1/admin/rate-limit-policy', rateLimitChanges, requireStepUp, StepUpOps.UpdateConfig);
            snap('rateLimits', rateLimits);
            showToast('success', 'Rate limit policy updated');
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save rate limits');
        } finally {
            setRateLimitsSaving(false);
        }
    };
    const policyNumberFields = ['minLength', 'maxLength', 'minUppercase', 'minLowercase', 'minDigits', 'minSpecial', 'maxAgeDays', 'historyCount'];
    const policyBoolFields = ['requireUppercase', 'requireLowercase', 'requireDigit', 'requireSymbol'];

    const ocspTtlHint = 'Clients may cache this answer for this long (nextUpdate). Longer means less responder load and slower revocation visibility.';

    /* Cards whose list fields hold invalid entries cannot be saved until they are fixed. */
    const httpBlocked = listBlocked([['CORS Origins', config.http?.corsOrigins, validateOrigin]]);
    const mtlsBlocked = listBlocked([
        ['Required Paths', config.mtls?.requiredPaths, validatePathPrefix],
        ['Trusted CA Cert Paths', config.mtls?.trustedCaCertPaths, validateAbsoluteFilePath],
    ]);
    const warningDays = warningDaysFromConfig(config.certExpiryNotification);
    const expiryBlocked = listBlocked([['Warning Days', warningDays, validateWarningDay]]);
    const networkAuditBlocked = listBlocked([['Exclude Paths', config.networkAudit?.excludePaths, validatePathPrefix]]);

    return (
        <SettingsMetaContext.Provider value={settingsMeta}>
        <div className="space-y-2">
            {successMsg && (
                <div className="bg-ok-soft border border-ok/40 rounded-lg p-3 text-xs text-ok">{successMsg}</div>
            )}
            {settingsMeta.size > 0 && (
                <p className="text-xs text-ink-muted max-w-4xl">
                    Each setting says when a saved change takes effect. <LiveTag /> at once on this node; other nodes take it at their next start.{' '}
                    <RestartTag /> when this node next starts. Settings are kept in the database, except those marked{' '}
                    <span className={`px-1.5 py-0.5 text-[10px] font-semibold rounded border ${badgeTone.neutral}`}>This host</span>, which are in this host's config.yaml.
                </p>
            )}

            {/* ================================================================ */}
            {/* GENERAL TAB                                                      */}
            {/* ================================================================ */}
            {tab === 'General' && (
                <>
                    {/* Instance mode: shown and set on System Health; one line here. */}
                    <InstanceModeLine />

                    {/* Public Domain */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.baseurl} title="Public Domain" expanded={expanded === 'baseurl'} onToggle={() => toggle('baseurl')}
                            description={config.https?.publicDomain || 'Not configured — using request origin'} tag="restart" />
                        {expanded === 'baseurl' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    The public hostname used for management-UI HTTPS redirects and ACME URL binding.
                                    Must be a bare hostname or IP — no scheme, no port. Per-CA AIA/CDP base URLs are configured
                                    separately in CA Management.
                                </div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Public Domain" value={config.https?.publicDomain} path="https.publicDomain" onChange={(v) => update('https', 'publicDomain', v)} placeholder="ca.example.com"
                                        hint="Empty means URLs are built from whatever host the request arrived on, which is wrong behind a proxy and unusable for ACME JWS URL checks." />
                                    <ConfigNumber label="Public Port (443 = omitted from URLs)" value={config.https?.publicPort} path="https.publicPort" onChange={(v) => update('https', 'publicPort', v)} fallback={443}
                                        hint="The port external clients reach this server on, which may differ from the listen port behind a proxy. Anything other than 443 is written into every generated URL." />
                                </div>
                                {config.https?.publicDomain && (
                                    <div className="text-xs text-ink-muted space-y-1">
                                        <div>HTTPS base: <code className="mono text-ink-muted">https://{config.https.publicDomain}{config.https.publicPort && config.https.publicPort !== 443 ? `:${config.https.publicPort}` : ''}</code></div>
                                        <div>ACME directory: <code className="mono text-ink-muted">https://{config.https.publicDomain}{config.https.publicPort && config.https.publicPort !== 443 ? `:${config.https.publicPort}` : ''}/acme/{'<label>'}/directory</code></div>
                                    </div>
                                )}
                                <SaveButton saving={saving === 'baseurl'} onClick={() => saveSection('https', configCardBody('publicDomain', config.https), 'baseurl')} />
                            </div>
                        )}
                    </div>

                    {/* HTTP */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.http} title="HTTP" expanded={expanded === 'http'} onToggle={() => toggle('http')}
                            description={`Port ${config.http?.port || 0}, Swagger ${config.http?.swaggerEnabled ? 'On' : 'Off'}`} tag="restart" />
                        {expanded === 'http' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigNumber label="HTTP Port (0 = disabled)" value={config.http.port} path="http.port" onChange={(v) => update('http', 'port', v)}
                                        hint="Plain-HTTP listener for CRL, OCSP and AIA fetches, which relying parties make without TLS. 0 turns it off, and those URLs stop answering." />
                                    <ConfigNumber label="Public Port (behind proxy)" value={config.http.publicPort} path="http.publicPort" onChange={(v) => update('http', 'publicPort', v)} fallback={0}
                                        hint="Port external clients connect to when a proxy sits in front (proxy on 80, this process on 8080). It is written into CRL/OCSP/AIA URLs. 0 uses the listener port." />
                                    <ConfigChips label="CORS Origins" value={listFromValue(config.http.corsOrigins)} path="http.corsOrigins" onChange={(v) => update('http', 'corsOrigins', listToCsv(v))}
                                        validate={validateOrigin} caseInsensitive mono placeholder="https://app.example.com"
                                        hint="HTTPS origins whose browser scripts may call this API, as scheme, host and optional port with no path. Plain http is accepted only for localhost. Only read when Enable CORS is on." />
                                    <ConfigToggle label="Enable CORS" checked={config.http.enableCors ?? false} path="http.enableCors" onChange={(v) => update('http', 'enableCors', v)}
                                        hint="Allows browser pages on the listed origins to call the API. Off means every cross-origin browser request is refused, even in Development." />
                                    <ConfigToggle label="Swagger Enabled" checked={config.http.swaggerEnabled} path="http.swaggerEnabled" onChange={(v) => update('http', 'swaggerEnabled', v)}
                                        hint="Publishes the interactive API documentation at /swagger to anyone who can reach the port. Leave off in production." />
                                </div>
                                <p className="text-[10px] text-ink-muted">Trusted Proxy CIDRs moved to the <strong>Reverse Proxy</strong> card (Security tab).</p>
                                <SaveButton saving={saving === 'http'} onClick={() => saveSection('http', configCardBody('http', config.http), 'http')} blockedReason={httpBlocked} />
                            </div>
                        )}
                    </div>

                    {/* HTTPS (read-only) */}
                    <div className={cardClass}>
                        <SectionHeader title="HTTPS" expanded={expanded === 'https'} onToggle={() => toggle('https')}
                            description={`${httpsModeLabel(config.https?.mode)} — Port ${config.https?.port}`} tag="read-only" />
                        {expanded === 'https' && (
                            <div className="p-4 border-t border-line space-y-2">
                                <DetailField label="Mode" value={httpsModeLabel(config.https.mode)} />
                                <DetailField label="Listen Address" value={config.https.listenAddress} />
                                <DetailField label="Port" value={String(config.https.port)} />
                                <DetailField label="Renewal Window" value={config.https.renewalWindow} />
                                <div className="text-xs text-ink-muted mt-2">
                                    These are set in this host&apos;s config.yaml and take effect when the node restarts. The certificate itself is
                                    managed on the <Link to="/webtls" className="underline hover:text-ink">Web TLS Certificate</Link> page.
                                </div>
                            </div>
                        )}
                    </div>

                    {/* Metrics: the Metrics.Enabled feature flag (the same switch as on the Features tab) and the path. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.metrics} title="Metrics" expanded={expanded === 'metrics'} onToggle={() => toggle('metrics')}
                            description={storedFlag(SINK_FLAGS.metrics) === false ? 'Off' : `${storedFlag(SINK_FLAGS.metrics) ? 'On at' : 'Path'} ${config.metrics?.path || '/metrics'}`} tag="restart" />
                        {expanded === 'metrics' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    {flagSwitch(SINK_FLAGS.metrics, 'Serve metrics', metricsLine(flagValue(SINK_FLAGS.metrics), savedConfig()?.metrics?.path, config.logSinks as LogSinkState | null), METRICS_HINT)}
                                    <ConfigInput label="Path" value={config.metrics.path} path="metrics.path" onChange={(v) => update('metrics', 'path', v)}
                                        hint="Route the scrape endpoint is mounted on. Prometheus defaults to /metrics." />
                                </div>
                                <SaveButton saving={saving === 'metrics'} label="Save Metrics"
                                    disabled={config.metrics?.path === savedConfig()?.metrics?.path && !flagChange(SINK_FLAGS.metrics, flagValue(SINK_FLAGS.metrics), storedFlag(SINK_FLAGS.metrics))}
                                    onClick={() => saveWithFlag('metrics', 'metrics', config.metrics?.path !== savedConfig()?.metrics?.path ? { path: config.metrics?.path ?? '' } : null, SINK_FLAGS.metrics)} />
                            </div>
                        )}
                    </div>

                    {/* HSM (read-only), left out while the HSM is known to be off. Signer-local: with a remote
                        signer this node does not hold the settings, and the card says so rather than show blanks (settingsHsm.ts). */}
                    {!hsmCardHidden(config.hsm) && (() => {
                        const hsm = hsmCardView(config.hsm);
                        return (
                            <div className={cardClass}>
                                <SectionHeader title="HSM" expanded={expanded === 'hsm'} onToggle={() => toggle('hsm')}
                                    description={hsm.description} tag="read-only" />
                                {expanded === 'hsm' && (
                                    <div className="p-4 border-t border-line space-y-2">
                                        {hsm.rows.map((row) => <DetailField key={row.label} label={row.label} value={row.value} mono={row.mono} />)}
                                        <div className="text-xs text-ink-muted mt-2">{hsm.note}</div>
                                    </div>
                                )}
                            </div>
                        );
                    })()}

                    {/* Backup settings are edited on Backup & Restore. */}
                    <MovedPointer>Backup settings (output path, retention and verification) are on <Link to="/backup" className="underline hover:text-ink">Backup &amp; Restore</Link>.</MovedPointer>

                    {/* Restart */}
                    <div id={RESTART_ANCHOR} className="bg-raised border border-warn/40 rounded-lg p-4 scroll-mt-4">
                        <div className="flex items-center justify-between">
                            <div>
                                <h3 className="text-sm font-semibold text-ink">Restart Application</h3>
                                <p className="text-xs text-ink-muted mt-1">
                                    Applies saved changes to the settings marked Restart, takes up a rotated JWT secret, and brings a
                                    restored backup into service. The application will shut down and the process manager will restart it.
                                </p>
                            </div>
                            <button
                                onClick={() => setConfirmRestart(true)}
                                disabled={restarting}
                                className="px-4 py-2 text-sm bg-warn text-on-accent rounded hover:bg-warn-hover disabled:opacity-50 transition-colors flex-shrink-0"
                            >
                                {restarting ? 'Restarting...' : 'Restart Server'}
                            </button>
                        </div>
                        <ConfirmModal
                            isOpen={confirmRestart}
                            title="Restart server"
                            message="Restart the ModularCA server? Active connections will be dropped and issuance, OCSP and CRL responses will be unavailable until it comes back."
                            confirmLabel="Restart"
                            tone="warn"
                            loading={restarting}
                            onConfirm={doRestart}
                            onCancel={() => setConfirmRestart(false)}
                        />
                    </div>
                </>
            )}

            {/* ================================================================ */}
            {/* SECURITY TAB                                                     */}
            {/* ================================================================ */}
            {tab === 'Security' && (
                <>
                    <GroupHeading title="Sign-in" />

                    {/* Login Protection — unifies the two anti-password-guessing layers
                        (account lockout in the DB policy + per-username rate limit in the
                        yaml middleware). Each layer saves to its own endpoint. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.loginProtection} title="Login Protection" expanded={expanded === 'loginProtection'} onToggle={() => toggle('loginProtection')}
                            description={securityPolicy ? `Lockout ${securityPolicy.lockoutMinutes}m / ${securityPolicy.maxFailedLoginAttempts} tries` : 'Loading...'} tag="live" />
                        {expanded === 'loginProtection' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    Two independent layers defend against password guessing. <strong>Account lockout</strong> disables an
                                    account after repeated failures. The <strong>per-username rate limit</strong> throttles attempts in the
                                    request pipeline. Each has its own Save.
                                </div>

                                {/* Account Lockout — the security policy, read on every login */}
                                <div className="flex items-center gap-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Account Lockout</h4><LiveTag /></div>
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <ConfigNumber label="Max Failed Login Attempts" value={securityPolicy.maxFailedLoginAttempts} onChange={(v) => updateSecurityPolicyField('maxFailedLoginAttempts', v)}
                                                hint="Consecutive wrong passwords before the account is locked. A correct login resets the count." />
                                            <ConfigNumber label="Lockout Minutes (0 = permanent)" value={securityPolicy.lockoutMinutes} onChange={(v) => updateSecurityPolicyField('lockoutMinutes', v)}
                                                hint="How long the lock lasts before logins are accepted again. 0 keeps the account locked until an administrator unlocks it." />
                                            <ConfigNumber label="Login Response Delay (ms)" value={securityPolicy.loginResponseDelayMs} onChange={(v) => updateSecurityPolicyField('loginResponseDelayMs', v)}
                                                hint="Minimum time a login response takes, so an unknown username and a wrong password are indistinguishable by timing. 0 disables the padding." />
                                        </div>
                                        {securityPolicySave('lockout', 'Save Lockout')}
                                    </>
                                )}

                                {/* Per-Username Rate Limit */}
                                <div className="flex items-center gap-2 pt-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Per-Username Rate Limit</h4><AppliesTag fields={['security.maxPerUsernameLoginFailures', 'security.perUsernameLoginFailureWindowMinutes']} /></div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigNumber label="Per-Username Failure Limit" value={config.security.maxPerUsernameLoginFailures} path="security.maxPerUsernameLoginFailures" onChange={(v) => update('security', 'maxPerUsernameLoginFailures', v)}
                                        hint="Failed sign-in and password-change attempts allowed for one username from any number of IPs within the window; further requests are then refused. Successful sign-ins do not count. Catches many-IP attacks that per-IP limits miss. 0 turns it off." />
                                    <ConfigNumber label="Per-Username Failure Window (min)" value={config.security.perUsernameLoginFailureWindowMinutes} path="security.perUsernameLoginFailureWindowMinutes" onChange={(v) => update('security', 'perUsernameLoginFailureWindowMinutes', v)}
                                        hint="Length of the sliding window the failed attempts are counted over." />
                                </div>
                                <SaveButton saving={saving === 'securityRateLimit'} onClick={() => saveSecurityFields(['maxPerUsernameLoginFailures', 'perUsernameLoginFailureWindowMinutes'], 'securityRateLimit')} label="Save Per-Username Limit" />
                            </div>
                        )}
                    </div>

                    {/* Password Policy (inlined) */}
                    <div className={cardClass}>
                        <SectionHeader title="Password Policy" expanded={expanded === 'passwordPolicy'} onToggle={() => toggle('passwordPolicy')}
                            description={policyGuidance ? (policyGuidance.nist80063B.meets ? 'Length and blocklist, meets NIST SP 800-63B' : 'Length, complexity and rotation rules; NIST SP 800-63B preset available') : 'Length, complexity and rotation rules'} tag="live" />
                        {expanded === 'passwordPolicy' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {policyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {policyError && <InlineNotice notice={policyError} />}
                                {policy && (
                                    <>
                                        <p className="text-[11px] text-ink-muted">
                                            Applies to local accounts when a password is set or changed; LDAP users are governed by the directory.
                                            A password already stored is never checked again at sign-in, so a stricter policy locks nobody out.
                                            The "require at least one" switches and the minimum counts are independent rules: a count of 2 is
                                            enforced even with its switch off, and a switch on with a count of 0 demands exactly one.
                                        </p>
                                        {policyGuidance && !policyGuidance.nist80063B.meets && (
                                            <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info space-y-2">
                                                <div>
                                                    This policy differs from <strong>NIST SP 800-63B</strong>, which a new install starts with. The preset sets: {NIST_PRESET_SUMMARY}.
                                                    Every setting stays editable afterwards, for organizations required to keep composition rules or rotation.
                                                </div>
                                                <ul className="list-disc pl-5 space-y-0.5">
                                                    {policyGuidance.nist80063B.differences.map((d) => <li key={d}>{d}</li>)}
                                                </ul>
                                                <button type="button" onClick={() => setConfirmPreset(true)} disabled={presetApplying} className={actionButton}>
                                                    {presetApplying ? 'Applying...' : 'Apply NIST SP 800-63B preset'}
                                                </button>
                                            </div>
                                        )}
                                        {policyGuidance?.nist80063B.meets && (
                                            <div className="text-[11px] text-ink-muted">This policy meets NIST SP 800-63B: length is the requirement, there are no composition rules or scheduled expiry, and new passwords are checked against a blocklist.</div>
                                        )}
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            {Object.entries(policy).filter(([key]) => policyNumberFields.includes(key)).map(([key, value]) => (
                                                <div key={key}>
                                                    <label className={labelClass}>{POLICY_FIELDS[key]?.label ?? key}</label>
                                                    <input
                                                        type="text"
                                                        inputMode="numeric"
                                                        value={value != null ? String(value) : ''}
                                                        onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); updatePolicyField(key, v === '' ? '' : parseInt(v)); }}
                                                        onBlur={() => { if (!value && value !== 0) updatePolicyField(key, 0); }}
                                                        className={inputClass}
                                                    />
                                                    {POLICY_FIELDS[key] && <FieldHint>{POLICY_FIELDS[key].hint}</FieldHint>}
                                                </div>
                                            ))}
                                            {Object.entries(policy).filter(([key]) => policyBoolFields.includes(key)).map(([key, value]) => (
                                                <div key={key}>
                                                    <div className="flex items-center gap-2">
                                                        <input
                                                            id={`pw-${key}`}
                                                            type="checkbox"
                                                            checked={!!value}
                                                            onChange={(e) => updatePolicyField(key, e.target.checked)}
                                                            className="w-4 h-4 bg-raised border-line-strong rounded"
                                                        />
                                                        <label htmlFor={`pw-${key}`} className="text-xs text-ink">{POLICY_FIELDS[key]?.label ?? key}</label>
                                                    </div>
                                                    {POLICY_FIELDS[key] && <FieldHint className="pl-6">{POLICY_FIELDS[key].hint}</FieldHint>}
                                                </div>
                                            ))}
                                        </div>
                                        <h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide pt-2">Blocklist</h4>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <div>
                                                <ConfigToggle label="Check the bundled blocklist" checked={!!policy.useBundledBlocklist} onChange={(v) => updatePolicyField('useBundledBlocklist', v)}
                                                    hintTone={policyGuidance && !policyGuidance.bundledBlocklist.available ? 'warn' : 'muted'}
                                                    hint={policyGuidance && !policyGuidance.bundledBlocklist.available
                                                        ? `The list shipped with ModularCA (${policyGuidance.bundledBlocklist.fileName} beside the program files) was not found on this node, so nothing is checked against it. Reinstall the release to put it back.`
                                                        : `A new password is refused when it is on the list shipped with ModularCA${policyGuidance ? ` (${policyGuidance.bundledBlocklist.entries.toLocaleString('en-US')} entries, a starter list of the most common choices)` : ''}, ignoring case, or is one entry or one or two characters repeated. Checked on this server only: no password and no hash of one is sent anywhere.`} />
                                            </div>
                                            <div>
                                                <label className={labelClass}>Your own blocklist</label>
                                                <div className="text-xs text-ink mono break-all">{policy.dictionaryPath || 'None'}</div>
                                                <FieldHint>
                                                    A file of your own in config/password-dictionaries on the server, set through the API (dictionaryPath). It is checked in addition to
                                                    the bundled list, not instead of it{policy.dictionaryIsHashed ? '; this one lists SHA-256 hashes' : ''}.
                                                </FieldHint>
                                            </div>
                                        </div>
                                        {policyProblems.map((p) => <FieldHint key={p} tone="warn">{p} Save is blocked until this is fixed.</FieldHint>)}
                                        <SaveButton saving={policySaving} disabled={policyProblems.length > 0} onClick={handleSavePolicy} label="Save Policy" />
                                        <ConfirmModal
                                            isOpen={confirmPreset}
                                            title="Apply the NIST SP 800-63B preset"
                                            message={`Set the password policy to: ${NIST_PRESET_SUMMARY}? Password history and your own blocklist are kept. Passwords already in use keep working; the policy applies when a password is next set or changed. Unsaved edits on this card are discarded.`}
                                            confirmLabel="Apply preset"
                                            tone="accent"
                                            loading={presetApplying}
                                            onConfirm={applyNistPreset}
                                            onCancel={() => setConfirmPreset(false)}
                                        />
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    {/* Login Banner — stored on the SecurityPolicy row, edited in its own card */}
                    <div className={cardClass}>
                        <SectionHeader title="Login Banner" expanded={expanded === 'loginBanner'} onToggle={() => toggle('loginBanner')}
                            description={securityPolicy?.loginBanner ? 'Configured' : 'Not configured'} tag="live" />
                        {expanded === 'loginBanner' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="bg-warn-soft border border-warn/40 rounded p-3 text-xs text-warn">
                                            Users must acknowledge this banner before reaching the login page. Stored on the
                                            <code className="bg-sunken px-1 rounded mx-1">SecurityPolicy</code>row; step-up MFA required to save.
                                            Leave empty to skip the banner step entirely.
                                        </div>
                                        <ConfigInput
                                            label="Banner Title"
                                            value={securityPolicy.loginBannerTitle}
                                            onChange={(v) => updateSecurityPolicyField('loginBannerTitle', v)}
                                            placeholder="System Use Notification"
                                        />
                                        <ConfigTextarea
                                            label="Banner Body"
                                            value={securityPolicy.loginBanner}
                                            onChange={(v) => updateSecurityPolicyField('loginBanner', v)}
                                            placeholder={"You are accessing a restricted system...\n\nLine breaks are preserved."}
                                            rows={8}
                                            hint="Newlines render verbatim on the acknowledgment page. Leave title blank to use the default 'System Use Notification' heading."
                                        />
                                        {securityPolicySave('loginBanner', 'Save Login Banner')}
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    {/* LDAP Auth */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.ldapAuth} title="LDAP Authentication" expanded={expanded === 'ldapAuth'} onToggle={() => toggle('ldapAuth')}
                            description={config.ldapAuth?.enabled ? `${config.ldapAuth.host}:${config.ldapAuth.port}` : 'Disabled'} tag="live" />
                        {expanded === 'ldapAuth' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {!user?.isSuper && (
                                    <p className="text-[11px] text-ink-muted">
                                        Only a system super-administrator can change the server, TLS, bind identity, search settings or group mappings, or turn LDAP sign-in on.
                                        A directory bind signs in as the local account of the same name, so whoever controls the directory can sign in as any account.
                                        You can turn LDAP sign-in off, and turn group sync on or off.
                                    </p>
                                )}
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.ldapAuth.enabled} path="ldapAuth.enabled" onChange={(v) => update('ldapAuth', 'enabled', v)} disabled={!user?.isSuper && !config.ldapAuth.enabled}
                                        hint="Logins are verified by binding to the directory as the user; a successful bind is accepted as proof of the password. Applies live, no restart." />
                                    <ConfigInput label="Host" value={config.ldapAuth.host} path="ldapAuth.host" onChange={(v) => update('ldapAuth', 'host', v)} disabled={!user?.isSuper}
                                        hint="Directory server this instance binds to. Whoever controls this host can approve any login, so change it only over a verified channel." />
                                    <ConfigNumber label="Port" value={config.ldapAuth.port} path="ldapAuth.port" onChange={(v) => update('ldapAuth', 'port', v)} fallback={389} disabled={!user?.isSuper}
                                        hint="389 for plain LDAP, 636 for LDAPS." />
                                    <ConfigToggle label="Use SSL" checked={config.ldapAuth.useSsl} path="ldapAuth.useSsl" onChange={(v) => update('ldapAuth', 'useSsl', v)} disabled={!user?.isSuper}
                                        hintTone={config.ldapAuth.useSsl ? 'muted' : 'warn'}
                                        hint="Connects over LDAPS. Off sends the service-account password and every user's login password to the directory in clear text; there is no StartTLS path." />
                                    <ConfigInput label="Search Base DN" value={config.ldapAuth.searchBaseDn} path="ldapAuth.searchBaseDn" onChange={(v) => update('ldapAuth', 'searchBaseDn', v)} disabled={!user?.isSuper}
                                        hint="Subtree searched for the user's entry, e.g. OU=People,DC=example,DC=com." />
                                    <ConfigInput label="Search Filter" value={config.ldapAuth.searchFilter} path="ldapAuth.searchFilter" onChange={(v) => update('ldapAuth', 'searchFilter', v)} disabled={!user?.isSuper}
                                        hint="LDAP filter locating the user; {0} is replaced with the login name." />
                                    <ConfigInput label="Bind DN" value={config.ldapAuth.bindDn} path="ldapAuth.bindDn" onChange={(v) => update('ldapAuth', 'bindDn', v)} disabled={!user?.isSuper}
                                        hint="Service account used to search for users before they authenticate. Blank attempts an anonymous search." />
                                    {/* The bind password was previously not editable here at all, so it could
                                        only be set in config.yaml. It loads as *** when one is stored; leaving
                                        that placeholder untouched keeps the existing password. */}
                                    <ConfigInput label="Bind Password" value={config.ldapAuth.bindPassword} path="ldapAuth.bindPassword" onChange={(v) => update('ldapAuth', 'bindPassword', v)} type="password" placeholder="Leave unchanged to keep current" disabled={!user?.isSuper}
                                        hint="Shown as *** when one is stored. Leave it as-is to keep the current password; type a new one to replace it." />
                                    <ConfigToggle label="Group Sync Enabled" checked={config.ldapAuth.groupSyncEnabled} path="ldapAuth.groupSyncEnabled" onChange={(v) => update('ldapAuth', 'groupSyncEnabled', v)}
                                        hint="The LdapGroupSync job periodically re-reads each LDAP user's groups and applies the mappings below, granting local group memberships to match. It revokes only memberships it granted itself; one from an administrator or the first-time setup is kept." />
                                    {/* LdapAuth.AutoProvisionUsers and GroupMemberAttribute have no input: nothing
                                        acts on either. Save sends config.ldapAuth whole, with both as the GET returned them. */}
                                    <ConfigInput label="Group Search Base DN" value={config.ldapAuth.groupSearchBaseDn} path="ldapAuth.groupSearchBaseDn" onChange={(v) => update('ldapAuth', 'groupSearchBaseDn', v)} disabled={!user?.isSuper}
                                        hint="Subtree searched for groups during sync." />
                                    <ConfigInput label="Group Search Filter" value={config.ldapAuth.groupSearchFilter} path="ldapAuth.groupSearchFilter" onChange={(v) => update('ldapAuth', 'groupSearchFilter', v)} disabled={!user?.isSuper}
                                        hint="Filter selecting the groups a user belongs to; {0} is replaced with the user's DN." />
                                    <div className="md:col-span-2">
                                        <LdapMappingsEditor value={config.ldapAuth.groupToRoleMappings} savedValue={savedConfig()?.ldapAuth?.groupToRoleMappings}
                                            onChange={(v) => update('ldapAuth', 'groupToRoleMappings', v)}
                                            disabled={!user?.isSuper} onInvalidChange={setLdapMappingsInvalid} />
                                    </div>
                                </div>
                                <SaveButton saving={saving === 'ldapAuth'} onClick={() => saveSection('ldap-auth', config.ldapAuth, 'ldapAuth')}
                                    blockedReason={ldapMappingsInvalid ? 'Fix the group mappings marked in red before saving.' : null} />
                            </div>
                        )}
                    </div>

                    {/* mTLS */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.mtls} title="mTLS" expanded={expanded === 'mtls'} onToggle={() => toggle('mtls')}
                            description={config.mtls?.enabled ? (config.mtls.authSubdomain || 'AuthSubdomain not set') : 'Disabled'} tag="restart" />
                        {expanded === 'mtls' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <InlineNotice severity="info" notice="mTLS never counts as step-up, and a client certificate alone does not sign anyone in: the account still completes its usual sign-in." />
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.mtls?.enabled ?? false} path="mtls.enabled" onChange={(v) => update('mtls', 'enabled', v)}
                                        hint="Offers certificate-based login: connections to the auth subdomain are asked for a client certificate; every other hostname gets a normal handshake." />
                                    <ConfigInput label="Auth Subdomain" value={config.mtls?.authSubdomain} path="mtls.authSubdomain" onChange={(v) => update('mtls', 'authSubdomain', v)} placeholder="mtls.ca.example.com"
                                        hint="Hostname whose TLS handshake requests a client certificate. Needs DNS pointing here and the Web TLS certificate's SANs must include it, or clients fail before login." />
                                    <ConfigChips label="Required Paths" value={listFromValue(config.mtls?.requiredPaths)} path="mtls.requiredPaths" onChange={(v) => update('mtls', 'requiredPaths', v)}
                                        validate={validatePathPrefix} mono placeholder="/api/v1/admin"
                                        hint="Path prefixes that refuse any request not carrying a valid client certificate, regardless of hostname." />
                                    <div className="md:col-span-2">
                                        <ConfigChips label="Trusted CA Cert Paths" value={listFromValue(config.mtls?.trustedCaCertPaths)} path="mtls.trustedCaCertPaths" onChange={(v) => update('mtls', 'trustedCaCertPaths', v)}
                                            validate={validateAbsoluteFilePath} mono placeholder="/etc/modularca/client-ca.pem"
                                            hint="Absolute paths of PEM files on the server, for the CAs whose certificates count as a login. A certificate from any other issuer is rejected at the handshake. Each file is checked when you save." />
                                    </div>
                                </div>
                                <SaveButton saving={saving === 'mtls'} onClick={() => saveSection('mtls', config.mtls, 'mtls')} label="Save mTLS" blockedReason={mtlsBlocked} />

                                {/* Revocation check — on the security policy row, with its own Save */}
                                <div className="flex items-center gap-2 pt-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Revocation Check</h4><LiveTag /></div>
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <ConfigToggle label="Require mTLS OCSP Check" checked={securityPolicy.requireMtlsOcspCheck ?? false} onChange={(v) => updateSecurityPolicyField('requireMtlsOcspCheck', v)}
                                                hint="Client certificates presented for mTLS login are checked for revocation against the issuing CA. Off means a revoked certificate still logs in until it expires." />
                                        </div>
                                        {securityPolicySave('revocationCheck', 'Save Revocation Check')}
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    <GroupHeading title="Sessions & step-up" />

                    {/* Sessions: how long a sign-in lasts. Session limits (security policy), refresh token lifetime
                        (tokens) and JWT/refresh binding (security middleware), each group with its own Save. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.tokenBinding} title="Sessions" expanded={expanded === 'tokenBinding'} onToggle={() => toggle('tokenBinding')}
                            description={`Session maximum ${securityPolicy ? hoursPhrase(securityPolicy.maxSessionLifetimeHours) : '...'}, refresh ${config.tokens?.refreshTokenDays || 7}d, access token 7m (fixed) — JWT IP binding: ${jwtIpBindingMode(config.security?.bindJwtToIp)}`} />
                        {expanded === 'tokenBinding' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    How long a sign-in lasts, and the rules that tie it to where it was issued. Each group has its own Save.
                                </div>
                                {/* Session limits — the security policy row */}
                                <div className="flex items-center gap-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Session Limits</h4><LiveTag /></div>
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <div>
                                                <ConfigNumber label="Session Idle Timeout (min, 0 = none, minimum 5)" value={securityPolicy.sessionIdleTimeoutMinutes}
                                                    onChange={(v) => { setIdleTimeoutRefusal(null); updateSecurityPolicyField('sessionIdleTimeoutMinutes', v); }}
                                                    hint="Minutes without activity in any console tab before the console signs the user out, after a one-minute warning. 0 means no idle sign-out. NIST SP 800-63B allows at most 30 at AAL2 and 15 at AAL3." />
                                                {idleTimeoutRefusal && <InlineNotice variant="line" notice={idleTimeoutRefusal} className="mt-1" />}
                                                <InlineNotice severity="warning" className="mt-1"
                                                    notice={idleMinimumNote(savedValue('securityPolicy')?.sessionIdleTimeoutMinutes)} />
                                            </div>
                                            <ConfigNumber label="Max Concurrent Sessions (0 = unlimited)" value={securityPolicy.maxConcurrentSessions} onChange={(v) => updateSecurityPolicyField('maxConcurrentSessions', v)}
                                                hint="Devices or browsers one user may be logged in from at once. Logging in beyond this ends the oldest session." />
                                            <div>
                                                <ConfigNumber label="Max Session Lifetime (hours, 0 = unlimited)" value={securityPolicy.maxSessionLifetimeHours} onChange={(v) => updateSecurityPolicyField('maxSessionLifetimeHours', v)}
                                                    hint={`Hours from sign-in, however active the user is; after this a fresh sign-in is required. Now ${hoursPhrase(securityPolicy.maxSessionLifetimeHours)}. It wins over the refresh token lifetime: no refresh token and no access token is valid past it. Lowering it ends sessions already older than the new value at their next refresh. 0 removes the maximum.`} />
                                                {sessionMaximumAdvice(securityPolicy.maxSessionLifetimeHours) && (
                                                    <FieldHint>
                                                        {sessionMaximumAdvice(securityPolicy.maxSessionLifetimeHours)}{' '}
                                                        <button type="button" onClick={() => updateSecurityPolicyField('maxSessionLifetimeHours', RECOMMENDED_SESSION_HOURS)}
                                                            className="underline font-semibold text-ink hover:text-accent-ink">
                                                            Set to {RECOMMENDED_SESSION_HOURS} hours
                                                        </button>
                                                        {' '}(applies when you save this group).
                                                    </FieldHint>
                                                )}
                                            </div>
                                        </div>
                                        {securityPolicySave('sessionLimits', 'Save Session Limits')}
                                    </>
                                )}

                                {/* Refresh Token Lifetime */}
                                <div className="flex items-center gap-2 pt-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">Refresh Token Lifetime</h4><AppliesTag fields={['tokens.refreshTokenDays']} /></div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigNumber label="Refresh Token Lifetime (days, 1-30)" value={config.tokens.refreshTokenDays} path="tokens.refreshTokenDays" onChange={(v) => update('tokens', 'refreshTokenDays', v)} fallback={7}
                                        hint="Days one refresh token stays usable when the session is not refreshed in the meantime. A stolen refresh token stays usable for the same period, subject to the bindings below and the session limits above." />
                                </div>
                                <FieldHint>{refreshTokenRule(config.tokens.refreshTokenDays, securityPolicy?.maxSessionLifetimeHours)}</FieldHint>
                                <SaveButton saving={saving === 'tokens'} onClick={() => saveSection('tokens', config.tokens, 'tokens')} label="Save Lifetime" />

                                {/* JWT & Refresh Binding */}
                                <div className="flex items-center gap-2 pt-2"><h4 className="text-xs font-semibold text-ink-muted uppercase tracking-wide">JWT &amp; Refresh Binding</h4><AppliesTag fields={['security.bindJwtToIp', 'security.bindRefreshTokenToIp', 'security.bindRefreshTokenToFingerprint', 'security.allowRefreshTokenMismatch']} /></div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <div>
                                        <label className="block text-xs text-ink-muted mb-1">JWT IP Binding<FieldBadges path="security.bindJwtToIp" /></label>
                                        <select value={jwtIpBindingMode(config.security.bindJwtToIp)} onChange={(e) => update('security', 'bindJwtToIp', e.target.value)} className={inputClass}>
                                            <option value="Off">Off (no IP binding)</option>
                                            <option value="Exact">Exact (must match issue-time IP)</option>
                                            <option value="Subnet24">Subnet /24 (tolerant of NAT)</option>
                                        </select>
                                        <FieldHint>Ties every access token to the address it was issued to. Exact logs users out whenever their IP changes (mobile, VPN reconnects); Subnet /24 tolerates movement within one IPv4 /24 or IPv6 /64.</FieldHint>
                                    </div>
                                    <ConfigToggle label="Bind Refresh Token to IP" checked={config.security.bindRefreshTokenToIp ?? true} path="security.bindRefreshTokenToIp" onChange={(v) => update('security', 'bindRefreshTokenToIp', v)}
                                        hint="Audit only: a refresh from a different IP than the one the token was issued to is written to the audit log and still succeeds. Nothing is refused, so roaming and dual-stack clients keep working." />
                                    <ConfigToggle label="Bind Refresh Token to Fingerprint" checked={config.security.bindRefreshTokenToFingerprint ?? true} path="security.bindRefreshTokenToFingerprint" onChange={(v) => update('security', 'bindRefreshTokenToFingerprint', v)}
                                        hint="A refresh from a different browser or User-Agent than the issuing one is refused." />
                                    <ConfigToggle label="Allow Refresh Token Mismatch (forensic)" checked={config.security.allowRefreshTokenMismatch ?? false} path="security.allowRefreshTokenMismatch" onChange={(v) => update('security', 'allowRefreshTokenMismatch', v)}
                                        hintTone={config.security.allowRefreshTokenMismatch ? 'warn' : 'muted'}
                                        hint="Fingerprint mismatches are written to the audit log but the refresh still succeeds. While on, the fingerprint binding above protects nothing; use it to observe before enforcing. The IP setting is audit only either way." />
                                </div>
                                <SaveButton saving={saving === 'securityBinding'} onClick={() => saveSecurityFields(['bindJwtToIp', 'bindRefreshTokenToIp', 'bindRefreshTokenToFingerprint', 'allowRefreshTokenMismatch'], 'securityBinding')} label="Save Binding Rules" />
                                <p className="text-[11px] text-ink-muted pt-2">
                                    Access tokens last 7 minutes and the console renews them from minute 5. This is fixed.
                                </p>
                            </div>
                        )}
                    </div>

                    {/* JWT (read-only) */}
                    <div className={cardClass}>
                        <SectionHeader title="JWT" expanded={expanded === 'jwt'} onToggle={() => toggle('jwt')}
                            description={`Issuer: ${config.jwt?.issuer ?? '...'}`} tag="restart" />
                        {expanded === 'jwt' && (
                            <div className="p-4 border-t border-line space-y-2">
                                <DetailField label="Issuer" value={config.jwt.issuer} />
                                <DetailField label="Audience" value={config.jwt.audience} />
                                <DetailField label="Secret" value={jwtSecretLine} />
                                <div className="text-xs text-ink-muted mt-2">Issuer and audience are changed on the host with the <code className="mono">--settings</code> command, and a change takes effect when the node next starts. The secret is never shown.</div>
                                {jwtSecretState === 'waiting' && (
                                    <div className="bg-warn-soft border border-warn/40 rounded p-3 text-xs text-warn">
                                        A new secret is stored and waits for a restart. This node signs and accepts sessions with the previous
                                        one until it restarts (Restart Server, on the General tab).
                                    </div>
                                )}
                                {rotateJwtError && (
                                    <div className="px-4 py-2 bg-crit-soft border border-crit/40 rounded text-crit text-sm">{rotateJwtError}</div>
                                )}
                                <div className="flex items-center gap-3 pt-2 flex-wrap">
                                    <button type="button" onClick={() => setConfirmRotateJwt(true)} disabled={rotatingJwt || !!jwtRotateBlocked} className={actionButton}>
                                        {rotatingJwt ? 'Rotating...' : 'Rotate secret'}
                                    </button>
                                    <span className="text-xs text-ink-muted">
                                        {jwtRotateBlocked || 'Generates a new secret and stores it wrapped by the signer. Each node uses it from its next start.'}
                                    </span>
                                </div>
                                <ConfirmModal
                                    isOpen={confirmRotateJwt}
                                    title="Rotate JWT secret"
                                    message="Generate a new JWT secret? It is stored now and used from each node's next start. From then on, access tokens signed with the old secret are refused, so everyone signed in has to sign in again. Until every node has restarted, a node on the old secret and one on the new do not accept each other's sessions. This cannot be undone."
                                    confirmLabel="Rotate"
                                    tone="warn"
                                    loading={rotatingJwt}
                                    onConfirm={rotateJwtSecret}
                                    onCancel={() => setConfirmRotateJwt(false)}
                                />
                            </div>
                        )}
                    </div>

                    {/* Step-up and MFA — timings on the security policy row */}
                    <div className={cardClass}>
                        <SectionHeader title="Step-up and MFA" expanded={expanded === 'stepUp'} onToggle={() => toggle('stepUp')}
                            description={securityPolicy ? `Step-up proof ${securityPolicy.stepUpTokenTtlSeconds}s, MFA step ${securityPolicy.mfaSessionTtlSeconds}s` : 'Loading...'} tag="live" />
                        {expanded === 'stepUp' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <ConfigNumber label="Step-Up Token TTL (sec, 30-300)" value={securityPolicy.stepUpTokenTtlSeconds} onChange={(v) => updateSecurityPolicyField('stepUpTokenTtlSeconds', v)}
                                                hint="How long a completed step-up MFA proof stays valid for the sensitive operation it was requested for. Values outside 30–300 are clamped on save." />
                                            <ConfigNumber label="MFA Session TTL (sec, 60-900)" value={securityPolicy.mfaSessionTtlSeconds} onChange={(v) => updateSecurityPolicyField('mfaSessionTtlSeconds', v)}
                                                hint="Time allowed between a correct password and completing the MFA step; after that the login starts over. Clamped to 60–900." />
                                            <ConfigNumber label="WebAuthn Challenge TTL (sec, 30-600)" value={securityPolicy.webAuthnChallengeTtlSeconds} onChange={(v) => updateSecurityPolicyField('webAuthnChallengeTtlSeconds', v)}
                                                hint="How long a security-key prompt stays answerable before it must be requested again. Clamped to 30–600." />
                                            <ConfigToggle label="Require WebAuthn User Verification" checked={securityPolicy.requireWebAuthnUserVerification ?? true} onChange={(v) => updateSecurityPolicyField('requireWebAuthnUserVerification', v)}
                                                hint="Security keys must verify the person (PIN or biometric), not just presence. Off lets anyone holding the key authenticate with a touch." />
                                            <ConfigNumber label="Step-Up Failure Threshold" value={securityPolicy.stepUpFailureThreshold} onChange={(v) => updateSecurityPolicyField('stepUpFailureThreshold', v)}
                                                hint="Failed step-up attempts by one user within the window before step-up is locked for that user." />
                                            <ConfigNumber label="Step-Up Failure Window (sec)" value={securityPolicy.stepUpFailureWindowSeconds} onChange={(v) => updateSecurityPolicyField('stepUpFailureWindowSeconds', v)}
                                                hint="Sliding window, in seconds, over which those failures are counted." />
                                        </div>
                                        {securityPolicySave('stepUp', 'Save Step-up and MFA')}
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    <GroupHeading title="Network access" />

                    {/* Reverse Proxy — proxy mode (security) + trusted CIDRs (http), previously
                        split across the Security and HTTP cards. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.reverseProxy} title="Reverse Proxy" expanded={expanded === 'reverseProxy'} onToggle={() => toggle('reverseProxy')}
                            description={config.security?.behindReverseProxy ? 'Behind proxy' : 'Direct'} tag="restart" />
                        {expanded === 'reverseProxy' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    Settings for running behind a load balancer or reverse proxy. Each Save writes only its own field,
                                    so unsaved edits on the General → HTTP card are kept.
                                </div>
                                <ConfigToggle label="Behind Reverse Proxy" checked={config.security.behindReverseProxy ?? false} path="security.behindReverseProxy" onChange={(v) => update('security', 'behindReverseProxy', v)}
                                    hintTone={config.security.behindReverseProxy && !config.http.trustedProxyCidrs ? 'warn' : 'muted'}
                                    hint={config.security.behindReverseProxy && !config.http.trustedProxyCidrs
                                        ? 'On, but no trusted CIDRs are listed. This is refused on save and at startup, because every client would appear to come from the proxy. Save the proxy\'s CIDR below first.'
                                        : 'Rate limiting and IP binding use the client address from X-Forwarded-For sent by a proxy in the ranges below. If on with no proxy in front, any client can forge its address.'} />
                                <SaveButton saving={saving === 'securityProxy'} onClick={() => saveSecurityFields(['behindReverseProxy'], 'securityProxy')} label="Save Proxy Mode" />
                                <ConfigInput label="Trusted Proxy CIDRs" value={config.http.trustedProxyCidrs} path="http.trustedProxyCidrs" onChange={(v) => update('http', 'trustedProxyCidrs', v)} placeholder="10.0.0.0/8, 172.16.0.0/12"
                                    hint="Only proxies in these ranges may set forwarded headers. Empty means loopback only, and is refused while Behind Reverse Proxy is on. Each entry is address/prefix, e.g. 10.0.1.5/32. Name the actual proxy subnet, not RFC1918 wholesale." />
                                <SaveButton saving={saving === 'trustedProxies'} onClick={() => saveSection('http', configCardBody('trustedProxies', config.http), 'trustedProxies')} label="Save Trusted Proxy CIDRs" />
                            </div>
                        )}
                    </div>

                    {/* IP access: the master switch and exempt paths are on IP Access Lists */}
                    <MovedPointer>The IP access master switch and the exempt paths are on <Link to="/whitelists" className="underline hover:text-ink">IP Access Lists</Link>, with the rules they govern.</MovedPointer>

                    {/* Rate Limiting (DB) — per-protocol policy rows */}
                    <div className={cardClass}>
                        <SectionHeader title="Rate Limiting" expanded={expanded === 'rateLimiting'} onToggle={() => toggle('rateLimiting')}
                            description={rateLimits.length ? `${rateLimits.length} protocol rows` : 'Defaults (no overrides)'} tag="live" />
                        {expanded === 'rateLimiting' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-ok-soft border border-ok/40 rounded p-3 text-xs text-ok">
                                    Per-protocol, per-IP limits stored in the DB-backed
                                    <code className="bg-sunken px-1 mx-1 rounded">ProtocolRateLimits</code> table.
                                    A short address without a row of its own (such as OCSP_SHORT) follows its long form&apos;s row;
                                    any other protocol without a row uses its built-in default. Step-up MFA required on save.
                                    Each row means: one client IP may make at most <em>Max Requests</em> to that protocol within
                                    <em> Window Min</em> minutes; further requests get 429 until the window passes.
                                </div>
                                {rateLimitsLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {rateLimitsError && <InlineNotice notice={rateLimitsError} />}
                                {rateLimits.length > 0 && (
                                    <>
                                        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-4">
                                            {rateLimits.map((row) => (
                                                <div key={row.protocol} className="space-y-2">
                                                    <h4 className="text-xs font-semibold text-ink uppercase tracking-wide">{row.protocol}</h4>
                                                    <ConfigNumber label="Max Requests" value={row.maxRequests}
                                                        onChange={(v) => updateRateLimitField(row.protocol, 'maxRequests', v)} fallback={100} />
                                                    <ConfigNumber label="Window Min" value={row.windowMinutes}
                                                        onChange={(v) => updateRateLimitField(row.protocol, 'windowMinutes', v)} fallback={1} />
                                                </div>
                                            ))}
                                        </div>
                                        <SaveButton saving={rateLimitsSaving} onClick={handleSaveRateLimits} label="Save Rate Limits" disabled={Object.keys(rateLimitChanges).length === 0} />
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    <GroupHeading title="Approvals" />

                    {/* Self-approval — on the security policy row */}
                    <div className={cardClass}>
                        <SectionHeader title="Self-approval" expanded={expanded === 'selfApproval'} onToggle={() => toggle('selfApproval')}
                            description={securityPolicy ? (securityPolicy.allowSystemSuperSelfApproval ? 'System supers may approve their own requests' : 'Off') : 'Loading...'} tag="live" />
                        {expanded === 'selfApproval' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <ConfigToggle label="Allow System Super Self-Approval" checked={securityPolicy.allowSystemSuperSelfApproval ?? false} onChange={(v) => updateSecurityPolicyField('allowSystemSuperSelfApproval', v)}
                                                disabled={!user?.isSuper}
                                                hint={`Members of system-super may approve certificate requests they submitted themselves, and that approval completes the request whatever its profile's count; it is recorded as self-approved. Keeps a single-administrator install working, and removes the two-person check for those accounts. Setup turns it on when you answer that you alone will administer the CA.${(securityPolicy.allowSystemSuperSelfApproval && (systemSuperCount ?? 0) > 1) ? ` There are now ${systemSuperCount} system super-administrators: consider turning this off so requests need someone else's approval.` : ''}${user?.isSuper ? '' : ' Only a system super-administrator can change this.'}`} />
                                        </div>
                                        {securityPolicy.allowSystemSuperSelfApproval && (
                                            <InlineNotice severity="warning" notice="While on, a system super-administrator can approve a certificate request they submitted themselves, and that one approval completes it whatever the profile asks. Nobody else checks the request." />
                                        )}
                                        {securityPolicySave('selfApproval', 'Save Self-approval')}
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    {/* The instance CAs' key ceremonies, validity ceiling and the user approval quorum are edited on Spaces Policy. */}
                    <MovedPointer>Key ceremonies, the maximum certificate validity of instance CAs and the user approval quorum are edited on <Link to="/spaces" className="underline hover:text-ink">Spaces Policy</Link>.</MovedPointer>
                </>
            )}

            {/* ================================================================ */}
            {/* CERTIFICATES TAB                                                 */}
            {/* ================================================================ */}
            {tab === 'Certificates' && (
                <>
                    {/* PQC Only for the whole instance: state, preview and switch. */}
                    <PqcOnlyCard spaceId={null} />

                    {/* Certificate Policy */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.certPolicy} title="Certificate Policy" expanded={expanded === 'certPolicy'} onToggle={() => toggle('certPolicy')}
                            description={certPolicySummary(config.certPolicy, pqcOnly)} tag="live" />
                        {expanded === 'certPolicy' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.certPolicy?.enabled ?? false} path="certPolicy.enabled" onChange={(v) => update('certPolicy', 'enabled', v)}
                                        hintTone={config.certPolicy?.enabled ? 'muted' : 'warn'}
                                        hint="These rules are checked at every issuance, whatever profile is used. Off means none of them block anything." />
                                    <ConfigNumber label="Min RSA Key Size" value={config.certPolicy?.minRsaKeySize} path="certPolicy.minRsaKeySize" onChange={(v) => update('certPolicy', 'minRsaKeySize', v)} fallback={0}
                                        hint="Requests with an RSA key shorter than this are refused. 0 sets no minimum." />
                                    <ConfigToggle label="Require SANs" checked={config.certPolicy?.requireSans ?? false} path="certPolicy.requireSans" onChange={(v) => update('certPolicy', 'requireSans', v)}
                                        hint="Requests without a Subject Alternative Name are refused. Browsers ignore the Common Name, so a certificate without SANs fails hostname checks anyway." />
                                    <div className="md:col-span-2">
                                        <ConfigChips label="Forbidden Algorithms" value={listFromValue(config.certPolicy?.forbiddenAlgorithms)} path="certPolicy.forbiddenAlgorithms" onChange={(v) => update('certPolicy', 'forbiddenAlgorithms', v)}
                                            suggestions={FORBIDDEN_ALGORITHM_SUGGESTIONS} caseInsensitive mono placeholder="e.g. SHA1withRSA"
                                            validate={validateForbiddenAlgorithm} hint={FORBIDDEN_ALGORITHMS_HINT} />
                                    </div>
                                    <div className="md:col-span-2">
                                        <SunsetRulesEditor value={config.certPolicy?.algorithmSunsetRules}
                                            onChange={(v) => update('certPolicy', 'algorithmSunsetRules', v)} onInvalidChange={setSunsetInvalid} />
                                    </div>
                                    <fieldset className="md:col-span-2 min-w-0 space-y-3">
                                        <legend className={labelClass}>Post-Quantum Presets</legend>
                                        <FieldHint>{POLICY_PRESET_HINT}</FieldHint>
                                        {POLICY_PRESETS.map((preset) => {
                                            const enforced = presetEnforcedReason(preset, pqcOnly);
                                            const blocked = presetBlockedReason(preset, presetDate);
                                            return (
                                                <div key={preset.id} className="space-y-1">
                                                    <div className="flex flex-wrap items-center gap-2">
                                                        <button type="button" className={actionButton} disabled={presetFilling !== null || !!blocked || !!enforced}
                                                            onClick={() => fillPolicyPreset(preset)}>
                                                            {presetFilling === preset.id ? 'Filling in...' : preset.label}
                                                        </button>
                                                        {preset.needsDate && (
                                                            <input type="date" aria-label="Date classical end-entity certificates stop" value={presetDate}
                                                                onChange={(e) => setPresetDate(e.target.value)} className={`${inputClass} w-44`} />
                                                        )}
                                                    </div>
                                                    <FieldHint>{preset.description}</FieldHint>
                                                    {enforced && <FieldHint>{enforced}</FieldHint>}
                                                    {preset.needsDate && blocked && <FieldHint>{blocked}</FieldHint>}
                                                </div>
                                            );
                                        })}
                                        {presetFilled && <FieldHint tone="warn">{presetWarning(presetFilled.id, presetCounts, presetFilled.date)}</FieldHint>}
                                        {presetFilled && presetRemovalNote(presetFilled.removed) && <FieldHint tone="warn">{presetRemovalNote(presetFilled.removed)}</FieldHint>}
                                    </fieldset>
                                </div>
                                <SaveButton saving={saving === 'certPolicy'}
                                    onClick={() => (presetFilled ? setConfirmPolicySave(true) : saveSection('certificate-policy', config.certPolicy, 'certPolicy'))}
                                    blockedReason={sunsetInvalid ? 'Fix the sunset rules marked in red before saving.'
                                        : listBlocked([['Forbidden Algorithms', config.certPolicy?.forbiddenAlgorithms, validateForbiddenAlgorithm]])} />
                                <ConfirmModal
                                    isOpen={confirmPolicySave}
                                    title="Save the certificate policy"
                                    tone="warn"
                                    message={presetFilled ? (
                                        <div className="space-y-2">
                                            <p>{presetWarning(presetFilled.id, presetCounts, presetFilled.date)}</p>
                                            {presetRemovalNote(presetFilled.removed) && <p>{presetRemovalNote(presetFilled.removed)}</p>}
                                        </div>
                                    ) : ''}
                                    confirmLabel="Save policy"
                                    loading={saving === 'certPolicy'}
                                    onConfirm={async () => {
                                        const saved = await saveSection('certificate-policy', config.certPolicy, 'certPolicy');
                                        setConfirmPolicySave(false);
                                        if (saved) setPresetFilled(null);
                                    }}
                                    onCancel={() => setConfirmPolicySave(false)}
                                />
                                <div className="border-t border-line pt-4 space-y-3">
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                        <ConfigSelect label="Default Key Family" value={defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily)} options={DEFAULT_KEY_FAMILY_OPTIONS}
                                            path="certPolicy.defaultKeyFamily" onChange={(v) => update('certPolicy', 'defaultKeyFamily', v)} hint={DEFAULT_KEY_FAMILY_HINT} />
                                    </div>
                                    {defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily) === 'PostQuantum' && <FieldHint tone="warn">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</FieldHint>}
                                    <SaveButton saving={saving === 'defaultKeyFamily'} label="Save Default"
                                        onClick={() => saveSection('default-key-family', { defaultKeyFamily: defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily) }, 'defaultKeyFamily')} />
                                </div>
                            </div>
                        )}
                    </div>

                    {/* Auto-Renewal */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.autoRenewal} title="Auto-Renewal" expanded={expanded === 'autoRenewal'} onToggle={() => toggle('autoRenewal')}
                            description={config.autoRenewal?.enabled ? `Renew ${config.autoRenewal.renewDaysBeforeExpiry || 30}d before expiry` : 'Disabled'} tag="live" />
                        {expanded === 'autoRenewal' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.autoRenewal?.enabled ?? false} path="autoRenewal.enabled" onChange={(v) => update('autoRenewal', 'enabled', v)}
                                        hint="The AutoRenewal job creates renewal requests for certificates approaching expiry, with a fresh key pair. Off means certificates simply expire unless someone renews them." />
                                    <ConfigNumber label="Renew Days Before Expiry" value={config.autoRenewal?.renewDaysBeforeExpiry} path="autoRenewal.renewDaysBeforeExpiry" onChange={(v) => update('autoRenewal', 'renewDaysBeforeExpiry', v)} fallback={0}
                                        hint="Certificates within this many days of expiry are renewed on the job's next run. Leave enough margin for the renewal to be approved and deployed." />
                                    <ConfigToggle label="Auto Approve" checked={config.autoRenewal?.autoApprove ?? false} path="autoRenewal.autoApprove" onChange={(v) => update('autoRenewal', 'autoApprove', v)}
                                        hint="Renewals are issued without an administrator approving each one, unless the profile itself demands approval. Off means every renewal waits in the approval queue and expires if nobody acts, and a CA's OCSP responder, TSA or CMP signer is not replaced: administrators are told once to reissue it on the CA's page." />
                                </div>
                                {autoRenewalApprovalWarning(savedConfig()?.autoRenewal, config.autoRenewal) && (
                                    <InlineNotice severity="warning" notice={autoRenewalApprovalWarning(savedConfig()?.autoRenewal, config.autoRenewal)} />
                                )}
                                <ScheduleMovedNote job="AutoRenewal" />
                                <SaveButton saving={saving === 'autoRenewal'} onClick={() => saveSection('auto-renewal', { ...config.autoRenewal, schedule: '' }, 'autoRenewal')} />
                            </div>
                        )}
                    </div>

                    {/* Cert Expiry Notifications */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.certExpiryNotification} title="Cert Expiry Notifications" expanded={expanded === 'certExpiryNotification'} onToggle={() => toggle('certExpiryNotification')}
                            description={config.certExpiryNotification?.enabled ? (warningDays.length ? `Warn at ${warningDays.join(', ')} days` : 'No warning days set') : 'Disabled'} tag="live" />
                        {expanded === 'certExpiryNotification' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.certExpiryNotification?.enabled ?? false} path="certExpiryNotification.enabled" onChange={(v) => update('certExpiryNotification', 'enabled', v)}
                                        hint="The CertExpiryNotification job emails and webhooks a warning as certificates approach expiry. The same job reminds once, 90 days ahead, of each SSH CA key due for review. Needs Email or Webhook configured under Integrations to reach anyone." />
                                    <ConfigChips label="Warning Days" value={warningDays} path="certExpiryNotification.warningDaysBeforeExpiry" onChange={(v) => update('certExpiryNotification', 'warningDaysBeforeExpiry', v)}
                                        validate={validateWarningDay} numeric sort="desc" placeholder="e.g. 30"
                                        hint="Days before expiry, from 1 to 3650. A notice is sent once as a certificate crosses each mark; the order does not matter. Empty means no notices are sent." />
                                </div>
                                <ScheduleMovedNote job="CertExpiryNotification" />
                                <SaveButton saving={saving === 'certExpiryNotification'} onClick={() => saveSection('cert-expiry-notifications', certExpiryNotificationBody(config.certExpiryNotification, warningDays), 'certExpiryNotification')} blockedReason={expiryBlocked} />
                            </div>
                        )}
                    </div>

                    {/* CA lifecycle notices: when a CA's certificate and key raise a notice. They change nothing a CA does. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.caLifecycle} title="CA Lifecycle Notices" expanded={expanded === 'caLifecycle'} onToggle={() => toggle('caLifecycle')}
                            description={caLifecycleSummary(config.caLifecycle)} tag="live" />
                        {expanded === 'caLifecycle' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    These settings decide when a notice about a CA appears on its page, on System Health and, once pressing, on the dashboard.
                                    They change nothing a CA does: no CA stops issuing and no node becomes not ready because of a notice.
                                </div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigNumber label="Root CA Expiry Notice (days)" value={config.caLifecycle?.rootExpiryNoticeDays} path="caLifecycle.rootExpiryNoticeDays" onChange={(v) => update('caLifecycle', 'rootExpiryNoticeDays', v)} fallback={0}
                                        hint="A root CA certificate raises a notice this many days before it expires. The default is 730 (two years): a renewed root certificate has to reach everyone who trusts the old one. 0 gives no early notice; the certificate's own expiry warning still appears." />
                                    <ConfigNumber label="Intermediate CA Expiry Notice (days)" value={config.caLifecycle?.intermediateExpiryNoticeDays} path="caLifecycle.intermediateExpiryNoticeDays" onChange={(v) => update('caLifecycle', 'intermediateExpiryNoticeDays', v)} fallback={0}
                                        hint="The same for a CA certificate that another CA issued. The default is 365. 0 gives no early notice." />
                                    <ConfigNumber label="CA Key Usage Period (days, 0 = off)" value={config.caLifecycle?.keyUsagePeriodDays} path="caLifecycle.keyUsagePeriodDays" onChange={(v) => update('caLifecycle', 'keyUsagePeriodDays', v)} fallback={0}
                                        hint="A CA whose key has been signing longer than this raises a notice. Off by default: NIST SP 800-57 Part 1 suggests a usage period for a signing key and leaves the number to your organization's policy, so write that policy's number here (for example 3650 for ten years). The key keeps working either way." />
                                </div>
                                <SaveButton saving={saving === 'caLifecycle'} onClick={() => saveSection('ca-lifecycle', caLifecycleBody(config.caLifecycle), 'caLifecycle')} blockedReason={caLifecycleProblem(config.caLifecycle)} />
                            </div>
                        )}
                    </div>

                    {/* Compliance Scan */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.complianceScan} title="Compliance Scan" expanded={expanded === 'complianceScan'} onToggle={() => toggle('complianceScan')}
                            description={complianceScanSummary(config.complianceScan, pqcOnly)} tag="live" />
                        {expanded === 'complianceScan' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="bg-info-soft border border-info/40 rounded p-3 text-xs text-info">
                                    These thresholds <strong>flag existing certificates</strong> in the inventory. Issuance is enforced
                                    separately by <strong>Certificate Policy</strong> above{config.certPolicy?.enabled ? '' : ' (currently disabled)'}.
                                    Keep the two aligned to avoid surprises — the active policy baseline is shown beneath each field.
                                </div>
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.complianceScan?.enabled ?? false} path="complianceScan.enabled" onChange={(v) => update('complianceScan', 'enabled', v)}
                                        hint="The Compliance job scans issued certificates and records findings. It reports; it never revokes or blocks." />
                                    <div />
                                    <div>
                                        <ConfigNumber label="Min RSA Key Size" value={config.complianceScan?.minRsaKeySize} path="complianceScan.minRsaKeySize" onChange={(v) => update('complianceScan', 'minRsaKeySize', v)} fallback={0}
                                            hint="Issued certificates with a shorter RSA key are flagged as weak." />
                                        <p className="text-[10px] text-ink-muted mt-1">Policy: {config.certPolicy?.enabled ? `blocks issuance below ${config.certPolicy?.minRsaKeySize || 'unset'}` : 'enforcement off'}</p>
                                    </div>
                                    <div>
                                        <ConfigNumber label="Warn Over Validity Days" value={config.complianceScan?.warnOverValidityDays} path="complianceScan.warnOverValidityDays" onChange={(v) => update('complianceScan', 'warnOverValidityDays', v)} fallback={0} />
                                        <p className="text-[10px] text-ink-muted mt-1">Reports only — it never blocks issuance. The enforced ceiling is set for each space and for instance CAs on Spaces Policy.</p>
                                    </div>
                                    <div className="md:col-span-2">
                                        <ConfigToggle label="Score against public TLS validity" checked={config.complianceScan?.scorePublicTlsValidity ?? false} path="complianceScan.scorePublicTlsValidity" onChange={(v) => update('complianceScan', 'scorePublicTlsValidity', v)}
                                            hint="Off by default. When on, a TLS server certificate valid for more than 398 days loses health score points, as public web CAs require. A private CA can leave this off." />
                                    </div>
                                    <div className="md:col-span-2">
                                        <ConfigChips label="Deprecated Algorithms" value={listFromValue(config.complianceScan?.deprecatedAlgorithms)} path="complianceScan.deprecatedAlgorithms" onChange={(v) => update('complianceScan', 'deprecatedAlgorithms', v)}
                                            suggestions={DEPRECATED_SUGGESTIONS} caseInsensitive mono placeholder="e.g. SHA1"
                                            hint="Issued certificates whose signature algorithm name contains one of these are flagged, ignoring case and hyphens: SHA1 matches SHA-1withRSA and SHA-1withECDSA." />
                                        <p className="text-[10px] text-ink-muted mt-1">Policy forbids at issuance: {listFromValue(config.certPolicy?.forbiddenAlgorithms).join(', ') || 'none'}</p>
                                    </div>
                                </div>
                                <ScheduleMovedNote job="Compliance" />
                                <SaveButton saving={saving === 'complianceScan'} onClick={() => saveSection('compliance-scan', { ...config.complianceScan, schedule: '' }, 'complianceScan')} />
                            </div>
                        )}
                    </div>

                    {/* OCSP responder — rules on the security policy row */}
                    <div className={cardClass}>
                        <SectionHeader title="OCSP responder" expanded={expanded === 'ocspResponder'} onToggle={() => toggle('ocspResponder')}
                            description={securityPolicy ? `Good ${securityPolicy.defaultGoodResponseTtlMinutes}m, revoked ${securityPolicy.defaultRevokedResponseTtlMinutes}m${securityPolicy.allowCaDirectSigning ? ', CA direct signing allowed' : ''}` : 'Loading...'} tag="live" />
                        {expanded === 'ocspResponder' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {securityPolicyLoading && <div className="text-sm text-ink-muted">Loading...</div>}
                                {securityPolicyError && <InlineNotice notice={securityPolicyError} />}
                                {securityPolicy && (
                                    <>
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                            <ConfigToggle label="Allow CA Direct Signing" checked={securityPolicy.allowCaDirectSigning ?? false} onChange={(v) => updateSecurityPolicyField('allowCaDirectSigning', v)}
                                                hint="A CA with no delegated OCSP responder certificate signs responses with its own key. Off means such a CA answers Unauthorized until a responder certificate is issued." />
                                            <ConfigToggle label="Require NoCheck Extension" checked={securityPolicy.requireNoCheckExtension ?? false} onChange={(v) => updateSecurityPolicyField('requireNoCheckExtension', v)}
                                                hint="Refuse to use a delegated responder certificate that lacks id-pkix-ocsp-nocheck. Without it clients try to check the responder's own status, which can loop. Off only logs a warning." />
                                            <ConfigToggle label="Require Signed OCSP Requests" checked={securityPolicy.requireSignedRequests ?? false} onChange={(v) => updateSecurityPolicyField('requireSignedRequests', v)}
                                                hintTone={securityPolicy.requireSignedRequests ? 'warn' : 'muted'}
                                                hint="Unsigned requests are rejected with SigRequired. Browsers, OpenSSL and most TLS stacks do not sign OCSP requests, so this breaks ordinary revocation checking." />
                                            <ConfigNumber label="Default Good Response TTL (min)" value={securityPolicy.defaultGoodResponseTtlMinutes} onChange={(v) => updateSecurityPolicyField('defaultGoodResponseTtlMinutes', v)}
                                                hint={`For "good" answers. ${ocspTtlHint}`} />
                                            <ConfigNumber label="Default Revoked Response TTL (min)" value={securityPolicy.defaultRevokedResponseTtlMinutes} onChange={(v) => updateSecurityPolicyField('defaultRevokedResponseTtlMinutes', v)}
                                                hint={`For "revoked" answers. ${ocspTtlHint}`} />
                                            <ConfigNumber label="Max Single-Requests per OCSPRequest" value={securityPolicy.maxSingleRequestsPerRequest} onChange={(v) => updateSecurityPolicyField('maxSingleRequestsPerRequest', v)}
                                                hint="Certificates one OCSP request may ask about at once; larger requests are rejected. Limits the work a single request can demand." />
                                        </div>
                                        {securityPolicy.allowCaDirectSigning && (
                                            <InlineNotice severity="warning" notice="While on, a CA without a delegated responder certificate signs OCSP answers with its own CA key, so every status query uses the key that signs certificates. A delegated responder keeps the CA key out of that path." />
                                        )}
                                        {securityPolicySave('ocspResponder', 'Save OCSP Responder')}
                                    </>
                                )}
                            </div>
                        )}
                    </div>

                    {/* Time-Stamp Authority */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.tsa} title="Time-Stamp Authority" expanded={expanded === 'tsa'} onToggle={() => toggle('tsa')}
                            description={`Policy ${config.tsa?.policyOid || TSA_DEFAULT_POLICY_OID}${(config.tsa?.policyOid || TSA_DEFAULT_POLICY_OID) === TSA_DEFAULT_POLICY_OID ? ' (default)' : ''}`} tag="live" />
                        {expanded === 'tsa' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Policy OID" value={config.tsa?.policyOid} path="tsa.policyOid" onChange={(v) => update('tsa', 'policyOid', v)} placeholder={TSA_DEFAULT_POLICY_OID}
                                        hint={<>Every timestamp names this policy, and a request asking for another policy is refused. Leave it empty to restore the default, {TSA_DEFAULT_POLICY_OID} (Dilenex&apos;s arc). Set your own when your time-stamping policy document has an OID of its own.</>} />
                                </div>
                                <SaveButton saving={saving === 'tsa'} onClick={() => saveSection('tsa', { policyOid: config.tsa?.policyOid ?? '' }, 'tsa')} />
                            </div>
                        )}
                    </div>
                </>
            )}

            {/* ================================================================ */}
            {/* INTEGRATIONS TAB                                                 */}
            {/* ================================================================ */}
            {tab === 'Integrations' && (
                <>
                    {/* Email, webhooks and security alerts are edited on Notifications. */}
                    <MovedPointer>Email, webhooks (with their endpoints) and security alerts are on <Link to="/notifications?tab=delivery" className="underline hover:text-ink">Notifications</Link>, with their tests.</MovedPointer>

                    {/* Cert-Manager Integration */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.certManager} title="Cert-Manager Integration" expanded={expanded === 'certManager'} onToggle={() => toggle('certManager')}
                            description={config.certManager?.enabled ? 'Enabled' : 'Disabled'} tag="restart" />
                        {expanded === 'certManager' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.certManager?.enabled ?? false} path="certManager.enabled" onChange={(v) => update('certManager', 'enabled', v)}
                                        hint="Opens /api/v1/integration/cert-manager/sign to any caller presenting an API key; that caller can obtain certificates without a human approval." />
                                    <div />
                                    <ConfigInput label="Default Cert Profile ID" value={config.certManager?.defaultCertProfileId} path="certManager.defaultCertProfileId" onChange={(v) => update('certManager', 'defaultCertProfileId', v)}
                                        hint="Certificate profile applied when a signing request names none." />
                                    <ConfigInput label="Default Signing Profile ID" value={config.certManager?.defaultSigningProfileId} path="certManager.defaultSigningProfileId" onChange={(v) => update('certManager', 'defaultSigningProfileId', v)}
                                        hint="Decides which CA signs when the request names no signing profile." />
                                </div>
                                <ApiKeysPanel integration="cert-manager" />
                                <div className="pt-4 border-t border-line grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Shared API Key" value={config.certManager?.apiKey} path="certManager.apiKey" onChange={(v) => update('certManager', 'apiKey', v)} type="password"
                                        hint="The one key every client shares, sent in X-API-Key. Named keys above are the better choice: each cluster gets its own, and one can be revoked alone. This key keeps working beside them." />
                                </div>
                                <SaveButton saving={saving === 'certManager'} onClick={() => saveSection('cert-manager', config.certManager, 'certManager')} />
                            </div>
                        )}
                    </div>

                    {/* Integration API */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.integrationApi} title="Integration API" expanded={expanded === 'integrationApi'} onToggle={() => toggle('integrationApi')}
                            description={config.integrationApi?.enabled ? 'Enabled' : 'Disabled'} tag="restart" />
                        {expanded === 'integrationApi' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.integrationApi?.enabled ?? false} path="integrationApi.enabled" onChange={(v) => update('integrationApi', 'enabled', v)}
                                        hint="Opens the infrastructure-as-code endpoints (Terraform, Ansible) to any caller presenting an API key." />
                                </div>
                                <ApiKeysPanel integration="integration" />
                                <div className="pt-4 border-t border-line grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Shared API Key" value={config.integrationApi?.apiKey} path="integrationApi.apiKey" onChange={(v) => update('integrationApi', 'apiKey', v)} type="password"
                                        hint="The one key every client shares, sent in X-API-Key. Named keys above are the better choice: each tool gets its own, and one can be revoked alone. This key keeps working beside them." />
                                </div>
                                <SaveButton saving={saving === 'integrationApi'} onClick={() => saveSection('integration-api', config.integrationApi, 'integrationApi')} />
                            </div>
                        )}
                    </div>

                    {/* Policy Sync */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.policySync} title="Policy Sync" expanded={expanded === 'policySync'} onToggle={() => toggle('policySync')}
                            description={config.policySync?.enabled ? `Dir: ${config.policySync.policyDirectory || 'Not set'}` : 'Disabled'} tag="live" />
                        {expanded === 'policySync' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.policySync?.enabled ?? false} path="policySync.enabled" onChange={(v) => update('policySync', 'enabled', v)}
                                        hint="Profile definitions are imported from YAML files in the directory below, GitOps-style. Imported files overwrite the database copy of a profile with the same name." />
                                    <ConfigInput label="Policy Directory" value={config.policySync?.policyDirectory} path="policySync.policyDirectory" onChange={(v) => update('policySync', 'policyDirectory', v)} placeholder="/etc/modular-ca/policies"
                                        hint="Directory scanned for *.yaml profile files. A relative path resolves from the application directory." />
                                    <ConfigToggle label="Sync On Startup" checked={config.policySync?.syncOnStartup ?? false} path="policySync.syncOnStartup" onChange={(v) => update('policySync', 'syncOnStartup', v)}
                                        hint="Import runs every time the service starts, so edits made in the UI to a file-managed profile are reverted at the next restart." />
                                </div>
                                <div className="flex gap-2">
                                    <SaveButton saving={saving === 'policySync'} onClick={() => saveSection('policy-sync', config.policySync, 'policySync')} />
                                    <button
                                        onClick={async () => {
                                            setSaving('policySyncNow');
                                            try {
                                                const result = await apiPostWithMfa('/api/v1/admin/policy/sync', {}, requireStepUp, StepUpOps.PolicySync);
                                                setSuccessMsg(result.message || 'Policy sync triggered');
                                            } catch (err: any) {
                                                if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to trigger sync');
                                            } finally {
                                                setSaving(null);
                                            }
                                        }}
                                        disabled={saving === 'policySyncNow'}
                                        className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                                    >
                                        {saving === 'policySyncNow' ? 'Syncing...' : 'Sync Now'}
                                    </button>
                                </div>
                            </div>
                        )}
                    </div>

                    {/* ACME policies are edited on the ACME page. */}
                    <MovedPointer>ACME policies (external account binding, CAA and the terms of service URL) are on the <Link to="/acme" className="underline hover:text-ink">ACME</Link> page.</MovedPointer>
                </>
            )}

            {/* ================================================================ */}
            {/* LOGGING TAB                                                      */}
            {/* ================================================================ */}
            {tab === 'Logging' && (
                <>
                    {/* Application log: level (live) and storage (restart), one Save for the whole section */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.appLog} title="Application log" expanded={expanded === 'appLog'} onToggle={() => toggle('appLog')}
                            description={`${config.logging?.minLevel || 'Information'}, ${config.logging?.retentionDays || 30}d retention, ${config.logging?.maxFileSizeMb || 100}MB max`} />
                        {expanded === 'appLog' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigSelect label="Min Level" value={config.logging.minLevel || 'Information'} options={['Debug', 'Information', 'Warning', 'Error']} path="logging.minLevel" onChange={(v) => update('logging', 'minLevel', v)}
                                        hint="Events below this level are discarded. Debug records every request in detail and fills the disk quickly; Warning hides normal operation, so a quiet log no longer means a healthy service." />
                                    <ConfigSelect label="Console Format" value={config.logging.consoleFormat || 'Auto'} options={['Auto', 'Systemd', 'Json', 'Text']} path="logging.consoleFormat" onChange={(v) => update('logging', 'consoleFormat', v)} />
                                    <ConfigInput label="File Path" value={config.logging.filePath} path="logging.filePath" onChange={(v) => update('logging', 'filePath', v)}
                                        hint="Log file path; the date is inserted before the extension on each daily roll. A relative path resolves from the application directory." />
                                    <ConfigNumber label="Retention Days" value={config.logging.retentionDays} path="logging.retentionDays" onChange={(v) => update('logging', 'retentionDays', v)} fallback={30}
                                        hint="Log files older than this are deleted. The audit log is separate and is not affected." />
                                    <ConfigNumber label="Max File Size (MB)" value={config.logging.maxFileSizeMb ?? 100} path="logging.maxFileSizeMb" onChange={(v) => update('logging', 'maxFileSizeMb', v)} fallback={100}
                                        hint="A file that reaches this size rolls to a new one, in addition to the daily roll." />
                                </div>
                                <div className="text-xs text-ink-muted">
                                    Each field says when a change to it takes effect: the level at once, the storage fields when the node next starts.
                                    Log files roll daily and when they reach the max file size, and old files are deleted after the retention period.
                                </div>
                                <div className="text-xs text-ink-muted">
                                    <span className="font-medium">Console Format</span> controls stdout only &mdash; the log file is always JSON.
                                    <span className="font-medium"> Auto</span> picks by what is reading stdout: under systemd, one
                                    priority-prefixed line per event so <code>journalctl -p err</code> filters correctly; in a container,
                                    CLEF JSON for your log shipper; otherwise the readable template. Override only if something other than
                                    the obvious consumer is reading stdout.
                                </div>
                                <SaveButton saving={saving === 'appLog'} onClick={() => saveSection('logging', configCardBody('appLog', config.logging), 'appLog')} label="Save Application Log" />
                            </div>
                        )}
                    </div>

                    {/* Syslog forwarding: the Syslog.Enabled feature flag and where records go. Both are read when the node starts. */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.syslog} title="Syslog forwarding" expanded={expanded === 'syslog'} onToggle={() => toggle('syslog')}
                            description={syslogSummary(storedFlag(SINK_FLAGS.syslog), savedConfig()?.logging?.syslog, config.logSinks as LogSinkState | null)} tag="restart" />
                        {expanded === 'syslog' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {flagSwitch(SINK_FLAGS.syslog, 'Forward to syslog', syslogLine(flagValue(SINK_FLAGS.syslog), savedConfig()?.logging?.syslog, config.logSinks as LogSinkState | null),
                                    'Sends each log record (RFC 5424) to the relay below. Nothing is sent while no host is set.')}
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigInput label="Host" value={config.logging?.syslog?.host} path="logging.syslog.host" onChange={(v) => updateSyslog('host', v)} placeholder="siem.example.com"
                                        hint="Host name or IP address of the syslog relay, with no scheme or port. Empty means nothing is sent." />
                                    <ConfigNumber label="Port" value={config.logging?.syslog?.port} path="logging.syslog.port" onChange={(v) => updateSyslog('port', v)} fallback={514}
                                        hint="514 is the usual port for syslog over UDP." />
                                    <ConfigSelect label="Protocol" value={String(config.logging?.syslog?.protocol || 'UDP').toUpperCase()} options={['UDP', 'TCP']} path="logging.syslog.protocol" onChange={(v) => updateSyslog('protocol', v)}
                                        hint="UDP sends without knowing whether a record arrived; TCP keeps a connection open. Neither is encrypted." />
                                    <ConfigInput label="App Name" value={config.logging?.syslog?.appName} path="logging.syslog.appName" onChange={(v) => updateSyslog('appName', v)} placeholder="ModularCA"
                                        hint="The name each record carries, up to 48 characters without spaces." />
                                    <ConfigSelect label="Facility" value={config.logging?.syslog?.facility || 'Local0'} options={[...SYSLOG_FACILITIES]} path="logging.syslog.facility" onChange={(v) => updateSyslog('facility', v)}
                                        hint="The syslog facility the relay files the records under." />
                                </div>
                                <SaveButton saving={saving === 'syslog'} label="Save Syslog"
                                    disabled={Object.keys(syslogBody(config.logging?.syslog, savedConfig()?.logging?.syslog)).length === 0 && !flagChange(SINK_FLAGS.syslog, flagValue(SINK_FLAGS.syslog), storedFlag(SINK_FLAGS.syslog))}
                                    blockedReason={syslogProblem(config.logging?.syslog)}
                                    onClick={() => saveWithFlag('syslog', 'syslog', syslogBody(config.logging?.syslog, savedConfig()?.logging?.syslog), SINK_FLAGS.syslog)} />
                            </div>
                        )}
                    </div>

                    {/* Windows Event Log: the EventLog.Enabled feature flag; the source and log name are in this host's config.yaml. */}
                    <div className={cardClass}>
                        <SectionHeader title="Windows Event Log" expanded={expanded === 'eventLog'} onToggle={() => toggle('eventLog')}
                            description={eventLogSummary(storedFlag(SINK_FLAGS.eventLog), config.logSinks as LogSinkState | null)} tag="restart" />
                        {expanded === 'eventLog' && (
                            <div className="p-4 border-t border-line space-y-4">
                                {flagSwitch(SINK_FLAGS.eventLog, 'Write to the Windows Event Log', eventLogLine(flagValue(SINK_FLAGS.eventLog), config.logSinks as LogSinkState | null, config.logging?.eventLog?.logName))}
                                <div className="space-y-2">
                                    <DetailField label="Source" value={config.logging?.eventLog?.source || 'ModularCA'} />
                                    <DetailField label="Log Name" value={config.logging?.eventLog?.logName || 'Application'} />
                                    <p className="text-xs text-ink-muted">The source and log name are set in this host&apos;s config.yaml and take effect when the node next starts.</p>
                                </div>
                                <SaveButton saving={saving === 'eventLog'} label="Save Switch"
                                    disabled={!flagChange(SINK_FLAGS.eventLog, flagValue(SINK_FLAGS.eventLog), storedFlag(SINK_FLAGS.eventLog))}
                                    onClick={() => saveWithFlag('eventLog', null, null, SINK_FLAGS.eventLog)} />
                            </div>
                        )}
                    </div>

                    {/* Request audit (networkAudit in config.yaml) */}
                    <div className={cardClass}>
                        <SectionHeader fields={CARD_FIELDS.networkAudit} title="Request audit" expanded={expanded === 'networkAudit'} onToggle={() => toggle('networkAudit')}
                            description={config.networkAudit?.enabled ? 'Enabled' : 'Disabled'} tag="restart" />
                        {expanded === 'networkAudit' && (
                            <div className="p-4 border-t border-line space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    <ConfigToggle label="Enabled" checked={config.networkAudit?.enabled ?? false} path="networkAudit.enabled" onChange={(v) => update('networkAudit', 'enabled', v)}
                                        hint="Every protocol and admin request is recorded (who, what, from where). Off removes the request trail auditors expect." />
                                    <div>
                                        <ConfigToggle label={<>Log All Requests <span className="text-warn font-semibold">(high volume)</span></>} checked={config.networkAudit?.logAllRequests ?? false} path="networkAudit.logAllRequests" onChange={(v) => update('networkAudit', 'logAllRequests', v)}
                                            hint="Off records protocol and admin endpoints only. On records everything, static files included." />
                                        {config.networkAudit?.logAllRequests && (
                                            <div className="bg-warn-soft border border-warn/40 rounded p-2 text-xs text-warn mt-2">
                                                Enabling logs ALL HTTP requests including static files. This can generate significant log volume.
                                            </div>
                                        )}
                                    </div>
                                    <div className="md:col-span-2">
                                        <ConfigChips label="Exclude Paths" value={listFromValue(config.networkAudit?.excludePaths)}
                                            path="networkAudit.excludePaths" onChange={(v) => update('networkAudit', 'excludePaths', v)}
                                            validate={validatePathPrefix} mono placeholder="/health"
                                            hint="Path prefixes never recorded, typically health checks and metrics scrapes that would otherwise dominate the log." />
                                    </div>
                                </div>
                                <SaveButton saving={saving === 'networkAudit'} onClick={() => saveSection('network-audit', config.networkAudit, 'networkAudit')} blockedReason={networkAuditBlocked} />
                            </div>
                        )}
                    </div>
                </>
            )}
        </div>
        </SettingsMetaContext.Provider>
    );
};

/* --- Feature Flags Tab --- */
const FeatureFlagsTab: React.FC = () => {
    // PUT /admin/features/{name} carries [RequireStepUp]; this tab is a separate component
    // from the one holding the hook above, so it needs its own.
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const [features, setFeatures] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    /* The configuration, for what the syslog, Event Log and metrics switches do now; null when this account cannot read it. */
    const [sinkConfig, setSinkConfig] = useState<any>(null);

    const load = () => {
        setLoading(true);
        apiGet<any>('/api/v1/admin/features')
            .then((data) => setFeatures(Array.isArray(data) ? data : (data.items || data.features || [])))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
        apiGet<any>('/api/v1/admin/config', { toast: false })
            .then(setSinkConfig)
            .catch(() => setSinkConfig(null));
    };

    useEffect(() => { load(); }, []);

    const handleToggle = async (feature: any) => {
        try {
            await apiPutWithMfa(`/api/v1/admin/features/${feature.name}`,
                { enabled: !feature.enabled }, requireStepUp, StepUpOps.UpdateFeatureFlag, feature.name);
            load();
        } catch (err: any) {
            showToast('error', err.message || 'Failed to update feature flag');
        }
    };

    if (loading) return <div className="p-4 text-sm text-ink-muted">Loading...</div>;
    if (error) return <InlineNotice notice={error} />;

    return (
        <div className="bg-raised border border-line rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-line">
                <h3 className="text-sm font-semibold text-ink">Feature Flags</h3>
            </div>
            <div className="px-4 py-3 border-b border-line bg-info-soft text-xs text-info">
                {FEATURE_FLAGS_INTRO}
            </div>
            {features.length === 0 && (
                <div className="p-4 text-sm text-ink-muted text-center">No feature flags configured</div>
            )}
            {features.map((f) => {
                const line = featureFlagLine(f.name, !!f.enabled, sinkConfig);
                return (
                    <div key={f.name} className="px-4 py-3 flex items-start gap-3 border-b border-line last:border-b-0">
                        <Switch checked={!!f.enabled} onChange={() => handleToggle(f)} labelledBy={`flag-${f.name}`} />
                        <div className="min-w-0">
                            <div className="flex items-center gap-2">
                                <span id={`flag-${f.name}`} className="text-sm text-ink">{featureFlagTitle(f.name)}</span>
                                {f.requiresRestart && <RestartTag />}
                            </div>
                            <div className="text-[11px] text-ink-muted">
                                <code className="mono">{f.name}</code>{f.description && <span> · {f.description}</span>}
                            </div>
                            {line && <SinkStatus line={line} />}
                        </div>
                    </div>
                );
            })}
        </div>
    );
};

/* --- Settings Page --- */
/**
 * The Settings page: the heading and tabs above one card that spans the page. Its sections stay a
 * stack of full-width collapsible sections, one open at a time: as cards in columns, opening one
 * would push the cards under it down and could move them to another column. The card keeps one id
 * across the configuration tabs, so switching tabs keeps unsaved edits as before.
 */
const Settings: React.FC = () => {
    // `?tab=Security` opens that tab directly so other pages can deep-link to a card.
    const [params] = useSearchParams();
    const requested = params.get('tab');
    const [activeTab, setActiveTab] = useState<Tab>(TABS.find((t) => t === requested) ?? 'General');

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={(<>
                <h1 className="text-xl font-semibold text-ink">Settings</h1>

                {/* Tabs */}
                <div className="tab-strip">
                    {TABS.map((tab) => (
                        <button
                            key={tab}
                            onClick={() => setActiveTab(tab)}
                            className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${activeTab === tab
                                ? 'text-accent-ink border-accent'
                                : 'text-ink-muted border-transparent hover:text-ink'
                                }`}
                        >
                            {tab}
                        </button>
                    ))}
                </div>
            </>)} cards={[{
                id: 'settings', ask: 0, static: 'top',
                content: activeTab === 'Features' ? <FeatureFlagsTab /> : <ConfigTab tab={activeTab} />,
            }]} />
        </div>
    );
};

export default Settings;
