import React from 'react';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { CheckboxList, GroupedCheckboxList } from '@shared/components/CheckboxList';
import { apiGet } from '../../api/client';
import type { EkuCatalog, UsageCatalog } from '../../hooks/useOidCatalog';
import {
    CT_ENABLED_HINT, CT_LOG_IDS_HINT, CatalogGapNotice,
    REQUESTED_USAGE_HINT, caDisplayName, caRowId,
} from '../profileHelpers';
import { PeriodInput } from './PeriodInput';
import { INHERIT_NONE, INHERIT_ON_NO_PARENT, inheritChoice, inheritChoiceValue, inheritOffValue } from './inheritChoice';
import { type ProfileFormMode, parseListField } from './profileFormCore';
import { type CertProfileFormState, caUsageOption, expiryProblems, validityDefaultProblems } from './certProfile';
import { periodText } from '@shared/periodText';
import { fromEditorState, type KeyPolicyLists } from './keyPolicy';
import { KeyPolicyEditor, type ParentKeyPolicy } from './KeyPolicyEditor';
import { editorMarksUsage, keyUsageKeyNote } from './keyUsageFit';
import { groupEkuOptions, keyUsageOptions } from './pickerCatalogs';
import { type CtLogChoice, canonicalCtLogIds, ctLogOptions, noEnabledLogChosen, unknownCtLogIds } from './ctLogChoices';
import type { FieldProblem } from '@shared/components/CheckboxList';
import { InlineNotice } from '@shared/components/InlineNotice';
import { PQC_ONLY_N8, pqcOnlyN9, type ProfilePqcView } from '../pqcOnly';

export const checkboxClass = 'w-4 h-4 bg-raised border-line-strong rounded';

const cpId = (p: any): string => p.id || p.certProfileId;

const keyListsOf = (p: any): KeyPolicyLists => ({
    algorithms: parseListField(p?.allowedKeyAlgorithms),
    sizes: parseListField(p?.allowedKeySizes),
    signatures: parseListField(p?.allowedSignatureAlgorithms),
});

/**
 * The parent's effective key lists, from GET .../resolved so a parent that itself inherits is
 * read correctly. Until that answers (or if it fails) the parent's own row stands in.
 */
const useParentResolved = (parentId: string, parentProfiles: any[]): { keys: ParentKeyPolicy | null; effective: any | null } => {
    const [resolved, setResolved] = React.useState<{ id: string; profile: any } | null>(null);
    React.useEffect(() => {
        if (!parentId) return;
        let active = true;
        apiGet<any>(`/api/v1/admin/cert-profiles/${parentId}/resolved`)
            .then((r) => { if (active && r) setResolved({ id: parentId, profile: r }); })
            .catch(() => { /* keep the row's own values */ });
        return () => { active = false; };
    }, [parentId]);
    if (!parentId) return { keys: null, effective: null };
    const row = parentProfiles.find((pr) => cpId(pr) === parentId);
    const effective = resolved?.id === parentId ? resolved.profile : row ?? null;
    return { keys: effective ? { name: row?.name ?? 'parent', lists: keyListsOf(effective) } : null, effective };
};

/** The parent's effective value of a percent field, for an empty input's placeholder. */
const parentPercent = (parent: any | null, key: 'expiryWarningPercent' | 'expiryAlertPercent', fallback: number): string =>
    parent ? `parent: ${parent[key] ?? fallback}` : `default ${fallback}`;

/**
 * The expiry warning settings: when the soft (amber) warning and the alert (red) start, as a share
 * of the certificate's lifetime with an optional longest window, or never for certificates that
 * renew themselves. With inheritance, an override switch decides whether the parent's settings
 * bind this profile (it may then only warn earlier) or are replaced by the values set here.
 */
const ExpiryWarningFields: React.FC<{ value: CertProfileFormState; onChange: (next: CertProfileFormState) => void; parent: any | null }> = ({ value: f, onChange, parent }) => {
    const set = <K extends keyof CertProfileFormState>(key: K, v: CertProfileFormState[K]) => onChange({ ...f, [key]: v });
    const inherits = f.inheritanceEnabled && !!f.inheritsFromId;
    const problems = expiryProblems(f);
    return (
        <fieldset className="border border-line rounded p-3 space-y-3">
            <legend className="px-1 text-xs font-semibold text-ink">Expiry warning</legend>
            <FieldHint>
                A certificate shows a warning (amber) when this share of its lifetime remains, and an alert (red) later; by default 30 % and 10 %:
                a 90-day certificate warns 27 days and alerts 9 days before it expires, a 10-hour one 3 hours and 1 hour before. A window, when set,
                caps how early either starts. A CA certificate whose profile sets neither keeps 30 days and 7 days. Each certificate keeps the
                instants it was given at issuance; saving a change here re-computes them for this profile&apos;s valid certificates.
            </FieldHint>
            <label className="flex items-center gap-2 text-xs text-ink">
                <input type="checkbox" checked={f.expiryNeverWarn} onChange={(e) => set('expiryNeverWarn', e.target.checked)} className={checkboxClass} />
                Renewed automatically: never warn
            </label>
            {f.expiryNeverWarn && <FieldHint className="ml-6">Its certificates raise no expiry warning or e-mail. One that expires without a successor still shows as expired, not replaced.</FieldHint>}
            {inherits && (
                <>
                    <label className="flex items-center gap-2 text-xs text-ink">
                        <input type="checkbox" checked={f.expiryWarningOverridesParent} onChange={(e) => set('expiryWarningOverridesParent', e.target.checked)} className={checkboxClass} />
                        Override the parent&apos;s expiry warning settings
                    </label>
                    <FieldHint className="ml-6">
                        {f.expiryWarningOverridesParent
                            ? 'The values set here are used as they are; empty ones are inherited from the parent.'
                            : 'Empty values are inherited. A value set here may only make the warning earlier than the parent\u2019s (a larger percent, a longer window); a later one is clamped to the parent\u2019s, and never-warn holds only when the parent never warns too.'}
                    </FieldHint>
                </>
            )}
            <div className={`grid grid-cols-1 md:grid-cols-2 gap-3 ${f.expiryNeverWarn ? 'opacity-60' : ''}`}>
                <div>
                    <label className={labelClass} htmlFor="cp-expiry-warning-percent">Warning at % of lifetime left</label>
                    <input id="cp-expiry-warning-percent" type="number" min={1} max={100} placeholder={inherits ? parentPercent(parent, 'expiryWarningPercent', 30) : 'default 30'}
                        value={f.expiryWarningPercent} onChange={(e) => set('expiryWarningPercent', e.target.value)} className={inputClass} disabled={f.expiryNeverWarn} />
                </div>
                <div>
                    <label className={labelClass} htmlFor="cp-expiry-warning-window">Longest warning window</label>
                    <PeriodInput id="cp-expiry-warning-window" value={f.expiryWarningMaxWindow} onChange={(v) => set('expiryWarningMaxWindow', v)} disabled={f.expiryNeverWarn}
                        placeholder={inherits && parent?.expiryWarningMaxWindow ? `parent: ${periodWords(parent.expiryWarningMaxWindow)}` : 'no cap'} />
                </div>
                <div>
                    <label className={labelClass} htmlFor="cp-expiry-alert-percent">Alert at % of lifetime left</label>
                    <input id="cp-expiry-alert-percent" type="number" min={1} max={100} placeholder={inherits ? parentPercent(parent, 'expiryAlertPercent', 10) : 'default 10'}
                        value={f.expiryAlertPercent} onChange={(e) => set('expiryAlertPercent', e.target.value)} className={inputClass} disabled={f.expiryNeverWarn} />
                </div>
                <div>
                    <label className={labelClass} htmlFor="cp-expiry-alert-window">Longest alert window</label>
                    <PeriodInput id="cp-expiry-alert-window" value={f.expiryAlertMaxWindow} onChange={(v) => set('expiryAlertMaxWindow', v)} disabled={f.expiryNeverWarn}
                        placeholder={inherits && parent?.expiryAlertMaxWindow ? `parent: ${periodWords(parent.expiryAlertMaxWindow)}` : 'no cap'} />
                </div>
            </div>
            {inherits && parent?.expiryNeverWarn && !f.expiryWarningOverridesParent && <FieldHint>The parent never warns.</FieldHint>}
            {problems.map((msg) => <FieldHint key={msg} tone="warn">{msg}</FieldHint>)}
        </fieldset>
    );
};

/**
 * The CT logs a profile submits to, as a checklist of the catalog with an Every enabled log /
 * Only these logs switch. Shown while CT is on, and also while stored ids name no log, so they can
 * be removed (the server refuses them).
 */
const CtLogPicker: React.FC<{ value: CertProfileFormState; onChange: (next: CertProfileFormState) => void; ctLogs: CtLogChoice[] | null }> = ({ value: f, onChange, ctLogs }) => {
    const ids = canonicalCtLogIds(f.ctLogIds, ctLogs);
    const unknown = unknownCtLogIds(f.ctLogsMode === 'only' ? ids : [], ctLogs);
    if (!f.ctEnabled && unknown.length === 0) return null;
    const problems: FieldProblem[] = [];
    if (ctLogs === null) problems.push({ tone: 'info', message: 'The CT log list could not be loaded, so the stored ids are shown as they are and kept.' });
    else if (ctLogs.length === 0) problems.push({ tone: 'warn', message: 'No CT logs are configured, so nothing is submitted whatever is chosen here. A system operator adds logs under the CT log settings.' });
    if (unknown.length) problems.push({ tone: 'crit', message: 'Remove the unknown logs: they name no configured CT log, and the server refuses them.' });
    if (f.ctLogsMode === 'only' && noEnabledLogChosen(ids, ctLogs)) problems.push({ tone: 'warn', message: 'None of the ticked logs is enabled, so nothing is submitted until one is.' });
    return (
        <CheckboxList id="cp-ct-logs" legend="CT Logs" columns={1}
            value={ids} onChange={(next) => onChange({ ...f, ctLogIds: next })}
            options={ctLogOptions(ctLogs ?? [])}
            ceiling={{ anyLabel: 'Every enabled log', onlyLabel: 'Only these logs' }}
            mode={f.ctLogsMode} onModeChange={(m) => onChange({ ...f, ctLogsMode: m })}
            unknown={ctLogs ? { label: 'Unknown logs, no longer configured:', format: (id) => `unknown log ${id}`, tone: 'crit' } : { label: 'Stored ids:' }}
            hint={CT_LOG_IDS_HINT} problems={problems} />
    );
};

/** The hint under the default validity. */
export const VALIDITY_DEFAULT_HINT = 'Used when a request names no validity. Empty: 365 days, or the longest validity when that is shorter.';

/** Why the default validity cannot be set on a CA profile or one the application finds by name. */
export const VALIDITY_DEFAULT_FIXED_HINT = 'CA certificates and the system\u2019s own certificates always take the longest validity, so this profile has no default.';

/**
 * The default validity, between the shortest and the longest: what a request that names no
 * validity gets. Off for a CA profile and a profile the application finds by name, which always
 * take the longest. Its problems show under it.
 */
const ValidityDefaultField: React.FC<{ value: CertProfileFormState; onChange: (next: CertProfileFormState) => void; parent: any | null; systemPurpose?: string | null }> = ({ value: f, onChange, parent, systemPurpose }) => {
    const fixed = f.isCaProfile || !!systemPurpose;
    const inherits = f.inheritanceEnabled && !!f.inheritsFromId;
    const problems = validityDefaultProblems(f);
    return (
        <div>
            <label className={labelClass} htmlFor="cp-validity-default">Default validity</label>
            <PeriodInput id="cp-validity-default" value={f.validityPeriodDefault} onChange={(v) => onChange({ ...f, validityPeriodDefault: v })}
                note={fixed ? VALIDITY_DEFAULT_FIXED_HINT : VALIDITY_DEFAULT_HINT} disabled={fixed && !f.validityPeriodDefault}
                placeholder={inherits && parent?.validityPeriodDefault ? `parent: ${periodWords(parent.validityPeriodDefault)}` : fixed ? 'longest' : '365 days'} />
            {problems.map((msg) => <FieldHint key={msg} tone="warn">{msg}</FieldHint>)}
        </div>
    );
};

/** The note under a validity field while it is a number and a unit. */
const VALIDITY_NOTE = 'The certificate\u2019s real ceiling is the strictest of this profile, the space\u2019s cap and the issuing CA\u2019s own expiry.';

/** A stored period in words for a placeholder, or as it is when it is not a period. */
const periodWords = (iso: string): string => periodText(iso);

/** One part of the form, under its own heading. */
const FormSection: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
    <section className="space-y-3" aria-label={title}>
        <h3 className="text-sm font-semibold text-ink border-b border-line pb-1">{title}</h3>
        {children}
    </section>
);

/// <summary>
/// The certificate profile fields, used unchanged by the new-profile page and the edit view, in
/// five parts: Basics, Usages, Keys, Expiry and Inheritance. The parent is one control: None, a
/// profile (inheritance on), or, for a stored profile that names a parent with inheritance off,
/// that state shown as it is so an edit does not change it unasked.
/// Nothing is read-only in edit mode: the server accepts every field on update.
/// </summary>
export const CertProfileForm: React.FC<{
    value: CertProfileFormState;
    onChange: (next: CertProfileFormState) => void;
    mode: ProfileFormMode;
    /** The profile being edited, left out of the parent choices. */
    profileId?: string;
    parentProfiles: any[];
    authorities: any[];
    ekuCatalog: EkuCatalog;
    keyUsageCatalog: UsageCatalog;
    /** The CT log catalog; null while loading or when it could not be read. */
    ctLogs: CtLogChoice[] | null;
    /** What the application finds this profile by name for; its name, CA scope and kind are then fixed. */
    systemPurpose?: string | null;
    /** What PQC Only means for this profile, from certProfilePqcView; null when the state is not known. */
    pqc?: ProfilePqcView | null;
}> = ({ value: f, onChange, profileId, parentProfiles, authorities, ekuCatalog, keyUsageCatalog, ctLogs, systemPurpose, pqc }) => {
    const set = <K extends keyof CertProfileFormState>(key: K, v: CertProfileFormState[K]) => onChange({ ...f, [key]: v });
    const { keys: parent, effective: parentEffective } = useParentResolved(f.inheritanceEnabled ? f.inheritsFromId : '', parentProfiles);
    const parents = parentProfiles.filter((pr) => cpId(pr) !== profileId);
    const parentName = (id: string) => parentProfiles.find((pr) => cpId(pr) === id)?.name ?? id;
    return (
        <div className="space-y-6 max-w-3xl">
            <FormSection title="Basics">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                        <label className={labelClass} htmlFor="cp-name">Name</label>
                        <input id="cp-name" type="text" value={f.name} onChange={(e) => set('name', e.target.value)} className={inputClass} disabled={!!systemPurpose} aria-describedby={systemPurpose ? 'cp-name-fixed' : undefined} />
                        {systemPurpose && <FieldHint id="cp-name-fixed">Fixed: {systemPurpose}, and it is found by this name. Its CA scope and kind are fixed too.</FieldHint>}
                    </div>
                    <div><label className={labelClass} htmlFor="cp-description">Description</label><input id="cp-description" type="text" value={f.description} onChange={(e) => set('description', e.target.value)} className={inputClass} /></div>
                    <div>
                        <label className={labelClass} htmlFor="cp-ca-scope">CA Scope</label>
                        <select id="cp-ca-scope" value={f.certificateAuthorityId} onChange={(e) => set('certificateAuthorityId', e.target.value)} className={inputClass} disabled={!!systemPurpose}>
                            <option value="">-- System-wide --</option>
                            {authorities.map((a) => <option key={caRowId(a)} value={caRowId(a)}>{caDisplayName(a)}</option>)}
                        </select>
                    </div>
                </div>
                <div className="flex flex-wrap gap-4">
                    <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={f.isCaProfile} onChange={(e) => set('isCaProfile', e.target.checked)} className={checkboxClass} disabled={!!systemPurpose} />CA Profile</label>
                    <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={f.ctEnabled} onChange={(e) => set('ctEnabled', e.target.checked)} className={checkboxClass} />CT Enabled</label>
                </div>
                {f.ctEnabled && <FieldHint>{CT_ENABLED_HINT}</FieldHint>}
                <CtLogPicker value={f} onChange={onChange} ctLogs={ctLogs} />
                <div>
                    <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={f.allowWildcard} onChange={(e) => set('allowWildcard', e.target.checked)} className={checkboxClass} />Allow wildcard SAN/CN entries</label>
                    <FieldHint className="ml-6">
                        When disabled, any DNS SAN or CN containing <code className="font-mono">*</code> is rejected at issuance. Structural rules
                        still apply when enabled: at most one <code className="font-mono">*</code>, in the leftmost label, and the name must have at least two labels.
                    </FieldHint>
                </div>
            </FormSection>

            <FormSection title="Usages">
                <div>
                    <CheckboxList id="cp-key-usages" legend="Key Usages" value={f.keyUsages} onChange={(next) => set('keyUsages', next)}
                        options={keyUsageOptions(keyUsageCatalog.options, keyUsageCatalog.label).map((o) => (editorMarksUsage(o.value, fromEditorState(f.keyPolicy).algorithms, f.isCaProfile)
                            ? { ...o, label: `${o.label}*`, title: keyUsageKeyNote(o.value) }
                            : o)).map((o) => ({ ...o, ...caUsageOption(o.value, f) }))} hint={REQUESTED_USAGE_HINT} />
                    <CatalogGapNotice missing={keyUsageCatalog.missingFromCatalog} kind="key usage" />
                </div>
                <div>
                    <GroupedCheckboxList id="cp-ekus" legend="Extended Key Usages" value={f.extendedKeyUsages} onChange={(next) => set('extendedKeyUsages', next)}
                        groups={groupEkuOptions(ekuCatalog.options, ekuCatalog.label)} hint={REQUESTED_USAGE_HINT} />
                    <CatalogGapNotice missing={ekuCatalog.missingFromCatalog} kind="extended key usage" />
                </div>
            </FormSection>

            <FormSection title="Keys">
                {pqc?.inScope && <InlineNotice notice={PQC_ONLY_N8} severity="info" />}
                {pqc && pqc.spacesReadingThroughMode.length > 0 && <InlineNotice notice={pqcOnlyN9(pqc.spacesReadingThroughMode)} severity="info" />}
                <KeyPolicyEditor id="cp-keys" value={f.keyPolicy} onChange={(next) => set('keyPolicy', next)} parent={parent}
                    pqcOnly={pqc?.inScope ? { stored: pqc.stored } : null} />
            </FormSection>

            <FormSection title="Expiry">
                <div className="grid grid-cols-1 gap-3 max-w-md">
                    <div>
                        <label className={labelClass} htmlFor="cp-validity-min">Shortest validity</label>
                        <PeriodInput id="cp-validity-min" value={f.validityPeriodMin} onChange={(v) => set('validityPeriodMin', v)} note={VALIDITY_NOTE} placeholder="none" />
                    </div>
                    <ValidityDefaultField value={f} onChange={onChange} parent={parentEffective} systemPurpose={systemPurpose} />
                    <div>
                        <label className={labelClass} htmlFor="cp-validity-max">Longest validity</label>
                        <PeriodInput id="cp-validity-max" value={f.validityPeriodMax} onChange={(v) => set('validityPeriodMax', v)} note={VALIDITY_NOTE}
                            placeholder={f.inheritanceEnabled && f.inheritsFromId ? 'parent' : '1 year'} />
                    </div>
                </div>
                <ExpiryWarningFields value={f} onChange={onChange} parent={parentEffective} />
            </FormSection>

            <FormSection title="Inheritance">
                <div className="max-w-md">
                    <label className={labelClass} htmlFor="cp-inherits">Inherits from</label>
                    <select id="cp-inherits" value={inheritChoiceValue(f.inheritsFromId, f.inheritanceEnabled)} className={inputClass} aria-describedby="cp-inherits-hint"
                        onChange={(e) => { const c = inheritChoice(e.target.value); onChange({ ...f, inheritsFromId: c.inheritsFromId, inheritanceEnabled: c.inheritanceEnabled }); }}>
                        <option value={INHERIT_NONE}>None (standalone)</option>
                        {!f.inheritsFromId && f.inheritanceEnabled && <option value={INHERIT_ON_NO_PARENT}>Inheritance on, no parent chosen</option>}
                        {f.inheritsFromId && !f.inheritanceEnabled && (
                            <option value={inheritOffValue(f.inheritsFromId)}>{parentName(f.inheritsFromId)}, named but inheritance off</option>
                        )}
                        {parents.map((pr) => <option key={cpId(pr)} value={cpId(pr)}>{pr.name}</option>)}
                    </select>
                </div>
                <FieldHint id="cp-inherits-hint">
                    The parent sets the baseline; this profile may only make it stricter. Blank fields here take the parent&apos;s value.
                </FieldHint>
                {f.inheritsFromId && !f.inheritanceEnabled && (
                    <FieldHint tone="info">A parent is named but inheritance is off, so it has no effect. Choose the parent by name to turn inheritance on, or None to clear it.</FieldHint>
                )}
            </FormSection>
        </div>
    );
};

export default CertProfileForm;
