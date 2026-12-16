/**
 * The post-quantum presets of the algorithm policy (Settings › Certificate Policy) and the
 * default key family control beside them. Pure, so tests/modularca.web.tests covers it.
 *
 * A preset is a fill: the server says which classical algorithm names each preset writes
 * (`GET /api/v1/admin/config/certificate-policy/presets`, AlgorithmPolicyPresets, taken from its
 * own lists so none is copied here), the editor adds them to what the two lists hold and takes
 * out what the other preset writes, and nothing changes until the operator saves. An entry the
 * operator typed that is spelled as the other preset's is taken out with it: the stored policy
 * does not say who wrote an entry, so the editor says so when it happens. What a fill would stop is
 * counted from two reads that already exist: the post-quantum readiness report and the
 * certificate profile list.
 *
 * The policy looks at a certificate's own key and at the signature on its request, never at the
 * key of the CA that signs it. So a preset stops classical keys from being certified, by any CA;
 * it does not stop a classical CA from signing a post-quantum key.
 */
import { isPostQuantumAlgorithm } from '@shared/keyFamily';
import { listFromValue } from '@shared/components/chipList';
import { isPqcOnlyAlgorithm } from '@shared/pqcOnly';

export type PolicyPresetId = 'post-quantum-only' | 'post-quantum-cas';

export interface PolicyPresetText {
    id: PolicyPresetId;
    label: string;
    description: string;
    /** Whether the preset writes sunset rules, and so needs a date before it can be filled in. */
    needsDate: boolean;
}

/** The two presets, in the order the editor offers them, as AlgorithmPolicyPresets.All on the server. */
export const POLICY_PRESETS: readonly PolicyPresetText[] = [
    {
        id: 'post-quantum-only', label: 'Post-quantum only', needsDate: false,
        description: 'Forbids every classical key and signature algorithm for new certificates: RSA, ECDSA, Ed25519 and Ed448. ML-DSA, '
            + 'SLH-DSA and Composite ML-DSA stay allowed; a composite counts as post-quantum although one half is classical.',
    },
    {
        id: 'post-quantum-cas', label: 'Post-quantum CAs, classical leaves until a date', needsDate: true,
        description: 'Forbids classical algorithms for new CA certificates now, and for end-entity certificates from the date you enter. '
            + 'Until then classical leaves are issued as before. A composite counts as post-quantum although one half is classical.',
    },
];

/** Under the presets: what pressing one does. */
export const POLICY_PRESET_HINT =
    'A preset fills in Forbidden Algorithms and Algorithm Sunset Rules above, and takes out what the other preset wrote there. Nothing changes until you save.';

/** One preset as `GET certificate-policy/presets` gives it: what it adds to each list, the sunset rules without their date. */
export interface ServerPolicyPreset {
    id: string;
    forbiddenAlgorithms: string[];
    sunsetAlgorithms: string[];
}

/** The preset of that id in the server's answer, or null when the answer does not hold it. */
export function findServerPreset(answer: unknown, id: PolicyPresetId): ServerPolicyPreset | null {
    const presets = (answer as { presets?: unknown } | null | undefined)?.presets;
    const found = Array.isArray(presets) ? presets.find((p) => (p as { id?: unknown })?.id === id) as Partial<ServerPolicyPreset> | undefined : undefined;
    if (!found || !Array.isArray(found.forbiddenAlgorithms) || !Array.isArray(found.sunsetAlgorithms)) return null;
    return { id, forbiddenAlgorithms: found.forbiddenAlgorithms.map(String), sunsetAlgorithms: found.sunsetAlgorithms.map(String) };
}

/** The presets of the server's answer other than `id`: what filling in `id` takes out of the lists. */
export function otherServerPresets(answer: unknown, id: PolicyPresetId): ServerPolicyPreset[] {
    return POLICY_PRESETS.filter((p) => p.id !== id).map((p) => findServerPreset(answer, p.id)).filter((p): p is ServerPolicyPreset => p !== null);
}

/** A forbidden entry or a sunset rule head as compared: without case or spaces. */
const entryKey = (entry: string): string => entry.replace(/\s+/g, '').toLowerCase();

/** `[SCOPE:]ALG` of a stored sunset rule, in lower case: everything before its last colon. */
const sunsetHead = (rule: string): string => {
    const colon = rule.lastIndexOf(':');
    return (colon < 0 ? rule : rule.slice(0, colon)).replace(/\s+/g, '').toLowerCase();
};

type PolicyLists = { forbiddenAlgorithms?: unknown; algorithmSunsetRules?: unknown } | null | undefined;

/** What the other presets write and `preset` does not: the forbidden entries and the sunset rule heads a fill of `preset` takes out. */
function writtenByOthers(preset: ServerPolicyPreset, others: readonly ServerPolicyPreset[]): { forbidden: Set<string>; sunset: Set<string> } {
    const own = new Set(preset.forbiddenAlgorithms.map(entryKey));
    const ownSunset = new Set(preset.sunsetAlgorithms.map(entryKey));
    const rest = others.filter((o) => o.id !== preset.id);
    return {
        forbidden: new Set(rest.flatMap((o) => o.forbiddenAlgorithms.map(entryKey)).filter((k) => !own.has(k))),
        sunset: new Set(rest.flatMap((o) => o.sunsetAlgorithms.map(entryKey)).filter((k) => !ownSunset.has(k))),
    };
}

/**
 * The two lists with a preset filled in. Forbidden Algorithms loses the entries only another
 * preset (`others`) writes, keeps the rest and gains the preset's entries it did not hold
 * (compared without case). The sunset rules lose the rules only another preset writes, keep every
 * other rule the preset does not write, and gain the preset's rules with the date; a rule the
 * preset wrote earlier with another date is replaced, so filling in a new date moves it.
 */
export function applyPolicyPreset(
    policy: PolicyLists, preset: ServerPolicyPreset, sunsetDate: string, others: readonly ServerPolicyPreset[] = [],
): { forbiddenAlgorithms: string[]; algorithmSunsetRules: string[] } {
    const theirs = writtenByOthers(preset, others);
    const forbidden = listFromValue(policy?.forbiddenAlgorithms).filter((a) => !theirs.forbidden.has(entryKey(a)));
    const held = new Set(forbidden.map(entryKey));
    for (const entry of preset.forbiddenAlgorithms) {
        if (!held.has(entryKey(entry))) {
            forbidden.push(entry);
            held.add(entryKey(entry));
        }
    }
    const written = new Set(preset.sunsetAlgorithms.map(entryKey));
    const sunset = listFromValue(policy?.algorithmSunsetRules).filter((rule) => !written.has(sunsetHead(rule)) && !theirs.sunset.has(sunsetHead(rule)));
    sunset.push(...preset.sunsetAlgorithms.map((a) => `${a}:${sunsetDate.trim()}`));
    return { forbiddenAlgorithms: forbidden, algorithmSunsetRules: sunset };
}

/** How many entries of the two lists a fill of `preset` takes out because another preset writes them. */
export function presetRemovals(policy: PolicyLists, preset: ServerPolicyPreset, others: readonly ServerPolicyPreset[]): number {
    const theirs = writtenByOthers(preset, others);
    return listFromValue(policy?.forbiddenAlgorithms).filter((a) => theirs.forbidden.has(entryKey(a))).length
        + listFromValue(policy?.algorithmSunsetRules).filter((rule) => theirs.sunset.has(sunsetHead(rule))).length;
}

/** Beside a preset's warning when its fill took entries out: an entry typed by hand is not told apart from the other preset's. */
export function presetRemovalNote(removed: number): string | null {
    if (removed <= 0) return null;
    return `Filling this in took out ${removed} ${removed === 1 ? 'entry' : 'entries'} the other preset writes, from Forbidden Algorithms and the sunset rules. `
        + 'An entry you typed yourself that is spelled the same was taken out too.';
}

/** The hint beside the Post-quantum only preset while PQC Only is on for the instance. */
export const PRESET_ENFORCED_BY_PQC_ONLY = 'Already enforced: PQC Only is on for the instance, so classical algorithms are refused at issuance.';

/** Why a preset is not offered because something already enforces it, or null when it is offered. */
export function presetEnforcedReason(preset: Pick<PolicyPresetText, 'id'>, pqcOnly: boolean): string | null {
    return pqcOnly && preset.id === 'post-quantum-only' ? PRESET_ENFORCED_BY_PQC_ONLY : null;
}

/** Why a preset cannot be filled in yet, or null when it can: the dated one needs a real YYYY-MM-DD date. */
export function presetBlockedReason(preset: PolicyPresetText, sunsetDate: string): string | null {
    if (!preset.needsDate) return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(sunsetDate.trim());
    if (!m) return 'Enter the date from which classical end-entity certificates are refused.';
    const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
    return date.getUTCMonth() === Number(m[2]) - 1 && date.getUTCDate() === Number(m[3]) ? null : `"${sunsetDate.trim()}" is not a real date.`;
}

/** What a preset would leave unable to issue, counted from the instance's own records. */
export interface PresetPreviewCounts {
    /** CAs that are enabled and issue certificates: the system signing CA is not one of them. */
    enabledCas: number;
    /** Of those, the ones whose key is classical: their OCSP, timestamp and CMP signer keys are classical too. */
    enabledClassicalCas: number;
    /** Certificate profiles that list key algorithms and list no post-quantum one. */
    profilesWithoutPostQuantum: number;
}

interface ReadinessCaLike { enabled?: boolean; isSystemSigning?: boolean; family?: string }
interface ProfileLike { allowedKeyAlgorithms?: unknown }

/** A profile's key algorithm list as the profile endpoints send it: a JSON array in a string, an array, or for old rows a comma-separated list. */
export function profileKeyAlgorithms(value: unknown): string[] {
    if (typeof value === 'string' && value.trim().startsWith('[')) {
        try {
            const parsed: unknown = JSON.parse(value);
            return Array.isArray(parsed) ? parsed.map((v) => String(v).trim()).filter(Boolean) : [];
        } catch {
            return [];
        }
    }
    return listFromValue(value);
}

/**
 * Counts from `GET /api/v1/admin/post-quantum/readiness` and `GET /api/v1/admin/cert-profiles`.
 * Null when the readiness report could not be read: the warning then says so instead of giving
 * numbers. A profile that lists no key algorithms is unrestricted and is not counted.
 */
export function presetPreviewCounts(readiness: unknown, profiles: unknown): PresetPreviewCounts | null {
    const cas = (readiness as { cas?: { items?: unknown } } | null | undefined)?.cas?.items;
    if (!Array.isArray(cas)) return null;
    const issuing = (cas as ReadinessCaLike[]).filter((ca) => ca.enabled === true && ca.isSystemSigning !== true);
    const profileList = Array.isArray(profiles) ? profiles : ((profiles as { items?: unknown } | null | undefined)?.items ?? []);
    const profilesWithoutPostQuantum = (Array.isArray(profileList) ? profileList as ProfileLike[] : []).filter((p) => {
        const keys = profileKeyAlgorithms(p?.allowedKeyAlgorithms);
        return keys.length > 0 && !keys.some(isPostQuantumAlgorithm);
    }).length;
    return {
        enabledCas: issuing.length,
        enabledClassicalCas: issuing.filter((ca) => ca.family === 'classical').length,
        profilesWithoutPostQuantum,
    };
}

/**
 * The amber warning shown once a preset is filled in, and again when the operator saves. It
 * names what the policy would refuse beyond ordinary requests: the certificates a classical CA
 * issues to itself (its OCSP responder, timestamp and CMP signer keys follow the CA's own
 * family) and the console's Web TLS certificate, which is RSA or ECDSA by rule.
 */
export function presetWarning(id: PolicyPresetId, counts: PresetPreviewCounts | null, sunsetDate: string): string {
    if (id === 'post-quantum-only') {
        return counts
            ? `Saving this refuses every classical request. ${counts.enabledClassicalCas} of ${counts.enabledCas} enabled CAs have classical keys: `
                + "their OCSP and timestamp certificates could not be renewed, nor could the console's Web TLS certificate. "
                + `${counts.profilesWithoutPostQuantum} certificate profiles would allow no key at all.`
            : 'Saving this refuses every classical request. CAs with classical keys could not renew their OCSP and timestamp certificates, '
                + "nor could the console's Web TLS certificate be renewed. The counts could not be read; check Post-Quantum Readiness first.";
    }
    const date = sunsetDate.trim();
    return counts
        ? `New CA certificates must be post-quantum from now. From ${date}, every classical end-entity request is refused, the console's `
            + `Web TLS certificate and the OCSP and timestamp certificates of ${counts.enabledClassicalCas} classical CAs included. `
            + `${counts.profilesWithoutPostQuantum} profiles would then allow no key.`
        : `New CA certificates must be post-quantum from now. From ${date}, every classical end-entity request is refused, the console's `
            + 'Web TLS certificate and the OCSP and timestamp certificates of classical CAs included. The counts could not be read.';
}

/** The values of the Default Key Family field, as the server spells them. */
export const DEFAULT_KEY_FAMILY_OPTIONS = ['Classical', 'PostQuantum'];

/**
 * The profile editor's presets a profile in a PQC Only scope may use: those that list at least one
 * post-quantum algorithm. Filling one in keeps only its post-quantum entries there, because the
 * editor's ceiling (pqcOnlyCeiling) stops the classical ones. Outside the mode every preset stays.
 */
export function presetsForPqcOnly<T extends { lists: { algorithms: readonly string[] } }>(presets: readonly T[], pqcOnly: boolean): T[] {
    return pqcOnly ? presets.filter((p) => p.lists.algorithms.some(isPqcOnlyAlgorithm)) : [...presets];
}
