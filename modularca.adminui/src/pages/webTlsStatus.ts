/**
 * The pure half of the Web TLS page: what the current-certificate card shows and how the reissue
 * form lists signing profiles. No JSX, so the web tests can import it.
 */

/** Whether the scheduled renewal renews the certificate in service, or why not (server: WebTlsRenewalState). */
export type WebTlsRenewalState =
    | 'Scheduled' | 'Due' | 'NotSelfIssued' | 'NoRecord' | 'ScheduleOff' | 'ScheduleInvalid' | 'WindowInvalid';

/** The fields of GET /api/v1/admin/webtls this module reads. */
export interface WebTlsStatusFields {
    commonName?: string | null;
    organization?: string | null;
    organizationalUnit?: string | null;
    locality?: string | null;
    state?: string | null;
    country?: string | null;
    httpsMode?: string | null;
    renewalWindow?: string | null;
    renewalCheckSchedule?: string | null;
    renewalState?: WebTlsRenewalState | null;
    renewalDueAt?: string | null;
    renewalNextCheckAt?: string | null;
}

export type StatusTone = 'ok' | 'info' | 'warn' | 'crit' | 'muted';

/** The expiry badge beside Valid To: whole days, red at 7 or fewer, amber at 30 or fewer. */
export function expiryBadge(daysUntilExpiry: number, isExpired: boolean): { label: string; tone: StatusTone } {
    if (isExpired) return { label: 'EXPIRED', tone: 'crit' };
    const days = Math.floor(daysUntilExpiry);
    const tone: StatusTone = days <= 7 ? 'crit' : days <= 30 ? 'warn' : 'ok';
    return { label: `${days} day${days === 1 ? '' : 's'}`, tone };
}

/** The badge classes for a tone. */
export const BADGE_TONE_CLASS: Record<StatusTone, string> = {
    ok: 'bg-ok-soft border border-ok/40 text-ok',
    info: 'bg-info-soft border border-info/40 text-info',
    warn: 'bg-warn-soft border border-warn/40 text-warn',
    crit: 'bg-crit-soft border border-crit/40 text-crit',
    muted: 'bg-sunken border border-line text-ink-muted',
};

/** The text class for a tone; muted is ordinary text. */
export const TEXT_TONE_CLASS: Record<StatusTone, string> = {
    ok: 'text-ok', info: 'text-info', warn: 'text-warn', crit: 'text-crit', muted: 'text-ink',
};

/** What the size of a key is called: an ML-DSA parameter set, an ECDSA curve, otherwise a key size. */
export function keySizeLabel(keyAlgorithm: string | null | undefined): 'Parameter set' | 'Curve' | 'Key Size' {
    const algorithm = (keyAlgorithm ?? '').trim().toUpperCase();
    if (algorithm.startsWith('ML-DSA')) return 'Parameter set';
    if (algorithm === 'ECDSA') return 'Curve';
    return 'Key Size';
}

/**
 * The key of the certificate in service as the card shows it, from its request row: the family,
 * what its size is called, and the size in that vocabulary (ML-DSA-65, P-384, 3072 bits). Null
 * when the row records no algorithm.
 */
export function keyDisplay(keyAlgorithm: string | null | undefined, keySize: string | null | undefined): { algorithm: string; sizeLabel: string; size: string } | null {
    const algorithm = (keyAlgorithm ?? '').trim();
    if (!algorithm) return null;
    const size = (keySize ?? '').trim();
    const mlDsa = algorithm.toUpperCase().match(/^ML-DSA-(44|65|87)$/);
    if (mlDsa) return { algorithm: 'ML-DSA', sizeLabel: 'Parameter set', size: `ML-DSA-${mlDsa[1]}` };
    if (algorithm.toUpperCase() === 'ECDSA') {
        const bits = size.match(/^(?:P-)?(\d+)$/i);
        return { algorithm: 'ECDSA', sizeLabel: 'Curve', size: bits ? `P-${bits[1]}` : size || '-' };
    }
    if (algorithm.toUpperCase() === 'RSA') return { algorithm: 'RSA', sizeLabel: 'Key Size', size: /^\d+$/.test(size) ? `${size} bits` : size || '-' };
    return { algorithm, sizeLabel: keySizeLabel(algorithm), size: size && size !== '0' ? size : '-' };
}

/**
 * The key on one line of the card: the parameter set alone for ML-DSA, which already names the
 * family ("ML-DSA-65"), otherwise the family and its size ("ECDSA P-384", "RSA 3072 bits").
 * Null when the row records no algorithm.
 */
export function keyLine(keyAlgorithm: string | null | undefined, keySize: string | null | undefined): string | null {
    const key = keyDisplay(keyAlgorithm, keySize);
    if (!key) return null;
    if (key.size.startsWith(`${key.algorithm}-`)) return key.size;
    return key.size === '-' ? key.algorithm : `${key.algorithm} ${key.size}`;
}

/** The issuer fields of GET /api/v1/admin/webtls. */
export interface WebTlsIssuerFields {
    issuerName?: string | null;
    issuerCaId?: string | null;
    issuerIsRoot?: boolean | null;
}

/** The issuer line of the card: its name, and the CA page to link when a CA of this instance issued it. */
export function issuerLine(status: WebTlsIssuerFields): { name: string; to: string | null } {
    const name = status.issuerName?.trim() || '-';
    return { name, to: status.issuerCaId ? `/authorities/manage/${encodeURIComponent(status.issuerCaId)}` : null };
}

/** The information note when a root CA signs the console's certificate itself. */
export const ROOT_SIGNED_NOTE =
    'A root CA signs this certificate directly. An intermediate CA is the usual choice: it keeps the root\'s key out of '
    + 'daily use, and a compromised issuer can be replaced without a new root.';

/** The note for the card: ROOT_SIGNED_NOTE when the issuing CA of this instance is a root, otherwise none. */
export function issuerNote(status: WebTlsIssuerFields): string | null {
    return status.issuerCaId && status.issuerIsRoot === true ? ROOT_SIGNED_NOTE : null;
}

/** The subject fields the card lists: the common name always, the others only when set. */
export function subjectFields(status: WebTlsStatusFields): { label: string; value: string }[] {
    const fields: { label: string; value: string | null | undefined }[] = [
        { label: 'Organization (O)', value: status.organization },
        { label: 'Organizational Unit (OU)', value: status.organizationalUnit },
        { label: 'Locality (L)', value: status.locality },
        { label: 'State (ST)', value: status.state },
        { label: 'Country (C)', value: status.country },
    ];
    return [
        { label: 'Common Name (CN)', value: status.commonName?.trim() || '-' },
        ...fields.filter((f) => !!f.value?.trim()).map((f) => ({ label: f.label, value: f.value!.trim() })),
    ];
}

/**
 * The Signing Profile options of the reissue form: the current profile once, first and marked,
 * then every other. Its value is the current profile's id, which the server would use anyway; an
 * empty value when the server named none.
 */
export function signingProfileOptions(
    profiles: { id: string; name?: string | null }[],
    currentId: string | null | undefined,
    currentName: string | null | undefined,
): { value: string; label: string }[] {
    const isCurrent = (id: string) => !!currentId && id.toLowerCase() === currentId.toLowerCase();
    const name = currentName || profiles.find((p) => isCurrent(p.id))?.name || 'Unknown profile';
    return [
        { value: currentId ?? '', label: `${name} (current)` },
        ...profiles.filter((p) => !isCurrent(p.id)).map((p) => ({ value: p.id, label: p.name || p.id })),
    ];
}

/** An ISO 8601 duration as words when it is a plain number of days (P30D: 30 days); otherwise as written. */
export function windowText(iso: string | null | undefined): string {
    const days = (iso ?? '').trim().toUpperCase().match(/^P(\d+)D$/);
    if (days) return `${Number(days[1])} day${Number(days[1]) === 1 ? '' : 's'}`;
    return (iso ?? '').trim();
}

/**
 * What the card says about the scheduled renewal, from the server's reading of TlsRenewalJob:
 * when it renews the certificate, or why it does not. Null for a server that does not say.
 */
export function renewalSummary(status: WebTlsStatusFields, formatDate: (iso: string | null | undefined) => string): { text: string; tone: StatusTone } | null {
    const due = formatDate(status.renewalDueAt);
    const next = formatDate(status.renewalNextCheckAt);
    switch (status.renewalState) {
        case 'Scheduled':
            return { tone: 'muted', text: `Renews automatically on or after ${due}, ${windowText(status.renewalWindow)} before it expires, at the first scheduled check (expected ${next}).` };
        case 'Due':
            return { tone: 'info', text: `In its renewal window since ${due}. The next scheduled check (expected ${next}) renews it. If this certificate is still in service after that, the renewal failed and administrators were notified.` };
        case 'NotSelfIssued':
            return { tone: 'muted', text: `Not renewed automatically. The scheduled renewal renews only a certificate this CA issues for the console (HTTPS mode SelfIssued), and the mode is ${status.httpsMode || 'not set'}.` };
        case 'NoRecord':
            return { tone: 'warn', text: 'Not renewed automatically. The scheduled renewal needs a database record of this certificate that names its signing profile, finds none, and skips it with a warning in the log.' };
        case 'ScheduleOff':
            return { tone: 'warn', text: 'Not renewed automatically. The Web TLS renewal check schedule is empty, which turns the scheduled check off.' };
        case 'ScheduleInvalid':
            return { tone: 'warn', text: `Not renewed automatically. The Web TLS renewal check schedule "${status.renewalCheckSchedule ?? ''}" is not a valid cron expression, so the scheduled check never runs.` };
        case 'WindowInvalid':
            return { tone: 'warn', text: `Not renewed automatically. The renewal window "${status.renewalWindow ?? ''}" is not an ISO 8601 duration such as P30D, so every scheduled check fails.` };
        default:
            return null;
    }
}

/** AB:CD:... grouping, the form openssl and browsers print a fingerprint in. */
export function colonised(hex: string): string {
    return hex.match(/.{2}/g)?.join(':') ?? hex;
}

/** A file name from the certificate's common name. */
export function certificateFileName(commonName: string | null | undefined): string {
    return (commonName?.trim() || 'web-tls').replace(/[^A-Za-z0-9._-]+/g, '_');
}
