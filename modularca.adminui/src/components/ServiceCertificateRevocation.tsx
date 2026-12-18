import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { InlineNotice } from '@shared/components/InlineNotice';
import { displaySerial } from '@shared/serial';
import { Capabilities, StepUpOps } from '@shared/generated';
import { apiPostWithMfa } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from './StepUpMfaContext';
import type { CaServiceUse } from '../pages/caDetailTabs';
import {
    HOLD_REASON, REPLACE_FIRST_LABEL, REPLACEMENT_FAILED, bulkServiceRevocationNotice, caServicePageHref, offersReplacement,
    replaceFirstHint, replacementPendingNotice, replacementRequest, replacementSerial, serviceRevocationNotice, serviceRowLabel,
    type ServiceRow,
} from '../pages/serviceCertRevocation';

/** A failure of the replacement step: nothing was revoked. `refusal` is the server's answer. */
export class ReplacementFailedError extends Error {
    constructor(public readonly refusal: unknown) {
        const inner = (refusal as { message?: unknown } | null)?.message;
        super(`${REPLACEMENT_FAILED}${typeof inner === 'string' && inner ? `: ${inner}` : '.'}`);
        this.name = 'ReplacementFailedError';
    }
}

/** What {@link useReplaceBeforeRevoke} gives a revocation dialog. */
export interface ReplaceBeforeRevoke {
    use: CaServiceUse | null;
    hold: boolean;
    /** Whether "Issue a replacement first" is offered (current key, not a hold, ca.manage at system scope and on the CA, as the reissue endpoint asks). */
    offered: boolean;
    replaceFirst: boolean;
    setReplaceFirst: (value: boolean) => void;
    /** The replacement's serial once it is in use ('' when the answer named none); null before. */
    replacedSerial: string | null;
    /**
     * Issues the replacement when it is offered, chosen and not done yet (its own step-up), then
     * runs `revoke` (the revocation's own step-up). Returns the replacement's serial, or null when
     * none was issued. A failed replacement throws {@link ReplacementFailedError} and revokes
     * nothing; a cancelled step-up rethrows as it came. A failed revocation rethrows, and the
     * replacement stays recorded, so the next call runs only the revocation.
     */
    run: (revoke: () => Promise<unknown>) => Promise<string | null>;
}

/**
 * The state of one revocation of a certificate that may be a CA's service certificate. It starts
 * over (option on, nothing replaced) whenever `resetKey` changes: pass the dialog's subject when
 * it opens and null when it closes.
 */
export function useReplaceBeforeRevoke(use: CaServiceUse | null | undefined, reason: string, resetKey: string | null | undefined): ReplaceBeforeRevoke {
    const { can } = useAuth();
    const { requireStepUp } = useStepUp();
    const [replaceFirst, setReplaceFirst] = useState(true);
    const [replacedSerial, setReplacedSerial] = useState<string | null>(null);
    useEffect(() => { setReplaceFirst(true); setReplacedSerial(null); }, [resetKey]);

    const current = use ?? null;
    // The reissue endpoint asks for ca.manage at system scope (SystemOperator) and on the CA.
    const offered = offersReplacement(current, reason, !!current && can(Capabilities.CaManage) && can(Capabilities.CaManage, current.caId));

    const run = useCallback(async (revoke: () => Promise<unknown>) => {
        let serial = replacedSerial;
        if (serial === null && offered && replaceFirst && current) {
            const request = replacementRequest(current);
            try {
                const answer = await apiPostWithMfa<unknown>(request.path, request.body, requireStepUp,
                    StepUpOps.ReissueInfrastructureCerts, current.caId, { toast: false });
                serial = replacementSerial(answer) ?? '';
            } catch (err: any) {
                if (err?.message === 'Step-up MFA cancelled') throw err;
                throw new ReplacementFailedError(err);
            }
            setReplacedSerial(serial);
        }
        await revoke();
        return serial;
    }, [replacedSerial, offered, replaceFirst, current, requireStepUp]);

    return { use: current, hold: reason === HOLD_REASON, offered, replaceFirst, setReplaceFirst, replacedSerial, run };
}

/**
 * The part of a revocation dialog about a CA's service certificate: the amber warning naming the
 * CA, the role and the consequence, with a link to the CA's page; "Issue a replacement first"
 * when it is offered; and once the replacement is in use, the notice that this certificate is not
 * revoked yet. Renders nothing for an ordinary certificate.
 */
export const ServiceRevocationSection: React.FC<{ state: ReplaceBeforeRevoke; disabled?: boolean }> = ({ state, disabled }) => {
    const { use } = state;
    if (!use) return null;
    if (state.replacedSerial !== null) {
        return <InlineNotice severity="warning" notice={replacementPendingNotice(use, displaySerial(state.replacedSerial))} />;
    }
    return (
        <div className="space-y-2">
            <InlineNotice severity="warning" notice={serviceRevocationNotice(use, state.hold)} />
            <Link to={caServicePageHref(use)} className="inline-block text-xs text-accent-ink hover:underline">
                Open the page of {use.caName}
            </Link>
            {state.offered && (
                <label className="flex items-start gap-2 text-sm text-ink cursor-pointer">
                    <input type="checkbox" className="mt-0.5" checked={state.replaceFirst} disabled={disabled}
                        onChange={(e) => state.setReplaceFirst(e.target.checked)} />
                    <span>
                        {REPLACE_FIRST_LABEL}
                        <span className="block text-xs text-ink-muted">{replaceFirstHint(use)}</span>
                    </span>
                </label>
            )}
        </div>
    );
};

/**
 * The warning of a bulk revocation that includes CA service certificates: each such certificate
 * with its role and a link to its CA's page. No replacement is offered here.
 */
export const BulkServiceRevocationWarning: React.FC<{ rows: ReadonlyArray<ServiceRow & { caServiceUse: CaServiceUse }>; hold: boolean }> = ({ rows, hold }) => {
    if (rows.length === 0) return null;
    return (
        <div className="space-y-1">
            <InlineNotice severity="warning" notice={bulkServiceRevocationNotice(rows, hold)} />
            <ul className="text-xs text-ink space-y-0.5 max-h-40 overflow-y-auto">
                {rows.map((r) => (
                    <li key={r.serialNumber} className="break-all">
                        <span className="data-mono">{displaySerial(r.serialNumber)}</span>{' '}
                        <Link to={caServicePageHref(r.caServiceUse)} className="text-accent-ink hover:underline">{serviceRowLabel(r.caServiceUse)}</Link>
                    </li>
                ))}
            </ul>
        </div>
    );
};
