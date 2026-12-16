import React, { useCallback, useEffect, useState } from 'react';
import { InlineNotice } from '@shared/components/InlineNotice';
import { apiGet, apiPost } from '../api/client';
import ConfirmModal from './ConfirmModal';
import { lockoutMessage, type LockoutAnswer } from '../pages/ipAccessLists';

/** A change as POST /api/v1/admin/whitelists/lockout-check takes it. */
export interface LockoutChange {
    create?: Record<string, unknown>;
    updateId?: string;
    update?: Record<string, unknown>;
    deleteIds?: string[];
    setEnabledIds?: string[];
    setEnabled?: boolean;
    enforce?: boolean;
    exemptPaths?: string[];
}

/** Asks the server whether a change would refuse the caller's own address. Null when the check could not run. */
export async function checkLockout(change: LockoutChange): Promise<LockoutAnswer | null> {
    try {
        return await apiPost<LockoutAnswer>('/api/v1/admin/whitelists/lockout-check', change, { toast: false });
    } catch {
        return null;
    }
}

/**
 * The lock-out answer for a change being edited, asked again a moment after the change stops
 * changing. Pass null while there is nothing to check.
 */
export function useLockoutPreview(change: LockoutChange | null): LockoutAnswer | null {
    const [answer, setAnswer] = useState<LockoutAnswer | null>(null);
    const key = change ? JSON.stringify(change) : null;
    useEffect(() => {
        if (!key) { setAnswer(null); return; }
        let cancelled = false;
        const timer = setTimeout(() => {
            checkLockout(JSON.parse(key)).then((a) => { if (!cancelled) setAnswer(a); });
        }, 400);
        return () => { cancelled = true; clearTimeout(timer); };
    }, [key]);
    return answer;
}

/** The amber warning shown while a change being edited would lock the caller out. */
export const LockoutWarning: React.FC<{ lockout: LockoutAnswer | null; className?: string }> = ({ lockout, className }) =>
    lockout?.locksOut ? <InlineNotice severity="warning" notice={lockoutMessage(lockout)} className={className} /> : null;

/**
 * The "Save anyway" confirmation for a change the server refused as a self-lock-out. `confirmLockout`
 * resolves true when the operator chose to save anyway; render `lockoutModal` once on the page.
 */
export function useLockoutConfirm() {
    const [pending, setPending] = useState<{ lockout: LockoutAnswer; resolve: (ok: boolean) => void } | null>(null);
    const confirmLockout = useCallback((lockout: LockoutAnswer) => new Promise<boolean>((resolve) => setPending({ lockout, resolve })), []);
    const finish = (ok: boolean) => { pending?.resolve(ok); setPending(null); };
    const lockoutModal = (
        <ConfirmModal
            isOpen={!!pending}
            title="This change could lock you out"
            message={pending ? lockoutMessage(pending.lockout) : ''}
            confirmLabel="Save anyway"
            tone="warn"
            onConfirm={() => finish(true)}
            onCancel={() => finish(false)}
        />
    );
    return { confirmLockout, lockoutModal };
}

export interface CallerView {
    address?: string | null;
    enforcing: boolean;
    snapshotLoaded: boolean;
    surfaces: Array<{ surface: string; path: string; decision: string; exempt: boolean; denied: boolean; ruleName?: string | null }>;
}

/** GET /api/v1/admin/whitelists/caller: the caller's address as enforcement sees it. */
export function useCallerAddress(refresh: number): { caller: CallerView | null; failed: boolean } {
    const [caller, setCaller] = useState<CallerView | null>(null);
    const [failed, setFailed] = useState(false);
    useEffect(() => {
        let cancelled = false;
        apiGet<CallerView>('/api/v1/admin/whitelists/caller', { toast: false })
            .then((c) => { if (!cancelled) { setCaller(c); setFailed(false); } })
            .catch(() => { if (!cancelled) setFailed(true); });
        return () => { cancelled = true; };
    }, [refresh]);
    return { caller, failed };
}
