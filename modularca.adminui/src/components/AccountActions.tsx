import React, { useState } from 'react';
import type { UserAccountActionsDto } from '@shared/generated';
import { StepUpOps } from '@shared/generated';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { useToast } from '@shared/context/ToastContext';
import { actionButton, actionButtonDanger } from '@shared/components/actionButtons';
import { apiDeleteWithMfa, apiPostWithMfa, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import ConfirmModal from './ConfirmModal';
import TemporaryPasswordModal from './TemporaryPasswordModal';
import {
    ACTION_LABELS, CEREMONY_LINE, actionConfirmText, actionsForState, type AccountActionKind, type AccountRow,
} from '../pages/userAccount';

const ACTION_KEY: Readonly<Record<AccountActionKind, keyof UserAccountActionsDto>> = {
    unlock: 'unlock', enable: 'enable', disable: 'disable', resetPassword: 'resetPassword', resetMfa: 'resetMfa', delete: 'delete',
};

/**
 * The account actions of one user (Unlock, Enable or Disable, the resets, Delete), each offered
 * as the server's `actions` answer says: allowed, refused with its reason shown under the
 * buttons, or opening a ceremony, which the confirmation says first. `only` limits the list (the
 * side panel shows the common ones). A reset's temporary password is shown once.
 */
const AccountActions: React.FC<{
    user: AccountRow & { id: string; username: string; actions?: UserAccountActionsDto | null };
    onChanged: () => void;
    onDeleted?: () => void;
    only?: AccountActionKind[];
}> = ({ user, onChanged, onDeleted, only }) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [confirm, setConfirm] = useState<AccountActionKind | null>(null);
    const [busy, setBusy] = useState(false);
    const [temporaryPassword, setTemporaryPassword] = useState<string | null>(null);

    const kinds = actionsForState(user, new Date()).filter((k) => !only || only.includes(k));
    const decision = (k: AccountActionKind) => user.actions?.[ACTION_KEY[k]];
    // One line per reason, naming every action it holds back.
    const refused: Array<{ reason: string; kinds: AccountActionKind[] }> = [];
    for (const k of kinds) {
        const d = decision(k);
        if (!d || d.allowed || !d.reason) continue;
        const line = refused.find((r) => r.reason === d.reason);
        if (line) line.kinds.push(k); else refused.push({ reason: d.reason, kinds: [k] });
    }

    const ceremonyOpened = (res: any): boolean => {
        if (!res?.requiresCeremony) return false;
        showToast('info', 'A ceremony was opened. It applies once another administrator approves it on the Ceremonies page.');
        onChanged();
        return true;
    };

    const run = async (k: AccountActionKind) => {
        const id = user.id;
        switch (k) {
            case 'unlock':
            case 'enable':
            case 'disable': {
                const body = k === 'unlock' ? { isLocked: false } : { isActive: k === 'enable' };
                const res: any = await apiPutWithMfa(`/api/v1/admin/users/${id}`, body, requireStepUp, StepUpOps.UpdateUser, id);
                if (!ceremonyOpened(res)) { showToast('success', `${user.username}: ${k === 'unlock' ? 'unlocked' : k === 'enable' ? 'enabled' : 'disabled'}`); onChanged(); }
                return;
            }
            case 'resetPassword': {
                const res: any = await apiPostWithMfa(`/api/v1/admin/users/${id}/reset-password`, {}, requireStepUp, StepUpOps.ResetPassword, id);
                if (ceremonyOpened(res)) return;
                if (res?.newPassword) setTemporaryPassword(res.newPassword);
                else showToast('success', 'Password reset');
                onChanged();
                return;
            }
            case 'resetMfa': {
                const res: any = await apiPostWithMfa(`/api/v1/admin/users/${id}/reset-mfa`, {}, requireStepUp, StepUpOps.ResetMfa, id);
                if (!ceremonyOpened(res)) { showToast('success', 'MFA reset'); onChanged(); }
                return;
            }
            case 'delete': {
                const res: any = await apiDeleteWithMfa(`/api/v1/admin/users/${id}`, requireStepUp, StepUpOps.DeleteUser, id);
                if (ceremonyOpened(res)) return;
                showToast('success', res?.retained
                    ? `${user.username} deleted. Requests and approvals still name the account, so it is kept under Deleted.`
                    : `${user.username} deleted`);
                (onDeleted ?? onChanged)();
            }
        }
    };

    const confirmDecision = confirm ? decision(confirm) : undefined;
    return (
        <div className="space-y-2">
            <div className="flex items-center gap-2 flex-wrap">
                {kinds.map((k) => {
                    const d = decision(k);
                    return (
                        <button key={k} type="button" disabled={!d?.allowed} onClick={() => setConfirm(k)}
                            className={k === 'delete' ? actionButtonDanger : actionButton}>
                            {ACTION_LABELS[k]}
                        </button>
                    );
                })}
            </div>
            {refused.length > 0 && (
                <ul className="text-xs text-ink-muted space-y-0.5">
                    {refused.map((r) => <li key={r.reason}><span className="text-ink">{r.kinds.map((k) => ACTION_LABELS[k]).join(', ')}:</span> {r.reason}</li>)}
                </ul>
            )}
            <ConfirmModal
                isOpen={!!confirm}
                title={confirm ? ACTION_LABELS[confirm] : ''}
                message={confirm ? (
                    <div className="space-y-2">
                        {confirmDecision?.opensCeremony && <p className="font-medium text-ink">{CEREMONY_LINE}</p>}
                        <p>{actionConfirmText(confirm, user.username)}</p>
                    </div>
                ) : ''}
                confirmLabel={confirm ? ACTION_LABELS[confirm] : 'Confirm'}
                tone={confirm === 'delete' || confirm === 'disable' ? 'crit' : confirm === 'unlock' || confirm === 'enable' ? 'accent' : 'warn'}
                loading={busy}
                onConfirm={async () => {
                    if (!confirm) return;
                    setBusy(true);
                    try { await run(confirm); }
                    catch (err: any) { if (err?.message !== STEP_UP_CANCELLED) showToast('error', errorNotice(err, 'The change was not made') ?? 'The change was not made'); }
                    finally { setBusy(false); setConfirm(null); }
                }}
                onCancel={() => setConfirm(null)}
            />
            <TemporaryPasswordModal password={temporaryPassword} username={user.username} onClose={() => setTemporaryPassword(null)} />
        </div>
    );
};

export default AccountActions;
