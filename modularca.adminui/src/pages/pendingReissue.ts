import type { PendingReissueInfo } from '@shared/generated';

/**
 * What a certificate's page says while a reissue of it under new names waits: for approval, or,
 * once approved, for an operator to issue it. The page links the request beside it.
 */
export function pendingReissueText(pending: Pick<PendingReissueInfo, 'status' | 'subjectName'>): string {
    const names = pending.subjectName ? `, as ${pending.subjectName},` : '';
    const waits = pending.status === 'Approved' ? 'is approved and waits for an operator to issue it' : 'waits for approval';
    return `A reissue of this certificate under new names${names} ${waits}. Nothing changes for this certificate until that request is issued.`;
}

/** The page of the waiting request. */
export const pendingReissuePath = (pending: Pick<PendingReissueInfo, 'requestId'>): string => `/certificates/requests/${pending.requestId}`;
