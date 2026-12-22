/**
 * What the Certificate Requests table says when the chosen tab has no rows. The Pending tab names
 * approved requests that wait on the Approved tab, so an empty Pending list is not read as an empty queue.
 */
export function emptyRequestsText(filter: string, approvedWaiting: number): string {
    if (filter === 'Pending') {
        if (approvedWaiting === 0) return 'Nothing is waiting to be approved or issued.';
        const waits = approvedWaiting === 1 ? '1 approved request waits' : `${approvedWaiting} approved requests wait`;
        return `Nothing is pending. ${waits} to be issued on the Approved tab.`;
    }
    if (filter === 'Approved') return 'No approved request is waiting to be issued.';
    return 'No request has this status.';
}
