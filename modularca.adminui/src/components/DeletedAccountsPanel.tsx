import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { apiGet } from '../api/client';
import { DELETED_ACCOUNT_COLUMN_SIZES, USERS_BLOCK_SETS } from '../pages/listPageLayout';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';

/** A deleted account whose row was kept because requests or approvals still name it. */
interface RetainedAccount {
    id: string;
    username: string;
    displayName?: string | null;
    deletedAt?: string | null;
    requests: number;
    approvals: number;
}

function formatDate(d?: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** What still names the account, in words. */
export function retainedHistory(a: Pick<RetainedAccount, 'requests' | 'approvals'>): string {
    const parts: string[] = [];
    if (a.requests > 0) parts.push(`${a.requests} request${a.requests === 1 ? '' : 's'}`);
    if (a.approvals > 0) parts.push(`${a.approvals} approval${a.approvals === 1 ? '' : 's'}`);
    return parts.length ? parts.join(', ') : '-';
}

/// <summary>
/// The Users page's "Deleted" tab: accounts that were deleted but kept as a record, because
/// certificate requests or approvals still name them. Read-only; nothing restores one.
/// `header` is the page's heading and tabs, laid out with the table card so they move with it.
/// </summary>
const DeletedAccountsPanel: React.FC<{ header?: React.ReactNode }> = ({ header }) => {
    const [rows, setRows] = useState<RetainedAccount[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    useEffect(() => {
        apiGet<RetainedAccount[]>('/api/v1/admin/users/deleted')
            .then((data) => setRows(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'Deleted accounts could not be loaded')))
            .finally(() => setLoading(false));
    }, []);

    // Widths are set because the table's default (120px) cut every value off with an ellipsis
    // while most of the row stayed empty: usernames, the date and the last header.
    const columns: DataTableColumn<RetainedAccount>[] = [
        { key: 'username', header: 'Username', ...DELETED_ACCOUNT_COLUMN_SIZES.username, exportValue: (a) => a.username, sortValue: (a) => a.username, render: (a) => <span className="font-medium text-ink">{a.username}</span> },
        { key: 'displayName', header: 'Name', ...DELETED_ACCOUNT_COLUMN_SIZES.displayName, exportValue: (a) => a.displayName || '', sortValue: (a) => a.displayName || '', render: (a) => a.displayName || '-' },
        { key: 'deletedAt', header: 'Deleted', ...DELETED_ACCOUNT_COLUMN_SIZES.deletedAt, exportValue: (a) => a.deletedAt || '', sortValue: (a) => a.deletedAt || '', render: (a) => formatDate(a.deletedAt) },
        { key: 'history', header: 'Still named by', ...DELETED_ACCOUNT_COLUMN_SIZES.history, exportValue: (a) => retainedHistory(a), sortValue: (a) => a.requests + a.approvals, render: (a) => retainedHistory(a) },
    ];

    return (
        <div className="space-y-3">
            <TablePage blockSets={USERS_BLOCK_SETS} ask={tableAskWidth(columns)} header={(<>
            {header}
            <p className="text-sm text-ink-muted max-w-3xl">
                These accounts were deleted. They cannot sign in and hold no group, role or credential. Each is kept
                as a record because certificate requests or approvals still name it, and its username cannot be given
                to another account.
            </p>
            </>)}>
            <DataTable<RetainedAccount>
                width="full"
                tableId="deleted-users"
                title="Deleted accounts"
                rows={rows}
                rowKey={(a) => a.id}
                loading={loading}
                error={error}
                empty="No deleted account is kept as a record"
                columns={columns}
                exportFileName="deleted-users"
            />
            </TablePage>
        </div>
    );
};

export default DeletedAccountsPanel;
