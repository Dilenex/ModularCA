/*
 * Backup & Restore's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them. Data
 * only, so the web tests can plan the page at any width without a browser. The Backup History
 * table spreads BACKUP_COLUMN_SIZES into its columns, so its ask cannot drift from them.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the Backup History table's columns, by column key. */
export const BACKUP_COLUMN_SIZES = {
    created: { dateTime: true, defaultWidth: 170 },
    fileName: { defaultWidth: 380, minWidth: 220 },
    size: { defaultWidth: 100 },
    verified: { defaultWidth: 120 },
    actions: { defaultWidth: 240 },
} as const satisfies Record<string, TrackColumn>;

/** The Backup History table's ask: rows neither open nor tick. 1,032 px. */
export const BACKUP_TABLE_ASK = tableAskWidth(Object.values(BACKUP_COLUMN_SIZES));

/**
 * The width, in px, Backup Encryption asks for: its two paragraphs at a readable measure, the
 * "Current mode" line with the key file's path, and the password form, with padding.
 */
export const BACKUP_ENCRYPTION_ASK = 510;

/** A Backup & Restore card: its spec for the engine and its height estimate. */
export interface BackupCard extends CardSpec {
    height: number;
}

/**
 * Backup & Restore's cards, in listed order.
 * - Create Backup is static at the top: the page's main action, above the history it adds to. As
 *   a medium card beside Backup Encryption, opening its "What a backup includes" list would make
 *   it the taller card, and the two would change sides.
 * - Backup History (wide) and Backup Encryption (medium).
 * - Static at the bottom: Restore from Backup, which opens to several times its height (the
 *   recovery password, the audit choice, the confirmation), and the two collapsible sections,
 *   Backup Settings and From the command line.
 */
export function backupCards(): BackupCard[] {
    return [
        { id: 'create', ask: 0, static: 'top', height: 230 },
        { id: 'history', ask: BACKUP_TABLE_ASK, table: true, height: 420 },
        { id: 'encryption', ask: BACKUP_ENCRYPTION_ASK, height: 340 },
        { id: 'restore', ask: 0, static: 'bottom', height: 360 },
        { id: 'settings', ask: 0, static: 'bottom', height: 56 },
        { id: 'commandLine', ask: 0, static: 'bottom', height: 64 },
    ];
}
