/**
 * A list page whose content is one table, on the card layout: the page's header and a single
 * table card (tablePageCards in cardLayout.ts). The table takes the smallest of half, two thirds,
 * three quarters and full that holds its ask, and the table and the header are centered together
 * (on a tabbed page, in the block of every tab: `blockSets`).
 */
import React from 'react';
import { CardLayout } from './CardLayout';
import { tablePageCards, type CardSpec } from '../cardLayout';

/** Props of TablePage. */
export interface TablePageProps {
    /** The title row, the tab strip and anything else above the table that moves with it (CardLayout's `header`). */
    header?: React.ReactNode;
    /** Classes of the header, which space its items. By default a page's `space-y-4 sm:space-y-6`. */
    headerClassName?: string;
    /** The table's ask: `tableAskWidth` of its columns. */
    ask: number;
    /** The card's content: a DataTable with `width="full"`, its filter row in `above`. */
    children: React.ReactNode;
    /** The card's id, when a page shows more than one table in turn (tabs) and each should keep its own. */
    id?: string;
    /** Every card set the page shows in this place, one per tab, this one included (CardLayout's `blockSets`). */
    blockSets?: readonly (readonly CardSpec[])[];
}

/** The header and one table card of a list page. Its parent spaces them, as a page's `space-y-*` does. */
export function TablePage({ header, headerClassName, ask, children, id, blockSets }: TablePageProps) {
    return <CardLayout header={header} headerClassName={headerClassName} blockSets={blockSets} cards={tablePageCards(ask, id).map((c) => ({ ...c, content: children }))} />;
}
