import React from 'react';

/**
 * The columns of a counter grid by how many counters it holds: all in one row once the header is
 * wide enough for each to get about 200 px, fewer across below that.
 */
const COLUMNS: Record<number, string> = {
    1: 'grid-cols-1',
    2: 'grid-cols-2',
    3: 'grid-cols-1 @[39rem]:grid-cols-3',
    4: 'grid-cols-2 @[53rem]:grid-cols-4',
    5: 'grid-cols-2 @[40rem]:grid-cols-3 @[66rem]:grid-cols-5',
    6: 'grid-cols-2 @[40rem]:grid-cols-3 @[79rem]:grid-cols-6',
};

/**
 * A page's counters in its header (CardLayout's `header`): one grid as wide as the header, which
 * is as wide as the cards under it, every counter one share of it and one height. Certificate
 * Inventory, Compliance, the Expiry Calendar and Post-Quantum Readiness show their counters so.
 */
export const CounterGrid: React.FC<{ count: number; children: React.ReactNode; label?: string }> = ({ count, children, label }) => (
    <div className="@container" role={label ? 'group' : undefined} aria-label={label}>
        <div className={`grid gap-3 ${COLUMNS[Math.min(Math.max(count, 1), 6)]}`}>{children}</div>
    </div>
);

export default CounterGrid;
