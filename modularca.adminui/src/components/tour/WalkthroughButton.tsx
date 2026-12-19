import React from 'react';
import { actionButton } from '@shared/components/actionButtons';
import { useTour } from './TourProvider';

/**
 * The button that starts a tour: "Walkthrough" beside a page's heading, or "Crash course" on a
 * dashboard. Give it the id of a tour in tours/tourDefinitions.ts. It hands itself to the tour
 * as the place focus returns to when the tour closes.
 */
export const WalkthroughButton: React.FC<{ tourId: string; label?: string; className?: string }> = ({ tourId, label = 'Walkthrough', className }) => {
    const { start } = useTour();
    return (
        <button type="button" onClick={(e) => { start(tourId, e.currentTarget); }}
            title="Points at the parts of this page in turn and says what each is for. It changes nothing."
            className={`${actionButton}${className ? ` ${className}` : ''}`}>
            {label}
        </button>
    );
};

/**
 * A page's heading with its Walkthrough button at the end of the title row: the one line most
 * pages need to gain a walkthrough. The buttons follow the title rather than the right edge of
 * the page, so they never sit past the edge of a page whose content stops short of it, and
 * they are in the same place on every page. Pass null for `tourId` where the page has nothing to
 * walk through at the moment (a tab the tour does not cover): the heading then stands alone.
 * `subtitle` is a line under the heading, as on a detail page. `children` (another page
 * action, the dashboard's Crash course) come before the Walkthrough button.
 */
export const TourHeading: React.FC<{ title: React.ReactNode; tourId: string | null; subtitle?: React.ReactNode; children?: React.ReactNode }> = ({ title, tourId, subtitle, children }) => {
    const row = (
        <div className="flex items-center gap-x-4 gap-y-2 flex-wrap">
            <h1 className="text-xl font-semibold text-ink">{title}</h1>
            {(children || tourId) && (
                <span className="flex items-center gap-2 flex-wrap">
                    {children}
                    {tourId && <WalkthroughButton tourId={tourId} />}
                </span>
            )}
        </div>
    );
    if (!subtitle) return row;
    return (
        <div className="min-w-0">
            {row}
            <div className="text-sm text-ink-muted mt-1">{subtitle}</div>
        </div>
    );
};
