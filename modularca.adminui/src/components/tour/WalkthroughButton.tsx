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
 * A page's heading with its Walkthrough button at the right: the one line most pages need to
 * gain a walkthrough. Pass null for `tourId` where the page has nothing to walk through at the
 * moment (a tab the tour does not cover): the heading then stands alone. `subtitle` is a line
 * under the heading, as on a detail page.
 */
export const TourHeading: React.FC<{ title: React.ReactNode; tourId: string | null; subtitle?: React.ReactNode; children?: React.ReactNode }> = ({ title, tourId, subtitle, children }) => (
    <div className={`flex ${subtitle ? 'items-start' : 'items-center'} justify-between gap-3 flex-wrap`}>
        {subtitle ? (
            <div className="min-w-0">
                <h1 className="text-xl font-semibold text-ink">{title}</h1>
                <div className="text-sm text-ink-muted mt-1">{subtitle}</div>
            </div>
        ) : <h1 className="text-xl font-semibold text-ink">{title}</h1>}
        <span className="flex items-center gap-2 flex-wrap">
            {children}
            {tourId && <WalkthroughButton tourId={tourId} />}
        </span>
    </div>
);
