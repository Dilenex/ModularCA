import React, { useEffect } from 'react';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { CRASH_COURSE_OFFER_LEAD, CRASH_COURSE_OFFER_TEXT } from '../../tours/tourDefinitions';
import { useTour } from './TourProvider';
import { WalkthroughButton } from './WalkthroughButton';

/**
 * The dashboard's offer of the crash course.
 *
 * An offer only: the course never starts by itself, and it is offered in one sign-in only: the
 * first in which the account has no record of the course. Shown, it is recorded as offered for that
 * sign-in (kept by the server, so it follows the person to another browser); started, finished,
 * declined, or a later sign-in, and the card is gone for good. Renders nothing while the record is
 * being read, so the card never flashes at someone who declined it.
 */
export const CrashCourseOffer: React.FC<{ tourId: string }> = ({ tourId }) => {
    const { start, offerOf, loadRecords, dismissOffer, markOffered } = useTour();
    useEffect(() => { loadRecords(); }, [loadRecords]);
    const offered = offerOf(tourId) === 'offer';
    useEffect(() => { if (offered) markOffered(tourId); }, [offered, tourId, markOffered]);

    if (!offered) return null;
    return (
        <section aria-label="Crash course" className="bg-info-soft border border-info/40 rounded px-3 py-2 flex items-center justify-between gap-3 flex-wrap">
            <p className="text-xs text-info max-w-3xl">
                <span className="font-semibold">{CRASH_COURSE_OFFER_LEAD}</span>{' '}{CRASH_COURSE_OFFER_TEXT}
            </p>
            <span className="flex items-center gap-2 flex-shrink-0">
                <button type="button" onClick={(e) => { start(tourId, e.currentTarget); }} className={actionButtonPrimary}>Start the crash course</button>
                <button type="button" onClick={() => dismissOffer(tourId)} className={actionButton}>Dismiss</button>
            </span>
        </section>
    );
};

/**
 * The quiet button that stays on the dashboard: the crash course, whenever it is wanted again.
 * Shown beside the page walkthrough once the offer card is gone, and not beside the card, which
 * has a button of its own.
 */
export const CrashCourseButton: React.FC<{ tourId: string }> = ({ tourId }) => {
    const { offerOf, loadRecords } = useTour();
    useEffect(() => { loadRecords(); }, [loadRecords]);
    if (offerOf(tourId) !== 'seen') return null;
    return <WalkthroughButton tourId={tourId} label="Crash course" />;
};
