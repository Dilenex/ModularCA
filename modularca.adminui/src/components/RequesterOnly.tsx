import React from 'react';
import { InlineNotice } from '@shared/components/InlineNotice';
import { useAuth } from '../context/AuthContext';
import { NO_REQUESTER_ROLE_NOTICE, holdsRequesterRole } from '../pages/selfService';

/**
 * A self-service page that lists or makes the reader's own requests and certificates: its content
 * for an account that holds a requester role anywhere, and for any other account the page's
 * heading over a calm notice, so no call the server would refuse is made.
 */
export const RequesterOnly: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => {
    const { capabilities, loading } = useAuth();
    if (loading) return <div className="p-3 sm:p-6 text-sm text-ink-muted">Loading...</div>;
    if (holdsRequesterRole(capabilities)) return <>{children}</>;
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <h1 className="text-xl font-semibold text-ink">{title}</h1>
            <InlineNotice severity="info" className="lg:w-1/2" notice={NO_REQUESTER_ROLE_NOTICE} />
        </div>
    );
};

export default RequesterOnly;
