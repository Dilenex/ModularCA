import React from 'react';
import { Link } from 'react-router-dom';
import { toolbarButtonPrimary } from '@shared/components/actionButtons';
import { PROFILE_TYPES, profileNewPath, type ProfileType } from './profileRoutes';

/**
 * The "+ New" button on a Profiles tab; opens that type's create page. With `disabledReason` it
 * is a disabled button with the reason beside it.
 */
export const NewProfileButton: React.FC<{ type: ProfileType; disabledReason?: string | null }> = ({ type, disabledReason }) => {
    const label = `New ${PROFILE_TYPES[type].noun}`;
    if (disabledReason)
        return (
            <span className="inline-flex items-center gap-2">
                <span className="text-xs text-ink-muted">{disabledReason}</span>
                <button type="button" disabled className={toolbarButtonPrimary} title={disabledReason} aria-label={label}>+ New</button>
            </span>
        );
    return (
        <Link to={profileNewPath(type)} className={toolbarButtonPrimary} title={label} aria-label={label}>
            + New
        </Link>
    );
};

export default NewProfileButton;
