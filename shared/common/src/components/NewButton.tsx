import React from 'react';
import { toolbarButtonPrimary } from './actionButtons';

interface NewButtonProps {
    /** What it makes, in lower case: "user", "trust anchor". Read out and shown as the tooltip. */
    what?: string;
    /** The verb, where "New" would mislead: "Import", "Bind", "Sign key". */
    label?: string;
    /** The form this button opens is showing: the button stays "+ New", disabled, and the form's own Cancel closes it. */
    open?: boolean;
    disabled?: boolean;
    onClick: () => void;
}

/**
 * The create button a table carries in its header (DataTable's toolbarAction): "+ New". While its
 * form is open it stays "+ New", disabled, so a page shows one Cancel, the form's own.
 */
export const NewButton: React.FC<NewButtonProps> = ({ what, label = 'New', open, disabled, onClick }) => {
    const full = [label, what].filter(Boolean).join(' ');
    return (
        <button type="button" onClick={onClick} disabled={disabled || open} className={toolbarButtonPrimary}
            title={open ? `${full}: the form is open` : full} aria-label={full}>
            {`+ ${label}`}
        </button>
    );
};

export default NewButton;
