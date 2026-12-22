import React from 'react';
import { Link } from 'react-router-dom';
import { useScope } from '../context/ScopeContext';
import { mayOpenPath } from '../linkGates';

/**
 * A link to a console page, offered only to a reader the page's gate admits (linkGates.ts, the
 * gates App.tsx guards its routes with). Anyone else reads `otherwise`, or the link's own words as
 * plain text, so no page links to a page that would answer Access Denied.
 */
export const GatedLink: React.FC<{
    to: string;
    className?: string;
    title?: string;
    onClick?: React.MouseEventHandler<HTMLAnchorElement>;
    /** What a reader who may not open the page sees instead; the link's words when omitted. */
    otherwise?: React.ReactNode;
    children: React.ReactNode;
}> = ({ to, className, title, onClick, otherwise, children }) => {
    const { allows } = useScope();
    if (!mayOpenPath(allows, to)) return <>{otherwise === undefined ? children : otherwise}</>;
    return <Link to={to} className={className} title={title} onClick={onClick}>{children}</Link>;
};

export default GatedLink;
