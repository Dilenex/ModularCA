import type { ComponentType } from 'react';

/**
 * One section of a guide that is split into content units by audience, such as the Management
 * Console guide. Each unit exports its sections; the reader loads the units an account may read
 * and shows their sections as one page, sorted by `order`. The order follows the console's menu,
 * so a reader of several parts sees each page's section where the menu has the page.
 *
 * This file holds no documentation text: it is shared by the reader and the units, and a module
 * two content units share is bundled where anyone may load it.
 */
export interface GuideSection {
    /** Where the section stands on the page; unique across all the parts of one guide. */
    order: number;
    Section: ComponentType;
}

/** What a guide part's content unit exports. */
export interface GuidePart {
    sections: GuideSection[];
}

/** The sections of `parts`, in page order. */
export function mergeSections(parts: readonly GuidePart[]): GuideSection[] {
    return parts.flatMap((p) => p.sections).sort((a, b) => a.order - b.order);
}

/** Renders the parts of a guide an account may read as one page. */
export function GuideView({ parts }: { parts: readonly GuidePart[] }) {
    return (
        <div className="max-w-4xl mx-auto">
            {mergeSections(parts).map(({ order, Section }) => <Section key={order} />)}
        </div>
    );
}
