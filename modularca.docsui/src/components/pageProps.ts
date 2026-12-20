/**
 * What the reader gives every documentation page. A page is a content unit and cannot read the
 * catalog (the build keeps the catalog out of every unit but the reader), so the reader passes
 * what a page needs to know of it.
 */
export interface DocPageProps {
    /**
     * Whether the signed-in account may open the docs page at `route`, such as `/ui/admin`. A
     * page uses it to leave out a link that would lead the reader to "Not available".
     */
    canOpen?: (route: string) => boolean;
}
