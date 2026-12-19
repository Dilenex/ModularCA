import { useEffect } from 'react';
import { useLocation } from 'react-router-dom';

/**
 * The browser tab title of a record's page: its name, where the route alone gives only "CA
 * Detail". TitleManager sets the route's title on every navigation and asks `recordTitleFor`
 * first, so the record's name wins on its own path whichever effect runs last; it goes with the page.
 */

/** What every console tab title ends with. */
export const TITLE_SUFFIX = 'ModularCA';

/** A tab title: "<title> · ModularCA", or the suffix alone. */
export const tabTitle = (title: string | null | undefined): string => (title ? `${title} · ${TITLE_SUFFIX}` : TITLE_SUFFIX);

let current: { pathname: string; title: string } | null = null;

/** The record title set for `pathname`, or null. */
export const recordTitleFor = (pathname: string): string | null => (current?.pathname === pathname ? current.title : null);

/** The tab title of a CA's page. */
export const caTabTitle = (ca: { name?: string | null; subjectDN?: string | null } | null | undefined): string | null =>
    ca?.name || ca?.subjectDN || null;

/** The tab title of a certificate's page: its subject's CN, else its serial. */
export const certificateTabTitle = (cert: { subjectDN?: string | null; serialNumber?: string | null } | null | undefined): string | null =>
    (cert?.subjectDN || '').match(/CN=([^,]+)/)?.[1] || cert?.serialNumber || null;

/** The tab title of a CRL schedule's page: "CRL Schedule - <CA name>". */
export const crlScheduleTabTitle = (caName: string | null | undefined): string | null =>
    caName ? `CRL Schedule - ${caName}` : null;

/** Names the browser tab after a record once it is known; null leaves the route's title. */
export function useRecordTitle(title: string | null | undefined): void {
    const { pathname } = useLocation();
    useEffect(() => {
        if (!title) return;
        const mine = { pathname, title };
        current = mine;
        document.title = tabTitle(title);
        return () => { if (current === mine) current = null; };
    }, [title, pathname]);
}
