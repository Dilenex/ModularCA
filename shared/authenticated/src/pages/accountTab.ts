/** The tabs of the My Account page, in order. */
export const ACCOUNT_TABS = ['general', 'security', 'badges'] as const;

/** One tab of the My Account page. */
export type AccountTab = (typeof ACCOUNT_TABS)[number];

/** Where the old self-service security page now lives: the Security tab of My Account. */
export const ACCOUNT_SECURITY_PATH = '/account?tab=security';

/** The tab a My Account address opens (`?tab=`), ignoring case; General for none or one this page does not have. */
export function accountTabFrom(search: string | URLSearchParams): AccountTab {
    const params = typeof search === 'string' ? new URLSearchParams(search) : search;
    const wanted = (params.get('tab') ?? '').toLowerCase();
    return (ACCOUNT_TABS as readonly string[]).includes(wanted) ? (wanted as AccountTab) : 'general';
}
