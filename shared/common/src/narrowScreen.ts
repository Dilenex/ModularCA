/**
 * The one width below which the SPAs lay themselves out for a phone.
 *
 * 768px is Tailwind's `md`: every `max-md:` utility, the touch-size rules in theme/ledger.css and
 * the DataTable's card layout switch at this same line, so a control is never sized for a finger
 * in a layout that was drawn for a pointer, or the reverse. Phones in either orientation are
 * below it (the widest current phone is 430px upright), tablets and desktop windows are not: a
 * tablet gets the table, whose column widths were set by hand and are not this layout's to change.
 *
 * It is a width and not `(pointer: coarse)`: a tablet reports a coarse pointer, and enlarging the
 * controls inside the table's fixed-width columns there would change the table, which the phone
 * layout must never do.
 */
export const NARROW_SCREEN_BELOW_PX = 768;

/** The media query for the narrow layout. Matches Tailwind's `max-md` (`width < 48rem`) at the default 16px root. */
export const NARROW_SCREEN_QUERY = `(max-width: ${NARROW_SCREEN_BELOW_PX - 0.02}px)`;
