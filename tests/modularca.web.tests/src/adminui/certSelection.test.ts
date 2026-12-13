import { describe, expect, it } from 'vitest';
import { bulkRevokeToasts, revocableSerials, selectionScopeKey } from '@adminui/pages/certSelection';

// Bug hunt 2026-11, admin console: after a space switch on the Certificates page the bulk
// selection survived, so bulk revoke acted on certificates the page no longer listed.
describe('the Certificates bulk selection', () => {
    it('changes key when the space scope changes, even with no CA filter', () => {
        // The old reset keyed on the URL filters and the CA filter only; a space scope reaches the
        // list through the scope context, so switching spaces kept the selection.
        const view = 'status=active';
        expect(selectionScopeKey(view, '', null, 'space-1')).not.toBe(selectionScopeKey(view, '', null, 'space-2'));
        expect(selectionScopeKey(view, '', null, null)).not.toBe(selectionScopeKey(view, '', null, 'space-1'));
    });

    it('changes key when the CA scope, CA filter or filters change', () => {
        const base = selectionScopeKey('status=active', '', 'ca-1', null);
        expect(selectionScopeKey('status=active', '', 'ca-2', null)).not.toBe(base);
        expect(selectionScopeKey('status=active', 'ca-9', 'ca-1', null)).not.toBe(base);
        expect(selectionScopeKey('status=revoked', '', 'ca-1', null)).not.toBe(base);
    });

    it('keeps its key for the same scope and filters', () => {
        expect(selectionScopeKey('status=active', 'ca-1', 'ca-1', null)).toBe(selectionScopeKey('status=active', 'ca-1', 'ca-1', null));
    });

    it('does not confuse values that run together', () => {
        expect(selectionScopeKey('a', 'b', null, null)).not.toBe(selectionScopeKey('ab', '', null, null));
    });
});

describe('the serials bulk revoke submits', () => {
    const listed = new Map<string, unknown>([['01', {}], ['02', {}], ['03', {}]]);

    it('submits the selected serials listed in the current scope', () => {
        expect(revocableSerials(new Set(['01', '03']), listed)).toEqual(['01', '03']);
    });

    it('drops a serial selected in another scope', () => {
        expect(revocableSerials(new Set(['01', 'from-other-space']), listed)).toEqual(['01']);
    });

    it('submits nothing when nothing selected is listed', () => {
        expect(revocableSerials(new Set(['x', 'y']), listed)).toEqual([]);
        expect(revocableSerials(new Set(), listed)).toEqual([]);
    });
});

// 0.4.7: a revocation takes effect only once the signer's journal records it; the bulk revoke
// stops at the first one it does not record and says why.
describe('the toasts after a bulk revoke', () => {
    const refusal = 'Nothing was changed: the signer\'s journal could not record the revocation. The signer could not be reached.';

    it('counts what was revoked, skipped and failed, as before', () => {
        expect(bulkRevokeToasts({ revoked: 2, skipped: 1, failed: 1, results: [] })).toEqual([
            { kind: 'success', text: 'Revoked 2 certificates' },
            { kind: 'warning', text: '1 skipped (already revoked, CA cert, or not permitted)' },
            { kind: 'error', text: '1 failed to revoke' },
        ]);
        expect(bulkRevokeToasts({ revoked: 1 })).toEqual([{ kind: 'success', text: 'Revoked 1 certificate' }]);
        expect(bulkRevokeToasts({ revoked: 0, skipped: 0, failed: 0 })).toEqual([{ kind: 'info', text: 'No certificates revoked' }]);
        expect(bulkRevokeToasts(null)).toEqual([{ kind: 'info', text: 'No certificates revoked' }]);
    });

    it('gives the journal refusal once, with how many were not revoked, and counts other failures apart', () => {
        const res = {
            revoked: 1, skipped: 0, failed: 4, journalRefusal: refusal,
            results: [
                { serialNumber: '01', status: 'revoked' },
                { serialNumber: '02', status: 'failed' },
                { serialNumber: '03', status: 'journal_refused' },
                { serialNumber: '04', status: 'journal_refused' },
                { serialNumber: '05', status: 'journal_refused' },
            ],
        };
        expect(bulkRevokeToasts(res)).toEqual([
            { kind: 'success', text: 'Revoked 1 certificate' },
            { kind: 'error', text: `3 certificates not revoked. ${refusal}` },
            { kind: 'error', text: '1 failed to revoke' },
        ]);
    });

    it('says the refusal even when no result names it', () => {
        expect(bulkRevokeToasts({ revoked: 0, failed: 1, journalRefusal: refusal })).toEqual([
            { kind: 'error', text: `1 certificate not revoked. ${refusal}` },
        ]);
    });

    it('ignores an empty refusal', () => {
        expect(bulkRevokeToasts({ failed: 2, journalRefusal: '  ' })).toEqual([{ kind: 'error', text: '2 failed to revoke' }]);
    });
});
