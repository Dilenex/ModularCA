import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repo = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8');

/** Controls that cannot do anything are not shown: a pager under an empty first page, a drawer action for a row it does not apply to. */
describe('controls with nothing to do', () => {
    it('leave the pager out under an empty first page', () => {
        const table = repo('shared/common/src/components/DataTable.tsx');
        expect(table).toContain('{paged && !(page === 1 && loadedRows.length === 0 && !totalCount) && (');
    });

    it('leave a drawer action out for a row it does not apply to, rather than graying it', () => {
        const drawer = repo('modularca.adminui/src/components/RecordDrawer.tsx');
        expect(drawer).toContain('const actions = (descriptor.actions ?? []).filter((a) => (a.enabled ? a.enabled(row) : true));');
        expect(drawer).not.toContain('disabled={!enabled');
    });
});
