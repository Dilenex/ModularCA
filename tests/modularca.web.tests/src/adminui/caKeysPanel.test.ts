import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    CROSS_NEEDS_SYSTEM_ADMIN, REKEY_NEEDS_SPACE_MANAGER, REKEY_NEEDS_SYSTEM_ADMIN, caKeyOutcome, recertifyRefusal, rekeyKeySize, rekeyKeySizeDefault,
    rekeyKeySizes, rekeyRefusal,
} from '@adminui/pages/caKeys';
import { requestedKeySize } from '@adminui/pages/caKeyChoice';

/**
 * The Keys and Cross-certificates panels of a CA page: what an action's answer shows, the key
 * size the re-key form sends, who is offered the controls, and that the page reloads around the
 * panels instead of replacing them. The panels are not rendered here; the last part reads their
 * source for what the model cannot show.
 */
const words = (text: string): number => text.trim().split(/\s+/).length;
const source = (path: string) => readFileSync(resolve(__dirname, '../../../../modularca.adminui/src', path), 'utf8');

describe('the answer to a key action', () => {
    it('is a notice naming the ceremony when one was opened, and says nothing changed yet', () => {
        const opened = caKeyOutcome({
            requiresCeremony: true, ceremonyId: 'c-1', requiredApprovals: 2,
            message: 'Key ceremony required for the space policy. A ceremony has been created and requires 2 approval(s).',
        });
        expect(opened).toEqual({
            tone: 'ceremony', ceremonyId: 'c-1', incomplete: [],
            message: 'Key ceremony required for the space policy. A ceremony has been created and requires 2 approval(s). Nothing changes until the ceremony is approved and executed.',
        });
        expect(caKeyOutcome({ requiresCeremony: true })).toEqual({
            tone: 'ceremony', ceremonyId: null, incomplete: [], message: 'A key ceremony was opened. Nothing changes until the ceremony is approved and executed.',
        });
    });

    it('is what the server said when it was done, with the after-steps it left for reconcile', () => {
        expect(caKeyOutcome({ requiresCeremony: false, message: 'The new key is staged.', incomplete: [] }))
            .toEqual({ tone: 'done', message: 'The new key is staged.', ceremonyId: null, incomplete: [] });
        expect(caKeyOutcome({ message: 'Reconciled.', incomplete: ['The CRL of generation 1 was not signed: the signer is locked.', '', 3] }))
            .toEqual({ tone: 'incomplete', message: 'Reconciled.', ceremonyId: null, incomplete: ['The CRL of generation 1 was not signed: the signer is locked.'] });
    });

    it('is nothing for an answer that says nothing', () => {
        for (const res of [undefined, null, '', 'text', {}, { caId: 'x', generation: 2, linkInChains: false }]) expect(caKeyOutcome(res)).toBeNull();
    });
});

describe('the key size of a re-key', () => {
    it('follows the algorithm: a change selects the new algorithm\'s default', () => {
        expect(rekeyKeySizes('RSA')).toEqual(['3072', '4096']);
        expect(rekeyKeySizes('ECDSA')).toEqual(['256', '384', '521']);
        expect(rekeyKeySizes('ML-DSA-65')).toEqual([]);
        expect(rekeyKeySizeDefault('RSA')).toBe('3072');
        expect(rekeyKeySizeDefault('ECDSA')).toBe('384');
    });

    it('is shown and sent as one the algorithm offers, never a size held over from another', () => {
        // ECDSA P-384 held, then RSA chosen: the form shows 3072 and sends 3072, not 384.
        expect(rekeyKeySize('RSA', '384')).toBe('3072');
        expect(requestedKeySize('RSA', rekeyKeySize('RSA', '384'))).toBe(3072);
        expect(rekeyKeySize('ECDSA', '4096')).toBe('384');
        expect(rekeyKeySize('RSA', '4096')).toBe('4096');
        expect(rekeyKeySize('ECDSA', '521')).toBe('521');
    });
});

describe('who is offered the re-key controls', () => {
    const root = { parentCaId: null, spaceId: 's-1' };
    const hiddenParent = { parentCaId: null, parentHidden: true, spaceId: 's-1' };
    const intermediate = { parentCaId: 'p-1', spaceId: 's-1' };
    const instanceIntermediate = { parentCaId: 'p-1', spaceId: null };

    it('a system administrator, for every CA', () => {
        for (const ca of [root, hiddenParent, intermediate, instanceIntermediate]) {
            expect(rekeyRefusal(ca, true, false)).toBeNull();
            expect(recertifyRefusal(ca, true, false)).toBeNull();
        }
    });

    it('nobody else for a root or an instance CA, as the server refuses them', () => {
        expect(rekeyRefusal(root, false, true)).toBe(REKEY_NEEDS_SYSTEM_ADMIN);
        expect(rekeyRefusal(instanceIntermediate, false, true)).toBe(REKEY_NEEDS_SYSTEM_ADMIN);
        expect(recertifyRefusal(root, false, true)).toBe(REKEY_NEEDS_SYSTEM_ADMIN);
        // An instance intermediate is re-certified by ca.manage at system scope.
        expect(recertifyRefusal(instanceIntermediate, false, true)).toBeNull();
    });

    it('treats a CA whose parent is hidden from the reader as the intermediate it is', () => {
        expect(rekeyRefusal(hiddenParent, false, true)).toBeNull();
        expect(recertifyRefusal(hiddenParent, false, true)).toBeNull();
        expect(rekeyRefusal(hiddenParent, false, false)).toBe(REKEY_NEEDS_SPACE_MANAGER);
    });

    it('a manager of the whole space for an intermediate of the space, not a manager of the CA alone', () => {
        expect(rekeyRefusal(intermediate, false, true)).toBeNull();
        expect(rekeyRefusal(intermediate, false, false)).toBe(REKEY_NEEDS_SPACE_MANAGER);
        expect(recertifyRefusal(intermediate, false, false)).toBe(REKEY_NEEDS_SPACE_MANAGER);
    });

    it('says why in a console notice\'s length', () => {
        for (const text of [REKEY_NEEDS_SYSTEM_ADMIN, REKEY_NEEDS_SPACE_MANAGER, CROSS_NEEDS_SYSTEM_ADMIN]) {
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
        }
    });
});

describe('the panels in the CA page', () => {
    const detail = source('pages/CaDetail.tsx');
    const keys = source('components/CaKeysPanel.tsx');
    const cross = source('components/CaCrossCertificatesPanel.tsx');
    const pqc = source('components/PqcOnlyCard.tsx');

    it('stay mounted while the page reads the CA again, so what an action answered is still shown', () => {
        expect(detail).toContain('const first = loadedFor.current !== id;');
        expect(detail).toContain('if (first) setLoading(true);');
        expect(detail).toContain('else setRefreshing(true);');
        expect(detail).toContain('if (error && !ca) return <InlineNotice notice={error} />;');
        expect(detail).not.toMatch(/useEffect\(\(\) => \{\s+let cancelled = false;\s+setLoading\(true\);/);
        for (const panel of [keys, cross]) {
            expect(panel).toContain('<CaKeyOutcomeNotice outcome={outcome} />');
            expect(panel).toContain("if (answer?.tone !== 'ceremony') onChanged();");
        }
    });

    it('take the root test that knows about a hidden parent, and the server\'s rights', () => {
        expect(keys).not.toContain('!ca.parentCaId');
        expect(keys).toContain('const isRoot = isRootCa(ca);');
        expect(keys).toContain('const mayManage = managesCa && !refusal;');
    });

    it('send the key size the form shows, reset when the algorithm changes', () => {
        expect(keys).toContain('setKeySize(rekeyKeySizeDefault(e.target.value))');
        expect(keys).toContain('value={shownKeySize}');
        expect(keys).toContain('requestedKeySize(algorithm, shownKeySize)');
    });

    it('show an advisory 409 only as the acknowledgment box, not as an error toast as well', () => {
        expect(keys).toContain('}, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet);');
        expect(cross).toContain('}, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet);');
        expect(pqc).toContain('requireStepUp, StepUpOps.ChangePqcOnly, spaceId ?? undefined, { toast: false });');
        expect(keys).not.toMatch(/apiP(ost|ut)WithMfa[^;]*ca\.id\)\);/);
        expect(cross).not.toMatch(/apiP(ost|ut)WithMfa[^;]*ca\.id\)\);/);
    });
});
