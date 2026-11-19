import { describe, expect, it } from 'vitest';
import { RESPELLED_ACTION_NAMES, currentActionName } from '@adminui/pages/auditActionNames';

describe('currentActionName', () => {
    it('gives the current spelling for the name a canceled ceremony had before 0.4.6', () => {
        expect(currentActionName('KeyCeremonyCancelled')).toBe('KeyCeremonyCanceled');
    });

    it('leaves the current spelling and every other name as they are', () => {
        expect(currentActionName('KeyCeremonyCanceled')).toBe('KeyCeremonyCanceled');
        expect(currentActionName('CertificateIssued')).toBe('CertificateIssued');
        expect(currentActionName('')).toBe('');
        // Not a key of the map, though every object has it.
        expect(currentActionName('constructor')).toBe('constructor');
    });

    it('never maps a name to another retired one', () => {
        for (const current of Object.values(RESPELLED_ACTION_NAMES)) expect(currentActionName(current)).toBe(current);
    });
});
