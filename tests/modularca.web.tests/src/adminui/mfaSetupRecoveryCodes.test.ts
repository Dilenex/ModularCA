import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * Enrolling an authenticator clears the tokens while the recovery codes are on screen. The page's
 * two redirects (not signed in, MFA already set up) read those tokens, so without an exemption
 * the render after a successful enrollment navigated away and the codes were never seen.
 */
const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/MfaSetup.tsx'), 'utf8');

describe('the MFA setup page after a successful enrollment', () => {
    it('keeps the result on screen once the tokens are cleared', () => {
        expect(page).toContain('const enrolled = totpSuccess || webauthnSuccess;');
        expect(page).toMatch(/if \(!enrolled && !isAuthenticated\(\)\)/);
        expect(page).toMatch(/if \(!enrolled && !isMfaSetupRequired\(\)\)/);
    });

    it('has no redirect that ignores a finished enrollment', () => {
        expect(page).not.toMatch(/if \(!isAuthenticated\(\)\)/);
        expect(page).not.toMatch(/if \(!isMfaSetupRequired\(\)\)/);
    });

    it('tells the sign-in page to say why when the server ended every session after the setup', () => {
        expect(page).toContain("import { browserStorage, markSignedOutFactorSetup } from '@shared-auth/api/activity';");
        expect(page).toContain('if (result?.signInAgain) markSignedOutFactorSetup(browserStorage());');
        expect(page).toContain('if (registered?.signInAgain) markSignedOutFactorSetup(browserStorage());');
    });

    it('leaves for the sign-in form only when the reader says the codes are saved', () => {
        expect(page).toContain('if (codes.length === 0)');
        expect(page).toContain('I have saved my recovery codes');
    });
});
