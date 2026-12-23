import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { RESTORE_SECRETS_NOTICE } from '@setupui/pages/restoreSecrets';

const read = (relative: string) => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), 'utf8');

describe('the restore notice on the Setup Complete page', () => {
    it('names both files a restore needs, off the host and apart from the archives, in 20 to 40 words', () => {
        expect(RESTORE_SECRETS_NOTICE).toContain('config/keystore.yaml');
        expect(RESTORE_SECRETS_NOTICE).toContain('config/backup.key');
        expect(RESTORE_SECRETS_NOTICE).toMatch(/off this host now/);
        expect(RESTORE_SECRETS_NOTICE).toMatch(/apart from the backup archives/);
        const words = RESTORE_SECRETS_NOTICE.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('is shown on the success view, in amber', () => {
        const review = read('../../../../modularca.setupui/src/pages/Review.tsx');
        const success = review.slice(review.indexOf('if (success) {'), review.indexOf('Review Configuration'));
        expect(success).toMatch(/id="restoreSecretsNotice"[^>]*bg-warn-soft[\s\S]*?\{RESTORE_SECRETS_NOTICE\}/);
    });
});

describe('the console certificate setup asks for', () => {
    it('starts at 365 days, and goes back to 365 when the field is left empty', () => {
        expect(read('../../../../modularca.setupui/src/App.tsx')).toMatch(/validityDays: 365,/);
        expect(read('../../../../modularca.setupui/src/pages/WebTlsCertificate.tsx')).toMatch(/if \(!data\.validityDays\) onChange\(\{ \.\.\.data, validityDays: 365 \}\)/);
    });
});
