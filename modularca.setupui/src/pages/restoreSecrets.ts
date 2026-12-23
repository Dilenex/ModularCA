/** The success view's warning: the two files a restore needs besides an archive, and where to keep them. */
export const RESTORE_SECRETS_NOTICE =
    'Copy config/keystore.yaml (the keystore passphrases) and config/backup.key (the backup key) off this host now, and keep them apart from the backup archives. '
    + 'A restore needs both; losing either loses the CA.';
