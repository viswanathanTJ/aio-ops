import { api, ApiFailure, type components } from '#lib/api/client.ts';
import { errorText } from '#lib/api/errors.ts';
import { t } from '#lib/i18n/en.ts';

export type VaultStatus = components['schemas']['VaultStatus'];
export type RecoveryKit = components['schemas']['RecoveryKit'];
export type SecretsStart = components['schemas']['SecretsStart'];
export type SecretsGranted = components['schemas']['SecretsGranted'];

/** The file a recovery kit is saved as. Not the setup kit's name. */
export const KIT_FILENAME = 'aio-ops-vault-recovery-kit.txt';

/**
 * A call that changes the Vault or reads a value. It fails on `sudo_required` instead of opening
 * the sudo dialog: that dialog rotates the session and drops a live secrets window, so
 * `withSecrets` answers both with one combined passkey assertion.
 */
export function vaultCall<T>(method: string, path: string, body?: unknown): Promise<T> {
  return api<T>(method, path, body, { noSudoRetry: true });
}

export function getStatus(): Promise<VaultStatus> {
  return api<VaultStatus>('GET', '/api/vault/status');
}

/** Makes the first recovery kit. The text is shown once; the caller must save it and drop it. */
export function createRecoveryKit(): Promise<RecoveryKit> {
  return vaultCall<RecoveryKit>('POST', '/api/vault/recovery-kit');
}

/** User-facing text for a failed Vault call. Server messages are never shown. */
export function vaultErrorText(e: unknown): string {
  if (!(e instanceof ApiFailure)) return t('error.network');
  switch (e.code) {
    case 'recovery_kit_exists':
      return t('vault.error.kitExists');
    case 'vault_sealed':
      return t('vault.error.sealed');
    case 'vault_not_set_up':
      return t('vault.error.notSetUp');
    case 'passkey_required':
      return t('vault.error.passkeyRequired');
    case 'secrets_required':
      return t('vault.error.secretsRequired');
    default:
      return errorText(e);
  }
}
