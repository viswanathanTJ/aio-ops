import { api, ApiFailure, type components } from '#lib/api/client.ts';
import { session } from '#lib/auth/session.svelte.ts';
import { errorText } from '#lib/api/errors.ts';
import { t } from '#lib/i18n/en.ts';

export type VaultStatus = components['schemas']['VaultStatus'];
export type RecoveryKit = components['schemas']['RecoveryKit'];
export type SecretsStart = components['schemas']['SecretsStart'];
export type SecretsGranted = components['schemas']['SecretsGranted'];
export type VaultProjectSummary = components['schemas']['VaultProjectSummary'];
export type VaultProjectDetail = components['schemas']['VaultProjectDetail'];
export type VaultKeyView = components['schemas']['VaultKeyView'];
export type VaultKeyLayer = components['schemas']['VaultKeyLayer'];
export type VaultNewKey = components['schemas']['VaultNewKey'];
export type VaultValueVersion = components['schemas']['VaultValueVersion'];
export type VaultImportPreview = components['schemas']['VaultImportPreview'];
export type VaultImportItem = components['schemas']['VaultImportItem'];
export type VaultImportApplied = components['schemas']['VaultImportApplied'];
export type SystemCredential = components['schemas']['SystemCredential'];

/** The layer name the API uses for a key's shared value. */
export const SHARED = 'shared';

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

const enc = encodeURIComponent;
const projectPath = (p: string) => `/api/vault/projects/${enc(p)}`;
const keyPath = (p: string, k: string) => `${projectPath(p)}/keys/${enc(k)}`;

export const listProjects = () => api<VaultProjectSummary[]>('GET', '/api/vault/projects');
export const getProject = (p: string) => api<VaultProjectDetail>('GET', projectPath(p));
export const listKeys = (p: string) => api<VaultKeyView[]>('GET', `${projectPath(p)}/keys`);
export const listSystem = () => api<SystemCredential[]>('GET', '/api/vault/system');
export const listVersions = (p: string, k: string, layer: string) =>
  api<VaultValueVersion[]>('GET', `${keyPath(p, k)}/versions?env=${enc(layer)}`);

/** Creates a key with no value. A revealable key also needs sudo, so callers pass `{ sudo }` to `withSecrets`. */
export const createKey = (p: string, body: VaultNewKey) => vaultCall<unknown>('POST', `${projectPath(p)}/keys`, body);

/** Saves a value into one layer (`shared` or an environment slug). The value goes in the body only. */
export const setValue = (p: string, k: string, layer: string, value: string) =>
  vaultCall<{ version: number }>('PUT', `${keyPath(p, k)}/values/${enc(layer)}`, { value });

export const restoreVersion = (p: string, k: string, n: number, layer: string) =>
  vaultCall<{ version: number }>('POST', `${keyPath(p, k)}/versions/${n}/restore?env=${enc(layer)}`);

/** Reveals one layer's current value. The text is returned to the caller and kept nowhere else. */
export async function revealValue(p: string, k: string, layer: string): Promise<string> {
  const r = await vaultCall<{ value: string }>('POST', `${keyPath(p, k)}/reveal?env=${enc(layer)}`);
  return r.value;
}

export const previewImport = (p: string, text: string, prefixMap: Record<string, string>) =>
  vaultCall<VaultImportPreview>('POST', `${projectPath(p)}/import/preview`, {
    text,
    prefix_map: prefixMap,
    source: 'paste'
  });

export const applyImport = (p: string, previewId: string) =>
  vaultCall<VaultImportApplied>('POST', `${projectPath(p)}/import/apply`, { preview_id: previewId });

/**
 * Previews an uploaded file. The browser streams the file as multipart; its text is never read
 * into script. The shared `api()` only sends JSON, so this sends the same CSRF header itself.
 */
export async function previewImportFile(
  p: string,
  file: File,
  prefixMap: Record<string, string>
): Promise<VaultImportPreview> {
  const form = new FormData();
  form.set('file', file);
  if (Object.keys(prefixMap).length > 0) form.set('prefix_map', JSON.stringify(prefixMap));
  const headers: Record<string, string> = { accept: 'application/json' };
  if (session.csrf) headers['x-csrf-token'] = session.csrf;
  const res = await fetch(`${projectPath(p)}/import/preview`, { method: 'POST', headers, body: form });
  if (res.ok) return (await res.json()) as VaultImportPreview;
  let code = 'unknown';
  try {
    const parsed = (await res.json()) as { error?: unknown };
    if (typeof parsed.error === 'string') code = parsed.error;
  } catch {
    // not JSON: keep the generic code
  }
  throw new ApiFailure(res.status, code);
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
    case 'not_revealable':
      return t('vault.error.notRevealable');
    case 'rate_limited':
      return t('vault.error.rateLimited');
    case 'not_dotenv':
      return t('vault.error.notDotenv');
    case 'server_only_to_client':
      return t('vault.error.serverOnly');
    case 'payload_too_large':
      return t('vault.error.tooLarge');
    default:
      if (e.status === 413) return t('vault.error.tooLarge');
      return errorText(e);
  }
}
