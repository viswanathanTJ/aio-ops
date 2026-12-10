import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@simplewebauthn/browser', () => ({ startAuthentication: vi.fn(), startRegistration: vi.fn() }));
vi.mock('#lib/download.ts', () => ({ saveBlob: vi.fn() }));

import { startAuthentication } from '@simplewebauthn/browser';
import { ApiFailure } from '#lib/api/client.ts';
import { clearSession, session, setCsrf } from '#lib/auth/session.svelte.ts';
import { saveBlob } from '#lib/download.ts';
import { en } from '#lib/i18n/en.ts';
import { navItems } from '#lib/nav/index.ts';
import { KIT_FILENAME } from './api.ts';
import SecretsDialog from './SecretsDialog.svelte';
import { secretsStep, withSecrets } from './stepup.svelte.ts';
import VaultBanner from './VaultBanner.svelte';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);
const bodyOf = (n: number) => JSON.parse(String(fetchMock.mock.calls[n][1]?.body)) as Record<string, unknown>;
const start = { challenge_id: 'ch1', options: { publicKey: { challenge: 'x' } } };
const granted = { secrets_until: '2030-01-01T00:00:00Z', sudo_until: null, csrf_token: null };
const failure = (code: string, status = 403) => new ApiFailure(status, code, '');

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal('fetch', fetchMock);
  clearSession();
  setCsrf('c1');
});

describe('withSecrets', () => {
  it('with_secrets_opens_dialog_and_retries_once', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start)).mockResolvedValueOnce(json(200, granted));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const fn = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('secrets_required')).mockResolvedValueOnce('done');
    const result = withSecrets(fn);
    await waitFor(() => expect(secretsStep.open).toBe(true));
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await result).toBe('done');
    expect(fn).toHaveBeenCalledTimes(2);
    expect(calls()).toEqual(['POST /api/auth/secrets/start', 'POST /api/auth/secrets/finish']);
    expect(bodyOf(1)).toEqual({ challenge_id: 'ch1', credential: { id: 'cred' }, with_sudo: false });
    expect(secretsStep.open).toBe(false);
    expect(session.csrf).toBe('c1');
  });

  it('sudo_required_asks_one_combined_assertion_and_stores_csrf', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, start))
      .mockResolvedValueOnce(json(200, { ...granted, sudo_until: '2030-01-01T00:00:00Z', csrf_token: 'c2' }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const fn = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('sudo_required')).mockResolvedValueOnce('ok');
    const result = withSecrets(fn);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await result).toBe('ok');
    expect(bodyOf(1).with_sudo).toBe(true);
    expect(session.csrf).toBe('c2');
    expect(calls()).toHaveLength(2);
  });

  it('asks for sudo up front when the caller says so', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start)).mockResolvedValueOnce(json(200, granted));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const fn = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('secrets_required')).mockResolvedValueOnce('ok');
    const result = withSecrets(fn, { sudo: true });
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    await result;
    expect(bodyOf(1).with_sudo).toBe(true);
  });

  it('retries only once and passes other failures through without a dialog', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start)).mockResolvedValueOnce(json(200, granted));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const again = vi.fn<() => Promise<string>>().mockRejectedValue(failure('secrets_required'));
    const result = withSecrets(again).catch((e: unknown) => e);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await result).toMatchObject({ code: 'secrets_required' });
    expect(again).toHaveBeenCalledTimes(2);

    const other = vi.fn<() => Promise<string>>().mockRejectedValue(failure('conflict', 409));
    await expect(withSecrets(other)).rejects.toMatchObject({ code: 'conflict' });
    expect(other).toHaveBeenCalledTimes(1);
    expect(secretsStep.open).toBe(false);
  });

  it('with_secrets_cancel_rethrows', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start));
    render(SecretsDialog);
    const fn = vi.fn<() => Promise<string>>().mockRejectedValue(failure('secrets_required'));
    const result = withSecrets(fn).catch((e: unknown) => e);
    await screen.findByRole('button', { name: en['vault.stepup.use'] });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    expect(await result).toMatchObject({ code: 'secrets_required' });
    expect(fn).toHaveBeenCalledTimes(1);
    expect(secretsStep.open).toBe(false);
  });

  it('rejects at once when no dialog is mounted', async () => {
    const fn = vi.fn<() => Promise<string>>().mockRejectedValue(failure('secrets_required'));
    await expect(withSecrets(fn)).rejects.toMatchObject({ code: 'secrets_required' });
    expect(secretsStep.open).toBe(false);
  });

  it('passkey_required_shows_account_link', async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: 'passkey_required', message: 'x' }));
    render(SecretsDialog);
    const result = withSecrets(() => Promise.reject(failure('secrets_required'))).catch((e: unknown) => e);
    const link = await screen.findByRole('link', { name: en['vault.stepup.noPasskeyLink'] });
    expect(link).toHaveAttribute('href', '/account#passkeys-title');
    expect(screen.queryByRole('button', { name: en['vault.stepup.use'] })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    await result;
  });

  it('keeps the dialog open on a wrong assertion and asks again with a fresh challenge', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, start))
      .mockResolvedValueOnce(json(403, { error: 'mismatch', message: 'x' }))
      .mockResolvedValueOnce(json(200, { ...start, challenge_id: 'ch2' }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const result = withSecrets(() => Promise.reject(failure('secrets_required'))).catch((e: unknown) => e);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await screen.findByRole('alert')).toHaveTextContent(en['vault.stepup.failed']);
    expect(calls()[2]).toBe('POST /api/auth/secrets/start');
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    await result;
  });
});

describe('SecretsDialog extras', () => {
  const open = () => withSecrets(() => Promise.reject(failure('secrets_required'))).catch((e: unknown) => e);

  it('passkey sign-in off keeps the dialog open with its own text', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start)).mockResolvedValueOnce(json(403, { error: 'forbidden', message: 'x' }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const result = withSecrets(() => Promise.reject(failure('sudo_required'))).catch((e: unknown) => e);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await screen.findByRole('alert')).toHaveTextContent(en['vault.stepup.passkeySignInOff']);
    expect(secretsStep.open).toBe(true);
    // Asking again cannot help: only Cancel is left.
    expect(screen.queryByRole('button', { name: en['vault.stepup.use'] })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    await result;
  });

  it('offers Try again after the start fails', async () => {
    fetchMock.mockResolvedValueOnce(json(500, { error: 'internal', message: 'x' })).mockResolvedValueOnce(json(200, start));
    render(SecretsDialog);
    const result = open();
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.retry'] }));
    expect(await screen.findByRole('button', { name: en['vault.stepup.use'] })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    await result;
  });

  it('focuses the passkey button when it is ready and describes the dialog', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start));
    const view = render(SecretsDialog);
    const result = open();
    const button = await screen.findByRole('button', { name: en['vault.stepup.use'] });
    await waitFor(() => expect(button).toHaveFocus());
    const dialog = view.container.querySelector('dialog')!;
    expect(dialog.getAttribute('aria-describedby')).toBeTruthy();
    expect(document.getElementById(dialog.getAttribute('aria-describedby')!)).toHaveTextContent(en['vault.stepup.body']);
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.cancel'] }));
    await result;
  });

  it('two concurrent calls share one dialog and one assertion; a sudo joiner asks for sudo', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start)).mockResolvedValueOnce(json(200, granted));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const a = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('secrets_required')).mockResolvedValueOnce('a');
    const b = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('sudo_required')).mockResolvedValueOnce('b');
    const ra = withSecrets(a);
    const rb = withSecrets(b);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await Promise.all([ra, rb])).toEqual(['a', 'b']);
    expect(calls()).toEqual(['POST /api/auth/secrets/start', 'POST /api/auth/secrets/finish']);
    expect(bodyOf(1).with_sudo).toBe(true);
    expect(a).toHaveBeenCalledTimes(2);
    expect(b).toHaveBeenCalledTimes(2);
  });

  it('cancel rejects each concurrent call with its own failure', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start));
    render(SecretsDialog);
    const ra = withSecrets(() => Promise.reject(failure('secrets_required', 403))).catch((e: unknown) => e);
    const rb = withSecrets(() => Promise.reject(failure('sudo_required', 403))).catch((e: unknown) => e);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.cancel'] }));
    expect(await ra).toMatchObject({ code: 'secrets_required' });
    expect(await rb).toMatchObject({ code: 'sudo_required' });
  });

  it('a sudo joiner that arrives after the assertion was sent gets a second step with sudo', async () => {
    let release!: (r: Response) => void;
    fetchMock
      .mockResolvedValueOnce(json(200, start))
      .mockImplementationOnce(() => new Promise<Response>((res) => (release = res)))
      .mockResolvedValueOnce(json(200, { ...start, challenge_id: 'ch2' }))
      .mockResolvedValueOnce(json(200, { ...granted, sudo_until: '2030-01-01T00:00:00Z', csrf_token: 'c9' }));
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    render(SecretsDialog);
    const first = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('secrets_required')).mockResolvedValueOnce('1');
    const late = vi.fn<() => Promise<string>>().mockRejectedValueOnce(failure('sudo_required')).mockResolvedValueOnce('2');
    const r1 = withSecrets(first);
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const r2 = withSecrets(late);
    await waitFor(() => expect(secretsStep.withSudo).toBe(true));
    release(json(200, granted));
    // The secrets-only grant does not settle either call: a new challenge is fetched.
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getByRole('button', { name: en['vault.stepup.use'] })).not.toBeDisabled());
    await fireEvent.click(screen.getByRole('button', { name: en['vault.stepup.use'] }));
    expect(await Promise.all([r1, r2])).toEqual(['1', '2']);
    expect(bodyOf(1).with_sudo).toBe(false);
    expect(bodyOf(3).with_sudo).toBe(true);
    expect(session.csrf).toBe('c9');
  });

  it('unmounting an open dialog rejects the pending call', async () => {
    fetchMock.mockResolvedValueOnce(json(200, start));
    const view = render(SecretsDialog);
    const result = open();
    await screen.findByRole('button', { name: en['vault.stepup.use'] });
    view.unmount();
    expect(await result).toMatchObject({ code: 'secrets_required' });
    expect(secretsStep.open).toBe(false);
  });
});

describe('VaultBanner', () => {
  const status = (state: string, sealed_reason: string | null = null) => ({
    state,
    mode: 'auto',
    sealed_reason,
    recovery_kit_at: null,
    system_on_stub: false
  });

  it('banner_states', () => {
    const { unmount } = render(VaultBanner, { status: status('not_set_up') });
    expect(screen.getByText(en['vault.banner.notSetUp'])).toBeInTheDocument();
    expect(screen.getByText('sudo aio-ops vault init')).toBeInTheDocument();
    unmount();

    const kit = render(VaultBanner, { status: status('needs_recovery_kit') });
    expect(screen.getByText(en['vault.banner.kit.body'])).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en['vault.banner.kit.button'] })).toBeInTheDocument();
    kit.unmount();

    const sealed = render(VaultBanner, { status: status('sealed', 'wrong_unlock_key') });
    expect(screen.getByText(en['vault.banner.sealed.wrong'])).toBeInTheDocument();
    sealed.unmount();

    const none = render(VaultBanner, { status: status('sealed', 'no_unlock_key') });
    expect(screen.getByText(en['vault.banner.sealed.noKey'])).toBeInTheDocument();
    expect(screen.queryByText(/vault init/)).toBeNull();
    none.unmount();

    const damaged = render(VaultBanner, { status: status('sealed', 'keyring_damaged') });
    expect(screen.getByText(en['vault.banner.sealed.damaged'])).toBeInTheDocument();
    damaged.unmount();

    const starting = render(VaultBanner, { status: status('sealed', 'starting') });
    expect(screen.getByText(en['vault.banner.starting'])).toBeInTheDocument();
    starting.unmount();

    const unknown = render(VaultBanner, { status: status('sealed', 'something_new') });
    expect(screen.getByText(en['vault.banner.sealed.generic'])).toBeInTheDocument();
    unknown.unmount();

    const ok = render(VaultBanner, { status: status('unlocked') });
    expect(ok.container.querySelector('.b-note')).toBeNull();
  });

  it('kit_download_names_file', async () => {
    // Built at run time: the shape of a kit, never a literal.
    const kit = Array.from({ length: 4 }, () => Math.random().toString(36).slice(2, 6)).join('-');
    fetchMock.mockResolvedValueOnce(json(200, { kit, created_at: '2030-01-01T00:00:00Z' }));
    // The page reloads the status when the kit is saved: it reads `unlocked` from then on.
    let rerenderBanner: (s: ReturnType<typeof status>) => Promise<void> = () => Promise.resolve();
    const onchange = vi.fn(() => void rerenderBanner(status('unlocked')));
    const view = render(VaultBanner, { status: status('needs_recovery_kit'), onchange });
    rerenderBanner = (s) => view.rerender({ status: s, onchange });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.banner.kit.button'] }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    const [blob, name] = vi.mocked(saveBlob).mock.calls[0];
    expect(name).toBe('aio-ops-vault-recovery-kit.txt');
    expect(name).toBe(KIT_FILENAME);
    expect(await blob.text()).toBe(kit);
    expect(calls()).toEqual(['POST /api/vault/recovery-kit']);
    expect(onchange).toHaveBeenCalled();
    // The status is now `unlocked` and the confirmation is still there, holding focus.
    await waitFor(() => expect(screen.getByText(en['vault.banner.kit.done'])).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: en['vault.banner.kit.button'] })).toBeNull();
    expect(screen.getByText(en['vault.banner.kit.done']).closest('[tabindex="-1"]')).toHaveFocus();
    expect(screen.queryByText(kit)).toBeNull();
  });

  it('shows the already-downloaded answer as text, not the kit', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: 'recovery_kit_exists', message: 'x' }));
    render(VaultBanner, { status: status('needs_recovery_kit') });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.banner.kit.button'] }));
    expect(await screen.findByText(en['vault.error.kitExists'])).toBeInTheDocument();
    expect(saveBlob).not.toHaveBeenCalled();
  });
});

describe('nav', () => {
  it('nav_has_vault_at_700', () => {
    const item = navItems.find((i) => i.href === '/(app)/vault');
    expect(item).toMatchObject({ order: 700, label: 'vault.nav', icon: 'key' });
    expect(en['vault.nav']).toBe('Vault');
  });
});
