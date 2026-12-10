import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@simplewebauthn/browser', () => ({ startAuthentication: vi.fn(), startRegistration: vi.fn() }));

import { startAuthentication } from '@simplewebauthn/browser';
import { clearSession, setCsrf } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import AddSecretDialog from './AddSecretDialog.svelte';
import SecretsDialog from './SecretsDialog.svelte';
import ImportDialog from './ImportDialog.svelte';
import KeyTable from './KeyTable.svelte';
import LockPanel from './LockPanel.svelte';
import RevealValue from './RevealValue.svelte';
import SystemCredentials from './SystemCredentials.svelte';
import { mayRestore } from './util.ts';
import type { VaultKeyView, VaultProjectDetail } from './api.ts';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);
/** A fresh random token per run: never a literal that looks like a secret. */
const random = () => crypto.randomUUID().replaceAll('-', '');

const project: VaultProjectDetail = {
  slug: 'shop',
  name: 'Shop',
  kind: 'server_app',
  environments: ['development', 'pre'],
  key_count: 1,
  policy: { operator_write_envs: ['development'], cli_prod_requires_sudo: false },
  created_at: '2030-01-01T00:00:00Z'
};

function key(over: Partial<VaultKeyView> = {}): VaultKeyView {
  return {
    name: 'PAYMENT_KEY',
    kind: 'secret',
    exposure: 'server_only',
    revealable: false,
    rotate_after_days: 365,
    note: null,
    value: null,
    layers: [
      {
        env: null,
        version: 2,
        updated_at: '2030-01-02T00:00:00Z',
        updated_by: 'owner',
        is_empty: false,
        is_placeholder: false,
        tombstone: false
      }
    ],
    ...over
  } as VaultKeyView;
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal('fetch', fetchMock);
  clearSession();
  setCsrf('c1');
});
afterEach(() => {
  vi.useRealTimers();
});

describe('KeyTable', () => {
  const props = { envs: ['development', 'pre'], project: 'shop', canWrite: true, onhistory: vi.fn(), onreplace: vi.fn() };

  it('viewer_sees_no_values_note', () => {
    const hidden = `v-${random().slice(0, 8)}`;
    // Even if a value were sent, a Viewer's table never renders it.
    const plain = key({ name: 'LOG_LEVEL', kind: 'plain', value: hidden });
    const { unmount } = render(KeyTable, { ...props, role: 'viewer', keys: [plain], query: '' });
    expect(document.body.textContent).not.toContain(hidden);
    expect(screen.getByText(en['vault.viewer.note'])).toBeInTheDocument();
    // No Reveal and no Replace for a Viewer; History stays.
    expect(screen.queryByRole('button', { name: /reveal|replace/i })).toBeNull();
    expect(screen.getByRole('button', { name: /history/i })).toBeInTheDocument();
    unmount();
    render(KeyTable, { ...props, role: 'owner', keys: [plain], query: '' });
    expect(screen.queryByText(en['vault.viewer.note'])).toBeNull();
  });

  it('shows the plain value, the layer state and only revealable keys get Reveal', () => {
    const plainValue = `v-${random().slice(0, 8)}`;
    render(KeyTable, {
      ...props,
      role: 'owner',
      query: '',
      keys: [
        key({ name: 'LOG_LEVEL', kind: 'plain', value: plainValue }),
        key({ name: 'PAYMENT_KEY', revealable: true }),
        key({ name: 'WRITE_ONLY' })
      ]
    });
    expect(screen.getByText(plainValue)).toBeInTheDocument();
    expect(screen.getAllByText(/Set · v2 · .+ · owner/)).toHaveLength(3);
    expect(screen.getAllByRole('button', { name: /^Reveal / })).toHaveLength(1);
  });

  it('filters by name and by needs attention, and says when nothing matches', async () => {
    const empty = key({ name: 'EMPTY_ONE', layers: [{ ...key().layers[0], is_empty: true }] });
    render(KeyTable, { ...props, role: 'owner', query: '', keys: [key(), empty] });
    expect(screen.getByRole('table')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: new RegExp(en['vault.filter.attention']) }));
    expect(screen.queryByText('PAYMENT_KEY')).toBeNull();
    expect(screen.getByText('EMPTY_ONE')).toBeInTheDocument();
    expect(screen.getAllByText(en['vault.chip.empty']).length).toBeGreaterThan(0);
  });

  it('says no keys match for a search with no hit', () => {
    render(KeyTable, { ...props, role: 'owner', query: 'zzz', keys: [key()] });
    expect(screen.getByText(en['vault.empty.noKeys'])).toBeInTheDocument();
  });
});

describe('mayRestore', () => {
  it('lets only an owner restore a plain key', () => {
    const envs = ['development'];
    expect(mayRestore('owner', 'plain', 'shared', envs, true)).toBe(true);
    expect(mayRestore('operator', 'plain', 'development', envs, true)).toBe(false);
    expect(mayRestore('operator', 'secret', 'development', envs, true)).toBe(true);
    expect(mayRestore('operator', 'secret', 'shared', envs, true)).toBe(false);
    expect(mayRestore('operator', 'secret', 'pre', envs, true)).toBe(false);
    expect(mayRestore('operator', 'secret', 'development', [], true)).toBe(false);
    expect(mayRestore('viewer', 'secret', 'development', envs, true)).toBe(false);
    expect(mayRestore('owner', 'secret', 'shared', envs, false)).toBe(false);
  });
});

describe('RevealValue', () => {
  it('reveal_hides_after_30s', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const secret = random();
    fetchMock.mockImplementation(async () => json(200, { value: secret, expires_in_s: 30 }));
    render(RevealValue, { project: 'shop', keyName: 'PAYMENT_KEY', layer: 'pre' });
    await fireEvent.click(screen.getByRole('button', { name: /^Reveal / }));
    expect(await screen.findByText(secret)).toBeInTheDocument();
    expect(calls()).toEqual(['POST /api/vault/projects/shop/keys/PAYMENT_KEY/reveal?env=pre']);
    // Which layer it revealed is named.
    expect(screen.getByText(en['vault.reveal.layer'].replace('{layer}', 'pre'))).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(29_000);
    expect(screen.getByText(secret)).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(1_500);
    await waitFor(() => expect(screen.queryByText(secret)).toBeNull());
    expect(screen.getByRole('button', { name: /^Reveal / })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(secret);
  });

  it('copies the value and clears it on unmount', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const secret = random();
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    fetchMock.mockImplementation(async () => json(200, { value: secret, expires_in_s: 30 }));
    const { unmount } = render(RevealValue, { project: 'shop', keyName: 'PAYMENT_KEY', layer: 'shared' });
    await fireEvent.click(screen.getByRole('button', { name: /^Reveal / }));
    await screen.findByText(secret);
    await fireEvent.click(screen.getByRole('button', { name: en['vault.reveal.copy'] }));
    expect(writeText).toHaveBeenCalledWith(secret);
    unmount();
    expect(document.body.textContent).not.toContain(secret);
  });

  it('stops its countdown when it unmounts', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const secret = random();
    fetchMock.mockImplementation(async () => json(200, { value: secret, expires_in_s: 30 }));
    const { unmount } = render(RevealValue, { project: 'shop', keyName: 'PAYMENT_KEY', layer: 'shared' });
    await fireEvent.click(screen.getByRole('button', { name: /^Reveal / }));
    await screen.findByText(secret);
    expect(vi.getTimerCount()).toBeGreaterThan(0);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
    expect(document.body.textContent).not.toContain(secret);
  });

  it('asks for the passkey only, not sudo, when a reveal needs a step-up', async () => {
    const secret = random();
    vi.mocked(startAuthentication).mockResolvedValue({ id: 'cred' } as never);
    fetchMock
      .mockResolvedValueOnce(json(403, { error: 'secrets_required', message: 'x' }))
      .mockResolvedValueOnce(json(200, { challenge_id: 'ch1', options: { publicKey: { challenge: 'x' } } }))
      .mockResolvedValueOnce(json(200, { secrets_until: '2030-01-01T00:00:00Z', sudo_until: null, csrf_token: null }))
      .mockResolvedValueOnce(json(200, { value: secret, expires_in_s: 30 }));
    render(SecretsDialog);
    render(RevealValue, { project: 'shop', keyName: 'PAYMENT_KEY', layer: 'shared' });
    await fireEvent.click(screen.getByRole('button', { name: /^Reveal / }));
    await fireEvent.click(await screen.findByRole('button', { name: en['vault.stepup.use'] }));
    expect(await screen.findByText(secret)).toBeInTheDocument();
    expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body)).with_sudo).toBe(false);
  });

  it('shows the not-revealable answer and no value', async () => {
    fetchMock.mockImplementation(async () => json(403, { error: 'not_revealable', message: 'x' }));
    render(RevealValue, { project: 'shop', keyName: 'PAYMENT_KEY', layer: 'shared' });
    await fireEvent.click(screen.getByRole('button', { name: /^Reveal / }));
    expect(await screen.findByText(en['vault.error.notRevealable'])).toBeInTheDocument();
  });
});

describe('AddSecretDialog', () => {
  const base = { project, role: 'owner', onclose: vi.fn(), onsaved: vi.fn() };

  it('add_secret_validates_name', async () => {
    render(AddSecretDialog, base);
    const name = screen.getByLabelText(en['vault.add.key']);
    await fireEvent.input(name, { target: { value: '1bad name' } });
    expect(screen.getByText(en['vault.add.keyError'])).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: en['vault.add.save'] }));
    expect(fetchMock).not.toHaveBeenCalled();
    await fireEvent.input(name, { target: { value: 'PAYMENT_KEY' } });
    expect(screen.queryByText(en['vault.add.keyError'])).toBeNull();
  });

  it('clears the typed values when the dialog is cancelled', async () => {
    const secret = random();
    const onclose = vi.fn();
    render(AddSecretDialog, { ...base, onclose });
    const value = screen.getByLabelText(en['vault.add.value']) as HTMLInputElement;
    await fireEvent.input(value, { target: { value: secret } });
    expect(value.value).toBe(secret);
    await fireEvent.click(screen.getByRole('button', { name: en['vault.add.cancel'] }));
    await waitFor(() => expect(onclose).toHaveBeenCalled());
    expect((screen.getByLabelText(en['vault.add.value'], { selector: 'input' }) as HTMLInputElement).value).toBe('');
  });

  it('says there is nothing to write when an operator has no writable environment', () => {
    render(AddSecretDialog, {
      ...base,
      role: 'operator',
      existing: key(),
      project: { ...project, policy: { operator_write_envs: [], cli_prod_requires_sudo: false } }
    });
    expect(screen.getByText(en['vault.add.noWritableEnv'])).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en['vault.add.save'] })).toBeDisabled();
  });

  it('does not claim a save when Replace has no new value', async () => {
    const onsaved = vi.fn();
    render(AddSecretDialog, { ...base, onsaved, existing: key() });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.add.save'] }));
    expect(await screen.findByText(en['vault.add.valueRequired'])).toBeInTheDocument();
    expect(onsaved).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('value fields are password fields that never autocomplete', () => {
    render(AddSecretDialog, base);
    const value = screen.getByLabelText(en['vault.add.value']);
    expect(value).toHaveAttribute('type', 'password');
    expect(value).toHaveAttribute('autocomplete', 'off');
    expect(value).toHaveAttribute('enterkeyhint', 'done');
  });

  it('explains server-only and public in the exposure help', async () => {
    render(AddSecretDialog, base);
    expect(screen.getByText(en['vault.add.exposure.serverHelp'])).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText(en['vault.add.exposure']), { target: { value: 'public' } });
    expect(screen.getByText(en['vault.add.exposure.publicHelp'])).toBeInTheDocument();
  });

  it('creates the key then saves the shared value, with the value only in the body', async () => {
    const secret = random();
    fetchMock.mockImplementation(async () => json(200, { version: 1 }));
    render(AddSecretDialog, base);
    await fireEvent.input(screen.getByLabelText(en['vault.add.key']), { target: { value: 'PAYMENT_KEY' } });
    await fireEvent.input(screen.getByLabelText(en['vault.add.value']), { target: { value: secret } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.add.save'] }));
    await waitFor(() => expect(base.onsaved).toHaveBeenCalled());
    expect(calls()).toEqual([
      'POST /api/vault/projects/shop/keys',
      'PUT /api/vault/projects/shop/keys/PAYMENT_KEY/values/shared'
    ]);
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toMatchObject({
      name: 'PAYMENT_KEY',
      kind: 'secret',
      exposure: 'server_only',
      revealable: false,
      rotate_after_days: 365
    });
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({ value: secret });
    expect(String(fetchMock.mock.calls[1][0])).not.toContain(secret);
  });

  it('an operator can only pick one environment', () => {
    render(AddSecretDialog, { ...base, role: 'operator' });
    const applies = screen.getByLabelText(en['vault.add.applies']);
    const labels = within(applies).getAllByRole('option').map((o) => o.textContent);
    expect(labels).not.toContain(en['vault.add.applies.shared']);
    expect(labels).not.toContain(en['vault.add.applies.each']);
  });
});

describe('ImportDialog', () => {
  const preview = {
    preview_id: 'pv1',
    expires_in_s: 300,
    items: [
      { key: 'DB_HOST', env: null, op: 'add', kind: 'plain', exposure: 'server_only', new_key: true, line: 1 },
      { key: 'DB_HOST', env: 'pre', op: 'same', kind: 'plain', exposure: 'server_only', new_key: false, line: 2 }
    ],
    refused_lines: [3, 7],
    refused_keys: [{ key: 'NEW_ONE', line: 9, reason: 'An owner must create this key first.' }],
    duplicates: ['DB_HOST'],
    unknown_envs: []
  };

  it('import_preview_lists_refused_lines', async () => {
    fetchMock.mockImplementation(async () => json(200, preview));
    render(ImportDialog, { project, role: 'operator', onclose: vi.fn(), onimported: vi.fn() });
    const text = random();
    await fireEvent.input(screen.getByLabelText(en['vault.import.pasteLabel']), { target: { value: `DB_HOST=${text}` } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    expect(await screen.findByText(en['vault.import.refusedLines'].replace('{lines}', '3, 7'))).toBeInTheDocument();
    expect(screen.getByText(en['vault.import.refusedKeys'].replace('{key}', 'NEW_ONE').replace('{line}', '9'))).toBeInTheDocument();
    expect(screen.getByText(en['vault.import.duplicates'].replace('{keys}', 'DB_HOST'))).toBeInTheDocument();
    // The preview names keys, classes and layers, never the value.
    expect(screen.getAllByText('DB_HOST').length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain(text);
    expect(screen.getByRole('button', { name: en['vault.import.go'] })).toBeEnabled();
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toMatchObject({ source: 'paste', prefix_map: {} });
  });

  it('sends the prefix map and blocks Import while an environment is unknown', async () => {
    fetchMock.mockImplementation(async () => json(200, { ...preview, unknown_envs: ['staging'], refused_lines: [], refused_keys: [] }));
    render(ImportDialog, { project, role: 'owner', onclose: vi.fn(), onimported: vi.fn() });
    await fireEvent.input(screen.getByLabelText(en['vault.import.pasteLabel']), { target: { value: 'PRE_X=1' } });
    await fireEvent.input(screen.getByLabelText(`${en['vault.import.prefix']} 1`), { target: { value: 'PRE_' } });
    await fireEvent.input(screen.getByLabelText(`${en['vault.import.prefixEnv']} 1`), { target: { value: 'pre' } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    await screen.findByText(en['vault.import.unknownEnvs'].replace('{envs}', 'staging'));
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body)).prefix_map).toEqual({ PRE_: 'pre' });
    expect(screen.getByRole('button', { name: en['vault.import.go'] })).toBeDisabled();
  });

  it('uploads a file as multipart without reading it into script', async () => {
    fetchMock.mockImplementation(async () => json(200, { ...preview, refused_lines: [], refused_keys: [], duplicates: [] }));
    render(ImportDialog, { project, role: 'owner', onclose: vi.fn(), onimported: vi.fn() });
    await fireEvent.click(screen.getByRole('radio', { name: en['vault.import.upload'] }));
    const file = new File([`A=${random()}`], '.env', { type: 'text/plain' });
    await fireEvent.change(screen.getByLabelText(en['vault.import.fileLabel']), { target: { files: [file] } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    await screen.findByText(en['vault.import.note']);
    const init = fetchMock.mock.calls[0][1];
    expect(init?.body).toBeInstanceOf(FormData);
    expect((init?.headers as Record<string, string>)['x-csrf-token']).toBe('c1');
    expect((init?.body as FormData).get('file')).toBeInstanceOf(File);
  });

  it('lists the skipped keys after apply', async () => {
    const onimported = vi.fn();
    fetchMock
      .mockImplementationOnce(async () => json(200, { ...preview, refused_lines: [], refused_keys: [], duplicates: [] }))
      .mockImplementationOnce(async () =>
        json(200, { import_id: 'i1', added: 1, changed: 0, same: 0, skipped_keys: ['GONE_KEY'], message: 'x' })
      );
    render(ImportDialog, { project, role: 'owner', onclose: vi.fn(), onimported });
    await fireEvent.input(screen.getByLabelText(en['vault.import.pasteLabel']), { target: { value: 'A=1' } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    await screen.findByText(en['vault.import.note']);
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.go'] }));
    await waitFor(() => expect(onimported).toHaveBeenCalled());
    expect(onimported.mock.calls[0][0]).toContain(en['vault.import.skipped'].replace('{keys}', 'GONE_KEY'));
  });

  it('says to wait when previews are rate limited', async () => {
    fetchMock.mockImplementation(async () => json(429, { error: 'rate_limited', message: 'x' }));
    render(ImportDialog, { project, role: 'owner', onclose: vi.fn(), onimported: vi.fn() });
    await fireEvent.input(screen.getByLabelText(en['vault.import.pasteLabel']), { target: { value: 'A=1' } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    expect(await screen.findByText(en['vault.error.rateLimited'])).toBeInTheDocument();
  });

  it('shows the not-a-dotenv copy', async () => {
    fetchMock.mockImplementation(async () => json(422, { error: 'not_dotenv', message: 'x' }));
    render(ImportDialog, { project, role: 'owner', onclose: vi.fn(), onimported: vi.fn() });
    await fireEvent.input(screen.getByLabelText(en['vault.import.pasteLabel']), { target: { value: '\u0001\u0002' } });
    await fireEvent.click(screen.getByRole('button', { name: en['vault.import.preview'] }));
    expect(await screen.findByText(en['vault.error.notDotenv'])).toBeInTheDocument();
  });
});

describe('LockPanel', () => {
  const status = { state: 'unlocked', mode: 'auto', sealed_reason: null, recovery_kit_at: '2030-02-03T10:00:00Z', system_on_stub: false } as const;

  it('lock_panel_has_no_rotate_or_regenerate', () => {
    render(LockPanel, { status, onclose: vi.fn() });
    expect(screen.queryByRole('button', { name: /rotate|download again|regenerate|new kit|passphrase/i })).toBeNull();
    expect(screen.queryByText(/rotate|regenerate|passphrase/i)).toBeNull();
    expect(screen.getByText(en['vault.lockPanel.protects'])).toBeInTheDocument();
    expect(screen.getByText(en['vault.lockPanel.doesnt'])).toBeInTheDocument();
    expect(screen.getByText(en['vault.lockPanel.default'])).toBeInTheDocument();
    expect(screen.getByText(/Downloaded/)).toBeInTheDocument();
  });

  it('says the kit is not downloaded yet', () => {
    render(LockPanel, { status: { ...status, state: 'needs_recovery_kit', recovery_kit_at: null }, onclose: vi.fn() });
    expect(screen.getByText(en['vault.lockPanel.kitNone'])).toBeInTheDocument();
  });
});

describe('SystemCredentials', () => {
  it('lists names only and notes the stub', async () => {
    fetchMock.mockImplementation(async () => json(200, [{ owner_kind: 'alert_channel', owner_id: 'ch1', field: 'smtp login', updated_at: '2030-01-01T00:00:00Z' }]));
    render(SystemCredentials, { onStub: true });
    expect(await screen.findByText('smtp login')).toBeInTheDocument();
    expect(screen.getByText(en['vault.system.owner.alert_channel'])).toBeInTheDocument();
    expect(screen.getByText(en['vault.system.body'])).toBeInTheDocument();
    expect(screen.getByText(en['vault.system.stub'])).toBeInTheDocument();
  });
});
