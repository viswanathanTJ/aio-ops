import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

import { goto } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { banners } from '#lib/banners.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const owner = { id: 'u1', username: 'owner', display_name: 'Owner', role: 'owner' };
const settings = { methods: { passkey: true, password_totp: false }, allowlist_scope: 'panel' };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);
const bodyOf = (route: string, nth = 0) => {
  const hit = fetchMock.mock.calls.filter(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}` === route)[nth];
  return JSON.parse(String(hit[1]?.body));
};

function signInAs(user: typeof owner) {
  session.value = {
    csrf_token: 'csrf',
    has_password: false,
    passkey_count: 1,
    recovery_codes_left: 10,
    totp_enabled: false,
    user
  };
  session.csrf = 'csrf';
  session.loaded = true;
}

describe('security page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    banners.allowlistEmpty = false;
  });

  it('warns when the address it sees is the reverse proxy', async () => {
    signInAs(owner);
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'GET /api/allowlist')
        return json(200, { entries: [], your_ip: '127.0.0.1', your_ip_is_proxy: true, decision: 'skipped', scope: 'panel' });
      if (route === 'GET /api/settings/auth') return json(200, settings);
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    expect(await screen.findByText(en['allowlist.proxyWarning'].replace('{ip}', '127.0.0.1'))).toBeVisible();
  });

  it('self-block 409 reveals typed confirm and resends with confirm_self_block', async () => {
    signInAs(owner);
    let entries: unknown[] = [];
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'GET /api/allowlist') return json(200, { entries, your_ip: '203.0.113.5', your_ip_is_proxy: false, decision: 'skipped', scope: 'panel' });
      if (route === 'GET /api/settings/auth') return json(200, settings);
      if (route === 'POST /api/allowlist') {
        const body = JSON.parse(String(init?.body));
        if (!body.confirm_self_block) {
          return json(409, { error: 'self_block', message: 'This change would block your current IP address (203.0.113.5). Confirm to continue.' });
        }
        entries = [{ id: 'e1', cidr: body.cidr, created_at: '2026-12-06T00:00:00Z', note: body.note }];
        return json(201, entries[0]);
      }
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['security.allowlist.cidr']), {
      target: { value: '198.51.100.0/24' }
    });
    await fireEvent.input(screen.getByLabelText(en['security.allowlist.note']), { target: { value: 'office' } });
    await fireEvent.click(screen.getByRole('button', { name: en['security.allowlist.add'] }));

    // The server's refusal is shown and the address must be typed before anything is resent.
    expect(await screen.findByText(/would block your current IP address/)).toBeVisible();
    const confirm = screen.getByRole('button', { name: en['typed.confirm'] });
    expect(confirm).toBeDisabled();
    expect(calls().filter((c) => c === 'POST /api/allowlist')).toHaveLength(1);
    expect(bodyOf('POST /api/allowlist')).toEqual({ cidr: '198.51.100.0/24', note: 'office' });

    await fireEvent.input(screen.getByLabelText(en['security.allowlist.selfBlock.label']), {
      target: { value: '203.0.113.5' }
    });
    await fireEvent.click(confirm);

    await waitFor(() => expect(calls().filter((c) => c === 'POST /api/allowlist')).toHaveLength(2));
    expect(bodyOf('POST /api/allowlist', 1)).toEqual({
      cidr: '198.51.100.0/24',
      note: 'office',
      confirm_self_block: true
    });
    expect(await screen.findByText('198.51.100.0/24', { selector: '.mono' })).toBeVisible();
    expect(banners.allowlistEmpty).toBe(false);
  });

  it('a duplicate-range 409 shows the plain error, not the typed confirm', async () => {
    signInAs(owner);
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'GET /api/allowlist') return json(200, { entries: [], your_ip: '203.0.113.5', scope: 'panel' });
      if (route === 'GET /api/settings/auth') return json(200, settings);
      if (route === 'POST /api/allowlist') {
        return json(409, { error: 'conflict', message: 'That range is already on the list.' });
      }
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    await fireEvent.input(await screen.findByLabelText(en['security.allowlist.cidr']), {
      target: { value: '198.51.100.0/24' }
    });
    await fireEvent.click(screen.getByRole('button', { name: en['security.allowlist.add'] }));
    expect(await screen.findByText('That range is already on the list.')).toBeVisible();
    expect(screen.queryByRole('button', { name: en['typed.confirm'] })).toBeNull();
    expect(screen.getByRole('button', { name: en['security.allowlist.add'] })).toBeEnabled();
  });

  it('refusing a method change shows the server message and puts the switch back', async () => {
    signInAs(owner);
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'GET /api/allowlist') return json(200, { entries: [], your_ip: '203.0.113.5', scope: 'panel' });
      if (route === 'GET /api/settings/auth') return json(200, settings);
      if (route === 'PUT /api/settings/auth') {
        return json(409, { error: 'conflict', message: 'Every owner needs a way to sign in.' });
      }
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    const passkey = await screen.findByRole('switch', { name: en['security.methods.passkey'] });
    expect(passkey).toBeChecked();
    await fireEvent.click(passkey);
    expect(await screen.findByText('Every owner needs a way to sign in.')).toBeVisible();
    expect(bodyOf('PUT /api/settings/auth')).toEqual({
      methods: { passkey: false, password_totp: false },
      allowlist_scope: 'panel'
    });
    await waitFor(() => expect(screen.getByRole('switch', { name: en['security.methods.passkey'] })).toBeChecked());
  });

  it('sends non-owners to the dashboard without loading anything', async () => {
    signInAs({ ...owner, role: 'viewer' });
    render(Page);
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
