import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

import { goto } from '$app/navigation';
import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

const user = (over: Record<string, unknown>) => ({
  created_at: '2026-12-01T00:00:00Z',
  display_name: 'Name',
  email: null,
  has_password: false,
  id: 'u',
  last_active_at: null,
  live_sessions: 0,
  passkey_count: 1,
  role: 'operator',
  status: 'active',
  totp_enabled: false,
  username: 'name',
  you: false,
  ...over
});
const me = user({ id: 'u1', display_name: 'Owen Owner', username: 'owen', role: 'owner', you: true, live_sessions: 2, last_active_at: '2026-12-06T10:00:00Z' });
const ops = user({ id: 'u2', display_name: 'Pat Ops', username: 'pat', email: 'pat@ops.example.com', has_password: true, totp_enabled: true, passkey_count: 2 });
const off = user({ id: 'u3', display_name: 'Dee Off', username: 'dee', status: 'disabled', passkey_count: 0 });
const pend = user({ id: 'u4', display_name: 'Pia Pending', username: 'pia', status: 'pending', passkey_count: 0 });
const invites = [
  { id: 'i1', role: 'operator', email: 'new@ops.example.com', status: 'pending', created_at: '2026-12-06T00:00:00Z', expires_at: '2026-12-08T00:00:00Z' },
  { id: 'i2', role: 'viewer', email: null, status: 'claimed', claimed_by: 'pia', created_at: '2026-12-06T00:00:00Z', expires_at: '2026-12-08T00:00:00Z' },
  { id: 'i3', role: 'viewer', email: 'old@ops.example.com', status: 'expired', claimed_by: 'zed', created_at: '2026-12-01T00:00:00Z', expires_at: '2026-12-03T00:00:00Z' }
];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
const fetchMock = vi.fn<typeof fetch>();
const calls = () => fetchMock.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}`);
const bodyOf = (route: string) => {
  const hit = fetchMock.mock.calls.find(([url, init]) => `${init?.method ?? 'GET'} ${String(url)}` === route);
  return JSON.parse(String(hit?.[1]?.body));
};

function signInAs(role: string) {
  session.value = {
    csrf_token: 'csrf',
    has_password: false,
    passkey_count: 1,
    recovery_codes_left: 10,
    totp_enabled: false,
    user: { id: 'u1', username: 'owen', display_name: 'Owen Owner', role }
  } as typeof session.value;
  session.csrf = 'csrf';
  session.loaded = true;
}

function serve(extra: Record<string, () => Response> = {}) {
  fetchMock.mockImplementation(async (url, init) => {
    const route = `${init?.method ?? 'GET'} ${String(url)}`;
    if (extra[route]) return extra[route]();
    if (route === 'GET /api/users') return json(200, [me, ops, off, pend]);
    if (route === 'GET /api/invites') return json(200, invites);
    throw new Error(`unexpected ${route}`);
  });
}

const rowOf = (name: string) => screen.getByText(name, { selector: 'strong' }).closest('tr') as HTMLElement;
async function openMenu(name: string) {
  await fireEvent.click(screen.getByRole('button', { name: en['users.menu.open'].replace('{name}', name) }));
}

/** The open actions menu of a user: a labelled group of plain buttons (a disclosure, not an ARIA menu). */
const menuOf = (name: string) =>
  within(screen.getByLabelText(en['users.menu.open'].replace('{name}', name), { selector: '[role="group"]' }));
/** An action in the open menu. jsdom hides `popover` elements (and cannot show them), so these queries say `hidden`. */
const menuItem = (name: string) => screen.getByRole('button', { name, hidden: true });
const noMenuItem = (name: string) => screen.queryByRole('button', { name, hidden: true });

describe('users page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
  });

  it('renders members and invites with status chips', async () => {
    signInAs('owner');
    serve();
    render(Page);
    await screen.findByText('Pat Ops');

    const you = within(rowOf('Owen Owner'));
    expect(you.getByText(en['users.status.you'])).toBeVisible();
    expect(you.getByRole('combobox')).toHaveValue('owner');
    const pat = within(rowOf('Pat Ops'));
    expect(pat.getByText('pat@ops.example.com')).toBeVisible();
    expect(pat.getByText(en['users.methods.both'])).toBeVisible();
    expect(within(rowOf('Dee Off')).getByText(en['users.status.disabled'])).toBeVisible();
    expect(within(rowOf('Dee Off')).getByText(en['users.methods.none'])).toBeVisible();
    const pia = within(rowOf('Pia Pending'));
    expect(pia.getByText(en['users.status.pending'])).toBeVisible();
    expect(pia.getByRole('combobox')).toBeDisabled();

    const table = screen.getByRole('table', { name: en['users.invites.list'] });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(within(rows[0]).getByText(en['users.invites.status.pending'])).toBeVisible();
    expect(within(rows[1]).getByText(en['users.invites.status.claimed'])).toBeVisible();
    // An expired invite that was claimed still offers Revoke (it frees the username).
    expect(within(rows[2]).getByText(en['users.invites.status.expired'])).toBeVisible();
    expect(within(rows[2]).getByRole('button', { name: /Revoke/ })).toBeEnabled();
  });

  it('the sessions link is named with the count it shows', async () => {
    signInAs('owner');
    serve();
    render(Page);
    await screen.findByText('Pat Ops');
    const link = within(rowOf('Owen Owner')).getByRole('button', { name: /View sessions for Owen Owner/ });
    // WCAG 2.5.3: the visible text is part of the accessible name.
    expect(link.textContent?.trim()).toBe(String(me.live_sessions));
    expect(link).toHaveAccessibleName(
      en['users.sessions.view'].replace('{name}', 'Owen Owner').replace('{n}', String(me.live_sessions))
    );
  });

  it('keeps the new role and shows the reload error when only the reload fails', async () => {
    signInAs('owner');
    let patched = false;
    fetchMock.mockImplementation(async (url, init) => {
      const route = `${init?.method ?? 'GET'} ${String(url)}`;
      if (route === 'PATCH /api/users/u2') {
        patched = true;
        return json(200, { ...ops, role: 'viewer' });
      }
      if (route === 'GET /api/users') return patched ? json(500, { error: 'internal', message: '' }) : json(200, [me, ops, off, pend]);
      if (route === 'GET /api/invites') return json(200, invites);
      throw new Error(`unexpected ${route}`);
    });
    render(Page);
    await screen.findByText('Pat Ops');
    const select = within(rowOf('Pat Ops')).getByRole('combobox');
    await fireEvent.change(select, { target: { value: 'viewer' } });
    expect(await screen.findByRole('alert')).toHaveTextContent(en['users.error.load']);
    expect(within(rowOf('Pat Ops')).getByRole('combobox')).toHaveValue('viewer');
  });

  it('revoking an invite sends DELETE and reloads', async () => {
    signInAs('owner');
    serve({ 'DELETE /api/invites/i3': () => new Response(null, { status: 204 }) });
    render(Page);
    await screen.findByText('Pat Ops');
    await fireEvent.click(screen.getByRole('button', { name: en['users.invites.revoke.label'].replace('{who}', 'old@ops.example.com') }));
    await waitFor(() => expect(calls()).toContain('DELETE /api/invites/i3'));
    await waitFor(() => expect(calls().filter((c) => c === 'GET /api/invites')).toHaveLength(2));
  });

  it('role change sends PATCH and shows last-owner message on 409', async () => {
    signInAs('owner');
    serve({
      'PATCH /api/users/u2': () => json(409, { error: 'conflict', message: 'There must be at least one owner.' })
    });
    render(Page);
    await screen.findByText('Pat Ops');
    const select = within(rowOf('Pat Ops')).getByRole('combobox');
    await fireEvent.change(select, { target: { value: 'viewer' } });
    expect(await screen.findByText('There must be at least one owner.')).toBeVisible();
    expect(bodyOf('PATCH /api/users/u2')).toEqual({ role: 'viewer' });
    await waitFor(() => expect(select).toHaveValue('operator'));
  });

  it('no disable or remove actions on own row', async () => {
    signInAs('owner');
    serve();
    render(Page);
    await screen.findByText('Pat Ops');
    await openMenu('Owen Owner');
    expect(menuOf('Owen Owner').queryAllByRole('button', { hidden: true })).toHaveLength(0);
    await openMenu('Owen Owner'); // close
    await openMenu('Pat Ops');
    const items = menuOf('Pat Ops').getAllByRole('button', { hidden: true });
    expect(items).toHaveLength(3);
    expect(items[0]).toHaveAccessibleName(en['users.action.signOut']);
    expect(items[1]).toHaveAccessibleName(en['users.action.disable']);
    expect(items[2]).toHaveAccessibleName(en['users.action.remove']);
  });

  it('pending users have no disable action and disabled users can be enabled', async () => {
    signInAs('owner');
    serve({ 'PATCH /api/users/u3': () => json(200, { ...off, status: 'active' }) });
    render(Page);
    await screen.findByText('Pat Ops');
    await openMenu('Pia Pending');
    expect(noMenuItem(en['users.action.disable'])).toBeNull();
    expect(noMenuItem(en['users.action.enable'])).toBeNull();
    await openMenu('Pia Pending');
    await openMenu('Dee Off');
    await fireEvent.click(menuItem(en['users.action.enable']));
    await waitFor(() => expect(bodyOf('PATCH /api/users/u3')).toEqual({ disabled: false }));
  });

  it('own role change reloads the session and leaves when no longer owner', async () => {
    signInAs('owner');
    serve({
      'PATCH /api/users/u1': () => json(200, { ...me, role: 'operator' }),
      'GET /api/session': () =>
        json(200, {
          csrf_token: 'rotated',
          has_password: false,
          passkey_count: 1,
          recovery_codes_left: 10,
          totp_enabled: false,
          user: { id: 'u1', username: 'owen', display_name: 'Owen Owner', role: 'operator' }
        })
    });
    render(Page);
    await screen.findByText('Pat Ops');
    await fireEvent.change(within(rowOf('Owen Owner')).getByRole('combobox'), { target: { value: 'operator' } });
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(calls().indexOf('GET /api/session')).toBeGreaterThan(calls().indexOf('PATCH /api/users/u1'));
    expect(session.csrf).toBe('rotated');
  });

  it('remove asks for typed username', async () => {
    signInAs('owner');
    serve({ 'DELETE /api/users/u2': () => new Response(null, { status: 204 }) });
    render(Page);
    await screen.findByText('Pat Ops');
    await openMenu('Pat Ops');
    await fireEvent.click(menuItem(en['users.action.remove']));
    const confirm = screen.getByRole('button', { name: en['typed.confirm'] });
    expect(confirm).toBeDisabled();
    expect(calls()).not.toContain('DELETE /api/users/u2');
    await fireEvent.input(screen.getByLabelText(en['users.remove.label'].replace('{username}', 'pat')), { target: { value: 'pat' } });
    await fireEvent.click(confirm);
    await waitFor(() => expect(calls()).toContain('DELETE /api/users/u2'));
  });

  it('sign out everywhere calls the sessions endpoint', async () => {
    signInAs('owner');
    serve({ 'DELETE /api/users/u2/sessions': () => new Response(null, { status: 204 }) });
    render(Page);
    await screen.findByText('Pat Ops');
    await openMenu('Pat Ops');
    await fireEvent.click(menuItem(en['users.action.signOut']));
    expect(await screen.findByText(en['users.signedOut'].replace('{name}', 'Pat Ops'))).toBeVisible();
  });

  it('non-owner is redirected', async () => {
    signInAs('viewer');
    render(Page);
    await waitFor(() => expect(goto).toHaveBeenCalledWith('/'));
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
