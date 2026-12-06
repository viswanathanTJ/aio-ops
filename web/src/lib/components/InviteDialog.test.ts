import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { clearSession, setCsrf } from '#lib/auth/session.svelte.ts';
import { en } from '#lib/i18n/en.ts';
import InviteDialog from './InviteDialog.svelte';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
const fetchMock = vi.fn<typeof fetch>();
const created = {
  id: 'i1',
  role: 'viewer',
  link: 'https://ops.example.com/invite#token',
  expires_at: '2026-12-08T00:00:00Z'
};

describe('InviteDialog', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    setCsrf('c1');
    fetchMock.mockResolvedValue(json(201, created));
  });

  it('create shows link once with copy', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    const oncreated = vi.fn();
    render(InviteDialog, { oncreated, onclose: vi.fn() });
    expect(screen.getByText(en['invite.role.operator.hint'])).toBeVisible();
    expect(screen.getByText(en['invite.role.viewer.hint'])).toBeVisible();
    await fireEvent.click(screen.getByLabelText(new RegExp(en['invite.role.viewer'])));
    await fireEvent.click(screen.getByRole('button', { name: en['invite.create'] }));

    const link = (await screen.findByLabelText(en['invite.link'])) as HTMLInputElement;
    expect(link).toHaveValue(created.link);
    expect(link).toHaveAttribute('readonly');
    expect(screen.getByText(en['invite.once'])).toBeVisible();
    expect(oncreated).toHaveBeenCalledOnce();
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ role: 'viewer' });

    await fireEvent.click(screen.getByRole('button', { name: en['invite.copy'] }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(created.link));
    expect(await screen.findByRole('button', { name: en['invite.copied'] })).toBeVisible();
  });

  it('email optional', async () => {
    render(InviteDialog, { oncreated: vi.fn(), onclose: vi.fn() });
    await fireEvent.click(screen.getByRole('button', { name: en['invite.create'] }));
    await screen.findByLabelText(en['invite.link']);
    const empty = JSON.parse(String(fetchMock.mock.calls[0][1]?.body));
    expect(empty).toEqual({ role: 'operator' });
    expect('email' in empty).toBe(false);
  });

  it('sends the email when given', async () => {
    render(InviteDialog, { oncreated: vi.fn(), onclose: vi.fn() });
    await fireEvent.input(screen.getByLabelText(en['invite.email']), { target: { value: ' new@ops.example.com ' } });
    await fireEvent.click(screen.getByRole('button', { name: en['invite.create'] }));
    await screen.findByLabelText(en['invite.link']);
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ role: 'operator', email: 'new@ops.example.com' });
  });
});
