import { render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';


import { clearSession, session } from '#lib/auth/session.svelte.ts';
import AppShell from './AppShell.svelte';

const body = createRawSnippet(() => ({ render: () => '<p>Page body</p>' }));

describe('AppShell', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ entries: [], your_ip: '203.0.113.5', scope: 'panel' }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      })
    );
    clearSession();
    session.value = { user: { id: 'u1', username: 'ada', display_name: 'Ada', role: 'owner' } } as typeof session.value;
  });

  it('no_allowlist_empty_banner', async () => {
    render(AppShell, { title: 'Dashboard', children: body });
    expect(await screen.findByText('Page body')).toBeVisible();
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText(/No IP allowlist is set/)).toBeNull();
    expect(fetchMock.mock.calls.map(([url]) => String(url))).not.toContain('/api/allowlist');
  });
});
