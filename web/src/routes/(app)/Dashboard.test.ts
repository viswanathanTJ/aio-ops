import { render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/api/client.ts', () => ({ getHealth: vi.fn(), getHost: vi.fn() }));

import { getHealth, getHost } from '#lib/api/client.ts';
import { resetHealth } from '#lib/health.svelte.ts';
import Page from './+page.svelte';

const host = { hostname: 'box-1', os: 'Linux 6', kernel: '6.1.0', arch: 'x86_64', uptime_s: 93784 };

describe('Dashboard', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    resetHealth();
  });

  it('shows the error banner and no host card when the agent is down', async () => {
    vi.mocked(getHealth).mockResolvedValue({ status: 'ok', version: '0.0.0', agent: 'down' });
    render(Page);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      "The agent isn't running. Host details are unavailable."
    );
    expect(screen.queryByText('Hostname')).toBeNull();
    expect(getHost).not.toHaveBeenCalled();
  });

  it('shows the host card when the agent is up', async () => {
    vi.mocked(getHealth).mockResolvedValue({ status: 'ok', version: '0.0.0', agent: 'up' });
    vi.mocked(getHost).mockResolvedValue(host);
    render(Page);
    expect(await screen.findByText('box-1')).toBeVisible();
    expect(screen.getByText('1d 2h 3m')).toBeVisible();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows the banner when the host call returns null despite an up agent', async () => {
    vi.mocked(getHealth).mockResolvedValue({ status: 'ok', version: '0.0.0', agent: 'up' });
    vi.mocked(getHost).mockResolvedValue(null);
    render(Page);
    await waitFor(() => expect(screen.getByRole('alert')).toBeVisible());
    expect(screen.queryByText('Hostname')).toBeNull();
  });
});
