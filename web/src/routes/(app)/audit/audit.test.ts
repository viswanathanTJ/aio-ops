import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('#lib/download.ts', () => ({ saveBlob: vi.fn() }));

import { clearSession, session } from '#lib/auth/session.svelte.ts';
import { saveBlob } from '#lib/download.ts';
import { en } from '#lib/i18n/en.ts';
import Page from './+page.svelte';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const entry = (seq: number, over: Record<string, unknown> = {}) => ({
  seq,
  ts: '2026-12-06T10:00:00.000000Z',
  actor_kind: 'user',
  actor_id: 'u1',
  actor_name: 'owen',
  ip: '203.0.113.5',
  user_agent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36',
  action: 'allowlist.added',
  target: '10.0.0.0/8',
  target_name: null,
  summary: { cidr: '10.0.0.0/8' },
  result: 'ok',
  prev_hash: 'aa',
  hash: `hash-of-${seq}`,
  ...over
});
const okVerify = { ok: true, checked: 42, retention_days: 365, anchor_seq: null, first_bad_seq: null };

const fetchMock = vi.fn<typeof fetch>();
const urls = () => fetchMock.mock.calls.map(([url]) => String(url));

function serve(opts: { verify?: unknown; pages?: Record<string, unknown> } = {}) {
  fetchMock.mockImplementation(async (url) => {
    const u = String(url);
    if (u === '/api/audit/verify') return json(200, opts.verify ?? okVerify);
    if (u.startsWith('/api/audit')) {
      const page = opts.pages?.[u] ?? { entries: [entry(2), entry(1)], next_cursor: null };
      return json(200, page);
    }
    throw new Error(`unexpected ${u}`);
  });
}

describe('audit page', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.stubGlobal('fetch', fetchMock);
    clearSession();
    session.csrf = 'csrf';
  });

  it('verify ok banner names the retention anchor when entries were pruned', async () => {
    serve({ verify: { ...okVerify, anchor_seq: 12 } });
    render(Page);
    const banner = await screen.findByRole('status');
    await waitFor(() => expect(banner.textContent).toContain(en['audit.verify.anchor'].replace('{seq}', '12')));
  });

  it('verify ok banner shows count and retention', async () => {
    serve();
    render(Page);
    const banner = await screen.findByRole('status');
    await waitFor(() => expect(banner.textContent).toContain(en['audit.verify.ok'].replace('{n}', '42').replace('{days}', '365')));
    expect(screen.getByRole('button', { name: en['audit.verify.run'] })).toBeVisible();
  });

  it('broken chain banner shows seq with role alert', async () => {
    serve({ verify: { ...okVerify, ok: false, first_bad_seq: 7 } });
    render(Page);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(en['audit.verify.broken'].replace('{seq}', '7'));
  });

  it('a failed verify offers Verify chain again, and a good answer clears it', async () => {
    let verifyCalls = 0;
    fetchMock.mockImplementation(async (url) => {
      const u = String(url);
      if (u === '/api/audit/verify') {
        verifyCalls++;
        return verifyCalls === 1 ? json(500, { error: 'internal', message: '' }) : json(200, okVerify);
      }
      return json(200, { entries: [entry(1)], next_cursor: null });
    });
    render(Page);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(en['audit.verify.failed']);
    await fireEvent.click(within(alert).getByRole('button', { name: en['audit.verify.run'] }));
    await waitFor(() => expect(screen.getByRole('status').textContent).toContain(en['audit.verify.ok'].replace('{n}', '42').replace('{days}', '365')));
    expect(screen.queryByText(en['audit.verify.failed'])).toBeNull();
  });

  it('category chips build the action query', async () => {
    serve();
    render(Page);
    await screen.findByRole('table');
    await fireEvent.click(screen.getByRole('button', { name: en['audit.cat.signin'] }));
    await fireEvent.click(screen.getByRole('button', { name: en['audit.cat.users'] }));
    await waitFor(() => expect(urls()).toContain('/api/audit?action=auth,user,invite'));
    expect(screen.getByRole('button', { name: en['audit.cat.signin'] })).toHaveAttribute('aria-pressed', 'true');
  });

  it('actor and range filters are sent', async () => {
    serve();
    render(Page);
    await screen.findByRole('table');
    await fireEvent.input(screen.getByLabelText(en['audit.actor']), { target: { value: 'owen' } });
    await fireEvent.change(screen.getByLabelText(en['audit.actor']));
    await waitFor(() => expect(urls().some((u) => u.startsWith('/api/audit?actor=owen'))).toBe(true));
    await fireEvent.change(screen.getByLabelText(en['audit.range']), { target: { value: '7d' } });
    await waitFor(() => expect(urls().some((u) => /^\/api\/audit\?actor=owen&from=\d{4}-/.test(u))).toBe(true));
  });

  it('load more appends with cursor', async () => {
    serve({
      pages: {
        '/api/audit': { entries: [entry(3), entry(2)], next_cursor: 2 },
        '/api/audit?cursor=2': { entries: [entry(1)], next_cursor: null }
      }
    });
    render(Page);
    await screen.findByRole('table');
    expect(screen.getAllByRole('row')).toHaveLength(3);
    await fireEvent.click(screen.getByRole('button', { name: en['audit.more'] }));
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(4));
    expect(screen.queryByRole('button', { name: en['audit.more'] })).toBeNull();
  });

  it('export calls apiDownload with filters and saves', async () => {
    fetchMock.mockImplementation(async (url) => {
      const u = String(url);
      if (u === '/api/audit/verify') return json(200, okVerify);
      if (u.startsWith('/api/audit/export')) {
        return new Response('seq\r\n', { status: 200, headers: { 'content-disposition': 'attachment; filename="aio-ops-audit-20261206T100000Z.csv"' } });
      }
      return json(200, { entries: [entry(1)], next_cursor: null });
    });
    render(Page);
    await screen.findByRole('table');
    await fireEvent.click(screen.getByRole('button', { name: en['audit.cat.signin'] }));
    await fireEvent.click(screen.getByRole('button', { name: en['audit.export.csv'] }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    expect(urls()).toContain('/api/audit/export?format=csv&action=auth');
    expect(vi.mocked(saveBlob).mock.calls[0][1]).toBe('aio-ops-audit-20261206T100000Z.csv');
  });

  it('row expands to show summary and hash', async () => {
    serve();
    render(Page);
    await screen.findByRole('table');
    expect(screen.queryByText('hash-of-2')).toBeNull();
    const label = en['audit.action.allowlist.added'];
    const toggle = screen.getAllByRole('button', { name: new RegExp(`^Show details of ${label}`) })[0];
    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const detail = document.getElementById('audit-detail-2') as HTMLElement;
    expect(within(detail).getByText('hash-of-2')).toBeVisible();
    expect(detail.textContent).toContain('"cidr": "10.0.0.0/8"');
  });

  it('shows the actor kind when the account is gone and the action label', async () => {
    serve({ pages: { '/api/audit': { entries: [entry(1, { actor_kind: 'cli', actor_name: null, actor_id: null, action: 'passkey.renamed' })], next_cursor: null } } });
    render(Page);
    const table = await screen.findByRole('table');
    expect(within(table).getByText('cli')).toBeVisible();
    expect(within(table).getByText(en['audit.action.passkey.renamed'])).toBeVisible();
  });
});
