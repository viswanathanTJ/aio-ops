import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import Slot from '../components/Slot.svelte';
import Probe from './Probe.test.svelte';
import type { SlotEntry } from './types';
import { collect } from './types';
import { entries as dashboardTop } from './dashboard-top/index.ts';

const mk = (id: string, order: number, visible?: SlotEntry['visible']): SlotEntry => ({
  id,
  order,
  visible,
  load: async () => ({ default: Probe })
});

// `app` carries test entries (out of order, one hidden); every other surface keeps its real, empty registry.
vi.mock('./app/index.ts', async () => {
  const { collect } = await import('./types');
  const probe = (await import('./Probe.test.svelte')).default;
  const e = (id: string, order: number, visible?: SlotEntry['visible']): SlotEntry => ({
    id,
    order,
    visible,
    load: async () => ({ default: probe })
  });
  const bad = (id: string, order: number, over: Partial<SlotEntry>): SlotEntry => ({
    id,
    order,
    load: async () => ({ default: probe }),
    ...over
  });
  return {
    entries: collect([
      e('second', 20),
      e('hidden', 15, () => false),
      e('first', 10),
      bad('rejects', 12, { load: () => Promise.reject(new Error('load failed')) }),
      bad('throws-load', 13, {
        load: () => {
          throw new Error('sync load failure');
        }
      }),
      bad('throws-visible', 14, {
        visible: () => {
          throw new Error('visible failure');
        }
      })
    ])
  };
});

describe('slot registries', () => {
  it('an empty registry renders nothing', () => {
    const { container } = render(Slot, { surface: 'security', ctx: {} });
    expect(container.textContent?.trim()).toBe('');
    expect(container.querySelector('[data-slot]')).toBeNull();
  });

  it('the dashboard-top surface exists and is empty', () => {
    expect(dashboardTop).toEqual([]);
    const { container } = render(Slot, { surface: 'dashboard-top', ctx: { role: 'owner' } });
    expect(container.textContent?.trim()).toBe('');
    expect(container.querySelector('[data-slot]')).toBeNull();
  });

  it('collect sorts by order', () => {
    expect(collect([mk('b', 20)], [mk('a', 10)]).map((e) => e.id)).toEqual(['a', 'b']);
  });

  it('renders entries in order, skipping hidden ones, and passes ctx (failing entries contained)', async () => {
    render(Slot, { surface: 'app', ctx: { who: 'x' } });
    await waitFor(() => expect(screen.getAllByTestId('probe')).toHaveLength(2));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getAllByTestId('probe').map((n) => n.closest('[data-slot]')?.getAttribute('data-slot'))).toEqual([
      'first',
      'second'
    ]);
    expect(screen.getAllByTestId('probe')[0].getAttribute('data-keys')).toBe('who');
  });
});
