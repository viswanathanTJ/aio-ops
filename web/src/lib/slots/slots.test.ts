import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import Slot from '../components/Slot.svelte';
import Probe from './Probe.test.svelte';
import type { SlotEntry } from './types';
import { collect } from './types';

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
  return { entries: collect([e('second', 20), e('hidden', 15, () => false), e('first', 10)]) };
});

describe('slot registries', () => {
  it('every scaffold registry is empty', async () => {
    for (const s of ['dashboard', 'container', 'services', 'security']) {
      const m = (await import(`./${s}/index.ts`)) as { entries: SlotEntry[] };
      expect(m.entries).toEqual([]);
    }
  });

  it('an empty registry renders nothing', () => {
    const { container } = render(Slot, { surface: 'security', ctx: {} });
    expect(container.textContent?.trim()).toBe('');
    expect(container.querySelector('[data-slot]')).toBeNull();
  });

  it('collect sorts by order', () => {
    expect(collect([mk('b', 20)], [mk('a', 10)]).map((e) => e.id)).toEqual(['a', 'b']);
  });

  it('renders entries in order, skipping hidden ones, and passes ctx', async () => {
    render(Slot, { surface: 'app', ctx: { who: 'x' } });
    await waitFor(() => expect(screen.getAllByTestId('probe')).toHaveLength(2));
    expect([...document.querySelectorAll('[data-slot]')].map((n) => n.getAttribute('data-slot'))).toEqual([
      'first',
      'second'
    ]);
    expect(screen.getAllByTestId('probe')[0].getAttribute('data-keys')).toBe('who');
  });
});
