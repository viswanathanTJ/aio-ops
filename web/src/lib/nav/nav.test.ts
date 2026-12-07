import { describe, expect, it } from 'vitest';
import { navItems } from './index';

describe('nav registry', () => {
  it('has the four core items with their order values, in relative order', () => {
    const core = navItems.filter((i) => ['nav.dashboard', 'nav.users', 'nav.security', 'nav.audit'].includes(i.label));
    expect(core.map((i) => [i.order, i.label])).toEqual([
      [0, 'nav.dashboard'],
      [900, 'nav.users'],
      [910, 'nav.security'],
      [920, 'nav.audit']
    ]);
  });

  it('has unique order values', () => {
    const orders = navItems.map((i) => i.order);
    expect(new Set(orders).size).toBe(orders.length);
  });

  it('is sorted by order', () => {
    const orders = navItems.map((i) => i.order);
    expect(orders).toEqual([...orders].sort((a, b) => a - b));
  });
});
