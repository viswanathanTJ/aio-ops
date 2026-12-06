import { describe, expect, it } from 'vitest';
import { navItems } from './index';

describe('nav registry', () => {
  it('keeps the v0.0.1 order and core order values', () => {
    expect(navItems.map((i) => [i.order, i.href, i.label, i.icon, i.ownerOnly ?? false])).toEqual([
      [0, '/(app)', 'nav.dashboard', 'dashboard', false],
      [900, '/(app)/users', 'nav.users', 'group', true],
      [910, '/(app)/security', 'nav.security', 'shield_lock', true],
      [920, '/(app)/audit', 'nav.audit', 'receipt_long', false]
    ]);
  });

  it('has unique order values, sorted ascending', () => {
    const orders = navItems.map((i) => i.order);
    expect(new Set(orders).size).toBe(orders.length);
    expect(orders).toEqual([...orders].sort((a, b) => a - b));
  });
});
