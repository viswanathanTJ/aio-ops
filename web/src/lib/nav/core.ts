// Owned by M1 observe after the scaffold (contracts §h): label change only.
import type { NavItem } from './types.ts';

// Items for later modules live in their lane files; none are shown disabled.
export const items: NavItem[] = [
  { order: 0, href: '/(app)', label: 'nav.dashboard', icon: 'dashboard' },
  { order: 900, href: '/(app)/users', label: 'nav.users', icon: 'group', ownerOnly: true },
  { order: 910, href: '/(app)/security', label: 'nav.security', icon: 'shield_lock', ownerOnly: true },
  { order: 920, href: '/(app)/audit', label: 'nav.audit', icon: 'receipt_long' }
];
