import { items as access } from './access.ts';
import { items as backup } from './backup.ts';
import { items as core } from './core.ts';
import { items as deploy } from './deploy.ts';
import { items as observe } from './observe.ts';
import type { NavItem } from './types.ts';
import { items as vault } from './vault.ts';

export type { NavItem } from './types.ts';

/** Every lane's items, sorted by `order`. */
export const navItems: NavItem[] = [...core, ...observe, ...deploy, ...vault, ...backup, ...access].sort((a, b) => a.order - b.order);
