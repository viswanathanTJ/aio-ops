import type { RouteId } from '$app/types';
import type { MessageKey } from '#lib/i18n/en.ts';

export type NavItem = { order: number; href: RouteId; label: MessageKey; icon: string; ownerOnly?: boolean };
