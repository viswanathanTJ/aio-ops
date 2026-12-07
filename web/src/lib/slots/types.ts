import type { MessageKey } from '#lib/i18n/en.ts';
import type { Component } from 'svelte';

/** What the host page hands to every entry of a surface (the page owner defines the keys). */
export type SlotCtx = Record<string, unknown>;

export type SlotEntry = {
  id: string;
  order: number;
  label?: MessageKey;
  load: () => Promise<{ default: Component }>;
  visible?: (ctx: SlotCtx) => boolean;
};

/** Concatenates lane lists and sorts by `order`. */
export function collect(...lists: SlotEntry[][]): SlotEntry[] {
  return lists.flat().sort((a, b) => a.order - b.order);
}
