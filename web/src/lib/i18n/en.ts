/** All user-visible strings. Flat keys; call the t function everywhere. Lane files own their own keys. */
import { access } from './en/access.ts';
import { backup } from './en/backup.ts';
import { core } from './en/core.ts';
import { deploy } from './en/deploy.ts';
import { observe } from './en/observe.ts';
import { vault } from './en/vault.ts';

export const en = { ...core, ...observe, ...deploy, ...vault, ...backup, ...access } as const;

export type MessageKey = keyof typeof en;

/** Looks up a string and fills `{name}` placeholders. */
export function t(key: MessageKey, params?: Record<string, string | number>): string {
  const text: string = en[key];
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in params ? String(params[name]) : m));
}
