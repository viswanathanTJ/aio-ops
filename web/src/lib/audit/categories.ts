import type { MessageKey } from '#lib/i18n/en.ts';

/** The filter chips on the audit screen: each covers the audit actions whose first word is a prefix. */
export const AUDIT_CATEGORIES: { key: MessageKey; icon: string; prefixes: string[] }[] = [
  { key: 'audit.cat.signin', icon: 'login', prefixes: ['auth'] },
  { key: 'audit.cat.account', icon: 'person', prefixes: ['passkey', 'password', 'totp', 'recovery', 'session'] },
  { key: 'audit.cat.users', icon: 'group', prefixes: ['user', 'invite'] },
  { key: 'audit.cat.security', icon: 'shield_lock', prefixes: ['allowlist', 'settings', 'access'] },
  { key: 'audit.cat.setup', icon: 'rocket_launch', prefixes: ['setup'] },
  { key: 'audit.cat.system', icon: 'smart_toy', prefixes: ['system', 'audit'] }
];
