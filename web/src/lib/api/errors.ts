import { en, type MessageKey } from '#lib/i18n/en.ts';
import type { ApiFailure } from './client';

const byCode: Record<string, MessageKey> = {
  locked: 'error.locked',
  rate_limited: 'error.rateLimited',
  ip_blocked: 'error.ipBlocked',
  sudo_required: 'error.sudoRequired',
  forbidden: 'error.forbidden',
  unauthorized: 'error.unauthorized',
  expired: 'error.expired',
  internal: 'error.internal'
};

/** User-facing text for a failed API call. Server messages are shown only for `validation`, `conflict` and `self_block`. */
export function errorText(f: ApiFailure, context?: 'signin'): string {
  // A 401 that ended the session is not "that didn't match": the app is leaving for sign-in.
  if (f.code === 'unauthorized' && context === 'signin' && !f.sessionEnded) return en['error.mismatch'];
  const key = byCode[f.code];
  if (key) return en[key];
  if ((f.code === 'validation' || f.code === 'conflict' || f.code === 'self_block') && f.serverMessage) return f.serverMessage;
  return en['error.internal'];
}
