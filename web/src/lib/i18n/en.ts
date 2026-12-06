/** All user-visible strings. Flat keys; call the t function everywhere. */
export const en = {
  'app.name': 'AIO Ops',
  'app.version': 'Version {version}',
  'nav.label': 'Main navigation',
  'nav.dashboard': 'Dashboard',
  'topbar.agent.up': 'Agent running',
  'topbar.agent.down': 'Agent not running',
  'topbar.agent.mismatch': 'Agent version mismatch',
  'theme.toggle.toLight': 'Switch to light theme',
  'theme.toggle.toDark': 'Switch to dark theme',
  'dashboard.title': 'Dashboard',
  'dashboard.loading': 'Loading…',
  'dashboard.host.title': 'Host',
  'dashboard.host.hostname': 'Hostname',
  'dashboard.host.os': 'Operating system',
  'dashboard.host.kernel': 'Kernel',
  'dashboard.host.arch': 'Architecture',
  'dashboard.host.uptime': 'Uptime',
  'dashboard.agentDown': "The agent isn't running. Host details are unavailable.",
  'dashboard.agentMismatch': 'The agent version does not match the server. Host details are unavailable.',
  'dashboard.unreachable': "The server isn't reachable. Try again in a moment.",
  'duration.days': '{n}d',
  'duration.hours': '{n}h',
  'duration.minutes': '{n}m'
} as const;

export type MessageKey = keyof typeof en;

/** Looks up a string and fills `{name}` placeholders. */
export function t(key: MessageKey, params?: Record<string, string | number>): string {
  const text: string = en[key];
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in params ? String(params[name]) : m));
}
