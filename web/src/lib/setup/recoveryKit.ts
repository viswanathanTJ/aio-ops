/** The text of the recovery kit the owner downloads at the end of setup. Built in the browser from the codes it was shown. */
export function buildRecoveryKit({ panelUrl, username, codes }: { panelUrl: string; username: string; codes: string[] }): string {
  return [
    'AIO Ops recovery kit',
    '====================',
    '',
    `Panel address: ${panelUrl}`,
    `Username: ${username}`,
    '',
    'Recovery codes (each works once, in place of a passkey or a second factor):',
    ...codes.map((c) => `  ${c}`),
    '',
    'Break-glass (run as root over SSH)',
    '----------------------------------',
    'If your address is not on the IP allowlist any more:',
    '  sudo aio-ops allowlist add <your-ip>',
    '',
    'If you lost every passkey (prints a one-time link to enrol a new one):',
    `  sudo aio-ops user reset-passkeys ${username}`,
    '',
    'Keep this file offline. Anyone holding it can use your recovery codes.',
    ''
  ].join('\n');
}

export const KIT_FILENAME = 'aio-ops-recovery-kit.txt';

/** Saves `text` through a temporary download link. */
export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
