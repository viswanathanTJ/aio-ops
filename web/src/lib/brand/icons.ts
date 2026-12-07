// Icons passed to brand components as props are invisible to the font-subset
// collector (web/scripts/icons-lib.mjs), which only recognises literal icon
// names in markup and `icon: '…'` object literals. Listing them here as
// `icon: '…'` literals puts them in the subset (spec 12.2).
export const brandIcons = [
  { icon: 'fingerprint' },
  { icon: 'passkey' },
  { icon: 'public_off' },
  { icon: 'content_copy' },
  { icon: 'send' },
  { icon: 'mark_email_unread' },
  { icon: 'verified_user' },
  { icon: 'visibility' },
  { icon: 'lock_clock' },
  { icon: 'speed' },
  { icon: 'safety_check' },
  { icon: 'password' },
  { icon: 'progress_activity' },
  { icon: 'contrast' },
  { icon: 'download' },
  { icon: 'arrow_forward' },
  { icon: 'block' },
  { icon: 'schedule' },
  { icon: 'task_alt' },
  { icon: 'shield' },
  { icon: 'menu' },
  { icon: 'close' },
  { icon: 'check_circle' },
  { icon: 'radio_button_unchecked' },
] as const;
