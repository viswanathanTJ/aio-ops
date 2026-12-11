// Icons M1a passes as props (MetricTile, Note, Button). The font-subset collector
// (web/scripts/icons-lib.mjs) only sees `icon: '…'` literals, so each is listed here.
export const observeIcons = [
  { icon: 'memory' },
  { icon: 'memory_alt' },
  { icon: 'hard_drive' },
  { icon: 'swap_vert' },
  { icon: 'monitoring' },
  { icon: 'pause_circle' },
  { icon: 'expand_less' },
  { icon: 'expand_more' }
] as const;
