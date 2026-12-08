// Owned by M1 observe (contracts §h). Other lanes: do not edit.
// Keys must start with `observe.`.
export const observe = {
  // Navigation and page titles
  'observe.nav.metrics': 'Metrics',
  'observe.overview.title': 'Overview',
  'observe.metrics.title': 'Metrics',

  // Live refresh
  'observe.live.paused': 'Live updates paused. Click to resume.',
  'observe.live.resume': 'Resume',
  'observe.live.refreshes': 'Refreshes every 10 s while this tab is visible',
  'observe.live.backgroundHint': 'Background refresh never extends your session',
  'observe.live.autoRefresh': 'Auto-refresh 10 s · paused when the tab is hidden',

  // Durations and relative times
  'observe.dur.min': '{n} min',
  'observe.dur.hours': '{n} h',
  'observe.dur.day': '1 day',
  'observe.dur.days': '{n} days',
  'observe.dur.months': '~{n} mo',
  'observe.ago.now': 'just now',
  'observe.ago.min': '{n} min ago',
  'observe.ago.hours': '{n} h ago',
  'observe.ago.day': '1 day ago',
  'observe.ago.days': '{n} days ago',

  // Time range and resolution
  'observe.range.label': 'Time range',
  'observe.range.1h': '1h',
  'observe.range.24h': '24h',
  'observe.range.7d': '7d',
  'observe.range.30d': '30d',
  'observe.res.raw': '10 s samples',
  'observe.res.m1': '1 min',
  'observe.res.h1': '1 h',

  // Charts
  'observe.chart.summary': '{label}: min {min}, avg {avg}, max {max}',
  'observe.chart.noData': '{label}: no data',
  'observe.chart.cpuPct': 'CPU %',
  'observe.chart.memPct': 'Memory %',
  'observe.chart.in': 'in',
  'observe.chart.out': 'out',
  'observe.chart.read': 'read',
  'observe.chart.write': 'write',
  'observe.chart.used': 'used',
  'observe.chart.cache': 'cache',
  'observe.chart.spark': '{label}, last hour',

  // Overview
  'observe.overview.morning': 'Good morning',
  'observe.overview.afternoon': 'Good afternoon',
  'observe.overview.evening': 'Good evening',
  'observe.overview.vcpu': '{n} vCPU',
  'observe.overview.user': '1 user logged in',
  'observe.overview.users': '{n} users logged in',
  'observe.overview.update': '1 update pending',
  'observe.overview.updates': '{n} updates pending',
  'observe.overview.reboot': 'reboot required',
  'observe.overview.resources': 'Resources',
  'observe.overview.unavailable': 'Unavailable',
  'observe.overview.up': 'up {when}',

  // Overview tiles
  'observe.tile.cpu': 'CPU',
  'observe.tile.memory': 'Memory',
  'observe.tile.disk': 'Disk {mount}',
  'observe.tile.network': 'Network',
  'observe.tile.load': 'load {one} · {five} · {fifteen}',
  'observe.tile.cache': 'cache {size}',
  'observe.tile.swap': 'swap {size} used',
  'observe.tile.growth': '+{size} / week',
  'observe.tile.fullIn': 'full in {when}',
  'observe.tile.netSub': '↓ {rx} · ↑ {tx}',
  'observe.tile.month': '{size} this month',

  // Recent activity
  'observe.activity.title': 'Recent activity',
  'observe.activity.auditLink': 'Audit log',
  'observe.activity.event': 'event {kind}',
  'observe.activity.audit': 'audit {action}',
  'observe.activity.empty': 'No recent activity',
  'observe.kind.agent.down': 'Agent down',
  'observe.kind.self.resource_guard': 'Memory guard active',
  'observe.kind.metrics.series_limit': 'Too many metric series',

  // Metrics page
  'observe.metrics.target': 'Host',
  'observe.metrics.targetLabel': 'Show metrics for',
  'observe.metrics.resolution': 'Resolution: {res}',
  'observe.metrics.unavailable': 'Unavailable',
  'observe.metrics.cpu': 'CPU',
  'observe.metrics.memory': 'Memory',
  'observe.metrics.network': 'Network',
  'observe.metrics.diskio': 'Disk I/O',
  'observe.metrics.cpuCaption': 'avg {avg} · p95 {p95} · max {max}',
  'observe.metrics.memCaption': '{used} · cache {cache}',
  'observe.metrics.ioCaption': 'read {read} · write {write}',

  // Disk usage
  'observe.disk.title': 'Disk usage',
  'observe.disk.mount': 'Mount',
  'observe.disk.used': 'Used',
  'observe.disk.inodes': 'Inodes',
  'observe.disk.fullIn': 'Full in',
  'observe.disk.usedOf': '{pct} used',
  'observe.disk.nearFull': 'Near full',
  'observe.disk.never': 'Not expected',
  'observe.disk.empty': 'No disks reported yet',

  // Top consumers
  'observe.top.title': 'Top consumers',
  'observe.top.byLabel': 'Sort by',
  'observe.top.cpu': 'CPU',
  'observe.top.mem': 'Memory',
  'observe.top.net': 'Net',
  'observe.top.name': 'Name',
  'observe.top.value': 'Now',
  'observe.top.trend': 'Trend (24h)',

  // Retention
  'observe.retention.title': 'Keep metrics',
  'observe.retention.raw': '10 s samples (hours)',
  'observe.retention.m1': '1 minute averages (days)',
  'observe.retention.h1': '1 hour averages (days)',
  'observe.retention.hint': '{min} to {max}',
  'observe.retention.range': 'Enter a whole number from {min} to {max}',
  'observe.retention.save': 'Save',
  'observe.retention.saved': 'Metrics retention saved',
  'observe.retention.loading': 'Loading',
  'observe.retention.failed': 'Could not save. Try again.',
  'observe.retention.loadFailed': 'Could not load the current settings.'
} as const;
