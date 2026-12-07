<script lang="ts">
  const uid = $props.id();
  const gid = `b-mark-${uid}`;
</script>

<svg class="b-mark" viewBox="0 0 32 32" aria-hidden="true">
  <defs>
    <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
      <stop class="s0" offset="0" />
      <stop class="s1" offset="1" />
    </linearGradient>
  </defs>
  <rect width="32" height="32" rx="9" fill="url(#{gid})" />
  <rect class="on" x="7" y="8" width="18" height="6" rx="2.2" />
  <rect class="on dim" x="7" y="18" width="18" height="6" rx="2.2" />
  <circle class="dot" cx="11" cy="11" r="1.1" />
  <circle class="dot" cx="11" cy="21" r="1.1" />
</svg>

<style>
  .b-mark {
    width: 32px;
    height: 32px;
  }
  .s0 {
    stop-color: var(--b-accent-strong);
  }
  .s1 {
    stop-color: var(--b-accent);
  }
  .on {
    fill: var(--b-on-accent);
  }
  .dim {
    opacity: 0.6;
  }
  .dot {
    fill: var(--b-accent);
  }
</style>
