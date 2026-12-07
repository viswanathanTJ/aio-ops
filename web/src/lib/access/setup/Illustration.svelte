<!-- Welcome art: a server protected by a shield. Decorative; colours follow the theme through presentation attributes. -->
<script lang="ts">
  const uid = $props.id();
  const glow = `${uid}-glow`;
  const shield = `${uid}-shield`;
</script>

<svg class="art" viewBox="0 0 320 180" aria-hidden="true" focusable="false">
  <defs>
    <radialGradient id={glow} cx=".5" cy=".5" r=".5">
      <stop offset="0" stop-color="var(--b-accent)" stop-opacity=".35" />
      <stop offset="1" stop-color="var(--b-accent)" stop-opacity="0" />
    </radialGradient>
    <linearGradient id={shield} x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="var(--b-accent-strong)" />
      <stop offset="1" stop-color="var(--b-accent)" />
    </linearGradient>
  </defs>
  <ellipse cx="160" cy="95" rx="140" ry="80" fill="url(#{glow})" />
  <rect x="72" y="40" width="130" height="44" rx="12" fill="var(--b-card-2)" stroke="var(--b-line)" />
  <rect x="72" y="92" width="130" height="44" rx="12" fill="var(--b-card-2)" stroke="var(--b-line)" />
  <circle cx="92" cy="62" r="4.5" fill="var(--b-ok)" />
  <rect x="108" y="58" width="60" height="8" rx="4" fill="var(--b-line)" />
  <circle cx="92" cy="114" r="4.5" fill="var(--b-ok)" />
  <rect x="108" y="110" width="44" height="8" rx="4" fill="var(--b-line)" />
  <path d="M222 52l42 14v32c0 26-18 44-42 54-24-10-42-28-42-54V66z" fill="url(#{shield})" />
  <path
    d="M204 104l13 13 24-26"
    fill="none"
    stroke="var(--b-on-accent)"
    stroke-width="7"
    stroke-linecap="round"
    stroke-linejoin="round"
  />
  <circle cx="52" cy="40" r="3" fill="var(--b-accent)" opacity=".6" />
  <circle cx="276" cy="30" r="4" fill="var(--b-accent)" opacity=".4" />
  <circle cx="40" cy="128" r="4" fill="var(--b-accent)" opacity=".35" />
</svg>

<style>
  .art {
    display: block;
    width: 100%;
    max-height: 170px;
    animation: b-float calc(var(--dur-4) * 12) ease-in-out infinite;
  }
</style>
