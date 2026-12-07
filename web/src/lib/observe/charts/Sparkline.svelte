<script lang="ts">
  import { areaPath, linePath, scaleMax, type Point } from './chart.ts';

  const p: { values: (number | null)[]; label: string } = $props();

  // A fixed viewBox stretched to the container; strokes keep their width.
  const W = 100;
  const H = 36;
  const uid = $props.id();
  const points = $derived(p.values.map((v, i): Point => [i, v, null]));
  const max = $derived(scaleMax([points], 'bytes'));
</script>

<svg class="spark" role="img" aria-label={p.label} viewBox="0 0 {W} {H}" width="100%" height={H} preserveAspectRatio="none">
  <defs>
    <linearGradient id="{uid}-g" x1="0" x2="0" y1="0" y2="1">
      <stop class="stop" offset="0" stop-opacity="0.3" />
      <stop class="stop" offset="1" stop-opacity="0" />
    </linearGradient>
  </defs>
  <g class="series">
    <path class="area" d={areaPath(points, W, H, max)} fill="url(#{uid}-g)" />
    <path class="line" d={linePath(points, W, H, max)} vector-effect="non-scaling-stroke" />
  </g>
</svg>

<style>
  .spark {
    display: block;
    overflow: visible;
  }
  .stop {
    stop-color: var(--b-accent);
  }
  .line {
    fill: none;
    stroke: var(--b-accent);
    stroke-width: 1.5;
    stroke-linejoin: round;
  }
  .series {
    animation: obs-spark-in var(--dur-4) var(--ease-out) backwards;
  }
  @keyframes obs-spark-in {
    from {
      opacity: 0;
    }
  }
</style>
