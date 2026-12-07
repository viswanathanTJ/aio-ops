<!-- Rate limited: the retry button waits out the server's Retry-After. -->
<script lang="ts">
  import { Badge, Button } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import type { SigninMachine } from './machine.svelte.ts';

  let { m }: { m: SigninMachine } = $props();
</script>

<StepHead title={t('access.signin.rate.title')} sub={t('access.signin.rate.sub')}>
  <Badge kind="warn" icon="speed" />
</StepHead>
<Button variant="ghost" disabled={m.retryAfterS > 0} onclick={() => m.back()}>
  {m.retryAfterS > 0 ? t('access.signin.rate.retry', { n: m.retryAfterS }) : t('access.signin.rate.retryNow')}
</Button>
