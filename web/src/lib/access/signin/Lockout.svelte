<!-- Too many failed attempts: the server's lock, counted down. -->
<script lang="ts">
  import { Badge, Button } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import { formatClock, type SigninMachine } from './machine.svelte.ts';

  let { m }: { m: SigninMachine } = $props();
</script>

<StepHead title={t('access.signin.lock.title')} sub={t('access.signin.lock.sub', { time: formatClock(m.retryAfterS) })}>
  <Badge kind="warn" icon="lock_clock" />
</StepHead>
<Button variant="ghost" onclick={() => m.back()}>{t('access.signin.back')}</Button>
