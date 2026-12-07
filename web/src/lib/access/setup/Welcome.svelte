<script lang="ts">
  import { Button } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import Illustration from './Illustration.svelte';

  const p: { onstart: () => void } = $props();
</script>

<Illustration />
<StepHead title={t('access.setup.welcome.title')} sub={t('access.setup.welcome.sub')} xl />
<Button onclick={p.onstart}>{t('access.setup.welcome.cta')}<Icon name="arrow_forward" /></Button>
