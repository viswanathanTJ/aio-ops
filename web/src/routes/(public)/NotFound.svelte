<script lang="ts">
  import { t } from '#lib/i18n/en.ts';
</script>

<!-- What /setup shows for a missing, expired or used link: nothing that says which. -->
<div class="not-found">
  <h1>{t('error.notFound.title')}</h1>
  <p class="muted">{t('error.notFound.body')}</p>
</div>

<style>
  h1 {
    margin: 0 0 6px;
    font-size: 28px;
    font-weight: 400;
  }
  p {
    margin: 0;
  }
</style>
