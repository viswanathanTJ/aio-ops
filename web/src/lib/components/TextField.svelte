<script lang="ts">
  import { onMount } from 'svelte';

  let {
    label,
    value = $bindable(''),
    type = 'text',
    autocomplete,
    inputmode,
    required = true,
    focusOnMount = false
  }: {
    label: string;
    value?: string;
    type?: 'text' | 'password' | 'email';
    autocomplete?: 'username' | 'name' | 'email' | 'current-password' | 'new-password' | 'one-time-code' | 'off';
    inputmode?: 'numeric' | 'text';
    required?: boolean;
    focusOnMount?: boolean;
  } = $props();

  const id = $props.id();
  let input: HTMLInputElement;

  onMount(() => {
    if (focusOnMount) input.focus();
  });
</script>

<div class="field">
  <label for={id}>{label}</label>
  <input
    {id}
    bind:this={input}
    bind:value
    {type}
    {autocomplete}
    {inputmode}
    {required}
    spellcheck="false"
    autocapitalize="off"
  />
</div>

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  label {
    font-size: var(--fs-label);
    font-weight: 500;
    color: var(--on-surface-variant);
  }
  input {
    height: 48px;
    padding: 0 16px;
    border-radius: var(--r-s);
    border: 1px solid var(--outline);
    background: transparent;
    color: var(--on-surface);
    font: inherit;
    font-size: var(--fs-title);
  }
  input:focus {
    outline: 2px solid var(--primary);
    outline-offset: -1px;
    border-color: var(--primary);
  }
</style>
