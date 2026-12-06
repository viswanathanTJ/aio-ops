import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Banner from './Banner.svelte';

describe('Banner', () => {
  it('announces errors with role="alert"', () => {
    render(Banner, { kind: 'error', message: 'Something broke' });
    expect(screen.getByRole('alert')).toHaveTextContent('Something broke');
  });

  it('announces warnings with role="status"', () => {
    render(Banner, { kind: 'warning', message: 'Heads up' });
    expect(screen.getByRole('status')).toHaveTextContent('Heads up');
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
