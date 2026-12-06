import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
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

  it('shows a dismiss button only when given a handler', async () => {
    const ondismiss = vi.fn();
    const first = render(Banner, { kind: 'info', message: '9 recovery codes left', ondismiss });
    await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(ondismiss).toHaveBeenCalledOnce();
    first.unmount();
    render(Banner, { kind: 'info', message: 'No handler' });
    expect(screen.queryByRole('button')).toBeNull();
  });
});
