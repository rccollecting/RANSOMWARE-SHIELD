import { describe, expect, it } from 'vitest';
import config from '../../next.config';

describe('next.config', () => {
  it('builds a standalone server for the web container image', () => {
    expect(config.output).toBe('standalone');
  });

  it('does not advertise the framework', () => {
    expect(config.poweredByHeader).toBe(false);
  });
});
