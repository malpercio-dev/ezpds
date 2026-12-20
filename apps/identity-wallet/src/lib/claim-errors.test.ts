import { describe, it, expect } from 'vitest';
import {
  formatRateLimitMessage,
  formatServerErrorMessage,
  formatHandleRejection,
  formatServerRefusal,
} from './claim-errors';

describe('formatRateLimitMessage', () => {
  it('phrases a sub-minute Retry-After in seconds', () => {
    expect(formatRateLimitMessage('30')).toBe(
      'Your account host is busy right now. Try again in about 30 seconds.',
    );
  });

  it('singularizes one second', () => {
    expect(formatRateLimitMessage('1')).toContain('about 1 second.');
  });

  it('rounds a minute-or-more Retry-After up to whole minutes', () => {
    expect(formatRateLimitMessage('120')).toBe(
      'Your account host is busy right now. Try again in about 2 minutes.',
    );
    // 90s → ceil to 2 minutes
    expect(formatRateLimitMessage('90')).toContain('about 2 minutes.');
    // 60s → 1 minute (singular)
    expect(formatRateLimitMessage('60')).toContain('about 1 minute.');
  });

  it('falls back to a generic wait when Retry-After is absent', () => {
    expect(formatRateLimitMessage(null)).toBe(
      'Your account host is busy right now. Please wait a moment and try again.',
    );
    expect(formatRateLimitMessage('')).toContain('Please wait a moment');
  });

  it('does not over-parse a non-numeric (HTTP-date) Retry-After', () => {
    expect(formatRateLimitMessage('Wed, 21 Oct 2026 07:28:00 GMT')).toBe(
      'Your account host is busy right now. Please try again later.',
    );
  });

  it('never presents a rate limit as a connectivity problem', () => {
    for (const input of ['30', '600', null, '', 'garbage']) {
      expect(formatRateLimitMessage(input).toLowerCase()).not.toContain('connection');
    }
  });
});

describe('formatServerErrorMessage', () => {
  it('shows the server message verbatim behind a short lead', () => {
    expect(formatServerErrorMessage('Handle is required')).toBe(
      'Your account host says: Handle is required',
    );
  });

  it('falls back when the server sent no message', () => {
    expect(formatServerErrorMessage('   ')).toBe('Your account host turned this down.');
    expect(formatServerErrorMessage('')).toBe('Your account host turned this down.');
  });

  it('truncates a non-message body (a proxy HTML page) instead of rendering kilobytes', () => {
    const page = `<html><body>${'x'.repeat(8000)}</body></html>`;
    const rendered = formatServerErrorMessage(page);
    expect(rendered.length).toBeLessThan(300);
    expect(rendered.startsWith('Your account host says: <html>')).toBe(true);
    expect(rendered.endsWith('…')).toBe(true);
  });
});

describe('formatHandleRejection', () => {
  it('shows the server message verbatim behind a short lead', () => {
    expect(formatHandleRejection('handle already taken')).toBe(
      'Your account host says: handle already taken',
    );
  });

  it('falls back when the server sent no message', () => {
    expect(formatHandleRejection('   ')).toBe(
      'Your account host would not accept that handle. Try another.',
    );
    expect(formatHandleRejection('')).toBe(
      'Your account host would not accept that handle. Try another.',
    );
  });

  it('truncates a non-message body instead of rendering kilobytes', () => {
    const page = `<html><body>${'x'.repeat(8000)}</body></html>`;
    const rendered = formatHandleRejection(page);
    expect(rendered.length).toBeLessThan(300);
    expect(rendered.startsWith('Your account host says: <html>')).toBe(true);
    expect(rendered.endsWith('…')).toBe(true);
  });
});

describe('formatServerRefusal', () => {
  it('names the server only when a real HTTP verdict exists', () => {
    expect(formatServerRefusal(500)).toBe(
      'Your account host refused this request (HTTP 500). Please try again.',
    );
  });
});
