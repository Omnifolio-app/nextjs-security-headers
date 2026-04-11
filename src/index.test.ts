import { describe, it, expect } from 'vitest';
import {
  buildCSP,
  buildPermissionsPolicy,
  isOriginAllowed,
  generateNonce,
  applySecurityHeaders,
  isApiPath,
} from './index';
import type { SecurityHeadersConfig, CORSConfig } from './index';

// ── buildCSP ─────────────────────────────────────────────────────

describe('buildCSP', () => {
  it('injects nonce into script-src', () => {
    const csp = buildCSP('test-nonce-123');
    expect(csp).toContain("'nonce-test-nonce-123'");
  });

  it('includes default-src self', () => {
    const csp = buildCSP('n');
    expect(csp).toContain("default-src 'self'");
  });

  it('includes upgrade-insecure-requests by default', () => {
    const csp = buildCSP('n');
    expect(csp).toContain('upgrade-insecure-requests');
  });

  it('merges custom script sources', () => {
    const csp = buildCSP('n', {
      scriptSources: ['https://cdn.example.com'],
    });
    expect(csp).toContain('https://cdn.example.com');
  });

  it('merges custom CSP directives', () => {
    const csp = buildCSP('n', {
      csp: {
        connectSrc: ['https://api.example.com'],
      },
    });
    expect(csp).toContain("connect-src 'self' https://api.example.com");
  });

  it('includes report-uri when provided', () => {
    const csp = buildCSP('n', {
      csp: { reportUri: 'https://report.example.com/csp' },
    });
    expect(csp).toContain('report-uri https://report.example.com/csp');
  });

  it('can disable upgrade-insecure-requests', () => {
    const csp = buildCSP('n', {
      csp: { upgradeInsecureRequests: false },
    });
    expect(csp).not.toContain('upgrade-insecure-requests');
  });
});

// ── buildPermissionsPolicy ───────────────────────────────────────

describe('buildPermissionsPolicy', () => {
  it('returns a string of directives', () => {
    const pp = buildPermissionsPolicy();
    expect(pp).toContain('camera=()');
    expect(pp).toContain('microphone=(self)');
    expect(pp).toContain('geolocation=(self)');
  });

  it('allows overrides', () => {
    const pp = buildPermissionsPolicy({ camera: '(self)' });
    expect(pp).toContain('camera=(self)');
  });

  it('adds custom directives', () => {
    const pp = buildPermissionsPolicy({ 'interest-cohort': '()' });
    expect(pp).toContain('interest-cohort=()');
  });
});

// ── isOriginAllowed ──────────────────────────────────────────────

describe('isOriginAllowed', () => {
  const cors: CORSConfig = {
    allowedOrigins: [
      'https://example.com',
      /https:\/\/.*\.example\.com$/,
    ],
  };

  it('matches exact string origin', () => {
    expect(isOriginAllowed('https://example.com', cors)).toBe(true);
  });

  it('matches regex origin', () => {
    expect(isOriginAllowed('https://app.example.com', cors)).toBe(true);
    expect(isOriginAllowed('https://sub.deep.example.com', cors)).toBe(true);
  });

  it('rejects non-matching origin', () => {
    expect(isOriginAllowed('https://evil.com', cors)).toBe(false);
  });

  it('returns false when no config provided', () => {
    expect(isOriginAllowed('https://example.com')).toBe(false);
  });
});

// ── generateNonce ────────────────────────────────────────────────

describe('generateNonce', () => {
  it('returns a non-empty base64 string', () => {
    const nonce = generateNonce();
    expect(nonce).toBeTruthy();
    expect(nonce.length).toBeGreaterThan(10);
  });

  it('generates unique values', () => {
    const a = generateNonce();
    const b = generateNonce();
    expect(a).not.toBe(b);
  });
});

// ── isApiPath ────────────────────────────────────────────────────

describe('isApiPath', () => {
  it('detects /api/ paths with default prefixes', () => {
    expect(isApiPath('/api/users')).toBe(true);
    expect(isApiPath('/api/')).toBe(true);
  });

  it('rejects non-API paths', () => {
    expect(isApiPath('/dashboard')).toBe(false);
    expect(isApiPath('/about')).toBe(false);
  });

  it('uses custom prefixes', () => {
    expect(isApiPath('/v1/data', ['/v1/', '/v2/'])).toBe(true);
    expect(isApiPath('/api/data', ['/v1/', '/v2/'])).toBe(false);
  });
});

// ── applySecurityHeaders ─────────────────────────────────────────

describe('applySecurityHeaders', () => {
  function createHeaders(): Headers {
    return new Headers();
  }

  it('sets X-Content-Type-Options on all requests', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'abc',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    expect(headers.get('X-Content-Type-Options')).toBe('nosniff');
  });

  it('sets CSP header in production for non-API routes', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'test123',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    const csp = headers.get('Content-Security-Policy');
    expect(csp).toBeTruthy();
    expect(csp).toContain("'nonce-test123'");
  });

  it('does not set CSP in dev mode (default cspMode=off)', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'dev',
      isApiRoute: false,
      isDev: true,
      pathname: '/page',
    });
    expect(headers.get('Content-Security-Policy')).toBeNull();
  });

  it('skips CSP for API routes', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'api',
      isApiRoute: true,
      isDev: false,
      pathname: '/api/data',
    });
    expect(headers.get('Content-Security-Policy')).toBeNull();
  });

  it('sets X-Frame-Options for non-API routes', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    expect(headers.get('X-Frame-Options')).toBe('DENY');
  });

  it('respects xFrameOptions override', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
      config: { xFrameOptions: 'SAMEORIGIN' },
    });
    expect(headers.get('X-Frame-Options')).toBe('SAMEORIGIN');
  });

  it('sets HSTS in production', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    const hsts = headers.get('Strict-Transport-Security');
    expect(hsts).toContain('max-age=31536000');
    expect(hsts).toContain('includeSubDomains');
    expect(hsts).toContain('preload');
  });

  it('skips HSTS in dev mode', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: true,
      pathname: '/page',
    });
    expect(headers.get('Strict-Transport-Security')).toBeNull();
  });

  it('sets CORS headers when origin is allowed', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: true,
      isDev: false,
      pathname: '/api/data',
      origin: 'https://app.example.com',
      config: {
        cors: {
          allowedOrigins: ['https://app.example.com'],
        },
      },
    });
    expect(headers.get('Access-Control-Allow-Origin')).toBe('https://app.example.com');
    expect(headers.get('Access-Control-Allow-Credentials')).toBe('true');
  });

  it('does not set CORS headers for disallowed origin', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: true,
      isDev: false,
      pathname: '/api/data',
      origin: 'https://evil.com',
      config: {
        cors: {
          allowedOrigins: ['https://app.example.com'],
        },
      },
    });
    expect(headers.get('Access-Control-Allow-Origin')).toBeNull();
  });

  it('sets Cache-Control for HTML pages', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/dashboard',
    });
    expect(headers.get('Cache-Control')).toContain('no-store');
  });

  it('skips Cache-Control for static assets', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/images/logo.png',
    });
    expect(headers.get('Cache-Control')).toBeNull();
  });

  it('sets x-nonce header for non-API routes', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'my-nonce',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    expect(headers.get('x-nonce')).toBe('my-nonce');
  });

  it('supports report-only CSP mode', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
      config: { cspMode: 'report-only' },
    });
    expect(headers.get('Content-Security-Policy-Report-Only')).toBeTruthy();
    expect(headers.get('Content-Security-Policy')).toBeNull();
  });

  it('sets Referrer-Policy', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    expect(headers.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');
  });

  it('sets Permissions-Policy', () => {
    const headers = createHeaders();
    applySecurityHeaders(headers, {
      nonce: 'n',
      isApiRoute: false,
      isDev: false,
      pathname: '/page',
    });
    const pp = headers.get('Permissions-Policy');
    expect(pp).toContain('camera=()');
  });
});
