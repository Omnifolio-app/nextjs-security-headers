/**
 * @omnifolio/nextjs-security-headers
 *
 * Configuration types and builder for production-ready security headers.
 *
 * Built by OmniFolio — https://omnifolio.app
 */

// ── Types ────────────────────────────────────────────────────────

export type CSPMode = 'enforce' | 'report-only' | 'off';

export interface CSPDirectives {
  defaultSrc?: string[];
  scriptSrc?: string[];
  styleSrc?: string[];
  imgSrc?: string[];
  fontSrc?: string[];
  connectSrc?: string[];
  mediaSrc?: string[];
  workerSrc?: string[];
  childSrc?: string[];
  frameSrc?: string[];
  objectSrc?: string[];
  baseUri?: string[];
  formAction?: string[];
  frameAncestors?: string[];
  reportUri?: string;
  upgradeInsecureRequests?: boolean;
}

export interface PermissionsPolicyConfig {
  accelerometer?: string;
  camera?: string;
  geolocation?: string;
  gyroscope?: string;
  magnetometer?: string;
  microphone?: string;
  payment?: string;
  usb?: string;
  fullscreen?: string;
  autoplay?: string;
  /** Additional custom directives as key → value */
  [key: string]: string | undefined;
}

export interface CORSConfig {
  /** Allowed origins (exact match or regex patterns) */
  allowedOrigins: (string | RegExp)[];
  /** Allowed HTTP methods */
  methods?: string[];
  /** Allowed request headers */
  headers?: string[];
  /** Allow credentials (cookies, auth headers) */
  credentials?: boolean;
}

export interface SecurityHeadersConfig {
  /** CSP mode: 'enforce' (default in prod), 'report-only', or 'off' */
  cspMode?: CSPMode;
  /** CSP directives to merge with defaults */
  csp?: Partial<CSPDirectives>;
  /** Additional script-src sources (added to the defaults) */
  scriptSources?: string[];
  /** Permissions-Policy overrides */
  permissionsPolicy?: Partial<PermissionsPolicyConfig>;
  /** CORS configuration */
  cors?: CORSConfig;
  /** HSTS max-age in seconds (default: 31536000 = 1 year) */
  hstsMaxAge?: number;
  /** Include subdomains in HSTS (default: true) */
  hstsIncludeSubDomains?: boolean;
  /** Allow HSTS preload (default: true) */
  hstsPreload?: boolean;
  /** Disable HSTS entirely (default: false) */
  disableHSTS?: boolean;
  /** X-Frame-Options value (default: 'DENY') */
  xFrameOptions?: 'DENY' | 'SAMEORIGIN';
  /** Referrer-Policy (default: 'strict-origin-when-cross-origin') */
  referrerPolicy?: string;
  /** Paths that are considered API routes (default: ['/api/']) — CSP nonce is skipped for these */
  apiPrefixes?: string[];
  /** Whether to set no-cache headers for HTML pages (default: true) */
  noCacheHTML?: boolean;
  /** Static asset regex to skip cache-control override */
  staticAssetRegex?: RegExp;
}

// ── Defaults ─────────────────────────────────────────────────────

const DEFAULT_CSP: CSPDirectives = {
  defaultSrc: ["'self'"],
  scriptSrc: ["'self'", "'unsafe-inline'", "'strict-dynamic'"],
  styleSrc: ["'self'", "'unsafe-inline'"],
  imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
  fontSrc: ["'self'", 'data:'],
  connectSrc: ["'self'"],
  mediaSrc: ["'self'", 'blob:', 'data:'],
  workerSrc: ["'self'", 'blob:'],
  childSrc: ["'self'", 'blob:'],
  frameSrc: ["'self'"],
  objectSrc: ["'none'"],
  baseUri: ["'self'"],
  formAction: ["'self'"],
  frameAncestors: ["'none'"],
  upgradeInsecureRequests: true,
};

const DEFAULT_PERMISSIONS_POLICY: Record<string, string> = {
  accelerometer: '()',
  'ambient-light-sensor': '()',
  autoplay: '(self)',
  battery: '()',
  camera: '()',
  'display-capture': '()',
  'document-domain': '()',
  'encrypted-media': '(self)',
  fullscreen: '(self)',
  geolocation: '(self)',
  gyroscope: '()',
  magnetometer: '()',
  microphone: '(self)',
  midi: '()',
  payment: '()',
  'picture-in-picture': '(self)',
  'publickey-credentials-get': '()',
  'screen-wake-lock': '()',
  'sync-xhr': '()',
  usb: '()',
  'web-share': '(self)',
  'xr-spatial-tracking': '()',
};

// ── Builder functions ────────────────────────────────────────────

function mergeArrays(base: string[], extra?: string[]): string[] {
  if (!extra) return base;
  return [...new Set([...base, ...extra])];
}

/**
 * Build the CSP string with a per-request nonce.
 */
export function buildCSP(
  nonce: string,
  config?: SecurityHeadersConfig,
): string {
  const csp = config?.csp || {};
  const extraScriptSources = config?.scriptSources || [];

  const directives: string[] = [];

  // default-src
  directives.push(`default-src ${mergeArrays(DEFAULT_CSP.defaultSrc!, csp.defaultSrc).join(' ')}`);

  // script-src (nonce injected here)
  const scriptSrc = mergeArrays(DEFAULT_CSP.scriptSrc!, mergeArrays(csp.scriptSrc || [], extraScriptSources));
  directives.push(`script-src 'nonce-${nonce}' ${scriptSrc.join(' ')}`);

  // Other directives
  const directiveMap: Record<string, keyof CSPDirectives> = {
    'style-src': 'styleSrc',
    'img-src': 'imgSrc',
    'font-src': 'fontSrc',
    'connect-src': 'connectSrc',
    'media-src': 'mediaSrc',
    'worker-src': 'workerSrc',
    'child-src': 'childSrc',
    'frame-src': 'frameSrc',
    'object-src': 'objectSrc',
    'base-uri': 'baseUri',
    'form-action': 'formAction',
    'frame-ancestors': 'frameAncestors',
  };

  for (const [directive, key] of Object.entries(directiveMap)) {
    const base = DEFAULT_CSP[key] as string[] | undefined;
    const override = csp[key] as string[] | undefined;
    const merged = mergeArrays(base || [], override);
    if (merged.length > 0) directives.push(`${directive} ${merged.join(' ')}`);
  }

  // upgrade-insecure-requests
  const upgrade = csp.upgradeInsecureRequests ?? DEFAULT_CSP.upgradeInsecureRequests;
  if (upgrade) directives.push('upgrade-insecure-requests');

  // report-uri
  if (csp.reportUri) directives.push(`report-uri ${csp.reportUri}`);

  return directives.join('; ');
}

/**
 * Build the Permissions-Policy header value.
 */
export function buildPermissionsPolicy(
  overrides?: Partial<PermissionsPolicyConfig>,
): string {
  const merged = { ...DEFAULT_PERMISSIONS_POLICY };
  if (overrides) {
    for (const [key, value] of Object.entries(overrides)) {
      if (value !== undefined) merged[key] = value;
    }
  }
  return Object.entries(merged)
    .map(([key, value]) => `${key}=${value}`)
    .join(', ');
}

/**
 * Check whether an origin is allowed by the CORS config.
 */
export function isOriginAllowed(
  origin: string,
  config?: CORSConfig,
): boolean {
  if (!config) return false;
  for (const allowed of config.allowedOrigins) {
    if (typeof allowed === 'string' && allowed === origin) return true;
    if (allowed instanceof RegExp && allowed.test(origin)) return true;
  }
  return false;
}

/**
 * Generate a cryptographically random nonce (base64).
 *
 * Uses `crypto.randomUUID()` which is available in Node 19+ and Edge Runtime.
 */
export function generateNonce(): string {
  return Buffer.from(crypto.randomUUID()).toString('base64');
}

/**
 * Apply all security headers to a `Headers` object.
 *
 * This is the core function — framework-agnostic. Pass your response headers
 * and it will mutate them in place.
 */
export function applySecurityHeaders(
  headers: Headers,
  options: {
    nonce: string;
    isApiRoute: boolean;
    isDev: boolean;
    pathname: string;
    origin?: string | null;
    config?: SecurityHeadersConfig;
  },
): void {
  const { nonce, isApiRoute, isDev, pathname, origin, config } = options;
  const cspMode = config?.cspMode ?? (isDev ? 'off' : 'enforce');
  const staticRegex = config?.staticAssetRegex ?? /\.(jpg|jpeg|png|gif|ico|svg|webp)$/;

  // CSP nonce header for server components
  if (!isApiRoute) {
    headers.set('x-nonce', nonce);
  }

  // CORS
  if (origin && config?.cors && isOriginAllowed(origin, config.cors)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Methods', (config.cors.methods || ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']).join(', '));
    headers.set('Access-Control-Allow-Headers', (config.cors.headers || ['Content-Type', 'Authorization']).join(', '));
    if (config.cors.credentials !== false) {
      headers.set('Access-Control-Allow-Credentials', 'true');
    }
  }

  // Cache-Control for HTML pages
  if (
    (config?.noCacheHTML !== false) &&
    !isApiRoute &&
    !pathname.startsWith('/_next/') &&
    !pathname.startsWith('/static/') &&
    !staticRegex.test(pathname)
  ) {
    headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  }

  // CSP
  if (cspMode !== 'off' && !isApiRoute) {
    const headerName = cspMode === 'report-only'
      ? 'Content-Security-Policy-Report-Only'
      : 'Content-Security-Policy';
    headers.set(headerName, buildCSP(nonce, config));
  }

  // X-Content-Type-Options (always)
  headers.set('X-Content-Type-Options', 'nosniff');

  // Browser-only headers (skip for API routes)
  if (!isApiRoute) {
    headers.set('X-Frame-Options', config?.xFrameOptions ?? 'DENY');
    headers.set('X-XSS-Protection', '1; mode=block');
    headers.set('Referrer-Policy', config?.referrerPolicy ?? 'strict-origin-when-cross-origin');
    headers.set('Permissions-Policy', buildPermissionsPolicy(config?.permissionsPolicy));
  }

  // HSTS
  if (!isDev && config?.disableHSTS !== true) {
    const maxAge = config?.hstsMaxAge ?? 31_536_000;
    const parts = [`max-age=${maxAge}`];
    if (config?.hstsIncludeSubDomains !== false) parts.push('includeSubDomains');
    if (config?.hstsPreload !== false) parts.push('preload');
    headers.set('Strict-Transport-Security', parts.join('; '));
  }
}

/**
 * Detect if a pathname matches any API prefix.
 */
export function isApiPath(pathname: string, prefixes?: string[]): boolean {
  const apiPrefixes = prefixes || ['/api/'];
  return apiPrefixes.some((p) => pathname.startsWith(p));
}
