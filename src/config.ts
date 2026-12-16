/**
 * Runtime configuration.
 *
 * The relying party (RP) ID and origin are security-critical: WebAuthn binds every
 * passkey to the RP ID, and the server rejects any response whose origin does not
 * match. They therefore come from configuration, never from the request's Host header.
 */
export interface Config {
  rpName: string;
  rpId: string;
  origin: string;
  /** Issuer and audience claims put into, and checked on, every access token. */
  issuer: string;
  audience: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  challengeTtlMs: number;
  /** Requests allowed per window on the /api/auth routes, per client IP. */
  authRateLimit: { windowMs: number; limit: number };
  secureCookies: boolean;
}

function readOrigin(env: NodeJS.ProcessEnv): string {
  if (env.ORIGIN) return env.ORIGIN.replace(/\/$/, '');
  // Vercel exposes the production domain (without scheme) as a system variable.
  if (env.VERCEL_PROJECT_PRODUCTION_URL) return `https://${env.VERCEL_PROJECT_PRODUCTION_URL}`;
  return `http://localhost:${env.PORT ?? 3000}`;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env, overrides: Partial<Config> = {}): Config {
  const origin = readOrigin(env);
  const url = new URL(origin);
  const base: Config = {
    rpName: env.RP_NAME ?? 'Passkey Auth API',
    rpId: env.RP_ID ?? url.hostname,
    origin,
    issuer: origin,
    audience: 'passkey-auth-api',
    accessTokenTtlSeconds: 15 * 60,
    refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
    challengeTtlMs: 5 * 60 * 1000,
    authRateLimit: { windowMs: 60 * 1000, limit: 20 },
    secureCookies: url.protocol === 'https:',
  };
  return { ...base, ...overrides };
}
