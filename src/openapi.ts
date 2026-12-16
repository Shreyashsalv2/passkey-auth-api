/** OpenAPI 3.1 description of the API, served at /api/openapi.json. */
export function openApiSpec(serverUrl: string) {
  const error = { $ref: '#/components/schemas/Error' };
  const errResp = (description: string) => ({ description, content: { 'application/json': { schema: error } } });
  const session = { $ref: '#/components/schemas/Session' };
  const flowResp = {
    description: 'Challenge options for the browser, plus a flowId to send back',
    content: { 'application/json': { schema: { $ref: '#/components/schemas/Flow' } } },
  };
  const json = (schema: object) => ({ required: true, content: { 'application/json': { schema } } });
  const verifyBody = json({
    type: 'object',
    required: ['flowId', 'response'],
    additionalProperties: false,
    properties: { flowId: { type: 'string', format: 'uuid' }, response: { type: 'object', description: 'PublicKeyCredential JSON from the browser' } },
  });

  return {
    openapi: '3.1.0',
    info: {
      title: 'Passkey Auth API',
      version: '1.0.0',
      description:
        'Passwordless sign-in with WebAuthn/FIDO2 passkeys. Access tokens are short-lived ES256 JWTs; refresh tokens are opaque, rotate on every use and live in an httpOnly SameSite=Strict cookie.',
    },
    servers: [{ url: serverUrl }],
    components: {
      securitySchemes: { bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } },
      schemas: {
        Error: {
          type: 'object',
          properties: {
            error: {
              type: 'object',
              required: ['code', 'message'],
              properties: { code: { type: 'string' }, message: { type: 'string' }, issues: { type: 'array', items: { type: 'object' } } },
            },
          },
        },
        Flow: { type: 'object', properties: { flowId: { type: 'string', format: 'uuid' }, options: { type: 'object' } } },
        Session: {
          type: 'object',
          properties: {
            accessToken: { type: 'string' },
            tokenType: { type: 'string', const: 'Bearer' },
            expiresIn: { type: 'integer' },
            user: { type: 'object', properties: { id: { type: 'string' }, username: { type: 'string' } } },
          },
        },
      },
    },
    paths: {
      '/api/health': { get: { summary: 'Liveness check', responses: { 200: { description: 'OK' } } } },
      '/api/.well-known/jwks.json': { get: { summary: 'Public key set for verifying access tokens', responses: { 200: { description: 'JWKS' } } } },
      '/api/auth/register/options': {
        post: {
          summary: 'Start sign-up: get passkey creation options',
          requestBody: json({ type: 'object', required: ['username'], additionalProperties: false, properties: { username: { type: 'string', minLength: 3, maxLength: 32 } } }),
          responses: { 200: flowResp, 400: errResp('Invalid username'), 409: errResp('Username taken'), 429: errResp('Rate limited') },
        },
      },
      '/api/auth/register/verify': {
        post: {
          summary: 'Finish sign-up: verify the new passkey and start a session',
          requestBody: verifyBody,
          responses: { 201: { description: 'Account created', content: { 'application/json': { schema: session } } }, 400: errResp('Verification failed or flow expired'), 409: errResp('Username or passkey already registered') },
        },
      },
      '/api/auth/login/options': {
        post: {
          summary: 'Start sign-in: get an authentication challenge (username optional)',
          requestBody: json({ type: 'object', additionalProperties: false, properties: { username: { type: 'string' } } }),
          responses: { 200: flowResp, 429: errResp('Rate limited') },
        },
      },
      '/api/auth/login/verify': {
        post: {
          summary: 'Finish sign-in: verify the passkey assertion and start a session',
          requestBody: verifyBody,
          responses: { 200: { description: 'Signed in', content: { 'application/json': { schema: session } } }, 401: errResp('Authentication failed') },
        },
      },
      '/api/auth/refresh': {
        post: {
          summary: 'Rotate the refresh-token cookie and get a new access token',
          responses: { 200: { description: 'New session', content: { 'application/json': { schema: session } } }, 401: errResp('Missing, invalid or reused refresh token') },
        },
      },
      '/api/auth/logout': { post: { summary: 'Revoke the refresh-token family and clear the cookie', responses: { 204: { description: 'Signed out' } } } },
      '/api/me': { get: { summary: 'Current account', security: [{ bearer: [] }], responses: { 200: { description: 'Account' }, 401: errResp('Not signed in') } } },
      '/api/me/passkeys': { get: { summary: "List the account's passkeys", security: [{ bearer: [] }], responses: { 200: { description: 'Passkeys' } } } },
      '/api/me/passkeys/options': { post: { summary: 'Start adding another passkey', security: [{ bearer: [] }], responses: { 200: flowResp } } },
      '/api/me/passkeys/verify': { post: { summary: 'Finish adding another passkey', security: [{ bearer: [] }], requestBody: verifyBody, responses: { 201: { description: 'Added' } } } },
      '/api/me/passkeys/{id}': {
        delete: {
          summary: 'Remove a passkey (not the last one)',
          security: [{ bearer: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: { 204: { description: 'Removed' }, 404: errResp('Not found'), 409: errResp('Last passkey') },
        },
      },
    },
  };
}
