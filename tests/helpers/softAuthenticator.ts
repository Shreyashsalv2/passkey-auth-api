import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

/**
 * A software WebAuthn authenticator for tests. It creates real P-256 key pairs, builds
 * real authenticator data and attestation objects (CBOR), and signs assertions with
 * ECDSA/SHA-256 — so the server's verification code runs exactly as it would against a
 * phone or laptop, instead of being mocked out.
 */

// ---- Minimal CBOR encoder (ints, byte strings, text strings, maps) ------------------
type Cbor = number | string | Uint8Array | Map<Cbor, Cbor>;

function head(major: number, len: number): Buffer {
  if (len < 24) return Buffer.from([(major << 5) | len]);
  if (len < 0x100) return Buffer.from([(major << 5) | 24, len]);
  if (len < 0x10000) return Buffer.from([(major << 5) | 25, len >> 8, len & 0xff]);
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(len, 1);
  return b;
}

export function cborEncode(v: Cbor): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') {
    const s = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, s.length), s]);
  }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  const parts: Buffer[] = [head(5, v.size)];
  for (const [k, val] of v) parts.push(cborEncode(k), cborEncode(val));
  return Buffer.concat(parts);
}

// ---- Authenticator ---------------------------------------------------------------
const b64u = (b: Uint8Array | string) => Buffer.from(b).toString('base64url');
const sha256 = (b: Uint8Array | string) => createHash('sha256').update(b).digest();

interface SoftCredential {
  id: Buffer;
  privateKey: KeyObject;
  cosePublicKey: Buffer;
  userHandle: string;
  counter: number;
}

export interface ClientOverrides {
  origin?: string;
  challenge?: string;
  type?: string;
  rpId?: string;
}

export class SoftAuthenticator {
  readonly credentials: SoftCredential[] = [];

  constructor(
    private readonly rpId: string,
    private readonly origin: string,
    private readonly opts: { counterStep?: number } = {},
  ) {}

  private clientData(type: string, challenge: string, o: ClientOverrides) {
    return Buffer.from(
      JSON.stringify({ type: o.type ?? type, challenge: o.challenge ?? challenge, origin: o.origin ?? this.origin, crossOrigin: false }),
    );
  }

  private authData(flags: number, counter: number, attested?: Buffer, rpId = this.rpId) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter, 0);
    return Buffer.concat([sha256(rpId), Buffer.from([flags]), c, attested ?? Buffer.alloc(0)]);
  }

  /** navigator.credentials.create() equivalent. Returns RegistrationResponseJSON. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  create(options: { challenge: string; user: { id: string } }, o: ClientOverrides = {}): any {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const cose = cborEncode(
      new Map<Cbor, Cbor>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
      ]),
    );
    const id = randomBytes(32);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(id.length, 0);
    const attested = Buffer.concat([Buffer.alloc(16) /* AAGUID */, credIdLen, id, cose]);
    const authData = this.authData(0x45 /* UP | UV | AT */, 0, attested, o.rpId);
    const attestationObject = cborEncode(new Map<Cbor, Cbor>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));

    this.credentials.push({ id, privateKey, cosePublicKey: cose, userHandle: options.user.id, counter: 0 });
    return {
      id: b64u(id),
      rawId: b64u(id),
      type: 'public-key',
      response: {
        clientDataJSON: b64u(this.clientData('webauthn.create', options.challenge, o)),
        attestationObject: b64u(attestationObject),
        transports: ['internal'],
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }

  /** navigator.credentials.get() equivalent. Returns AuthenticationResponseJSON. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  get(options: { challenge: string }, o: ClientOverrides & { credentialIndex?: number; counter?: number; tamper?: boolean } = {}): any {
    const cred = this.credentials[o.credentialIndex ?? 0];
    if (!cred) throw new Error('no credential');
    cred.counter = o.counter ?? cred.counter + (this.opts.counterStep ?? 0);
    const authData = this.authData(0x05 /* UP | UV */, cred.counter, undefined, o.rpId);
    const clientDataJSON = this.clientData('webauthn.get', options.challenge, o);
    let signature = sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), cred.privateKey);
    if (o.tamper) {
      signature = Buffer.from(signature);
      signature[signature.length - 1]! ^= 0xff;
    }
    return {
      id: b64u(cred.id),
      rawId: b64u(cred.id),
      type: 'public-key',
      response: {
        clientDataJSON: b64u(clientDataJSON),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
        userHandle: cred.userHandle,
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }
}
