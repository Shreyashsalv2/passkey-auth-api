import type { AuthenticatorTransportFuture } from '@simplewebauthn/server';

export interface User {
  id: string;
  username: string;
  /** Random bytes (base64url) given to the authenticator as user.id; never the username. */
  webauthnUserId: string;
  createdAt: number;
}

export interface Passkey {
  /** Credential ID, base64url. */
  id: string;
  userId: string;
  publicKey: Uint8Array;
  counter: number;
  transports?: AuthenticatorTransportFuture[];
  deviceType: 'singleDevice' | 'multiDevice';
  backedUp: boolean;
  createdAt: number;
  lastUsedAt?: number;
}

export type ChallengePurpose = 'registration' | 'authentication';

export interface StoredChallenge {
  challenge: string;
  purpose: ChallengePurpose;
  /** For registration: the pending user. For username-based login: the user. */
  userId?: string;
  username?: string;
  webauthnUserId?: string;
  expiresAt: number;
}

export interface RefreshTokenRecord {
  /** SHA-256 of the token; the raw token is never stored. */
  tokenHash: string;
  userId: string;
  /** All tokens descended from one login share a family, so reuse can revoke them all. */
  familyId: string;
  expiresAt: number;
  usedAt?: number;
  revokedAt?: number;
}

/**
 * Storage interface. The demo ships an in-memory implementation; a Postgres one
 * can be swapped in without touching routes or security logic.
 */
export interface Store {
  createUser(user: User): Promise<void>;
  getUserById(id: string): Promise<User | undefined>;
  getUserByUsername(username: string): Promise<User | undefined>;
  getUserByWebAuthnId(webauthnUserId: string): Promise<User | undefined>;

  addPasskey(passkey: Passkey): Promise<void>;
  getPasskey(id: string): Promise<Passkey | undefined>;
  listPasskeys(userId: string): Promise<Passkey[]>;
  updatePasskeyUsage(id: string, counter: number, usedAt: number): Promise<void>;
  deletePasskey(id: string): Promise<void>;

  /** Saves a challenge under a random handle. */
  putChallenge(handle: string, value: StoredChallenge): Promise<void>;
  /** Returns the challenge and deletes it in the same step, so it can only be used once. */
  takeChallenge(handle: string): Promise<StoredChallenge | undefined>;

  putRefreshToken(record: RefreshTokenRecord): Promise<void>;
  getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | undefined>;
  markRefreshTokenUsed(tokenHash: string, at: number): Promise<void>;
  revokeRefreshFamily(familyId: string, at: number): Promise<void>;
}
