import type { Passkey, RefreshTokenRecord, Store, StoredChallenge, User } from './types.js';

const MAX_CHALLENGES = 10_000;

/**
 * In-memory store for the demo. Data lives only as long as the server process,
 * so accounts reset on restart. Expired challenges are swept on write, and the
 * map is capped so a flood of option requests cannot grow memory without bound.
 */
export class MemoryStore implements Store {
  private users = new Map<string, User>();
  private usernames = new Map<string, string>();
  private webauthnIds = new Map<string, string>();
  private passkeys = new Map<string, Passkey>();
  private challenges = new Map<string, StoredChallenge>();
  private refreshTokens = new Map<string, RefreshTokenRecord>();

  constructor(private readonly now: () => number = Date.now) {}

  async createUser(user: User): Promise<void> {
    this.users.set(user.id, user);
    this.usernames.set(user.username, user.id);
    this.webauthnIds.set(user.webauthnUserId, user.id);
  }
  async getUserById(id: string) {
    return this.users.get(id);
  }
  async getUserByUsername(username: string) {
    const id = this.usernames.get(username);
    return id ? this.users.get(id) : undefined;
  }
  async getUserByWebAuthnId(webauthnUserId: string) {
    const id = this.webauthnIds.get(webauthnUserId);
    return id ? this.users.get(id) : undefined;
  }

  async addPasskey(passkey: Passkey) {
    this.passkeys.set(passkey.id, passkey);
  }
  async getPasskey(id: string) {
    return this.passkeys.get(id);
  }
  async listPasskeys(userId: string) {
    return [...this.passkeys.values()].filter((p) => p.userId === userId);
  }
  async updatePasskeyUsage(id: string, counter: number, usedAt: number) {
    const p = this.passkeys.get(id);
    if (p) {
      p.counter = counter;
      p.lastUsedAt = usedAt;
    }
  }
  async deletePasskey(id: string) {
    this.passkeys.delete(id);
  }

  async putChallenge(handle: string, value: StoredChallenge) {
    this.sweepChallenges();
    if (this.challenges.size >= MAX_CHALLENGES) {
      // Drop the oldest entry (Map keeps insertion order).
      const oldest = this.challenges.keys().next().value;
      if (oldest !== undefined) this.challenges.delete(oldest);
    }
    this.challenges.set(handle, value);
  }
  async takeChallenge(handle: string) {
    const value = this.challenges.get(handle);
    this.challenges.delete(handle);
    if (!value || value.expiresAt <= this.now()) return undefined;
    return value;
  }
  private sweepChallenges() {
    const now = this.now();
    for (const [k, v] of this.challenges) if (v.expiresAt <= now) this.challenges.delete(k);
  }

  async putRefreshToken(record: RefreshTokenRecord) {
    this.refreshTokens.set(record.tokenHash, record);
  }
  async getRefreshToken(tokenHash: string) {
    return this.refreshTokens.get(tokenHash);
  }
  async markRefreshTokenUsed(tokenHash: string, at: number) {
    const r = this.refreshTokens.get(tokenHash);
    if (r) r.usedAt = at;
  }
  async revokeRefreshFamily(familyId: string, at: number) {
    for (const r of this.refreshTokens.values()) if (r.familyId === familyId && !r.revokedAt) r.revokedAt = at;
  }
}
