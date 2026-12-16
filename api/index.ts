import type { IncomingMessage, ServerResponse } from 'node:http';
import { createApp } from '../src/app.js';

// Vercel serverless entry point. The app (and its in-memory store and signing key) is
// created once per function instance and reused across requests to that instance.
const appPromise = createApp();

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const app = await appPromise;
  app(req as Parameters<typeof app>[0], res as Parameters<typeof app>[1]);
}
