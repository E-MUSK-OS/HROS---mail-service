import crypto from 'crypto';
import { z } from 'zod';

const MAX_REPLAY_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const RATE_LIMIT_WINDOW_MS = 60 * 1000; // 1 minute
const RATE_LIMIT_MAX_REQUESTS = 60;

const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function verifyRequestAuth(params: {
  authHeader: string | undefined;
  timestampHeader: string | undefined;
  signatureHeader: string | undefined;
  rawBody: string;
  secret: string;
}): { ok: boolean; code?: string; message?: string } {
  const { authHeader, timestampHeader, signatureHeader, rawBody, secret } = params;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return { ok: false, code: 'UNAUTHORIZED', message: 'Missing or invalid Authorization header.' };
  }

  const providedBearer = authHeader.slice(7).trim();
  if (!providedBearer || !constantTimeEqual(providedBearer, secret)) {
    return { ok: false, code: 'UNAUTHORIZED', message: 'Invalid mail service secret.' };
  }

  // Verify HMAC-SHA256 signature & timestamp when provided (prevents replay attacks)
  if (timestampHeader || signatureHeader) {
    if (!timestampHeader || !signatureHeader) {
      return {
        ok: false,
        code: 'INVALID_SIGNATURE_HEADERS',
        message: 'Both x-mail-timestamp and x-mail-signature headers are required.',
      };
    }

    const tsMs = Number(timestampHeader);
    if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > MAX_REPLAY_WINDOW_MS) {
      return {
        ok: false,
        code: 'REQUEST_EXPIRED',
        message: 'Request timestamp is invalid or older than 5 minutes.',
      };
    }

    const expectedSig = crypto
      .createHmac('sha256', secret)
      .update(`${timestampHeader}.${rawBody}`)
      .digest('hex');

    if (!constantTimeEqual(signatureHeader.trim().toLowerCase(), expectedSig.toLowerCase())) {
      return {
        ok: false,
        code: 'INVALID_SIGNATURE',
        message: 'HMAC signature verification failed.',
      };
    }
  }

  return { ok: true };
}

export function checkRateLimit(clientKey: string): { allowed: boolean; retryAfterSec?: number } {
  const now = Date.now();
  const entry = rateLimitStore.get(clientKey);

  if (!entry || now >= entry.resetAt) {
    rateLimitStore.set(clientKey, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    if (rateLimitStore.size > 500) {
      for (const [k, v] of rateLimitStore.entries()) {
        if (now >= v.resetAt) rateLimitStore.delete(k);
      }
    }
    return { allowed: true };
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    return {
      allowed: false,
      retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }

  entry.count += 1;
  return { allowed: true };
}

const attachmentSchema = z
  .object({
    filename: z.string().min(1).max(255),
    content: z.string().min(1).max(300_000),
    encoding: z.enum(['base64', 'utf8', 'utf-8']).optional(),
    contentType: z.string().max(120).optional(),
  })
  .strict();

export const sendMailSchema = z
  .object({
    to: z.union([
      z.string().trim().email().max(320),
      z.array(z.string().trim().email().max(320)).min(1).max(10),
    ]),
    subject: z.string().trim().min(1).max(300),
    html: z.string().max(250_000).optional(),
    text: z.string().max(100_000).optional(),
    replyTo: z.string().trim().email().max(320).optional(),
    attachments: z.array(attachmentSchema).max(5).optional(),
  })
  .strict()
  .refine((data) => Boolean((data.html && data.html.trim()) || (data.text && data.text.trim())), {
    message: 'Either html or text body is required.',
  });

export type SendMailPayload = z.infer<typeof sendMailSchema>;

export function extractDomainSummary(to: string | string[]): string {
  const list = Array.isArray(to) ? to : [to];
  const domains = Array.from(
    new Set(
      list.map((addr) => {
        const atIdx = addr.lastIndexOf('@');
        return atIdx >= 0 ? addr.slice(atIdx + 1).toLowerCase() : 'unknown';
      })
    )
  );
  return domains.join(',');
}
