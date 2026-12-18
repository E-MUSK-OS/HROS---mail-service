import type { VercelRequest, VercelResponse } from '@vercel/node';
import {
  checkRateLimit,
  extractDomainSummary,
  sendMailSchema,
  verifyRequestAuth,
} from '../lib/security';
import { dispatchSmtpMail } from '../lib/mailer';

const MAX_BODY_BYTES = 512 * 1024; // 512 KB

export default async function handler(req: VercelRequest, res: VercelResponse): Promise<void> {
  const startedAt = Date.now();

  if (req.method !== 'POST') {
    res.status(405).json({
      success: false,
      error: { code: 'METHOD_NOT_ALLOWED', message: 'Only POST /api/send-mail is allowed.' },
    });
    return;
  }

  const secret = (process.env.MAIL_SERVICE_SECRET || '').trim();
  if (!secret) {
    res.status(500).json({
      success: false,
      error: { code: 'SERVER_MISCONFIGURED', message: 'Mail service secret is not configured.' },
    });
    return;
  }

  // Enforce payload size limit
  const contentLength = Number(req.headers['content-length'] || 0);
  if (contentLength > MAX_BODY_BYTES) {
    res.status(413).json({
      success: false,
      error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request payload exceeds 512 KB limit.' },
    });
    return;
  }

  const rawBody = Buffer.isBuffer(req.body)
    ? req.body.toString('utf8')
    : typeof req.body === 'string'
    ? req.body
    : JSON.stringify(req.body ?? {});

  if (Buffer.byteLength(rawBody, 'utf8') > MAX_BODY_BYTES) {
    res.status(413).json({
      success: false,
      error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request payload exceeds 512 KB limit.' },
    });
    return;
  }

  // Authenticate Bearer secret & optional HMAC signature
  const authResult = verifyRequestAuth({
    authHeader: req.headers.authorization,
    timestampHeader: req.headers['x-mail-timestamp'] as string | undefined,
    signatureHeader: req.headers['x-mail-signature'] as string | undefined,
    rawBody,
    secret,
  });

  if (!authResult.ok) {
    res.status(401).json({
      success: false,
      error: {
        code: authResult.code || 'UNAUTHORIZED',
        message: authResult.message || 'Unauthorized.',
      },
    });
    return;
  }

  // Basic rate limiting
  const forwarded = req.headers['x-forwarded-for'];
  const clientIp =
    (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '') ||
    req.socket?.remoteAddress ||
    'unknown';
  const rate = checkRateLimit(clientIp);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSec || 60));
    res.status(429).json({
      success: false,
      error: { code: 'RATE_LIMITED', message: 'Too many mail requests. Please retry shortly.' },
    });
    return;
  }

  // Parse & strictly validate JSON payload
  let parsedBody: unknown = req.body;
  if (typeof req.body === 'string' || Buffer.isBuffer(req.body)) {
    try {
      parsedBody = JSON.parse(rawBody);
    } catch {
      res.status(400).json({
        success: false,
        error: { code: 'INVALID_JSON', message: 'Malformed JSON request body.' },
      });
      return;
    }
  }

  const validation = sendMailSchema.safeParse(parsedBody);
  if (!validation.success) {
    res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: validation.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '),
      },
    });
    return;
  }

  const payload = validation.data;
  const domainSummary = extractDomainSummary(payload.to);

  try {
    const result = await dispatchSmtpMail(payload);
    const durationMs = Date.now() - startedAt;

    console.info(
      `[MailService] status=200 domain=${domainSummary} durationMs=${durationMs} messageId=${result.messageId}`
    );

    res.status(200).json({
      success: true,
      messageId: result.messageId,
    });
  } catch (err: any) {
    const durationMs = Date.now() - startedAt;
    const errCode = err?.code || 'SMTP_DELIVERY_FAILED';
    const statusCode = errCode === 'SMTP_NOT_CONFIGURED' ? 500 : 502;

    console.error(
      `[MailService] status=${statusCode} domain=${domainSummary} durationMs=${durationMs} code=${errCode}`
    );

    res.status(statusCode).json({
      success: false,
      error: {
        code: errCode,
        message: statusCode === 500 ? 'SMTP is not configured on mail service.' : 'Failed to deliver email via SMTP.',
      },
    });
  }
}
