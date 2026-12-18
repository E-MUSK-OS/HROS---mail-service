import type { VercelRequest, VercelResponse } from '@vercel/node';
import { getSmtpConfig } from '../lib/mailer';

export default function handler(req: VercelRequest, res: VercelResponse): void {
  if (req.method !== 'GET') {
    res.status(405).json({ success: false, error: { code: 'METHOD_NOT_ALLOWED', message: 'Use GET.' } });
    return;
  }

  const smtpConfigured = Boolean(getSmtpConfig());
  const secretConfigured = Boolean((process.env.MAIL_SERVICE_SECRET || '').trim());

  res.status(200).json({
    ok: true,
    service: 'hros-mail-service',
    configured: smtpConfigured && secretConfigured,
    timestamp: new Date().toISOString(),
  });
}
