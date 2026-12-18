import nodemailer from 'nodemailer';
import type { SendMailPayload } from './security';

export interface SmtpConfig {
  host: string;
  port: number;
  user: string;
  pass: string;
  from: string;
  secure: boolean;
}

export function getSmtpConfig(): SmtpConfig | null {
  const host = (process.env.SMTP_HOST || 'smtp.gmail.com').trim();
  const port = parseInt(process.env.SMTP_PORT || '465', 10);
  const user = (process.env.SMTP_USER || '').trim();
  const pass = (process.env.SMTP_PASS || '').trim();
  const from = (process.env.SMTP_FROM || '').trim() || (user ? `HROS Workspace <${user}>` : '');

  if (!host || !Number.isFinite(port) || !user || !pass || !from) {
    return null;
  }

  return {
    host,
    port,
    user,
    pass,
    from,
    secure: port === 465,
  };
}

export async function dispatchSmtpMail(
  payload: SendMailPayload
): Promise<{ messageId: string }> {
  const smtp = getSmtpConfig();
  if (!smtp) {
    const err = new Error('SMTP environment variables are not fully configured.');
    (err as any).code = 'SMTP_NOT_CONFIGURED';
    throw err;
  }

  const transporter = nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.secure,
    ...(smtp.secure ? {} : { requireTLS: true }),
    auth: {
      user: smtp.user,
      pass: smtp.pass,
    },
    family: 4,
    connectionTimeout: 5000,
    greetingTimeout: 5000,
    socketTimeout: 8000,
  } as nodemailer.TransportOptions);

  const info = await transporter.sendMail({
    from: smtp.from,
    to: payload.to,
    subject: payload.subject,
    html: payload.html,
    text: payload.text,
    ...(payload.replyTo ? { replyTo: payload.replyTo } : {}),
    ...(payload.attachments ? { attachments: payload.attachments } : {}),
  });

  return { messageId: info.messageId };
}
