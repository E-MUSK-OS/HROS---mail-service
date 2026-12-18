import http from 'http';
import dotenv from 'dotenv';
import path from 'path';
import type { VercelRequest, VercelResponse } from '@vercel/node';
import healthHandler from './api/health';
import sendMailHandler from './api/send-mail';

dotenv.config({ path: path.resolve(__dirname, '.env') });

const PORT = parseInt(process.env.PORT || '5005', 10);

function createVercelResponseAdapter(res: http.ServerResponse): VercelResponse {
  const adapted = res as unknown as VercelResponse;

  adapted.status = (statusCode: number) => {
    res.statusCode = statusCode;
    return adapted;
  };

  adapted.json = (body: unknown) => {
    if (!res.headersSent) {
      res.setHeader('Content-Type', 'application/json');
    }
    res.end(JSON.stringify(body));
    return adapted;
  };

  adapted.send = (body: unknown) => {
    if (typeof body === 'object' && body !== null && !Buffer.isBuffer(body)) {
      return adapted.json(body);
    }
    res.end(body);
    return adapted;
  };

  return adapted;
}

function readRawBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const maxBytes = 600 * 1024;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0];
  const vRes = createVercelResponseAdapter(res);

  if (urlPath === '/api/health' || urlPath === '/health') {
    healthHandler(req as unknown as VercelRequest, vRes);
    return;
  }

  if (urlPath === '/api/send-mail') {
    try {
      const rawBody = await readRawBody(req);
      const vReq = req as unknown as VercelRequest;
      vReq.body = rawBody;
      await sendMailHandler(vReq, vRes);
    } catch (err: any) {
      if (err?.message === 'PAYLOAD_TOO_LARGE') {
        vRes.status(413).json({
          success: false,
          error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request payload exceeds limit.' },
        });
        return;
      }
      vRes.status(500).json({
        success: false,
        error: { code: 'INTERNAL_ERROR', message: 'Failed to process request.' },
      });
    }
    return;
  }

  vRes.status(404).json({
    success: false,
    error: { code: 'NOT_FOUND', message: `Route ${urlPath} not found.` },
  });
});

server.listen(PORT, () => {
  console.log(`\n======================================================`);
  console.log(`  HROS Mail Service running on http://localhost:${PORT}`);
  console.log(`  Health:    GET  http://localhost:${PORT}/api/health`);
  console.log(`  Send Mail: POST http://localhost:${PORT}/api/send-mail`);
  console.log(`======================================================\n`);
});
