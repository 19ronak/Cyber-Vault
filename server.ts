import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { config, ensureStorageDirs } from './server/config.ts';
import {
  closeDatabase,
  initializeDatabase,
  isDatabaseConfigured,
} from './server/db/database.ts';
import { createApiRouter, type ApiRouterOptions } from './server/routes/api.ts';

function createCorsMiddleware(): express.RequestHandler {
  return (req, res, next) => {
    const originHeader = req.headers.origin;
    if (typeof originHeader === 'string' && originHeader.trim()) {
      const allowedOrigins = config.corsAllowedOrigins;
      let normalizedOrigin = '';
      try {
        normalizedOrigin = new URL(originHeader).origin.toLowerCase();
      } catch {
        normalizedOrigin = '';
      }

      if (normalizedOrigin && allowedOrigins.includes(normalizedOrigin)) {
        res.setHeader('Access-Control-Allow-Origin', originHeader);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Credentials', 'true');
        res.setHeader(
          'Access-Control-Allow-Headers',
          'Content-Type, X-CSRF-Token, X-Requested-With'
        );
        res.setHeader(
          'Access-Control-Allow-Methods',
          'GET, POST, PUT, PATCH, DELETE, OPTIONS'
        );
        if (req.method === 'OPTIONS') {
          res.status(204).end();
          return;
        }
      } else if (req.method === 'OPTIONS' && req.path.startsWith('/api')) {
        res.status(403).json({ error: 'Origin not permitted by CORS policy.' });
        return;
      }
    }
    next();
  };
}

export function createCyberVaultApp(options: ApiRouterOptions = {}): express.Express {
  ensureStorageDirs();

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));
  app.use(createCorsMiddleware());

  app.use('/api', createApiRouter(options));

  return app;
}

async function startServer() {
  if (!isDatabaseConfigured()) {
    const message =
      'DATABASE_URL is not configured. CyberVault requires Supabase PostgreSQL (no SQLite fallback).';
    if (config.nodeEnv === 'production') {
      console.error(`[CyberVault Fatal] ${message}`);
      process.exit(1);
    } else {
      console.error(`[CyberVault Warning] ${message} Database-backed API endpoints will return HTTP 503 until DATABASE_URL is set.`);
    }
  } else {
    try {
      const migrationResult = await initializeDatabase();
      console.log(
        `[CyberVault PostgreSQL] Connected and schema ready (applied: ${migrationResult.applied.length}, skipped: ${migrationResult.skipped.length}).`
      );
    } catch (err) {
      console.error(
        `[CyberVault PostgreSQL] Failed to connect or run migrations: ${(err as Error).message}`
      );
      if (config.nodeEnv === 'production') {
        process.exit(1);
      }
    }
  }

  const app = createCyberVaultApp();

  if (config.nodeEnv !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(config.rootDir, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  const server = app.listen(config.port, '0.0.0.0', () => {
    console.log(`CyberVault server listening on http://0.0.0.0:${config.port}`);
  });

  const shutdown = (signal: string) => {
    console.log(`[CyberVault] Received ${signal}. Shutting down gracefully...`);
    server.close(async () => {
      try {
        await closeDatabase();
        console.log('[CyberVault PostgreSQL] Connection pool closed.');
      } catch (err) {
        console.error('[CyberVault PostgreSQL] Error closing pool:', (err as Error).message);
      } finally {
        process.exit(0);
      }
    });
    // Force exit if connections hang beyond 10s
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

// Start HTTP server only when executed directly (not imported by unit/integration tests)
const isTestEnv =
  process.env.NODE_ENV === 'test' ||
  Boolean(process.env.NODE_TEST_CONTEXT) ||
  process.argv.some((arg) => arg.includes('--test') || arg.endsWith('.test.ts'));

if (!isTestEnv) {
  startServer().catch((err) => {
    console.error('Failed to start CyberVault server:', err);
    process.exit(1);
  });
}
