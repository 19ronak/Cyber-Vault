import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { config } from '../config.ts';

const MIGRATIONS_DIR = path.resolve(config.rootDir, 'server', 'db', 'migrations');
// Fixed 64-bit advisory lock key scoped to CyberVault schema migrations
const MIGRATION_ADVISORY_LOCK_ID = 741958231;

export async function runMigrations(
  pool: Pool,
  options: { seedDefaultSettings?: boolean } = {}
): Promise<{ applied: string[]; skipped: string[] }> {
  const client: PoolClient = await pool.connect();
  const applied: string[] = [];
  const skipped: string[] = [];

  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_ID]);

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    if (!fs.existsSync(MIGRATIONS_DIR)) {
      throw new Error(`Migrations directory not found: ${MIGRATIONS_DIR}`);
    }

    const migrationFiles = fs
      .readdirSync(MIGRATIONS_DIR)
      .filter((f) => f.endsWith('.sql'))
      .sort((a, b) => a.localeCompare(b));

    const existingRes = await client.query<{ filename: string }>(
      'SELECT filename FROM schema_migrations'
    );
    const alreadyApplied = new Set(existingRes.rows.map((r) => r.filename));

    for (const filename of migrationFiles) {
      if (alreadyApplied.has(filename)) {
        skipped.push(filename);
        continue;
      }

      const fullPath = path.resolve(MIGRATIONS_DIR, filename);
      if (!fullPath.startsWith(MIGRATIONS_DIR + path.sep)) {
        throw new Error(`Refusing to read migration outside migrations directory: ${filename}`);
      }

      const sql = fs.readFileSync(fullPath, 'utf8');
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO schema_migrations (filename) VALUES ($1) ON CONFLICT (filename) DO NOTHING',
          [filename]
        );
        await client.query('COMMIT');
        applied.push(filename);
      } catch (err) {
        await client.query('ROLLBACK');
        throw new Error(
          `Migration "${filename}" failed and was rolled back: ${(err as Error).message}`
        );
      }
    }

    if (options.seedDefaultSettings !== false) {
      const defaults: Record<string, string> = {
        theme: 'dark',
        maxUploadMb: String(config.defaultMaxUploadMb),
        enableExternalIntel: 'false',
        enableRedirectInspection: 'true',
        retentionDays: '90',
        privacyMinimizeLogs: 'true',
      };
      for (const [key, value] of Object.entries(defaults)) {
        await client.query(
          'INSERT INTO app_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING',
          [key, value]
        );
      }
    }

    return { applied, skipped };
  } finally {
    try {
      await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_ID]);
    } catch {
      // Ignore unlock failure if connection dropped
    }
    client.release();
  }
}

async function runCli() {
  const { createDatabasePool } = await import('./database.ts');
  const pool = createDatabasePool();
  try {
    const result = await runMigrations(pool, { seedDefaultSettings: true });
    console.log(
      `[CyberVault Migrate] Done. Applied: ${result.applied.length} (${result.applied.join(', ') || 'none'}), Skipped: ${result.skipped.length}`
    );
  } finally {
    await pool.end();
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  runCli().catch((err) => {
    console.error('[CyberVault Migrate] Failed:', (err as Error).message);
    process.exit(1);
  });
}
