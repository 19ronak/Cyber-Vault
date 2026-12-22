import type pg from 'pg';
import {
  closeDbForTests,
  createDatabasePool,
  resetDbForTests,
} from '../db/database.ts';

export function getTestDatabaseUrl(): string {
  return (process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '').trim();
}

/**
 * Connect to a live PostgreSQL instance for integration tests.
 * Returns null if neither TEST_DATABASE_URL nor DATABASE_URL is configured
 * so suites skip honestly instead of faking persistence with SQLite or mocks.
 */
export async function setupTestPostgres(): Promise<pg.Pool | null> {
  const url = getTestDatabaseUrl();
  if (!url) {
    return null;
  }
  const pool = createDatabasePool(url);
  await pool.query('SELECT 1');
  await resetDbForTests(pool);
  return pool;
}

export async function cleanupTestUsersByEmails(
  pool: pg.Pool,
  emails: string[]
): Promise<void> {
  if (emails.length === 0) return;
  const normalized = emails.map((e) => e.toLowerCase().trim());
  await pool.query('DELETE FROM users WHERE email = ANY($1::text[])', [normalized]);
  await pool.query(
    'DELETE FROM login_attempts WHERE key = ANY($1::text[])',
    normalized.map((e) => `login:${e}`)
  );
}

export async function teardownTestPostgres(
  pool: pg.Pool | null,
  testEmails: string[] = []
): Promise<void> {
  if (!pool) return;
  try {
    await cleanupTestUsersByEmails(pool, testEmails);
  } catch {
    // Ignore cleanup errors if DB already closed
  }
  await closeDbForTests();
}
