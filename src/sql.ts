import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SQL_FILES = [
  '001_roles_and_schema.sql',
  '002_rls_policies.sql',
  '003_audit_and_rate_limit.sql',
] as const;

export type SqlFileName = (typeof SQL_FILES)[number];

const SQL_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'sql');

export function getSqlFilePath(name: SqlFileName): string {
  return join(SQL_DIR, name);
}

export async function loadSqlFile(name: SqlFileName): Promise<string> {
  return readFile(getSqlFilePath(name), 'utf8');
}

export async function loadAllSql(): Promise<Record<SqlFileName, string>> {
  const entries = await Promise.all(
    SQL_FILES.map(async (name) => [name, await loadSqlFile(name)] as const),
  );
  return Object.fromEntries(entries) as Record<SqlFileName, string>;
}
