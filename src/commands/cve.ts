import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import type { CveEntry } from '../types.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CVE_DB_PATH = join(__dirname, '../../cve-db/mcp-cves.json');

export async function cveCommand(action: string, query?: string): Promise<void> {
  switch (action) {
    case 'list':
      listCves();
      break;
    case 'search':
      searchCves(query || '');
      break;
    case 'info':
      showCve(query || '');
      break;
    case 'update':
      await updateCves();
      break;
    default:
      console.error(`Unknown action: ${action}. Use: list, search, info, update`);
      process.exit(1);
  }
}

function loadDb(): CveEntry[] {
  if (!existsSync(CVE_DB_PATH)) return [];
  return JSON.parse(readFileSync(CVE_DB_PATH, 'utf-8'));
}

function listCves(): void {
  const db = loadDb();
  if (db.length === 0) {
    console.log('No CVEs in database. Run `mcpsec cve update` to download.');
    return;
  }

  console.log(`\n  MCP CVE Database (${db.length} entries)\n`);
  console.log('  %-20s %-10s %s', 'ID', 'Severity', 'Title');
  console.log('  ' + '-'.repeat(70));
  for (const cve of db) {
    const sevColor = cve.severity === 'critical' ? '\x1b[31m' : cve.severity === 'high' ? '\x1b[33m' : '\x1b[0m';
    console.log(`  ${cve.id.padEnd(20)} ${sevColor}${cve.severity.padEnd(10)}\x1b[0m ${cve.title}`);
  }
  console.log();
}

function searchCves(query: string): void {
  const db = loadDb();
  const q = query.toLowerCase();
  const matches = db.filter(
    (c) =>
      c.id.toLowerCase().includes(q) ||
      c.title.toLowerCase().includes(q) ||
      c.description.toLowerCase().includes(q) ||
      c.affected.some((a) => a.toLowerCase().includes(q))
  );

  if (matches.length === 0) {
    console.log(`No CVEs matching "${query}"`);
    return;
  }

  console.log(`\n  Found ${matches.length} CVE(s) matching "${query}":\n`);
  for (const cve of matches) {
    console.log(`  ${cve.id} [${cve.severity}] ${cve.title}`);
    console.log(`    ${cve.description.substring(0, 100)}...`);
    console.log();
  }
}

function showCve(id: string): void {
  const db = loadDb();
  const cve = db.find((c) => c.id.toLowerCase() === id.toLowerCase());
  if (!cve) {
    console.log(`CVE "${id}" not found`);
    return;
  }

  console.log(`\n  ${cve.id}`);
  console.log(`  ${'='.repeat(cve.id.length)}`);
  console.log(`  Title:    ${cve.title}`);
  console.log(`  Severity: ${cve.severity}`);
  console.log(`  Published: ${cve.published}`);
  console.log(`  Affected: ${cve.affected.join(', ')}`);
  console.log(`\n  Description:`);
  console.log(`  ${cve.description}`);
  console.log(`\n  References:`);
  for (const ref of cve.references) {
    console.log(`    - ${ref}`);
  }
  console.log();
}

async function updateCves(): Promise<void> {
  console.log('CVE database is bundled with the package.');
  console.log('Update to the latest version of mcp-security-scanner for new CVEs.');
  console.log(`Current database: ${loadDb().length} entries`);
}
