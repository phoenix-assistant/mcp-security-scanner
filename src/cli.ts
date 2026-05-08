#!/usr/bin/env node

import { Command } from 'commander';
import { scanCommand } from './commands/scan.js';
import { reportCommand } from './commands/report.js';
import { cveCommand } from './commands/cve.js';
import { configListCommand } from './commands/config-list.js';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__dirname, '../package.json'), 'utf-8'));

const program = new Command();

program
  .name('mcpsec')
  .description('Security scanner for MCP servers — detect vulnerabilities, CVEs, and attack vectors')
  .version(pkg.version);

program
  .command('scan')
  .description('Scan an MCP server for security vulnerabilities')
  .argument('[target]', 'MCP server to scan (command, URL, or config path)')
  .option('-t, --transport <type>', 'Transport type: stdio or sse', 'stdio')
  .option('--command <cmd>', 'Command to start stdio MCP server')
  .option('--args <args...>', 'Arguments for the server command')
  .option('--url <url>', 'SSE endpoint URL')
  .option('--env <pairs...>', 'Environment variables (KEY=VALUE)')
  .option('-o, --output <path>', 'Output report file path')
  .option('-f, --format <format>', 'Output format: json, sarif, text, html', 'text')
  .option('--severity <level>', 'Minimum severity to report: info, low, medium, high, critical', 'info')
  .option('--checks <checks...>', 'Specific checks to run (default: all)')
  .option('--skip <checks...>', 'Checks to skip')
  .option('--timeout <ms>', 'Timeout per check in milliseconds', '30000')
  .option('--no-color', 'Disable colored output')
  .option('--json', 'Output JSON (shorthand for -f json)')
  .option('--sarif', 'Output SARIF (shorthand for -f sarif)')
  .action(scanCommand);

program
  .command('report')
  .description('Generate a report from a previous scan result')
  .argument('<input>', 'Path to scan result JSON')
  .option('-f, --format <format>', 'Output format: json, sarif, text, html', 'text')
  .option('-o, --output <path>', 'Output file path')
  .action(reportCommand);

program
  .command('cve')
  .description('Manage the CVE/advisory database')
  .argument('<action>', 'Action: update, list, search, info')
  .argument('[query]', 'Search query or CVE ID')
  .option('--source <url>', 'Custom CVE database source URL')
  .action(cveCommand);

program
  .command('config')
  .description('Discover and list MCP server configurations')
  .option('--scan-all', 'Scan all discovered configs')
  .action(configListCommand);

program.parse();
