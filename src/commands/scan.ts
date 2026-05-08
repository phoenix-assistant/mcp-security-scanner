import type { ScanOptions } from '../types.js';
import { Scanner } from '../scanner.js';
import { formatText } from '../formatters/text.js';
import { formatSarif } from '../formatters/sarif.js';
import { writeFileSync } from 'fs';
import ora from 'ora';

export async function scanCommand(target: string | undefined, options: Record<string, unknown>): Promise<void> {
  const format = options.sarif ? 'sarif' : options.json ? 'json' : (options.format as string) || 'text';

  const scanOptions: ScanOptions = {
    transport: (options.transport as 'stdio' | 'sse') || 'stdio',
    command: (options.command as string) || target,
    args: options.args as string[] | undefined,
    url: options.url as string | undefined,
    env: parseEnvPairs(options.env as string[] | undefined),
    format: format as ScanOptions['format'],
    output: options.output as string | undefined,
    severity: (options.severity as ScanOptions['severity']) || 'info',
    checks: options.checks as string[] | undefined,
    skip: options.skip as string[] | undefined,
    timeout: parseInt(options.timeout as string) || 30000,
  };

  // Auto-detect transport
  if (scanOptions.url || target?.startsWith('http')) {
    scanOptions.transport = 'sse';
    if (!scanOptions.url && target?.startsWith('http')) {
      scanOptions.url = target;
      scanOptions.command = undefined;
    }
  }

  if (!scanOptions.command && !scanOptions.url) {
    console.error('Error: Provide a target command or --url for SSE transport');
    console.error('Examples:');
    console.error('  mcpsec scan npx @some/mcp-server');
    console.error('  mcpsec scan --command node --args server.js');
    console.error('  mcpsec scan --url http://localhost:3000/sse');
    process.exit(1);
  }

  const spinner = ora('Connecting to MCP server...').start();

  try {
    const scanner = new Scanner(scanOptions);
    spinner.text = 'Running security checks...';
    const result = await scanner.scan();

    spinner.stop();

    // Format output
    let output: string;
    switch (format) {
      case 'json':
        output = JSON.stringify(result, null, 2);
        break;
      case 'sarif':
        output = JSON.stringify(formatSarif(result), null, 2);
        break;
      case 'text':
      default:
        output = formatText(result);
        break;
    }

    // Write to file or stdout
    if (scanOptions.output) {
      writeFileSync(scanOptions.output, output);
      console.log(`Report written to ${scanOptions.output}`);
    } else {
      console.log(output);
    }

    // Exit with non-zero if critical/high findings
    if (result.summary.critical > 0 || result.summary.high > 0) {
      process.exit(1);
    }
  } catch (err) {
    spinner.fail(`Scan failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function parseEnvPairs(pairs?: string[]): Record<string, string> | undefined {
  if (!pairs?.length) return undefined;
  const env: Record<string, string> = {};
  for (const pair of pairs) {
    const idx = pair.indexOf('=');
    if (idx > 0) {
      env[pair.substring(0, idx)] = pair.substring(idx + 1);
    }
  }
  return env;
}
