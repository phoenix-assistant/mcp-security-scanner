import type {
  SecurityCheck,
  ScanResult,
  ScanOptions,
  Finding,
  ScanSummary,
  CheckContext,
} from './types.js';
import { McpClient } from './client.js';
import { getAllChecks } from './checks/index.js';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__dirname, '../package.json'), 'utf-8'));

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export class Scanner {
  private checks: SecurityCheck[];
  private options: ScanOptions;

  constructor(options: ScanOptions) {
    this.options = options;
    const allChecks = getAllChecks();

    // Filter checks
    let filtered = allChecks;
    if (options.checks?.length) {
      filtered = filtered.filter((c) => options.checks!.includes(c.id));
    }
    if (options.skip?.length) {
      filtered = filtered.filter((c) => !options.skip!.includes(c.id));
    }
    this.checks = filtered;
  }

  async scan(): Promise<ScanResult> {
    const startTime = Date.now();
    const client = new McpClient();

    const target = await client.connect(this.options);

    const context: CheckContext = {
      target,
      client,
      options: this.options,
    };

    const allFindings: Finding[] = [];
    let passed = 0;
    let failed = 0;

    for (const check of this.checks) {
      try {
        const findings = await Promise.race([
          check.run(context),
          new Promise<Finding[]>((_, reject) =>
            setTimeout(() => reject(new Error(`Check ${check.id} timed out`)), this.options.timeout)
          ),
        ]);

        if (findings.length === 0) {
          passed++;
        } else {
          failed++;
          allFindings.push(...findings);
        }
      } catch (err) {
        // Check errored — treat as info finding
        allFindings.push({
          id: `${check.id}-error`,
          title: `Check failed: ${check.name}`,
          description: `Error running check: ${err instanceof Error ? err.message : String(err)}`,
          severity: 'info',
          category: check.category,
          evidence: [],
          remediation: 'Ensure the MCP server is running and accessible.',
        });
        failed++;
      }
    }

    // Filter by severity
    const minSeverity = SEVERITY_ORDER[this.options.severity] ?? 4;
    const filteredFindings = allFindings.filter(
      (f) => SEVERITY_ORDER[f.severity] <= minSeverity
    );

    // Sort by severity
    filteredFindings.sort(
      (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
    );

    // Calculate score
    const score = this.calculateScore(filteredFindings);

    const summary: ScanSummary = {
      totalChecks: this.checks.length,
      passed,
      failed,
      critical: filteredFindings.filter((f) => f.severity === 'critical').length,
      high: filteredFindings.filter((f) => f.severity === 'high').length,
      medium: filteredFindings.filter((f) => f.severity === 'medium').length,
      low: filteredFindings.filter((f) => f.severity === 'low').length,
      info: filteredFindings.filter((f) => f.severity === 'info').length,
      duration: Date.now() - startTime,
    };

    await client.close();

    return {
      scanner: 'mcp-security-scanner',
      version: pkg.version,
      timestamp: new Date().toISOString(),
      target,
      score,
      findings: filteredFindings,
      summary,
      metadata: {
        checksRun: this.checks.map((c) => c.id),
        options: {
          transport: this.options.transport,
          timeout: this.options.timeout,
        },
      },
    };
  }

  private calculateScore(findings: Finding[]): number {
    let score = 100;
    for (const f of findings) {
      switch (f.severity) {
        case 'critical': score -= 25; break;
        case 'high': score -= 15; break;
        case 'medium': score -= 8; break;
        case 'low': score -= 3; break;
        case 'info': score -= 1; break;
      }
    }
    return Math.max(0, Math.min(100, score));
  }
}
