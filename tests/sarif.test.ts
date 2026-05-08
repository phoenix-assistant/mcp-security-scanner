import { describe, it, expect } from 'vitest';
import { formatSarif } from '../src/formatters/sarif.js';
import type { ScanResult } from '../src/types.js';

describe('SARIF Formatter', () => {
  it('produces valid SARIF structure', () => {
    const result: ScanResult = {
      scanner: 'mcp-security-scanner',
      version: '0.1.0',
      timestamp: '2026-05-08T00:00:00Z',
      target: {
        name: 'test',
        transport: 'stdio',
        tools: [],
        resources: [],
        prompts: [],
      },
      score: 75,
      findings: [{
        id: 'test-finding',
        title: 'Test Finding',
        description: 'A test finding',
        severity: 'high',
        category: 'tool-poisoning',
        evidence: ['test evidence'],
        remediation: 'Fix it',
        cwe: 'CWE-94',
      }],
      summary: {
        totalChecks: 1,
        passed: 0,
        failed: 1,
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        info: 0,
        duration: 100,
      },
      metadata: {},
    };

    const sarif = formatSarif(result) as Record<string, unknown>;
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif');
    expect((sarif.runs as Array<Record<string, unknown>>).length).toBe(1);
  });
});
