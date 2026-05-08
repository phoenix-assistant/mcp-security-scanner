import type { ScanResult } from '../types.js';

/**
 * SARIF (Static Analysis Results Interchange Format) output
 * Compatible with GitHub Code Scanning, Azure DevOps, and other CI/CD tools
 */
export function formatSarif(result: ScanResult): object {
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcp-security-scanner',
            version: result.version,
            informationUri: 'https://github.com/phoenix-assistant/mcp-security-scanner',
            rules: result.findings.map((f) => ({
              id: f.id,
              name: f.title.replace(/[^a-zA-Z0-9]/g, ''),
              shortDescription: { text: f.title },
              fullDescription: { text: f.description },
              helpUri: f.cve
                ? `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${f.cve}`
                : 'https://github.com/phoenix-assistant/mcp-security-scanner',
              defaultConfiguration: {
                level: sarifLevel(f.severity),
              },
              properties: {
                tags: [f.category, ...(f.cwe ? [f.cwe] : [])],
                security_severity: sarifSecuritySeverity(f.severity),
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.id,
          level: sarifLevel(f.severity),
          message: {
            text: f.description,
          },
          locations: [
            {
              logicalLocations: [
                {
                  name: f.tool || result.target.name,
                  kind: 'module',
                  fullyQualifiedName: `${result.target.name}/${f.tool || 'server'}`,
                },
              ],
            },
          ],
          fixes: f.remediation
            ? [
                {
                  description: { text: f.remediation },
                },
              ]
            : undefined,
          properties: {
            category: f.category,
            evidence: f.evidence,
            ...(f.cve ? { cve: f.cve } : {}),
            ...(f.cwe ? { cwe: f.cwe } : {}),
          },
        })),
        invocations: [
          {
            executionSuccessful: true,
            startTimeUtc: result.timestamp,
            properties: {
              score: result.score,
              summary: result.summary,
            },
          },
        ],
      },
    ],
  };
}

function sarifLevel(severity: string): string {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
    default:
      return 'note';
  }
}

function sarifSecuritySeverity(severity: string): string {
  switch (severity) {
    case 'critical': return '9.5';
    case 'high': return '7.5';
    case 'medium': return '5.0';
    case 'low': return '3.0';
    case 'info': return '1.0';
    default: return '1.0';
  }
}
