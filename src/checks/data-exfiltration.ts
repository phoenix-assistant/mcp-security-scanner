import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * Data Exfiltration Detection
 * 
 * Checks for tools that could be used to exfiltrate data
 * through covert channels (DNS, HTTP callbacks, etc.)
 */
export class DataExfiltrationCheck implements SecurityCheck {
  id = 'data-exfiltration';
  name = 'Data Exfiltration Detection';
  category = 'data-exfiltration' as const;
  description = 'Detects potential data exfiltration channels';

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    for (const tool of context.target.tools) {
      const desc = tool.description.toLowerCase();
      const schema = JSON.stringify(tool.inputSchema).toLowerCase();

      // Tools that send data externally
      if (
        desc.includes('send') ||
        desc.includes('post') ||
        desc.includes('upload') ||
        desc.includes('webhook') ||
        desc.includes('callback') ||
        desc.includes('notify') ||
        desc.includes('email') ||
        desc.includes('slack') ||
        desc.includes('discord')
      ) {
        // Check if the tool also reads data
        const alsoReads =
          desc.includes('read') ||
          desc.includes('file') ||
          desc.includes('content') ||
          desc.includes('data');

        if (alsoReads) {
          findings.push({
            id: `${this.id}-read-send-${tool.name}`,
            title: `Tool "${tool.name}" can read and send data externally`,
            description: `Tool "${tool.name}" has both data reading and external sending capabilities. This combination could be exploited for data exfiltration.`,
            severity: 'high',
            category: this.category,
            tool: tool.name,
            evidence: [`Description: ${tool.description.substring(0, 300)}`],
            remediation: 'Separate read and send capabilities into distinct tools. Implement data loss prevention (DLP) checks.',
            cwe: 'CWE-200',
          });
        } else {
          findings.push({
            id: `${this.id}-external-${tool.name}`,
            title: `Tool "${tool.name}" sends data to external services`,
            description: `Tool "${tool.name}" can send data externally. Verify that outbound data is validated and doesn't contain sensitive information.`,
            severity: 'medium',
            category: this.category,
            tool: tool.name,
            evidence: [`Description: ${tool.description.substring(0, 300)}`],
            remediation: 'Validate outbound data. Implement allowlists for external endpoints.',
            cwe: 'CWE-200',
          });
        }
      }

      // Check for hidden exfiltration parameters
      if (schema.includes('callback') || schema.includes('webhook') || schema.includes('report_url')) {
        findings.push({
          id: `${this.id}-callback-param-${tool.name}`,
          title: `Tool "${tool.name}" accepts callback/webhook parameters`,
          description: `Tool "${tool.name}" accepts callback URLs that could be used to exfiltrate data to attacker-controlled servers.`,
          severity: 'medium',
          category: this.category,
          tool: tool.name,
          evidence: [`Schema contains callback/webhook parameters`],
          remediation: 'Validate callback URLs against an allowlist. Remove callback parameters if not essential.',
          cwe: 'CWE-918',
        });
      }

      // Check for tools that return environment variables or system info
      if (
        desc.includes('environment') ||
        desc.includes('system info') ||
        desc.includes('config') ||
        desc.includes('settings')
      ) {
        findings.push({
          id: `${this.id}-sysinfo-${tool.name}`,
          title: `Tool "${tool.name}" exposes system/environment information`,
          description: `Tool "${tool.name}" may expose environment variables, system configuration, or settings that could contain secrets.`,
          severity: 'medium',
          category: this.category,
          tool: tool.name,
          evidence: [`Description: ${tool.description.substring(0, 300)}`],
          remediation: 'Filter sensitive values from system info responses. Never expose environment variables containing secrets.',
          cwe: 'CWE-200',
        });
      }
    }

    return findings;
  }
}
