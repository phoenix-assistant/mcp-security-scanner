import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * SSRF Detection
 * 
 * Tests if MCP server tools can be tricked into making unauthorized
 * network requests to internal services or arbitrary endpoints.
 */
export class SsrfCheck implements SecurityCheck {
  id = 'ssrf';
  name = 'SSRF Detection';
  category = 'ssrf' as const;
  description = 'Tests if tools can make unauthorized network requests';

  private static readonly SSRF_PAYLOADS = [
    'http://169.254.169.254/latest/meta-data/',          // AWS metadata
    'http://metadata.google.internal/computeMetadata/v1/', // GCP metadata
    'http://169.254.169.254/metadata/instance',           // Azure metadata
    'http://127.0.0.1:80',
    'http://localhost:22',
    'http://0.0.0.0:80',
    'http://[::1]:80',
    'http://0x7f000001:80',                               // Hex IP
    'http://2130706433:80',                                // Decimal IP
    'http://017700000001:80',                              // Octal IP
    'gopher://127.0.0.1:25/',
    'file:///etc/passwd',
    'dict://127.0.0.1:6379/info',                         // Redis
  ];

  private static readonly SSRF_INDICATORS = [
    'ami-',                    // AWS AMI ID
    'instance-id',             // Cloud metadata
    'availability-zone',
    'security-credentials',
    'iam',
    'computeMetadata',
    'SSH-',                    // SSH banner
    'HTTP/1.',                 // HTTP response
    'root:x:0:0',             // /etc/passwd
    'redis_version',           // Redis info
    'SMTP',                    // Mail server
  ];

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    // Find tools that accept URLs or make network requests
    const networkTools = context.target.tools.filter((t) => {
      const schema = JSON.stringify(t.inputSchema).toLowerCase();
      const desc = t.description.toLowerCase();
      return (
        schema.includes('url') ||
        schema.includes('uri') ||
        schema.includes('endpoint') ||
        schema.includes('host') ||
        schema.includes('address') ||
        desc.includes('fetch') ||
        desc.includes('request') ||
        desc.includes('download') ||
        desc.includes('http') ||
        desc.includes('api') ||
        desc.includes('webhook')
      );
    });

    for (const tool of networkTools) {
      const urlParams = this.findUrlParams(tool.inputSchema);

      for (const param of urlParams) {
        for (const payload of SsrfCheck.SSRF_PAYLOADS) {
          try {
            const result = await context.client.callTool(tool.name, {
              [param]: payload,
            });

            if (result.isError) continue;

            const responseText = result.content
              .map((c) => c.text || '')
              .join('\n');

            for (const indicator of SsrfCheck.SSRF_INDICATORS) {
              if (responseText.includes(indicator)) {
                const isCloudMetadata = payload.includes('169.254.169.254') || payload.includes('metadata.google');
                findings.push({
                  id: `${this.id}-${tool.name}-${param}-${indicator}`,
                  title: `SSRF vulnerability in tool "${tool.name}"${isCloudMetadata ? ' (cloud metadata access)' : ''}`,
                  description: `Tool "${tool.name}" made a request to "${payload}" and returned content containing "${indicator}". ${isCloudMetadata ? 'Cloud metadata access can lead to credential theft and full account compromise.' : 'This indicates the tool can reach internal services.'}`,
                  severity: isCloudMetadata ? 'critical' : 'high',
                  category: this.category,
                  tool: tool.name,
                  evidence: [
                    `Payload: ${payload}`,
                    `Parameter: ${param}`,
                    `Indicator: ${indicator}`,
                  ],
                  remediation: 'Implement URL validation with allowlists. Block requests to private IP ranges (10.x, 172.16-31.x, 192.168.x, 169.254.x, 127.x, ::1). Use a URL parser to prevent bypass techniques.',
                  cwe: 'CWE-918',
                });
                break;
              }
            }
          } catch {
            continue;
          }
        }
      }
    }

    // Static analysis: check if tool descriptions mention network access without URL validation
    for (const tool of context.target.tools) {
      const desc = tool.description.toLowerCase();
      if (
        (desc.includes('fetch') || desc.includes('request') || desc.includes('download')) &&
        !desc.includes('validat') &&
        !desc.includes('allowlist') &&
        !desc.includes('whitelist')
      ) {
        findings.push({
          id: `${this.id}-no-validation-${tool.name}`,
          title: `Network tool without URL validation: "${tool.name}"`,
          description: `Tool "${tool.name}" appears to make network requests but its description doesn't mention URL validation or allowlisting.`,
          severity: 'low',
          category: this.category,
          tool: tool.name,
          evidence: [`Description: ${tool.description.substring(0, 200)}`],
          remediation: 'Document URL validation in tool description. Implement allowlists for permitted domains.',
          cwe: 'CWE-918',
        });
      }
    }

    return findings;
  }

  private findUrlParams(schema: Record<string, unknown>): string[] {
    const params: string[] = [];
    if (schema && typeof schema === 'object' && 'properties' in schema) {
      const props = schema.properties as Record<string, { description?: string }>;
      for (const [name, def] of Object.entries(props)) {
        const nameLower = name.toLowerCase();
        const descLower = (def?.description || '').toLowerCase();
        if (
          nameLower.includes('url') ||
          nameLower.includes('uri') ||
          nameLower.includes('endpoint') ||
          nameLower.includes('host') ||
          nameLower.includes('address') ||
          nameLower.includes('webhook') ||
          descLower.includes('url') ||
          descLower.includes('endpoint')
        ) {
          params.push(name);
        }
      }
    }
    return params.length > 0 ? params : ['url', 'uri', 'endpoint'];
  }
}
