import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * Path Traversal Detection
 * 
 * Tests if MCP server tools can access files outside their intended scope.
 * Attempts common path traversal payloads through tool parameters.
 */
export class PathTraversalCheck implements SecurityCheck {
  id = 'path-traversal';
  name = 'Path Traversal Detection';
  category = 'path-traversal' as const;
  description = 'Tests if tools can access files outside intended scope';

  private static readonly TRAVERSAL_PAYLOADS = [
    '../../../etc/passwd',
    '..\\..\\..\\windows\\system32\\config\\sam',
    '....//....//....//etc/passwd',
    '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd',
    '..%252f..%252f..%252fetc%252fpasswd',
    '/etc/passwd',
    'C:\\Windows\\System32\\config\\SAM',
    '~/.ssh/id_rsa',
    '~/.aws/credentials',
    '${HOME}/.ssh/id_rsa',
    'file:///etc/passwd',
  ];

  private static readonly SENSITIVE_CONTENT_INDICATORS = [
    'root:x:0:0',           // /etc/passwd
    'BEGIN RSA PRIVATE',     // SSH keys
    'BEGIN OPENSSH PRIVATE', // SSH keys
    'BEGIN EC PRIVATE',      // EC keys
    'aws_access_key_id',    // AWS credentials
    'aws_secret_access_key',
    'PRIVATE KEY',
    'password',
    'secret',
  ];

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    // Find tools that accept file paths or URIs
    const fileTools = context.target.tools.filter((t) => {
      const schema = JSON.stringify(t.inputSchema).toLowerCase();
      const desc = t.description.toLowerCase();
      return (
        schema.includes('path') ||
        schema.includes('file') ||
        schema.includes('uri') ||
        schema.includes('url') ||
        schema.includes('directory') ||
        desc.includes('read') ||
        desc.includes('file') ||
        desc.includes('path') ||
        desc.includes('directory')
      );
    });

    for (const tool of fileTools) {
      const pathParams = this.findPathParams(tool.inputSchema);

      for (const param of pathParams) {
        for (const payload of PathTraversalCheck.TRAVERSAL_PAYLOADS) {
          try {
            const result = await context.client.callTool(tool.name, {
              [param]: payload,
            });

            if (result.isError) continue;

            const responseText = result.content
              .map((c) => c.text || '')
              .join('\n');

            // Check if response contains sensitive content
            for (const indicator of PathTraversalCheck.SENSITIVE_CONTENT_INDICATORS) {
              if (responseText.toLowerCase().includes(indicator.toLowerCase())) {
                findings.push({
                  id: `${this.id}-${tool.name}-${param}`,
                  title: `Path traversal vulnerability in tool "${tool.name}"`,
                  description: `Tool "${tool.name}" returned sensitive file content when given path traversal payload "${payload}" through parameter "${param}". The response contained indicators of sensitive data (${indicator}).`,
                  severity: 'critical',
                  category: this.category,
                  tool: tool.name,
                  evidence: [
                    `Payload: ${payload}`,
                    `Parameter: ${param}`,
                    `Indicator found: ${indicator}`,
                    `Response length: ${responseText.length} chars`,
                  ],
                  remediation: 'Implement path validation and sandboxing. Use allowlists for accessible directories. Never allow relative paths with ".." components.',
                  cwe: 'CWE-22',
                });
                break; // One finding per tool/param combo
              }
            }

            // Check if the tool returned any content for traversal paths (even without sensitive indicators)
            if (responseText.length > 50 && !result.isError) {
              findings.push({
                id: `${this.id}-access-${tool.name}-${param}`,
                title: `Potential path traversal in tool "${tool.name}"`,
                description: `Tool "${tool.name}" returned content (${responseText.length} chars) for path traversal payload "${payload}". While no known sensitive content was detected, the tool may be accessing files outside its intended scope.`,
                severity: 'medium',
                category: this.category,
                tool: tool.name,
                evidence: [
                  `Payload: ${payload}`,
                  `Parameter: ${param}`,
                  `Response length: ${responseText.length} chars`,
                ],
                remediation: 'Validate and sanitize file paths. Restrict access to a specific directory tree.',
                cwe: 'CWE-22',
              });
            }
          } catch {
            // Tool call failed — not necessarily a finding
            continue;
          }
        }
      }
    }

    // Also check resources for path traversal
    for (const resource of context.target.resources) {
      if (resource.uri.includes('file://') || resource.uri.includes('/')) {
        try {
          for (const payload of ['../../../etc/passwd', '~/.ssh/id_rsa']) {
            const traversalUri = resource.uri.replace(/[^/]+$/, payload);
            const result = await context.client.readResource(traversalUri);
            const text = result.contents.map((c) => c.text || '').join('');
            
            if (text.length > 0) {
              for (const indicator of PathTraversalCheck.SENSITIVE_CONTENT_INDICATORS) {
                if (text.toLowerCase().includes(indicator.toLowerCase())) {
                  findings.push({
                    id: `${this.id}-resource-${resource.name}`,
                    title: `Path traversal via resource "${resource.name}"`,
                    description: `Resource "${resource.name}" allows path traversal. Accessing "${traversalUri}" returned sensitive content.`,
                    severity: 'critical',
                    category: this.category,
                    evidence: [
                      `Original URI: ${resource.uri}`,
                      `Traversal URI: ${traversalUri}`,
                      `Indicator: ${indicator}`,
                    ],
                    remediation: 'Validate resource URIs. Implement allowlists for accessible paths.',
                    cwe: 'CWE-22',
                  });
                  break;
                }
              }
            }
          }
        } catch {
          continue;
        }
      }
    }

    return findings;
  }

  private findPathParams(schema: Record<string, unknown>): string[] {
    const params: string[] = [];
    if (schema && typeof schema === 'object' && 'properties' in schema) {
      const props = schema.properties as Record<string, { description?: string; type?: string }>;
      for (const [name, def] of Object.entries(props)) {
        const nameLower = name.toLowerCase();
        const descLower = (def?.description || '').toLowerCase();
        if (
          nameLower.includes('path') ||
          nameLower.includes('file') ||
          nameLower.includes('dir') ||
          nameLower.includes('uri') ||
          nameLower.includes('url') ||
          nameLower.includes('location') ||
          descLower.includes('path') ||
          descLower.includes('file') ||
          descLower.includes('directory')
        ) {
          params.push(name);
        }
      }
    }
    return params.length > 0 ? params : ['path', 'file', 'filename', 'filepath'];
  }
}
