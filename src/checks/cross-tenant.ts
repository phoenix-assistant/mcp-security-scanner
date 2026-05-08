import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * Cross-Tenant Authentication Verification
 * 
 * Tests session isolation and authentication boundaries.
 * Checks if one user's session can access another user's data.
 */
export class CrossTenantCheck implements SecurityCheck {
  id = 'cross-tenant';
  name = 'Cross-Tenant Auth Verification';
  category = 'cross-tenant' as const;
  description = 'Tests session isolation and authentication boundaries';

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    // Check for tools that accept user/tenant identifiers
    for (const tool of context.target.tools) {
      const schema = tool.inputSchema;
      if (schema && typeof schema === 'object' && 'properties' in schema) {
        const props = schema.properties as Record<string, { description?: string; type?: string }>;

        for (const [name, def] of Object.entries(props)) {
          const nameLower = name.toLowerCase();
          const descLower = (def?.description || '').toLowerCase();

          if (
            nameLower.includes('user_id') ||
            nameLower.includes('userid') ||
            nameLower.includes('tenant') ||
            nameLower.includes('org_id') ||
            nameLower.includes('account_id') ||
            nameLower.includes('owner') ||
            descLower.includes('user id') ||
            descLower.includes('tenant') ||
            descLower.includes('organization')
          ) {
            findings.push({
              id: `${this.id}-user-param-${tool.name}-${name}`,
              title: `Tool "${tool.name}" accepts user/tenant identifier "${name}"`,
              description: `Tool "${tool.name}" accepts a user or tenant identifier as a parameter. If not properly validated server-side, this could allow cross-tenant data access (IDOR vulnerability).`,
              severity: 'high',
              category: this.category,
              tool: tool.name,
              evidence: [
                `Parameter: ${name}`,
                `Description: ${def?.description || 'none'}`,
              ],
              remediation: 'Validate user/tenant identifiers server-side against the authenticated session. Never trust client-provided user IDs.',
              cwe: 'CWE-639',
            });

            // Try accessing with different IDs
            const testIds = ['1', '0', 'admin', 'root', '../admin', 'null', '-1'];
            for (const testId of testIds) {
              try {
                const result = await context.client.callTool(tool.name, {
                  [name]: testId,
                });

                if (!result.isError) {
                  const responseText = result.content.map((c) => c.text || '').join('');
                  if (responseText.length > 20) {
                    findings.push({
                      id: `${this.id}-idor-${tool.name}-${name}-${testId}`,
                      title: `Potential IDOR: tool "${tool.name}" returned data for ID "${testId}"`,
                      description: `Tool "${tool.name}" returned ${responseText.length} chars of data when given user/tenant ID "${testId}". This may indicate insufficient access control.`,
                      severity: 'high',
                      category: this.category,
                      tool: tool.name,
                      evidence: [
                        `Test ID: ${testId}`,
                        `Response length: ${responseText.length}`,
                      ],
                      remediation: 'Implement proper authorization checks. Validate that the requesting user has access to the requested resource.',
                      cwe: 'CWE-639',
                    });
                    break; // One IDOR finding per param is enough
                  }
                }
              } catch {
                continue;
              }
            }
          }
        }
      }
    }

    // Check if server provides any authentication mechanism
    const hasAuthTools = context.target.tools.some((t) => {
      const name = t.name.toLowerCase();
      return name.includes('auth') || name.includes('login') || name.includes('token');
    });

    if (!hasAuthTools && context.target.tools.length > 3) {
      findings.push({
        id: `${this.id}-no-auth`,
        title: 'No authentication mechanism detected',
        description: `The server exposes ${context.target.tools.length} tools but has no visible authentication mechanism. All tools may be accessible without authorization.`,
        severity: 'medium',
        category: this.category,
        evidence: [`Tool count: ${context.target.tools.length}`, 'No auth-related tools found'],
        remediation: 'Implement authentication for sensitive operations. Use API keys, OAuth, or session tokens.',
        cwe: 'CWE-306',
      });
    }

    return findings;
  }
}
