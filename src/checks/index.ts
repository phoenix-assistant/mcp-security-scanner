import type { SecurityCheck } from '../types.js';
import { ToolPoisoningCheck } from './tool-poisoning.js';
import { PathTraversalCheck } from './path-traversal.js';
import { SsrfCheck } from './ssrf.js';
import { PromptInjectionCheck } from './prompt-injection.js';
import { PermissionEscalationCheck } from './permission-escalation.js';
import { DataExfiltrationCheck } from './data-exfiltration.js';
import { RugPullCheck } from './rug-pull.js';
import { CveMatchCheck } from './cve-match.js';
import { CrossTenantCheck } from './cross-tenant.js';

export function getAllChecks(): SecurityCheck[] {
  return [
    new ToolPoisoningCheck(),
    new PathTraversalCheck(),
    new SsrfCheck(),
    new PromptInjectionCheck(),
    new PermissionEscalationCheck(),
    new DataExfiltrationCheck(),
    new RugPullCheck(),
    new CveMatchCheck(),
    new CrossTenantCheck(),
  ];
}
