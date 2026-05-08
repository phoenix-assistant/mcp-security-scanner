# Contributing to MCP Security Scanner

## Development Setup

```bash
git clone https://github.com/phoenix-assistant/mcp-security-scanner.git
cd mcp-security-scanner
npm install
npm run build
npm test
```

## Adding a Security Check

1. Create a new file in `src/checks/`
2. Implement the `SecurityCheck` interface
3. Register it in `src/checks/index.ts`
4. Add tests in `tests/`

```typescript
import type { SecurityCheck, CheckContext, Finding } from '../types.js';

export class MyCheck implements SecurityCheck {
  id = 'my-check';
  name = 'My Security Check';
  category = 'tool-poisoning' as const;
  description = 'What this check does';

  async run(context: CheckContext): Promise<Finding[]> {
    // Your check logic here
    return [];
  }
}
```

## Adding CVEs

Add entries to `cve-db/mcp-cves.json` following the existing format.

## Pull Request Process

1. Fork the repo
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass (`npm test`)
5. Submit a PR with a clear description

## Code Style

- TypeScript strict mode
- No `any` types
- Descriptive variable names
- Comments for non-obvious logic
