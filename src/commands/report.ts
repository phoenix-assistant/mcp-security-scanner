import { readFileSync } from 'fs';
import type { ScanResult } from '../types.js';
import { formatText } from '../formatters/text.js';
import { formatSarif } from '../formatters/sarif.js';
import { writeFileSync } from 'fs';

export async function reportCommand(input: string, options: Record<string, unknown>): Promise<void> {
  try {
    const data = readFileSync(input, 'utf-8');
    const result: ScanResult = JSON.parse(data);
    const format = (options.format as string) || 'text';

    let output: string;
    switch (format) {
      case 'sarif':
        output = JSON.stringify(formatSarif(result), null, 2);
        break;
      case 'json':
        output = JSON.stringify(result, null, 2);
        break;
      case 'text':
      default:
        output = formatText(result);
        break;
    }

    if (options.output) {
      writeFileSync(options.output as string, output);
      console.log(`Report written to ${options.output}`);
    } else {
      console.log(output);
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
