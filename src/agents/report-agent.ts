import { inspectRun, step } from 'agent-inspect';
import { Finding } from '../types/finding';
import { LLMClient } from '../core/llm-client';

export class ReportAgent {
  constructor(private llm: LLMClient) {}

  async generateReport(findings: Finding[], sessionId: string): Promise<string> {
    return await inspectRun(
      `report-generation-${sessionId}`,
      async () => {
        const report = await step('generate-executive-summary', async () => {
          return await step.llm('create-report', async () => {
            const analysis = await this.llm.analyze({
              systemPrompt:
                'You are a security consultant writing a penetration testing report for executives and technical teams.',
              userPrompt: `Findings: ${JSON.stringify(findings, null, 2)}

Create a professional penetration testing report with:

1. Executive Summary (non-technical, business-focused)
2. Technical Findings (detailed, actionable)
3. Risk Prioritization Matrix
4. Remediation Roadmap

Format as markdown.`,
              purpose: 'generate-report',
            });

            return analysis;
          });
        });

        console.log(`[REPORT] Generated report (${report.length} chars)`);
        return report;
      },
      { traceDir: `./.agent-inspect/pentests/${sessionId}`, silent: true }
    );
  }
}
