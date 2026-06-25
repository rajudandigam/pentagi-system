import { inspectRun, step } from 'agent-inspect';
import { Target } from '../types/target';
import { LLMClient } from '../core/llm-client';
import { AuthorizationManager } from '../core/authorization';
import { SecurityToolsAPI } from '../core/tools-api';

export class ReconAgent {
  constructor(
    private llm: LLMClient,
    private authManager: AuthorizationManager,
    private tools: SecurityToolsAPI
  ) {}

  async scanTarget(target: Target, sessionId: string) {
    return await inspectRun(
      `recon-${target.ip}-${sessionId}`,
      async () => {
        const authCheck = await this.authManager.verifyAuthorization(target, 'scan');
        if (!authCheck.authorized) {
          throw new Error(`Authorization failed: ${authCheck.reason}`);
        }

        const scanResult = await step('port-scan', async () => {
          return await this.tools.nmapScan(target.ip);
        });

        console.log(`[RECON] Found ${scanResult.openPorts.length} open ports on ${target.ip}`);

        const services = await step('enumerate-services', async () => {
          const serviceList = [];

          for (const svc of scanResult.services) {
            console.log(`[RECON] Port ${svc.port}: ${svc.service} ${svc.version || ''}`);
            serviceList.push(svc);
          }

          return serviceList;
        });

        const prioritized = await step('prioritize-targets', async () => {
          const analysis = await this.llm.analyze({
            systemPrompt:
              'You are a penetration tester. Analyze discovered services and prioritize targets by vulnerability likelihood and business impact. Respond ONLY with JSON, no additional text.',
            userPrompt: `Target: ${target.ip} (${target.businessFunction || 'Unknown function'})

Services discovered:
${services.map((s) => `- Port ${s.port}: ${s.service} ${s.version || ''}`).join('\n')}

Prioritize services for vulnerability assessment. Explain reasoning.

Respond with JSON:
{
 "priorities": [
   {"port": number, "service": string, "priority": "critical"|"high"|"medium"|"low", "reasoning": string}
 ]
}`,
            purpose: 'prioritize-attack-surface',
          });

          return JSON.parse(analysis) as {
            priorities: Array<{
              port: number;
              service: string;
              priority: string;
              reasoning: string;
            }>;
          };
        });

        return {
          target,
          openPorts: scanResult.openPorts,
          services,
          prioritizedTargets: prioritized.priorities,
        };
      },
      { traceDir: `./.agent-inspect/pentests/${sessionId}`, silent: true }
    );
  }
}
