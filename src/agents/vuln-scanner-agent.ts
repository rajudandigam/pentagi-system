import { inspectRun, step } from 'agent-inspect';
import { Target } from '../types/target';
import { Vulnerability } from '../types/vulnerability';
import { LLMClient } from '../core/llm-client';
import { AuthorizationManager } from '../core/authorization';

export class VulnScannerAgent {
  constructor(
    private llm: LLMClient,
    private authManager: AuthorizationManager
  ) {}

  async assessVulnerabilities(
    target: Target,
    services: Array<{ port: number; service: string; version?: string }>,
    sessionId: string
  ): Promise<Vulnerability[]> {
    return await inspectRun(
      `vuln-scan-${target.ip}-${sessionId}`,
      async () => {
        const authCheck = await this.authManager.verifyAuthorization(target, 'vulnerability-scan');
        if (!authCheck.authorized) {
          throw new Error(`Authorization failed: ${authCheck.reason}`);
        }

        const vulnerabilities: Vulnerability[] = [];

        for (const service of services) {
          await step(`scan-${service.service}-${service.port}`, async () => {
            const knownVulns = await step.tool('check-cve-database', async () => {
              console.log(`[VULN-SCAN] Checking ${service.service} ${service.version}`);
              return [
                {
                  cveId: 'CVE-2023-12345',
                  title: `${service.service} Remote Code Execution`,
                  severity: 'medium' as const,
                  cvssScore: 6.5,
                },
              ];
            });

            for (const vuln of knownVulns) {
              const assessment = await step.llm('assess-exploitability', async () => {
                const analysis = await this.llm.analyze({
                  systemPrompt:
                    'You are a security researcher. Assess vulnerability exploitability and business impact. Respond ONLY with JSON, no additional text.',
                  userPrompt: `Vulnerability: ${vuln.cveId} - ${vuln.title}
Service: ${service.service} ${service.version}
Target: ${target.ip} (${target.businessFunction || 'Unknown'})

Assess:
1. Is this exploitable in practice?
2. What exploits are available?
3. What is the business impact?

Respond with JSON:
{
 "exploitable": boolean,
 "availableExploits": string[],
 "businessImpact": "low"|"medium"|"high"|"critical",
 "reasoning": string
}`,
                  purpose: 'assess-exploitability',
                });

                return JSON.parse(analysis) as {
                  exploitable: boolean;
                  availableExploits: string[];
                  businessImpact: string;
                  reasoning: string;
                };
              });

              vulnerabilities.push({
                id: `${target.ip}-${service.port}-${vuln.cveId}`,
                cveId: vuln.cveId,
                title: vuln.title,
                description: assessment.reasoning,
                severity: vuln.severity,
                cvssScore: vuln.cvssScore,
                targetHost: target.ip,
                targetPort: service.port,
                service: service.service,
                exploitable: assessment.exploitable,
                availableExploits: assessment.availableExploits,
                remediation: `Upgrade ${service.service} to latest version`,
              });
            }
          });
        }

        console.log(`[VULN-SCAN] Found ${vulnerabilities.length} vulnerabilities`);
        return vulnerabilities;
      },
      { traceDir: `./.agent-inspect/pentests/${sessionId}`, silent: true }
    );
  }
}
