import { OpenAI } from 'openai';
import { step } from 'agent-inspect';

export interface LLMClient {
  analyze(params: {
    systemPrompt: string;
    userPrompt: string;
    purpose: string;
  }): Promise<string>;

  analyzeWithSchema<T>(params: {
    systemPrompt: string;
    userPrompt: string;
    schema: { parse: (data: unknown) => T };
    purpose: string;
  }): Promise<T>;
}

export class SecurityLLMClient implements LLMClient {
  private openai: OpenAI;

  constructor(apiKey: string) {
    this.openai = new OpenAI({ apiKey });
  }

  async analyze(params: {
    systemPrompt: string;
    userPrompt: string;
    purpose: string;
  }): Promise<string> {
    return await step.llm(`analyze-${params.purpose}`, async () => {
      const response = await this.openai.chat.completions.create({
        model: 'gpt-4',
        messages: [
          { role: 'system', content: params.systemPrompt },
          { role: 'user', content: params.userPrompt },
        ],
        temperature: 0.3,
      });

      const result = response.choices[0]?.message?.content || '';
      console.log(`[SECURITY-AI] ${params.purpose}:\n${result.substring(0, 200)}...`);
      return result;
    });
  }

  async analyzeWithSchema<T>(params: {
    systemPrompt: string;
    userPrompt: string;
    schema: { parse: (data: unknown) => T };
    purpose: string;
  }): Promise<T> {
    const response = await this.analyze(params);

    try {
      const parsed = JSON.parse(response);
      return params.schema.parse(parsed);
    } catch (error) {
      throw new Error(`LLM response validation failed: ${error}`);
    }
  }
}

export class FakeSecurityLLMClient implements LLMClient {
  async analyze(params: {
    systemPrompt: string;
    userPrompt: string;
    purpose: string;
  }): Promise<string> {
    return await step.llm(`analyze-${params.purpose}`, async () => {
      const responses: Record<string, string> = {
        'prioritize-attack-surface': JSON.stringify({
          priorities: [
            {
              port: 22,
              service: 'ssh',
              priority: 'high',
              reasoning: 'SSH often exposes weak credentials',
            },
            {
              port: 80,
              service: 'http',
              priority: 'medium',
              reasoning: 'Web services may expose application vulnerabilities',
            },
          ],
        }),
        'assess-exploitability': JSON.stringify({
          exploitable: true,
          availableExploits: ['metasploit/auxiliary/scanner/ssh/ssh_login'],
          businessImpact: 'high',
          reasoning: 'Remote code execution is likely with default credentials',
        }),
        'select-exploit': JSON.stringify({
          method: 'safe-proof-of-concept',
          reasoning: 'Non-destructive validation of vulnerability',
          riskLevel: 'low',
          cleanupRequired: false,
        }),
        'assess-risk': JSON.stringify({
          businessImpact: 'high',
          likelihood: 'medium',
          overallRisk: 'high',
          reasoning: 'Database server compromise could expose sensitive records',
        }),
        'generate-report': `# Penetration Test Report

## Executive Summary
One high-severity vulnerability was validated during authorized testing.

## Technical Findings
- SSH service exposed with exploitable configuration

## Risk Prioritization
| Finding | Severity | Risk |
|---------|----------|------|
| SSH RCE | High | High |

## Remediation Roadmap
1. Patch SSH service
2. Enforce key-based authentication
`,
      };

      const result = responses[params.purpose] ?? JSON.stringify({ ok: true });
      console.log(`[SECURITY-AI-MOCK] ${params.purpose}`);
      return result;
    });
  }

  async analyzeWithSchema<T>(params: {
    systemPrompt: string;
    userPrompt: string;
    schema: { parse: (data: unknown) => T };
    purpose: string;
  }): Promise<T> {
    const response = await this.analyze({
      systemPrompt: params.systemPrompt,
      userPrompt: params.userPrompt,
      purpose: params.purpose,
    });
    return params.schema.parse(JSON.parse(response));
  }
}

export function createLLMClient(): LLMClient {
  if (process.env.MOCK_TOOLS === 'true' || !process.env.OPENAI_API_KEY) {
    return new FakeSecurityLLMClient();
  }
  return new SecurityLLMClient(process.env.OPENAI_API_KEY);
}
