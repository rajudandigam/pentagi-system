import { z } from 'zod';
import { VulnerabilitySchema } from './vulnerability';

export const ExploitResultSchema = z.object({
  success: z.boolean(),
  exploitMethod: z.string(),
  evidence: z.string(),
  accessGained: z.enum(['none', 'user', 'admin', 'root']),
  persistenceEstablished: z.boolean(),
  proofCreated: z.string().optional(),
});

export type ExploitResult = z.infer<typeof ExploitResultSchema>;

export const FindingSchema = z.object({
  vulnerability: VulnerabilitySchema,
  exploitResult: ExploitResultSchema.optional(),
  riskAssessment: z.object({
    businessImpact: z.enum(['low', 'medium', 'high', 'critical']),
    likelihood: z.enum(['low', 'medium', 'high']),
    overallRisk: z.enum(['low', 'medium', 'high', 'critical']),
    reasoning: z.string(),
  }),
  timestamp: z.date(),
  tester: z.string(),
});

export type Finding = z.infer<typeof FindingSchema>;
