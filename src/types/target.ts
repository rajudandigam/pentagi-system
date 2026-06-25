import { z } from 'zod';

export const TargetSchema = z.object({
  id: z.string(),
  ip: z.string(),
  hostname: z.string().optional(),
  ports: z.array(z.number()).optional(),
  services: z
    .array(
      z.object({
        port: z.number(),
        protocol: z.string(),
        service: z.string(),
        version: z.string().optional(),
      })
    )
    .optional(),
  authorized: z.boolean(),
  authorizedScopes: z.array(z.string()),
  businessFunction: z.string().optional(),
});

export type Target = z.infer<typeof TargetSchema>;

export const AuthorizationScopeSchema = z.object({
  networks: z.array(z.string()),
  hosts: z.array(z.string()),
  excludedHosts: z.array(z.string()),
  allowedActions: z.array(
    z.enum([
      'scan',
      'enumerate',
      'vulnerability-scan',
      'exploit-low-risk',
      'exploit-medium-risk',
      'exploit-high-risk',
    ])
  ),
  restrictions: z.object({
    noDestructiveTests: z.boolean(),
    noDOS: z.boolean(),
    businessHoursOnly: z.boolean(),
  }),
});

export type AuthorizationScope = z.infer<typeof AuthorizationScopeSchema>;
