/**
 * 16_mastra.ts - Signed tool calls in Mastra
 *
 * A person lets an agent read one calendar. Every tool call the agent makes
 * is signed with the agent's identity, under that grant. A call outside the
 * grant does not run, and the model is told why.
 *
 * The model here is the AI SDK's mock model, a stand-in that asks for one
 * tool call, so the example runs offline. Pass a real model to the Agent and
 * nothing else changes.
 *
 * Run:
 *   npm install @vouch-protocol-official/sdk @mastra/core zod ai
 *   npx tsx 16_mastra.ts
 */

import { Agent } from '@mastra/core/agent';
import { createTool } from '@mastra/core/tools';
import { MockLanguageModelV3 } from 'ai/test';
import { z } from 'zod';

import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

/** Asks for one readDay call, then repeats what the tool answered. */
function standInModel(input: Record<string, unknown>) {
  let step = 0;
  return new MockLanguageModelV3({
    doGenerate: async (options: { prompt: Array<{ role: string; content: unknown }> }) => {
      step += 1;
      if (step === 1) {
        return {
          content: [{ type: 'tool-call', toolCallId: 'c1', toolName: 'readDay', input: JSON.stringify(input) }],
          finishReason: { unified: 'tool-calls', raw: 'tool_calls' },
          usage,
          warnings: [],
        };
      }
      const result = options.prompt.find((m) => m.role === 'tool')?.content as Array<{
        output: { value: unknown };
      }>;
      return {
        content: [{ type: 'text', text: String(result[0].output.value) }],
        finishReason: { unified: 'stop', raw: 'stop' },
        usage,
        warnings: [],
      };
    },
  } as never);
}

const readDay = createTool({
  id: 'readDay',
  description: 'Read one day of a calendar',
  inputSchema: z.object({ user: z.string(), day: z.string() }),
  execute: async ({ user, day }) => `${user} is free on ${day}`,
});

async function main() {
  const person = await AgentIdentity.create(undefined, { persist: false });
  const me = await AgentIdentity.create(undefined, { persist: false });
  const grant = await person.delegate({
    action: 'readDay',
    target: 'calendar',
    resource: 'calendar:alice',
    to: me.did,
  });

  const tools = signMastraTools(
    { readDay },
    { signer: me, parentCredential: grant, resource: 'calendar:{user}/{day}' },
  );

  for (const user of ['alice', 'bob']) {
    const agent = new Agent({
      id: 'calendar',
      name: 'calendar',
      instructions: 'Help with the calendar.',
      model: standInModel({ user, day: 'monday' }) as never,
      tools,
    });
    const result = await agent.generate(`Is ${user} free on Monday?`, { maxSteps: 2 } as never);
    console.log(`${user}: ${result.text}`);
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
