/**
 * Vouch Protocol VS Code extension - v0.1.0.
 *
 * The extension is deliberately small and local-first. It does NOT phone home,
 * does NOT require an internet connection to function, and does NOT scan the
 * user's source for "vouch readiness" without consent. Three things it does:
 *
 *   1. Insert language-aware local-first quickstart snippets at the cursor
 *      (Python, TypeScript, Go). Same code as the vouch-protocol.org Guides,
 *      so a developer can ctrl-shift-P -> "Vouch: Insert" and have a working
 *      sign+verify loop without leaving VS Code.
 *
 *   2. Open an integrated terminal and run `vouch init` for the user, after
 *      asking for a domain (default "localhost" for dev work). Friendly nudge
 *      toward did:web:localhost first, then graduate to a real domain.
 *
 *   3. Open the Vouch Protocol AI Assistant chat in the user's default browser, so they
 *      can ask Vouch-specific questions without copy-pasting docs.
 *
 * A status-bar item (right side) gives a single click into the Vouch command
 * group. Configurable in settings (vouch.statusBar.enabled).
 */

import * as vscode from 'vscode';

const QUICKSTART_PYTHON = `from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.policy import Policy

# An identity that lasts for this run. "localhost" is a label inside the
# DID; nothing is published. Run \`vouch init\` for one that is saved.
identity = generate_identity(domain="localhost")
signer = Signer.from_keypair(identity)

# The agent signs one action.
credential = signer.sign({
    "action": "submit_claim",
    "target": "claims-api",
    "resource": "https://insurance.example.com/claims/HC-001",
})

# The receiving side: a guard reads a policy (normally vouch-policy.json).
# Here it pins the agent's key, so nothing is fetched.
guard = Guard(Policy.from_dict({
    "version": 1,
    "target": "claims-api",
    "trust": {"keys": {identity.did: signer.get_public_key_multikey()}},
    "network": {"didResolution": False},
    "checks": {"revocation": False},
    "rules": [{"did": identity.did, "allow": [
        {"action": "submit_claim", "resource": "https://insurance.example.com/claims/**"},
    ]}],
}))
decision = guard.check(credential, Call("submit_claim", "https://insurance.example.com/claims/HC-001"))
print("allowed:", decision.allowed, decision.reason or "")
`;

const QUICKSTART_TYPESCRIPT = `import { AgentIdentity, Guard, policyFromObject } from '@vouch-protocol-official/sdk';

async function main() {
  // An identity that lasts for this run (persist: false). Run \`vouch init\`
  // for one that is saved.
  const agent = await AgentIdentity.create(undefined, { persist: false });

  // The agent signs one action.
  const credential = await agent.sign({
    action: 'submit_claim',
    target: 'claims-api',
    resource: 'https://insurance.example.com/claims/HC-001',
  });

  // The receiving side: a guard reads a policy (normally vouch-policy.json,
  // with loadPolicy()). Here it trusts this agent's DID.
  const guard = new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'claims-api',
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [
          {
            did: agent.did,
            allow: [{ action: 'submit_claim', resource: 'https://insurance.example.com/claims/**' }],
          },
        ],
      },
      { env: {} },
    ),
  );
  const decision = await guard.check(credential, {
    action: 'submit_claim',
    resource: 'https://insurance.example.com/claims/HC-001',
  });
  console.log('allowed:', decision.allowed, decision.reason ?? '');
}

main().catch(console.error);
`;

const QUICKSTART_GO = `// Run the Vouch sidecar locally:
//   ./vouch-sidecar --did did:web:localhost --port 8877 --key ephemeral
//
// Then sign a credential by POSTing to localhost. Any language can call it.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
)

func main() {
	body := []byte(\`{
		"subjectDid": "did:web:localhost",
		"intent": {
			"action": "submit_claim",
			"target": "claim:HC-001",
			"resource": "https://insurance.example.com/claims/HC-001"
		},
		"validSeconds": 300
	}\`)

	resp, err := http.Post(
		"http://localhost:8877/sign",
		"application/json",
		bytes.NewReader(body),
	)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	out, _ := io.ReadAll(resp.Body)
	fmt.Println(string(out))
}
`;

type QuickstartLang = 'python' | 'typescript' | 'go';

function quickstartFor(lang: QuickstartLang): string {
  switch (lang) {
    case 'python':
      return QUICKSTART_PYTHON;
    case 'typescript':
      return QUICKSTART_TYPESCRIPT;
    case 'go':
      return QUICKSTART_GO;
  }
}

function detectLanguageFor(editor: vscode.TextEditor | undefined): QuickstartLang {
  const id = editor?.document.languageId;
  if (id === 'python') return 'python';
  if (id === 'go') return 'go';
  return 'typescript';
}

async function insertLocalQuickstart(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  const detected = detectLanguageFor(editor);
  const choice = await vscode.window.showQuickPick(
    [
      { label: 'Python', value: 'python' as QuickstartLang, description: detected === 'python' ? '(matches current file)' : undefined },
      { label: 'TypeScript / JavaScript', value: 'typescript' as QuickstartLang, description: detected === 'typescript' ? '(matches current file)' : undefined },
      { label: 'Go', value: 'go' as QuickstartLang, description: detected === 'go' ? '(matches current file)' : undefined },
    ],
    {
      placeHolder: 'Pick a language for the local-first sign + verify quickstart',
    },
  );
  if (!choice) return;

  const snippet = quickstartFor(choice.value);

  if (!editor) {
    // No active editor - open a fresh untitled buffer in the chosen language.
    const langId = choice.value === 'typescript' ? 'typescript' : choice.value;
    const doc = await vscode.workspace.openTextDocument({
      content: snippet,
      language: langId,
    });
    await vscode.window.showTextDocument(doc);
    return;
  }

  await editor.edit((builder) => {
    builder.insert(editor.selection.active, snippet);
  });
}

async function runInit(): Promise<void> {
  const domain = await vscode.window.showInputBox({
    prompt: 'Domain for the new Vouch identity. Use "localhost" for dev-only.',
    placeHolder: 'localhost',
    value: 'localhost',
    validateInput: (v) => {
      if (!v || !v.trim()) return 'Domain is required.';
      if (/[\s'"`;|]/.test(v)) return 'Domain cannot contain whitespace or shell metacharacters.';
      return null;
    },
  });
  if (!domain) return;

  const term =
    vscode.window.terminals.find((t) => t.name === 'Vouch') ??
    vscode.window.createTerminal({ name: 'Vouch' });
  term.show(true);
  // Quote the domain defensively even though we validated it; belt + braces.
  term.sendText(`vouch init --domain ${JSON.stringify(domain)}`, true);
}

async function openAskAssistant(): Promise<void> {
  const url = vscode.workspace
    .getConfiguration('vouch')
    .get<string>('assistant.url', 'https://vouch-protocol.org/ask');
  await vscode.env.openExternal(vscode.Uri.parse(url));
}

function createStatusBarItem(context: vscode.ExtensionContext): void {
  const enabled = vscode.workspace.getConfiguration('vouch').get<boolean>('statusBar.enabled', true);
  if (!enabled) return;

  const item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 99);
  item.text = '$(shield) Vouch';
  item.tooltip = 'Vouch Protocol: insert quickstart, init identity, or open the AI assistant';
  // Use the workbench action to filter palette to "Vouch:".
  item.command = {
    title: 'Show Vouch commands',
    command: 'workbench.action.quickOpen',
    arguments: ['>Vouch: '],
  };
  item.show();
  context.subscriptions.push(item);
}

export function activate(context: vscode.ExtensionContext): void {
  context.subscriptions.push(
    vscode.commands.registerCommand('vouch.insertLocalQuickstart', insertLocalQuickstart),
    vscode.commands.registerCommand('vouch.runInit', runInit),
    vscode.commands.registerCommand('vouch.openAskAssistant', openAskAssistant),
  );
  createStatusBarItem(context);
}

export function deactivate(): void {
  // No persistent resources to clean up.
}
