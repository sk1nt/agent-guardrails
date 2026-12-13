/**
 * agent-guardrails OMP adapter: gates every tool call through the shared
 * `agent-guardrails check` binary so AGY and OMP enforce the same policy.
 *
 * Contract: a `tool_call` handler returns `{ block: true, reason }` to refuse a
 * call, `undefined` to allow it. Prompts are `ui.select(title, choices)`; no UI
 * (print mode, subagents) means deny. `force_ask` gates never cache: each call
 * must be approved explicitly. `ask` gates may cache a per-session grant keyed
 * `rule_id:toolName`.
 */
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@oh-my-pi/pi-coding-agent";
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import { join } from "node:path";

/** Verdict shape printed by `agent-guardrails check` on stdout. */
export interface OmpGuardrailVerdict {
	decision: string;
	effective_decision: string;
	rule_id: string;
	category: string;
	reason: string;
	audit_only: boolean;
}

/** Minimal UI surface used for guardrail prompts. */
export interface OmpUi {
	select(title: string, options: string[]): Promise<string | undefined>;
}

export interface CheckParams {
	toolName: string;
	input: Record<string, unknown>;
	cwd: string;
	sessionId: string;
	interactive: boolean;
}

/** Runs the guardrails binary and returns its parsed verdict, or undefined to fail open. */
export type CheckRunner = (params: CheckParams) => OmpGuardrailVerdict | undefined | Promise<OmpGuardrailVerdict | undefined>;

const CHECK_TIMEOUT_MS = 4000;

/** Default runner: spawns the guardrails binary with the call as JSON on stdin. */
export function defaultCheckRunner(params: CheckParams): OmpGuardrailVerdict | undefined {
	const bin = process.env.AGENT_GUARDRAILS_BIN || join(homedir(), ".local", "bin", "agent-guardrails");
	const res = spawnSync(bin, ["check", "--harness", "omp"], {
		input: JSON.stringify({
			toolName: params.toolName,
			args: params.input,
			cwd: params.cwd,
			sessionId: params.sessionId,
			interactive: params.interactive,
		}),
		encoding: "utf8",
		timeout: CHECK_TIMEOUT_MS,
	});
	// Binary missing: fail open — an uninstalled guardrail must not block every call.
	if (res.error) return undefined;
	// Binary present but crashing or answering garbage: fail closed.
	if (res.status !== 0) {
		throw new Error(`agent-guardrails check failed: exit ${res.status}${res.stderr ? `: ${res.stderr.trim()}` : ""}`);
	}
	try {
		return JSON.parse(res.stdout) as OmpGuardrailVerdict;
	} catch {
		throw new Error(`agent-guardrails check failed: invalid JSON on stdout`);
	}
}

/**
 * Pure gate: runs the verdict through the block/allow/prompt decision tree.
 * Returns `{ block: true, reason }` to refuse, `undefined` to allow.
 */
export async function evaluateOmpToolCall(params: {
	toolName: string;
	input: Record<string, unknown>;
	cwd: string;
	sessionId: string;
	interactive: boolean;
	ui?: OmpUi;
	sessionGrants: Set<string>;
	runner?: CheckRunner;
}): Promise<{ block: true; reason: string } | undefined> {
	const runner = params.runner ?? defaultCheckRunner;
	const block = (reason: string) => ({ block: true as const, reason });

	let verdict: OmpGuardrailVerdict | undefined;
	try {
		verdict = await runner({
			toolName: params.toolName,
			input: params.input,
			cwd: params.cwd,
			sessionId: params.sessionId,
			interactive: params.interactive,
		});
	} catch (err) {
		return block(`agent-guardrails check failed: ${err instanceof Error ? err.message : String(err)}`);
	}

	// Fail open on allow or audit-only mode.
	if (!verdict || verdict.effective_decision === "allow" || verdict.audit_only) return undefined;

	const prompt = `Guardrail [${verdict.rule_id}]: ${verdict.reason}`;

	if (verdict.effective_decision === "deny") return block(verdict.reason);

	if (verdict.effective_decision === "force_ask") {
		// Hard gate: never cached, explicit per-call approval required.
		if (!params.interactive || !params.ui) return block(`${verdict.reason} (no interactive UI)`);
		const choice = await params.ui.select(prompt, ["Deny", "Allow once"]);
		if (choice === "Allow once") return undefined;
		return block(verdict.reason);
	}

	if (verdict.effective_decision === "ask") {
		if (!params.interactive || !params.ui) return block(verdict.reason);
		const grantKey = `${verdict.rule_id}:${params.toolName}`;
		if (params.sessionGrants.has(grantKey)) return undefined;
		const choice = await params.ui.select(prompt, ["Deny", "Allow once", "Allow for session"]);
		if (choice === "Allow for session") params.sessionGrants.add(grantKey);
		if (choice === "Allow once" || choice === "Allow for session") return undefined;
		return block(verdict.reason);
	}

	// Unknown decision: fail closed.
	return block(`${verdict.reason} (unknown decision ${verdict.effective_decision})`);
}

export default function agentGuardrails(pi: ExtensionAPI): void {
	const sessions = new Map<string, Set<string>>();

	pi.on("tool_call", async (event: ToolCallEvent, ctx: ExtensionContext) => {
		const sessionId = ctx.sessionManager.getSessionId();
		let grants = sessions.get(sessionId);
		if (!grants) {
			grants = new Set<string>();
			sessions.set(sessionId, grants);
		}
		const interactive = ctx.hasUI === true;
		return evaluateOmpToolCall({
			toolName: event.toolName,
			input: event.input as Record<string, unknown>,
			cwd: ctx.cwd,
			sessionId,
			interactive,
			ui: interactive ? ctx.ui : undefined,
			sessionGrants: grants,
		});
	});
}