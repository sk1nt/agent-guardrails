import { describe, expect, test } from "bun:test";
import { evaluateOmpToolCall, type CheckRunner, type OmpGuardrailVerdict, type OmpUi } from "./agent-guardrails.ts";

function verdict(overrides: Partial<OmpGuardrailVerdict> = {}): OmpGuardrailVerdict {
	return {
		decision: "deny",
		effective_decision: "deny",
		rule_id: "r1",
		category: "cat",
		reason: "blocked by rule",
		audit_only: false,
		...overrides,
	};
}

function mockRunner(v: OmpGuardrailVerdict | undefined): CheckRunner {
	return () => v;
}

function mockUi(choices: string[]): OmpUi & { calls: string[] } {
	const calls: string[] = [];
	let i = 0;
	return {
		calls,
		async select(title: string, _options: string[]) {
			calls.push(title);
			return choices[i++] ?? choices[choices.length - 1];
		},
	};
}

const base = {
	toolName: "bash",
	input: { command: "rm -rf x" },
	cwd: "/home/rwest/projects",
	sessionId: "s1",
	interactive: true,
};

describe("evaluateOmpToolCall", () => {
	test("allow -> undefined", async () => {
		const r = await evaluateOmpToolCall({ ...base, runner: mockRunner(verdict({ effective_decision: "allow" })), sessionGrants: new Set() });
		expect(r).toBeUndefined();
	});

	test("audit_only -> undefined even when decision is deny", async () => {
		const r = await evaluateOmpToolCall({ ...base, runner: mockRunner(verdict({ audit_only: true })), sessionGrants: new Set() });
		expect(r).toBeUndefined();
	});

	test("deny -> { block: true, reason }", async () => {
		const r = await evaluateOmpToolCall({ ...base, runner: mockRunner(verdict()), sessionGrants: new Set() });
		expect(r).toEqual({ block: true, reason: "blocked by rule" });
	});

	test("force_ask without UI -> { block: true }", async () => {
		const r = await evaluateOmpToolCall({
			...base,
			interactive: false,
			runner: mockRunner(verdict({ effective_decision: "force_ask", decision: "force_ask" })),
			sessionGrants: new Set(),
		});
		expect(r?.block).toBe(true);
		expect(r?.reason).toContain("no interactive UI");
	});

	test("force_ask with UI 'Allow once' -> undefined, and prompts again on second call (never cached)", async () => {
		const grants = new Set<string>();
		const ui = mockUi(["Allow once"]);
		const args = { ...base, ui, runner: mockRunner(verdict({ effective_decision: "force_ask", decision: "force_ask" })), sessionGrants: grants };
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(ui.calls.length).toBe(2);
		expect(grants.size).toBe(0);
	});

	test("force_ask with UI 'Deny' -> { block: true }", async () => {
		const r = await evaluateOmpToolCall({
			...base,
			ui: mockUi(["Deny"]),
			runner: mockRunner(verdict({ effective_decision: "force_ask", decision: "force_ask" })),
			sessionGrants: new Set(),
		});
		expect(r).toEqual({ block: true, reason: "blocked by rule" });
	});

	test("ask with UI 'Allow for session' -> undefined, second call skips prompt", async () => {
		const grants = new Set<string>();
		const ui = mockUi(["Allow for session"]);
		const args = { ...base, ui, runner: mockRunner(verdict({ effective_decision: "ask", decision: "ask" })), sessionGrants: grants };
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(grants.has("r1:bash")).toBe(true);
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(ui.calls.length).toBe(1);
	});

	test("ask with UI 'Allow once' -> undefined but not cached", async () => {
		const grants = new Set<string>();
		const ui = mockUi(["Allow once"]);
		const args = { ...base, ui, runner: mockRunner(verdict({ effective_decision: "ask", decision: "ask" })), sessionGrants: grants };
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(grants.size).toBe(0);
		expect(await evaluateOmpToolCall(args)).toBeUndefined();
		expect(ui.calls.length).toBe(2);
	});

	test("ask without UI -> { block: true }", async () => {
		const r = await evaluateOmpToolCall({
			...base,
			interactive: false,
			runner: mockRunner(verdict({ effective_decision: "ask", decision: "ask" })),
			sessionGrants: new Set(),
		});
		expect(r).toEqual({ block: true, reason: "blocked by rule" });
	});

	test("runner failure -> { block: true } with failure reason", async () => {
		const r = await evaluateOmpToolCall({
			...base,
			runner: () => {
				throw new Error("exit 1");
			},
			sessionGrants: new Set(),
		});
		expect(r?.block).toBe(true);
		expect(r?.reason).toContain("agent-guardrails check failed");
	});
});