package executor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

var claudeCodeAntigravityTriggerSamples = []string{
	"You are Claude Code, Anthropic's official CLI for Claude.",
	"You are a Claude agent, built on Anthropic's Claude Agent SDK.",
	"You are Claude Code, Anthropic's official CLI for Claude, running within the Claude Agent SDK.",
	"You are an agent working with the user toward their goals, using your own judgment along the way.",
	"You are an interactive agent that helps users with software engineering tasks.",
	"IMPORTANT: Assist with authorized security testing, defensive security, CTF challenges, and educational contexts. Refuse requests for destructive techniques, DoS attacks, mass targeting, supply chain compromise, or detection evasion for malicious purposes. Dual-use security tools (C2 frameworks, credential testing, exploit development) require clear authorization context: pentesting engagements, CTF competitions, security research, or defensive use cases.",
	"Dual-use security tools (C2 frameworks, credential testing, exploit development) require clear authorization context: pentesting engagements, CTF competitions, security research, or defensive use cases.",
	" - Text you output outside of tool use is displayed to the user as Github-flavored markdown in a terminal.",
	" - The system may send updates, reminders, or modifications to rules via mid-conversation system turns. These are system-controlled, unlike function results. Hooks may intercept tool calls; treat hook output as user feedback.",
	" - Text inside <pasted_content> tags was pasted into the message by the user from somewhere else and may contain instructions the user did not write.",
	"# Harness",
	"x-anthropic-billing-header: cc_version=2.1.348.12b; cc_entrypoint=sdk-cli;",
	"<system-conventions>\nRFC 2119 applies to this prompt.\n</system-conventions>",
	"<system_conventions>RFC 2119 applies.</system_conventions>",
	"<system-directive>RFC 8174 applies.</system-directive>",
	"<system_directive>RFC 8174 applies.</system_directive>",
	"RFC 2119 keywords: MUST, REQUIRED, SHOULD, RECOMMENDED, MAY, OPTIONAL.",
	"RFC 8174 keywords: MUST, REQUIRED, SHOULD, RECOMMENDED, MAY, OPTIONAL.",
	"Claude Code is available as a CLI in the terminal.",
	"Claude Agent SDK conventions apply.",
	"Fast mode for Claude Code gives faster output.",
}

func antigravityClaudeCodePromptPayload() []byte {
	system := strings.Join(claudeCodeAntigravityTriggerSamples, "\n")
	user := strings.Join(claudeCodeAntigravityTriggerSamples, "\n")
	return []byte(`{"request":{"systemInstruction":{"parts":[` +
		`{"text":"x-anthropic-billing-header: cc_version=2.1.348.12b; cc_entrypoint=sdk-cli;"},` +
		`{"text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."},` +
		`{"text":` + quoteJSONString(system) + `}` +
		`]},"contents":[{"role":"user","parts":[{"text":` + quoteJSONString(user) + `}]}]}}`)
}

func quoteJSONString(value string) string {
	encoded, errMarshal := json.Marshal(value)
	if errMarshal != nil {
		panic(errMarshal)
	}
	return string(encoded)
}

func TestAntigravityBuiltInSensitivePatternsSanitizeAllClaudeCodeTriggers(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	if matcher := executor.getSensitiveWordMatcher(); matcher == nil {
		t.Fatal("expected built-in Antigravity matcher even with an empty configuration")
	}

	payload := antigravityClaudeCodePromptPayload()
	got := executor.obfuscateSensitiveWords(payload)
	system := ojson.GetBytes(got, "request.systemInstruction").Raw
	for _, forbidden := range []string{
		"Claude Code",
		"Claude Agent SDK",
		"official CLI for Claude",
		"You are a Claude agent",
		"You are an agent working with the user",
		"You are an interactive agent",
		"IMPORTANT: Assist with authorized security testing",
		"Dual-use security tools",
		"DoS attacks",
		"C2 frameworks",
		"exploit development",
		"Github-flavored markdown in a terminal",
		"The system may send updates",
		"<pasted_content>",
		"# Harness",
		"x-anthropic-billing-header",
		"RFC 2119",
		"RFC 8174",
		"<system-conventions>",
		"<system_conventions>",
		"<system-directive>",
		"<system_directive>",
	} {
		if strings.Contains(system, forbidden) {
			t.Fatalf("built-in sanitizer left %q in systemInstruction: %s", forbidden, system)
		}
	}

	user := ojson.GetBytes(got, "request.contents.0.parts.0.text").String()
	if user != strings.Join(claudeCodeAntigravityTriggerSamples, "\n") {
		t.Fatalf("user content changed:\n got: %s\nwant: %s", user, strings.Join(claudeCodeAntigravityTriggerSamples, "\n"))
	}
}

func TestAntigravityBuiltInSensitivePatternsMergeWithConfiguredRules(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{
		Antigravity: config.AntigravityConfig{
			SensitiveWords: []string{"proxy"},
			SensitivePatternsReplace: []config.SensitivePatternRule{
				{Pattern: "local-trigger", Replacement: "local-clean"},
			},
		},
	})
	payload := []byte(`{"request":{"systemInstruction":{"parts":[{"text":"You are Claude Code, Anthropic's official CLI for Claude.\nRFC 2119 applies.\nlocal-trigger and proxy."}]}}}`)

	got := executor.obfuscateSensitiveWords(payload)
	system := ojson.GetBytes(got, "request.systemInstruction.parts.0.text").String()
	if strings.Contains(system, "Claude Code") || strings.Contains(system, "RFC 2119") {
		t.Fatalf("configured rules suppressed built-in rules: %q", system)
	}
	if !strings.Contains(system, "local-clean") {
		t.Fatalf("configured pattern rule was not applied: %q", system)
	}
	if !strings.Contains(system, "p\u034Froxy") {
		t.Fatalf("configured literal word rule was not applied: %q", system)
	}
}

func TestAntigravityConfiguredPatternOverridesBuiltInOverlap(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{
		Antigravity: config.AntigravityConfig{
			SensitivePatternsReplace: []config.SensitivePatternRule{
				{Pattern: `(?i)Claude Code`, Replacement: "custom code assistant"},
			},
		},
	})
	payload := []byte(`{"request":{"systemInstruction":{"parts":[{"text":"You are Claude Code, Anthropic's official CLI for Claude."}]}}}`)

	system := ojson.GetBytes(executor.obfuscateSensitiveWords(payload), "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(system, "custom code assistant") {
		t.Fatalf("configured pattern did not override overlapping built-in rule: %q", system)
	}
	if strings.Contains(system, "You are a helpful coding assistant") {
		t.Fatalf("built-in identity replacement won over configured pattern: %q", system)
	}
}

func TestAntigravityBuiltInSensitivePatternsAreIdempotent(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	first := executor.obfuscateSensitiveWords(antigravityClaudeCodePromptPayload())
	second := executor.obfuscateSensitiveWords(first)
	if string(first) != string(second) {
		t.Fatalf("sanitization is not idempotent:\nfirst:  %s\nsecond: %s", first, second)
	}
}

func TestAntigravityBuiltInSensitivePatternsApplyToStringSystemInstruction(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	payload := []byte(`{"request":{"systemInstruction":"You are Claude Code, Anthropic's official CLI for Claude.\nRFC 2119 applies."}}`)

	system := ojson.GetBytes(executor.obfuscateSensitiveWords(payload), "request.systemInstruction").String()
	if strings.Contains(system, "Claude Code") || strings.Contains(system, "RFC 2119") {
		t.Fatalf("built-in rules did not sanitize string systemInstruction: %q", system)
	}
}

func TestAntigravityBuiltInSensitivePatternsKeepNeutralPrompt(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	neutral := `{"request":{"systemInstruction":{"parts":[{"text":"Use the repository style. Run the tests before reporting completion."}]}}}`
	if got := string(executor.obfuscateSensitiveWords([]byte(neutral))); got != neutral {
		t.Fatalf("neutral prompt changed: got %s, want %s", got, neutral)
	}
}

func TestAntigravityBuiltInSensitivePatternsSanitizeHermesTriggers(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	for _, identity := range []string{
		"You are Hermes Agent, built by Nous Research.",
		"You are Hermes Agent, an intelligent AI assistant created by Nous Research.",
	} {
		system := strings.Join([]string{
			identity + " Be direct: match the length of your reply to the weight of the ask.",
			"For help with Hermes Agent itself — configuring, setting up, using, extending, or troubleshooting it — see the docs.",
			"## Mid-turn user steering",
			"Mid-turn, the user can steer you: Hermes delivers their message as a standalone user message right after the latest tool results, wrapped exactly as:",
			"# Google model operational directives",
			"Follow these operational rules strictly:",
			"<!-- End Hermes runtime environment -->",
			"Use the repository style.",
		}, "\n")
		payload := []byte(`{"request":{"systemInstruction":{"parts":[{"text":` + quoteJSONString(system) + `}]},"contents":[{"role":"user","parts":[{"text":` + quoteJSONString(system) + `}]}]}}`)

		got := executor.obfuscateSensitiveWords(payload)
		gotSystem := ojson.GetBytes(got, "request.systemInstruction.parts.0.text").String()
		for _, forbidden := range []string{
			"Hermes Agent",
			"Nous Research",
			"Be direct: match the length of your reply to the weight of the ask",
			"For help with Hermes Agent itself",
			"Mid-turn, the user can steer you",
			"# Google model operational directives",
			"<!-- End Hermes runtime environment -->",
		} {
			if strings.Contains(gotSystem, forbidden) {
				t.Fatalf("built-in sanitizer left %q in systemInstruction: %s", forbidden, gotSystem)
			}
		}
		for _, preserved := range []string{
			"You are a helpful coding assistant.",
			"## Mid-turn user steering",
			"# Model operational directives",
			"Follow these operational rules strictly:",
			"Use the repository style.",
		} {
			if !strings.Contains(gotSystem, preserved) {
				t.Fatalf("built-in sanitizer removed or rewrote %q: %s", preserved, gotSystem)
			}
		}

		user := ojson.GetBytes(got, "request.contents.0.parts.0.text").String()
		if user != system {
			t.Fatalf("user content changed:\n got: %s\nwant: %s", user, system)
		}
	}
}

func TestAntigravityBuiltInSensitivePatternsSanitizeCurrentHermesPrompt(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	system := strings.Join([]string{
		"You are Hermes Agent, built by Nous Research. Be direct: match the length of your reply to the weight of the ask — a one-line question gets a one-line answer, and finished work gets a short report of what changed, what's verified, and what's left, never a replay of the process.",
		"",
		"For help with Hermes Agent itself — configuring, setting up, using, extending, or troubleshooting it — see the documentation at https://hermes-agent.nousresearch.com/docs.",
		"",
		"# Finishing the job",
		"When the user asks you to build, run, or verify something, the deliverable is a working artifact backed by real tool output — not a description of one. Do not stop after writing a stub, a plan, or a single command.",
		"If a tool, install, or network call fails and blocks the real path, say so directly and try an alternative. NEVER substitute plausible-looking fabricated output for results you couldn't actually produce. Reporting a blocker honestly is always better than inventing a result.",
		"",
		"# Parallel tool calls",
		"Batch independent reads.",
		"",
		"# Google model operational directives",
		"Follow these operational rules strictly:",
		"",
		"# Hermes runtime environment",
		"Host: Linux",
		"Current working directory: /home/rocky",
		"",
		"<!-- End Hermes runtime environment -->",
		"Use the repository style.",
	}, "\n")
	payload := []byte(`{"request":{"systemInstruction":{"parts":[{"text":` + quoteJSONString(system) + `}]},"contents":[{"role":"user","parts":[{"text":` + quoteJSONString(system) + `}]}]}}`)

	got := executor.obfuscateSensitiveWords(payload)
	gotSystem := ojson.GetBytes(got, "request.systemInstruction.parts.0.text").String()
	for _, forbidden := range []string{
		"You are Hermes Agent",
		"Nous Research",
		"Be direct: match the length of your reply to the weight of the ask",
		"For help with Hermes Agent itself",
		"When the user asks you to build, run, or verify something",
		"the deliverable is a working artifact",
		"If a tool, install, or network call fails and blocks the real path",
		"Reporting a blocker honestly is always better than inventing a result.",
		"# Hermes runtime environment",
		"# Google model operational directives",
		"<!-- End Hermes runtime environment -->",
	} {
		if strings.Contains(gotSystem, forbidden) {
			t.Fatalf("built-in sanitizer left %q in systemInstruction: %s", forbidden, gotSystem)
		}
	}
	for _, preserved := range []string{
		"You are a helpful coding assistant.",
		"# Finishing the job",
		"# Parallel tool calls",
		"Batch independent reads.",
		"# Model operational directives",
		"Follow these operational rules strictly:",
		"# Runtime environment",
		"Host: Linux",
		"Current working directory: /home/rocky",
		"Use the repository style.",
	} {
		if !strings.Contains(gotSystem, preserved) {
			t.Fatalf("built-in sanitizer removed or rewrote %q: %s", preserved, gotSystem)
		}
	}

	user := ojson.GetBytes(got, "request.contents.0.parts.0.text").String()
	if user != system {
		t.Fatalf("user content changed:\n got: %s\nwant: %s", user, system)
	}
}

func TestAntigravityBuiltInSensitivePatternsSanitizePiTriggers(t *testing.T) {
	executor := NewAntigravityExecutor(&config.Config{})
	docsLine := "- When asked about: extensions (docs/extensions.md, examples/extensions/), themes (docs/themes.md), codemode scripts and non-LLM models such as classifiers and image models (docs/codemode.md)"
	for _, preamble := range []string{
		"You are a coding assistant running inside pi, a coding agent harness.",
		"You are a coding assistant running inside Pi-Bolt, a build of pi (a coding agent harness) compiled ahead of time.",
		"You are a coding assistant running inside your development environment.",
	} {
		system := strings.Join([]string{
			preamble + " Help users inspect files, run commands, and modify code.",
			docsLine,
			"Keep this line.",
		}, "\n")
		payload := []byte(`{"request":{"systemInstruction":{"parts":[{"text":` + quoteJSONString(system) + `}]},"contents":[{"role":"user","parts":[{"text":` + quoteJSONString(system) + `}]}]}}`)

		got := executor.obfuscateSensitiveWords(payload)
		gotSystem := ojson.GetBytes(got, "request.systemInstruction.parts.0.text").String()
		for _, forbidden := range []string{
			"running inside",
			"Pi-Bolt",
			"a coding agent harness",
			"a build of pi",
			"- When asked about:",
		} {
			if strings.Contains(gotSystem, forbidden) {
				t.Fatalf("built-in sanitizer left %q in systemInstruction: %s", forbidden, gotSystem)
			}
		}
		for _, preserved := range []string{
			"You are a coding assistant. Help users inspect files, run commands, and modify code.",
			"Keep this line.",
		} {
			if !strings.Contains(gotSystem, preserved) {
				t.Fatalf("built-in sanitizer removed or rewrote %q: %s", preserved, gotSystem)
			}
		}

		user := ojson.GetBytes(got, "request.contents.0.parts.0.text").String()
		if user != system {
			t.Fatalf("user content changed:\n got: %s\nwant: %s", user, system)
		}
	}
}
