package executor

import "github.com/router-for-me/CLIProxyAPI/v8/internal/config"

// defaultCodingAgentSensitivePatterns removes known client fingerprints from
// caller system prompts. Antigravity applies them to its system instruction;
// Claude cloak applies them to forwarded caller system blocks, leaving the
// synthesized Claude Code identity untouched. They are not configuration
// presets: Antigravity operator regex rules are matched first so a fork or local
// config can override an overlapping default.
//
// The rules target caller fingerprints that Google's Cloud Code Assist filter
// has repeatedly mistaken for quota exhaustion: Claude Code / Claude Agent
// SDK, Hermes Agent, and Pi (including Pi-Bolt). The larger block and line
// rules run before the generic Claude Code and Claude Agent SDK rewrites so
// one deletes the noisy boilerplate instead of leaving a half-sanitized
// sentence behind.
var defaultCodingAgentSensitivePatterns = []config.SensitivePatternRule{
	{Pattern: `(?is)<system[-_]conventions>.*?</system[-_]conventions>[ \t]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?is)<system[-_]directive>.*?</system[-_]directive>[ \t]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?is)<critical>.*?</critical>[ \t]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `</?system[-_](?:conventions|directive)>|</?critical>`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*x-anthropic-billing-header:[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*(?:- )?IMPORTANT: Assist with authorized security testing[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?i)Dual-use security tools\s*\([^)\r\n]*\)\s*require clear authorization context[^\r\n]*?\.`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*- (?:All )?text you output outside of tool use[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*- The system may send updates, reminders, or modifications to rules[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*- Text inside <pasted_content> tags[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^# Harness[ \t]*\r?\n?`, Replacement: ""},
	{Pattern: `(?i)You are a Claude agent, built on Anthropic['’]s Claude Agent SDK\.`, Replacement: "You are a helpful coding assistant."},
	{Pattern: `(?i)You are Claude Code, Anthropic['’]s official CLI for Claude(?:, running within the Claude Agent SDK)?\.`, Replacement: "You are a helpful coding assistant."},
	{Pattern: `(?i)You are an interactive(?: CLI tool| agent) that helps users with software engineering tasks\.`, Replacement: "You are a coding assistant. You help users complete engineering work."},
	{Pattern: `(?i)You are an agent working with the user toward their goals, using your own judgment along the way\.`, Replacement: "You are a helpful coding assistant working toward the user's goals."},
	{Pattern: `(?im)^[^\r\n]*\bRFC (?:2119|8174)\b[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?i)Claude Agent SDK`, Replacement: "Agent SDK"},
	{Pattern: `(?i)Claude Code`, Replacement: "the coding assistant"},
	{Pattern: `(?im)^[ \t]*You are Hermes Agent\b[^\r\n]*?Be direct:[^\r\n]*`, Replacement: "You are a helpful coding assistant."},
	{Pattern: `(?im)^[ \t]*You are Hermes Agent\b[^.\r\n]*\.`, Replacement: "You are a helpful coding assistant."},
	{Pattern: `(?im)^[ \t]*For help with Hermes Agent itself[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*Mid-turn, the user can steer you:[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*# Google model operational directives[ \t]*`, Replacement: "# Model operational directives"},
	{Pattern: `(?im)^[ \t]*<!-- End Hermes runtime environment -->[ \t]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*# Hermes runtime environment[ \t]*`, Replacement: "# Runtime environment"},
	{Pattern: `(?im)^[ \t]*When the user asks you to build, run, or verify something, the deliverable is a working artifact[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*If a tool, install, or network call fails and blocks the real path[^\r\n]*(?:\r?\n)?`, Replacement: ""},
	{Pattern: `(?im)^[ \t]*You are a coding assistant running inside[^.\r\n]*\.`, Replacement: "You are a coding assistant."},
	{Pattern: `(?im)^[ \t]*- When asked about:[^\r\n]*(?:\r?\n)?`, Replacement: ""},
}
