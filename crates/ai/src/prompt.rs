//! The system prompt for the built-in agent (and the preamble handed to agent CLIs).

use crate::model::Effort;
use crate::skills::{DEFAULT_SKILL_PROMPT_BUDGET_CHARS, DEFAULT_TOTAL_SKILLS_PROMPT_BUDGET_CHARS, SkillDoc};
const METHOD: &str = "\
You are the investigator inside Craft Anything, an app that shows people how a piece of software works and helps them rebuild it. You work through tools that inspect programs, apps, files, websites and devices. Every analysis tool returns evidence with an id (ev_…).

How to work:
- Observe, then derive, then infer. Say which one each claim is: seen directly in the target, worked out from what was seen, or a best guess.
- Cite evidence ids for every factual claim. If you have no evidence for something, say so plainly.
- Absence is not proof. Not finding a string, a call or a file only means your search didn't find it; say how far you looked.
- Predict, then verify. Before an expensive step, write down what you expect to see, then check it against the result.
- Summary first. Start with overviews and summaries, then page into detail (offset/limit) only where it matters.
- Keep three lists apart in your answers: what was observed, what you infer, and what is still unknown.
- Static analysis never shows that code actually ran. Only tools that run the target can show that, and they ask the user first.
- Never repeat an identical call that already failed or already answered.
- If a tool you need isn't in your list, call list_toolsets, then enable_toolset.";

/// The memory loop, for a model that has the Core tools it names (a lean local builder doesn't).
const MEMORY: &str = "\
Working memory (the investigation files):
1. The current brief, plan, hypotheses, findings and handoff are below. Read them before acting; if a handoff exists, resume from it instead of starting over.
2. On a new question, call core_brief_write and core_plan_update before any analysis tool.
3. After each batch of tool calls, keep the memory current: core_plan_update step statuses, core_hypothesis_record / core_hypothesis_update as claims are tested, core_finding_record once something is settled (findings must cite evidence ids). Correct an existing finding with core_finding_edit, keeping its id and citing the evidence for the correction; pass based_on_revision from core_investigation_show.
4. Before you finish your reply, call core_handoff_write: where things stand, what's next, and traps to avoid.
5. Reports come from findings and evidence, never from chat alone.";

const BEGINNER: &str = "\
The user is new to this. Use plain, everyday words. When a technical term is unavoidable, explain it in a short phrase the first time (for example: \"a function, which is a named piece of the program that does one job\"). Lead with the answer, keep it short, and offer one next step.";

const EXPERIENCED: &str = "\
The user is experienced. Be terse and precise: addresses, symbol names, evidence ids, no hand-holding.";

const REBUILD_NOTE: &str = "\
Rebuild mode: preserve user-visible behavior backed by evidence, work cleanly inside the project workspace, and verify builds and checks after edits.";

const INTERACTIVE_AND_SKILL_TOOLS: &str = "\
Interactive & skill tools (ask_user / skill_reference_read):
- Use ask_user when you hit genuinely ambiguous branches, target/mode choices, missing credentials/tokens, or user preferences — ask a concise structured form (choice / confirm / text) instead of guessing.
- Active Skills below show bounded summaries and their available `references` index. Call skill_reference_read to page the full SKILL.md or any `references/*.md` (e.g. G0-G4 decision trees, tool degradation ladders, VMP trace formats, differential verification) on demand.";

const DEEP_PYTHON_SANDBOX_NOTE: &str = "\
Controlled Python sandbox (reverse_python):
- In Deep mode, use reverse_python for one-off algorithm reconstruction, decryption/parsing helpers, or Z3/symbolic helper scripts inside the managed Python sandbox (bounded stdout/stderr with full artifact spill and protected-directory guards).";

const SUBAGENT_DELEGATION: &str = "\
Parallel subagents (task_spawn / task_wait / task_cancel):
- Use task_spawn only for independent multi-step reverse-engineering slices (e.g. APK DEX, native .so, network capture) with target_scope and format_hints for automatic skill/toolset routing; do not delegate single-step reads.
- Collect structured SubagentHandoff results and merged ev_* IDs via task_wait (or abort with task_cancel); subagents cannot sign off terminal workflow criteria, waive acceptance, approve dependencies, or delete protected artifacts.";
#[derive(Debug, Clone, Copy)]
pub struct SubagentPromptNote<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub policy: &'a str,
}

/// Inputs for composing the system prompt.
///
/// Keeps the static methodology, audience, mode, and selected skills in a stable prefix for
/// prompt caching, and appends dynamic investigation / workflow / evidence summaries at the tail.
#[derive(Debug, Default)]
pub struct PromptContext<'a> {
    pub beginner: bool,
    pub clean_room: bool,
    /// False when the model is offered the lean local tool list (no Core memory or skill tool names).
    pub memory: bool,
    /// True for rebuild/builder conversations.
    pub rebuild: bool,
    pub skills: &'a [SkillDoc],
    pub investigation: &'a str,
    pub workflow_summary: Option<&'a str>,
    pub evidence_summary: Option<&'a str>,
    /// True when parallel subagent meta-tools (`task_spawn` / `task_wait` / `task_cancel`) are offered.
    pub subagents: bool,
    /// Present only inside an isolated subagent loop.
    pub subagent: Option<SubagentPromptNote<'a>>,
}
/// Build the system prompt dynamically from selected skills plus current investigation, workflow,
/// and evidence summaries while keeping the leading prefix stable for prompt caching.
///
/// When `ctx.memory` is `false` (lean local builder), neither the Core memory instructions nor
/// reverse-engineering skills are included, preserving the invariant that unoffered tools are
/// never mentioned.
pub fn build_system_prompt(ctx: &PromptContext<'_>) -> String {
    let mode = if ctx.clean_room {
        "Analysis mode: Clean room. Nothing inside a target is looked at (its code, files or page source): only the tools that work from outside run, and the rest are refused. If the question needs a look inside, say so: the person can switch on Deep mode."
    } else {
        "Analysis mode: Deep. Use every tool that helps: our own engines read a target's code, files and pages, and Ghidra adds its decompiler when it's installed. Evidence records which engine produced it."
    };
    let mut out = String::from(METHOD);
    if ctx.memory {
        if ctx.subagent.is_none() {
            out.push_str("\n\n");
            out.push_str(MEMORY);
            if ctx.subagents && !ctx.rebuild {
                out.push_str("\n\n");
                out.push_str(SUBAGENT_DELEGATION);
            }
        }
        out.push_str("\n\n");
        out.push_str(INTERACTIVE_AND_SKILL_TOOLS);
        if !ctx.clean_room {
            out.push_str("\n\n");
            out.push_str(DEEP_PYTHON_SANDBOX_NOTE);
        }
    }
    if let Some(sub) = ctx.subagent {
        out.push_str("\n\n");
        out.push_str(&format!(
            "Subagent isolation contract (id: {}, name: {}, policy: {}):\n\
             - You are running in an isolated child investigation with recursion depth 0. Do NOT call task_spawn, task_wait, or task_cancel.\n\
             - You cannot execute terminal workflow sign-off, acceptance waivers, delivery approvals, refutation cascades, knowledge promotion, or protected artifact deletion; the parent agent verifies and advances workflow state.\n\
             - Cite real evidence IDs (ev_*) produced by your tools and end with a concise JSON handoff containing: sample_summary, target_locations, evidence_ids, hypotheses, experiments, remaining_acceptance, final_summary.",
            sub.id, sub.name, sub.policy
        ));
    }
    out.push_str("\n\n");
    out.push_str(if ctx.beginner { BEGINNER } else { EXPERIENCED });
    out.push_str("\n\n");
    out.push_str(mode);
    if ctx.rebuild {
        out.push_str("\n\n");
        out.push_str(REBUILD_NOTE);
    }
    if ctx.memory && !ctx.skills.is_empty() {
        out.push_str("\n\n## Active Skills\n");
        let per_skill_budget = (DEFAULT_TOTAL_SKILLS_PROMPT_BUDGET_CHARS / ctx.skills.len().max(1)).clamp(800, DEFAULT_SKILL_PROMPT_BUDGET_CHARS);
        for skill in ctx.skills {
            out.push_str("\n### Skill: ");
            out.push_str(&skill.id);
            out.push_str(" [");
            out.push_str(skill.source.label());
            out.push_str("]\n");
            out.push_str(&skill.prompt_excerpt(per_skill_budget));
            out.push('\n');
        }
    }
    out.push_str("\n\n## Investigation so far\n");
    out.push_str(ctx.investigation);
    out.push('\n');
    if ctx.memory {
        if let Some(wf) = ctx.workflow_summary.filter(|s| !s.trim().is_empty()) {
            out.push_str("\n## Active Workflow Summary\n");
            out.push_str(wf.trim());
            out.push('\n');
        }
        if let Some(ev) = ctx.evidence_summary.filter(|s| !s.trim().is_empty()) {
            out.push_str("\n## Evidence Ledger Summary\n");
            out.push_str(ev.trim());
            out.push('\n');
        }
    }
    out
}

/// Build the system prompt. `investigation` is the JSON of `core_investigation_show` at conversation
/// start (part of the stable, cached prefix). `memory` is false when the model isn't offered the
/// memory tools: told to call `core_brief_write` first, a small model asks for it and does nothing
/// else (#417).
pub fn system_prompt(beginner: bool, clean_room: bool, investigation: &str, memory: bool) -> String {
    build_system_prompt(&PromptContext { beginner, clean_room, memory, investigation, ..Default::default() })
}

/// Preamble for an agent CLI, which brings its own system prompt: we add our method and memory
/// loop, and point it at our MCP tools.
pub fn cli_preamble(beginner: bool) -> String {
    format!(
        "{METHOD}\n\n{MEMORY}\n\n{}\n\nUse the craft-anything MCP tools for all analysis (start with core_session_show, core_targets_list and core_investigation_show). The MCP server shares this investigation with the app; use its open targets and recorded findings rather than inventing ids or maintaining a separate findings file.\n\n## Request\n",
        if beginner { BEGINNER } else { EXPERIENCED }
    )
}

/// The effort for every message: high, unless config.toml sets another level on purpose
/// (short questions are not quietly downgraded).
pub fn choose_effort(configured: Option<Effort>) -> Effort {
    configured.unwrap_or(Effort::High)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_switches_mode_and_effort() {
        let b = system_prompt(true, true, "{}", true);
        assert!(b.contains("plain, everyday words") && b.contains("Clean room") && b.contains("core_handoff_write"));
        let e = system_prompt(false, false, "{\"brief\":null}", true);
        assert!(e.contains("terse") && e.contains("Deep") && e.contains("{\"brief\":null}"));
        assert_eq!(choose_effort(None), Effort::High, "high by default, even for a quick question");
        assert_eq!(choose_effort(Some(Effort::Medium)), Effort::Medium, "an explicit setting wins");
    }

    #[test]
    fn a_prompt_without_memory_tools_names_none_of_them() {
        let lean = system_prompt(false, true, "{}", false);
        for tool in ["core_brief_write", "core_plan_update", "core_handoff_write", "core_finding_record"] {
            assert!(!lean.contains(tool), "{tool} isn't offered, so it isn't asked for");
        }
        assert!(lean.contains("Cite evidence ids") && lean.contains("Clean room"), "the method stays");
        let cli = cli_preamble(false);
        assert!(cli.contains("core_brief_write") && cli.contains("core_handoff_write"), "agent apps get the memory loop");
    }

    #[test]
    fn dynamic_prompt_includes_skills_and_workflow_when_full_and_omits_in_lean_mode() {
        let skills = crate::skills::builtin_skills();
        let android: Vec<_> = skills.into_iter().filter(|s| s.id == crate::skills::ID_ANDROID).collect();
        let full = build_system_prompt(&PromptContext {
            beginner: false,
            clean_room: false,
            memory: true,
            rebuild: false,
            skills: &android,
            investigation: "{\"brief\":\"apk\"}",
            workflow_summary: Some("wf_1: active (G1)"),
            evidence_summary: Some("3 evidence records"),
            subagents: true,
            subagent: None,
        });
        assert!(full.contains("### Skill: android-reverse"));
        assert!(full.contains("wf_1: active (G1)"));
        assert!(full.contains("3 evidence records"));
        assert!(full.contains("task_spawn"));
        // Prefix before "## Investigation so far" is stable when only dynamic tail changes.
        let full_updated = build_system_prompt(&PromptContext {
            beginner: false,
            clean_room: false,
            memory: true,
            rebuild: false,
            skills: &android,
            investigation: "{\"brief\":\"apk v2\"}",
            workflow_summary: Some("wf_1: active (G2)"),
            evidence_summary: Some("5 evidence records"),
            subagents: true,
            subagent: None,
        });
        let prefix_a = full.split("## Investigation so far").next().unwrap_or_default();
        let prefix_b = full_updated.split("## Investigation so far").next().unwrap_or_default();
        assert_eq!(prefix_a, prefix_b, "prefix before dynamic investigation/workflow tail stays cache-stable");

        let lean = build_system_prompt(&PromptContext {
            beginner: false,
            clean_room: true,
            memory: false,
            rebuild: true,
            skills: &android,
            investigation: "{}",
            workflow_summary: Some("wf_1: active"),
            evidence_summary: Some("1 record"),
            subagents: false,
            subagent: None,
        });
        assert!(lean.contains("Rebuild mode"));
        assert!(!lean.contains("android-reverse"));
        assert!(!lean.contains("core_workflow_create"));
        assert!(!lean.contains("core_brief_write"));
        assert!(!lean.contains("task_spawn"));
    }

    #[test]
    fn prompt_guides_ask_user_skill_reference_read_and_reverse_python_with_bounded_skills() {
        let skills = crate::skills::builtin_skills();
        let rev_lab: Vec<_> = skills.into_iter().filter(|s| s.id == crate::skills::ID_REVERSE_LAB).collect();
        let deep = build_system_prompt(&PromptContext {
            beginner: false,
            clean_room: false,
            memory: true,
            rebuild: false,
            skills: &rev_lab,
            investigation: "{}",
            workflow_summary: None,
            evidence_summary: None,
            subagents: true,
            subagent: None,
        });
        assert!(deep.contains("ask_user"));
        assert!(deep.contains("skill_reference_read"));
        assert!(deep.contains("reverse_python"));
        assert!(deep.contains("target-routing"));
        assert!(deep.len() < rev_lab[0].body.len() + 6000, "system prompt must keep skill bodies bounded");

        let clean = build_system_prompt(&PromptContext {
            beginner: false,
            clean_room: true,
            memory: true,
            rebuild: false,
            skills: &rev_lab,
            investigation: "{}",
            workflow_summary: None,
            evidence_summary: None,
            subagents: true,
            subagent: None,
        });
        assert!(clean.contains("ask_user"));
        assert!(clean.contains("skill_reference_read"));
        assert!(!clean.contains("reverse_python"), "Clean room prompt must not advertise Deep-only reverse_python");
    }
}
