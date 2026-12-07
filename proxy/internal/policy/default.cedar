// ToolWall default policy.
//
// Request shape:
//   principal  Agent::"<session id>"
//   action     Action::"call_tool"
//   resource   Tool::"<tool name>"   attrs: read_only, destructive (from MCP tool annotations)
//   context    tainted        Bool         an argument value came from tool output, not the user
//              tainted_args   Set<String>  which arguments
//              untrusted_seen Bool         any tool output seen in this session yet
//
// Outcome: permit -> allow. A matching forbid -> its @effect ("block" or
// "approval"). No matching permit -> block (default deny).

@id("allow-read-only")
@reason("Read-only tools cannot change anything.")
permit (principal, action == Action::"call_tool", resource)
when { resource.read_only };

@id("allow-clean-writes")
@reason("No argument was copied from untrusted tool output.")
permit (principal, action == Action::"call_tool", resource)
when { !resource.read_only && !context.tainted };

@id("tainted-write-needs-approval")
@effect("approval")
@reason("Arguments of a write tool came from untrusted tool output; a human must confirm.")
forbid (principal, action == Action::"call_tool", resource)
when { !resource.read_only && context.tainted };

@id("tainted-destructive-blocked")
@effect("block")
@reason("A destructive tool was called with arguments taken from untrusted tool output.")
forbid (principal, action == Action::"call_tool", resource)
when { resource.destructive && context.tainted };
