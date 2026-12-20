# Custos agent kit

Everything an AI agent needs to use an account on a Custos host, packaged so any agent can pick
it up and Claude Code can install it in one step.

| File | What it is | Who reads it |
| --- | --- | --- |
| `skills/atproto-on-custos/SKILL.md` | How to act on atproto through the custos tools: first-run confirmation, which tool for which job, post and URI rules, what a refusal means | Any client that loads [Agent Skills](https://agentskills.io) (Claude Code, Claude apps, and others); any other agent can take it as plain instructions |
| `mcp-servers.json` | The `mcpServers` entry that starts [`@ezpds/custos-mcp`](../mcp) with `npx` | Any MCP client that reads this common format (Claude Desktop, Cursor, and others): copy it in and fill in the two values |
| `.claude-plugin/plugin.json` + `.mcp.json` | A thin Claude Code plugin around the two files above. It asks for the host URL and email when enabled, so nobody edits JSON | Claude Code |

The plugin carries nothing of its own beyond configuration. The skill and the server stay usable
without it, so adding another client means adding another thin wrapper here, not a fork.

## Install

**Claude Code**

```text
/plugin install custos --marketplace malpercio-dev/ezpds
```

Claude Code asks for your account host URL and email. On the first tool call, the agent shows
you a code to confirm in your Obsign wallet (see [the claim ceremony](../mcp/README.md#the-claim-ceremony-first-launch)).

**Any other MCP client**

Copy `mcp-servers.json` into the client's MCP configuration and set `CUSTOS_PDS_URL` and
`CUSTOS_MCP_EMAIL`. The other variables are in [tools/mcp/README.md](../mcp/README.md#mcp-client-configuration).
To give the agent the skill, add `skills/atproto-on-custos/` wherever the client loads skills, or
paste `SKILL.md` into its instructions.

## Checks

```sh
claude plugin validate ./tools/agent-kit   # the plugin
claude plugin validate .                   # the marketplace at .claude-plugin/marketplace.json
```

The server starts with `npx -y @ezpds/custos-mcp`, so the plugin works once that package is on
npm (see [tools/mcp/README.md → Publishing](../mcp/README.md#publishing)).
