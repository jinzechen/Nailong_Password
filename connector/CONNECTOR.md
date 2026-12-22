# Nailong Password（奶龙密码）连接器

- `custom.nailong-password` wraps the local Nailong Password vault
  (Symaira Vault v0.29.0 fork, Rust) for agent use. The agent never
  receives plaintext secret values through this connector.
- Wrapper (the only supported entry point):
  `nailong-mcp.sh`（推荐）或 `nailong-mcp-wrapper.py -- symvault mcp --stdio --agent cli --vault <vault-dir>`
  It forwards an allow-list of metadata/intake tools only
  (`health`, `get_auth_status`, `symaira_whoami`, `list_entries`,
  `find_entries`, `get_entry`, `get_entry_metadata`, `symaira_audit_self`,
  `generate_password`, `request_credential`, `secure_input`,
  `set_entry_field`, `sanitize_output`) and refuses reveal and
  value-bearing tools locally with `reveal_refused_by_connector`
  (`get_entry_value`, `fetch`, `secret_unseal`, `copy_to_clipboard`,
  `autotype`, `generate_totp`, `prepare_payment`, `run_command`,
  `execute_with_secret`, `execute_api_request`, `search`,
  `find_entries` with `scope=values` is rewritten to `paths`).
  Refused calls are never forwarded, so they do not appear in the
  server audit log. This holds even if the vault profile is changed to
  admin with `expose_value_tools: true` — the wrapper does not trust
  upstream configuration.
- `get_entry`'s `include_value` parameter is stripped before forwarding;
  `tools/list` responses are filtered to the allow-list.
- To store a credential: use `request_credential` (the user types it in
  a native dialog; the agent only gets a confirmation). To use a value:
  ask the user to act locally, or have them paste it via
  `request_credential`. Never retry a refused reveal under another
  tool name.
- No password, token or vault passphrase ever goes in this doc, the
  wrapper, arguments, environment, memory or chat. The vault is
  unlocked by the user locally.
- Server side (defense in depth): reveal tools are also disabled in the
  vault itself unless double-opened (`expose_value_tools: true` and
  `security.value_approval: required`), and then return one field per
  approval. The connector still refuses them.

- **一键入口（v0.2 修复）**: `nailong-mcp.sh`（本目录）。v0.1 文档命令缺 `--agent`
  且本机没建库没解锁，所以调不了；现在脚本自动找二进制、默认 `--agent cli`、
  默认库 `~/.symvault`，没建库时打印用户亲手建库/解锁的命令。实测（假库）：
  initialize/tools/list/health/list_entries 正常，`get_entry_value` 恒拒
  `reveal_refused_by_connector`。真库需用户亲手 `symvault init` 设主密码并
  `symvault unlock`，主密码不经聊天。
