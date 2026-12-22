#!/usr/bin/env python3
"""Nailong Password MCP connector wrapper: reveal is refused locally.

Sits between an MCP client (the agent) and `symvault mcp --stdio`.
Only an allow-list of metadata / intake tools is forwarded. Reveal and
value-bearing tools are refused here and never reach the server, even if
the vault profile was changed to admin + expose_value_tools. To see a
value, a human uses the local terminal; the agent asks the user to type
it via request_credential instead.

Usage: nailong-mcp-wrapper.py -- <symvault mcp command...>
Env:   NAILONG_SCAN_PATTERNS  comma-separated literal strings that must
       never appear in a forwarded response (test canaries); a hit
       replaces the whole response with a refusal.
"""
import json
import os
import subprocess
import sys
import threading

ALLOW = {
    "health", "get_auth_status", "symaira_whoami", "list_entries",
    "find_entries", "get_entry", "get_entry_metadata", "symaira_audit_self",
    "generate_password", "request_credential", "secure_input",
    "set_entry_field", "sanitize_output",
}
# Explicitly refused (everything not in ALLOW is refused too; this list is
# documentation and gives the reveal-specific refusal code).
REVEAL = {
    "get_entry_value", "fetch", "secret_unseal", "copy_to_clipboard",
    "autotype", "generate_totp", "prepare_payment", "run_command",
    "execute_with_secret", "execute_api_request", "search",
}
SCAN = [p for p in os.environ.get("NAILONG_SCAN_PATTERNS", "").split(",") if p]


def refusal(req_id, tool):
    body = {
        "code": "reveal_refused_by_connector",
        "message": "连接器不返回明文；请用 request_credential 让用户录入，或在本机终端查看",
        "tool": tool,
    }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(body, ensure_ascii=False)}],
            "isError": True,
        },
    }


def sanitize_request(msg):
    """Strip value-seeking parameters before forwarding. Returns tool name."""
    if msg.get("method") != "tools/call":
        return None
    params = msg.get("params") or {}
    tool = params.get("name")
    args = params.get("arguments")
    if isinstance(args, dict):
        if tool == "get_entry":
            args.pop("include_value", None)
        if tool == "find_entries" and args.get("scope") == "values":
            args["scope"] = "paths"
    return tool


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        print("usage: nailong-mcp-wrapper.py -- <symvault mcp command...>", file=sys.stderr)
        return 2
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    out_lock = threading.Lock()

    def emit(obj):
        with out_lock:
            sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    def pump_server():
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            if SCAN and any(p in line for p in SCAN):
                try:
                    req_id = json.loads(line).get("id")
                except Exception:
                    req_id = None
                emit(refusal(req_id, "<response-scan>"))
                continue
            # Filter reveal tools out of tools/list responses as well.
            try:
                msg = json.loads(line)
                tools = (msg.get("result") or {}).get("tools")
                if isinstance(tools, list):
                    msg["result"]["tools"] = [
                        t for t in tools if t.get("name") in ALLOW
                    ]
                    emit(msg)
                    continue
            except Exception:
                pass
            with out_lock:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()

    thread = threading.Thread(target=pump_server, daemon=True)
    thread.start()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        tool = sanitize_request(msg)
        if msg.get("method") == "tools/call" and tool not in ALLOW:
            emit(refusal(msg.get("id"), tool))
            continue
        proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        proc.stdin.flush()
    try:
        proc.stdin.close()
    except Exception:
        pass
    return proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
