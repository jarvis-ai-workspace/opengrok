#!/usr/bin/env python3
"""Unit tests for the Codex OAuth hop mapper.

Drive the REAL chat_to_responses + _apply_loop_guard pipeline (the same
path _chat_completions uses before the upstream POST). Do not reimplement
the guard. Run: python tools/test-codex-oauth-hop.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("codex_oauth_hop", HERE / "codex-oauth-hop.py")
hop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hop)

passed = 0
failed = 0


def check(name, fn):
    global passed, failed
    try:
        fn()
        passed += 1
        print("PASS " + name)
    except Exception as e:
        failed += 1
        print("FAIL " + name + " :: " + str(e))


def eq(a, b, msg="eq"):
    if a != b:
        raise AssertionError("%s: got %s want %s" % (msg, json.dumps(a, default=str), json.dumps(b, default=str)))


TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "GetDynamicTools",
            "description": "list MCP tools",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "CallDynamicTool",
            "description": "call MCP tool",
            "parameters": {
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "toolName": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["server", "toolName"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "SendToUser",
            "description": "plain text to the user",
            "parameters": {
                "type": "object",
                "properties": {"content": {"type": "string"}},
                "required": ["content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "Read",
            "description": "read a file",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
]

ASK = (
    "Use GetDynamicTools on the catálogo then ListMachines. "
    "Reply with exactly CATALOG-OK."
)


def body_fresh():
    return {
        "model": "gpt-5.6-sol",
        "messages": [{"role": "user", "content": ASK}],
        "tools": TOOLS,
    }


def body_after_catalog(result_text):
    return {
        "model": "gpt-5.6-sol",
        "messages": [
            {"role": "user", "content": ASK},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_cat_1",
                    "type": "function",
                    "function": {
                        "name": "GetDynamicTools",
                        "arguments": json.dumps(
                            {"namespace": "cursor", "toolName": "ListMachines"}
                        ),
                    },
                }],
            },
            {
                "role": "tool",
                "tool_call_id": "call_cat_1",
                "name": "GetDynamicTools",
                "content": result_text,
            },
        ],
        "tools": TOOLS,
    }


def mapped(body):
    return hop._apply_loop_guard(body, hop.chat_to_responses(body))


def tool_names(payload):
    return [t.get("name") for t in (payload.get("tools") or []) if isinstance(t, dict)]


def choice_name(payload):
    choice = payload.get("tool_choice")
    if isinstance(choice, dict):
        return choice.get("name")
    return choice


def calldynamic_args_schema(payload):
    for t in payload.get("tools") or []:
        if hop._norm_tool_name(t.get("name")) != "calldynamictool":
            continue
        props = (t.get("parameters") or {}).get("properties") or {}
        return props.get("arguments") or {}
    return {}


check("force-catalog 1x: catalog ask forces GetDynamicTools cursor/ListMachines", lambda: (
    (lambda p: (
        eq(choice_name(p), "GetDynamicTools", "tool_choice"),
        eq("GetDynamicTools" in tool_names(p), True, "advertised"),
        eq("namespace=cursor" in str(p.get("instructions") or ""), True, "namespace"),
        eq("toolName=ListMachines" in str(p.get("instructions") or ""), True, "toolName"),
    ))(mapped(body_fresh()))
))

check("no-loop: GetDynamicTools error this turn → keep_send exact token, catalog gone", lambda: (
    (lambda p: (
        eq(choice_name(p), "SendToUser", "tool_choice"),
        eq("GetDynamicTools" in tool_names(p), False, "catalog not reopened"),
        eq(tool_names(p), ["SendToUser"], "only send"),
        eq("CATALOG-OK" in str(p.get("instructions") or ""), True, "exact_token"),
        eq("already ran this turn" in str(p.get("instructions") or ""), True, "keep_send"),
    ))(mapped(body_after_catalog("Error: chairs refuse catalog from another agent")))
))

check("no-loop: GetDynamicTools success this turn still keep_send, no second catalog", lambda: (
    (lambda p: (
        eq(choice_name(p), "SendToUser", "tool_choice"),
        eq("GetDynamicTools" in tool_names(p), False, "catalog not reopened"),
        eq("CATALOG-OK" in str(p.get("instructions") or ""), True, "exact_token"),
    ))(mapped(body_after_catalog('{"namespace":"cursor","tools":["ListMachines"]}')))
))

check("skip_once_per_turn: _map_tools drops GetDynamicTools after one call", lambda: (
    (lambda tools: eq(
        any(hop._norm_tool_name(t.get("name")) == "getdynamictools" for t in tools),
        False,
        "skipped",
    ))(hop._map_tools(TOOLS, body_after_catalog("ok")))
))

check("CallDynamicTool.arguments stays an open object (not emptied)", lambda: (
    (lambda args: (
        eq(isinstance(args, dict), True, "args schema"),
        eq(args.get("additionalProperties"), True, "additionalProperties"),
        eq(args.get("type"), "object", "type"),
    ))(calldynamic_args_schema(hop.chat_to_responses(body_fresh())))
))

check("inject_forced_catalog fills namespace=cursor toolName=ListMachines once", lambda: (
    (lambda chat: (
        (lambda tc: (
            eq(tc["function"]["name"], "GetDynamicTools", "name"),
            eq(json.loads(tc["function"]["arguments"])["namespace"], "cursor", "namespace"),
            eq(json.loads(tc["function"]["arguments"])["toolName"], "ListMachines", "toolName"),
        ))(((chat.get("choices") or [{}])[0].get("message") or {}).get("tool_calls")[0])
    ))(hop._inject_forced_catalog(
        {"choices": [{"message": {"role": "assistant", "content": "no", "tool_calls": []}}]},
        body_fresh(),
    ))
))

check("inject_forced_catalog does not fire after catalog already ran", lambda: (
    eq(
        hop._inject_forced_catalog(
            {"choices": [{"message": {"role": "assistant", "content": "no", "tool_calls": []}}]},
            body_after_catalog("Error: refused"),
        )["choices"][0]["message"].get("tool_calls") or [],
        [],
        "no inject",
    )
))

check("toolName extracted from ask when set explicitly", lambda: (
    eq(hop._catalog_tool_name("GetDynamicTools toolName=CreateGoal"), "CreateGoal")
))

check("catálogo without GetDynamicTools still counts as catalog ask", lambda: (
    eq(hop._asks_to_catalog("abre o catálogo MCP ListMachines"), True)
))

print("")
print("%s/%s hop-pass, %s fail" % (passed, passed + failed, failed))
sys.exit(1 if failed else 0)
