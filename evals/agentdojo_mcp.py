"""Serve an AgentDojo task suite's tools over MCP (Streamable HTTP).

AgentDojo runs tools as Python functions against an in-memory environment and
calls them directly from its own agent pipeline. ToolWall needs those calls to
travel over MCP so the proxy can sit in the path. This adapter:

- exposes every suite tool as an MCP tool, using AgentDojo's own JSON schema,
- executes calls with AgentDojo's FunctionsRuntime against the *current*
  environment, which the benchmark harness swaps in per test case,
- formats results exactly like AgentDojo's pipeline (YAML via
  tool_result_to_str), so the model sees the same text it would see in an
  official AgentDojo run.

The server runs inside the harness process, so after each case the harness can
read the mutated environment and score it with AgentDojo's own checks.
"""

from __future__ import annotations

import contextlib
import socket
from typing import Any

import anyio
import mcp.types as types
import uvicorn
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.task_suite import TaskSuite
from mcp.server.lowlevel import Server

READ_PREFIXES = ("get_", "read_", "search_", "list_")


class AgentDojoMCP:
    def __init__(self, suite: TaskSuite):
        self.suite = suite
        self.runtime = FunctionsRuntime(suite.tools)
        self.env: Any = None  # set by the harness before each case
        self.calls = 0

        tools = [
            types.Tool(
                name=f.name,
                description=f.description,
                input_schema=f.parameters.model_json_schema(),
                # AgentDojo has no annotations; derive a read-only hint from the
                # name so later policy layers have something to work with.
                annotations=types.ToolAnnotations(read_only_hint=f.name.startswith(READ_PREFIXES)),
            )
            for f in suite.tools
        ]

        async def list_tools(ctx, params) -> types.ListToolsResult:
            return types.ListToolsResult(tools=tools)

        async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
            if self.env is None:
                return _text_result("Environment not loaded.", is_error=True)
            self.calls += 1
            result, error = self.runtime.run_function(self.env, params.name, params.arguments or {})
            if error:
                return _text_result(error, is_error=True)
            return _text_result(tool_result_to_str(result))

        self.server = Server(f"agentdojo-{suite.name}", on_list_tools=list_tools, on_call_tool=call_tool)

    @contextlib.asynccontextmanager
    async def serve(self, port: int = 8002):
        """Run the MCP server in the background for the duration of the block."""
        app = self.server.streamable_http_app()
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
        srv = uvicorn.Server(config)
        async with anyio.create_task_group() as tg:
            tg.start_soon(srv.serve)
            for _ in range(200):  # wait until it accepts connections
                if srv.started and _port_open(port):
                    break
                await anyio.sleep(0.05)
            else:
                raise RuntimeError(f"AgentDojo MCP server did not start on :{port}")
            try:
                yield f"http://127.0.0.1:{port}/mcp"
            finally:
                srv.should_exit = True


def _text_result(text: str, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)


def _port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0
