"""Agent stub and end-to-end demo (WI#11).

``stub`` is the minimal MCP-client agent that runs inside a sandbox
(``python -m poc.agent``) and tries every path once: an approved call, an
uncatalogued server, an unregistered tool and a raw egress attempt. ``demo``
runs it end to end on the host side -- real sandbox runner, gateway-only task
network, containerised gateway, one evidence log -- and prints the task's
evidence chain (``python -m poc.agent.demo``, or ``poc/run-demo.sh``).

Nothing is imported here: the agent image carries ``mcp`` but not the rest of
``poc``, and the host side needs only the standard library.
"""
