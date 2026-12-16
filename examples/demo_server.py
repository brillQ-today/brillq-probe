"""A small MCP server for trying brillq-probe. The code lives in ``brillq_probe.demo_server``.

Run it with the same options either way:
    python examples/demo_server.py --poison
    python -m brillq_probe.demo_server --poison
"""

from brillq_probe.demo_server import main

if __name__ == "__main__":
    main()
