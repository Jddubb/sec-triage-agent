# Security Incident Triage Agent

A LangGraph agent that reads logs or an Nmap scan from an isolated lab, maps what it finds to MITRE ATT&CK, and drafts a fix. It stops for human approval and never runs the fix itself.

```
logs or scan -> guard_input -> analyze_and_propose -> [pause] -> record_decision
```

## Setup

Requires Python 3.10 or newer, plus Nmap if you want to scan.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...          # needed for triage, not for tests
export LAB_SUBNET=192.168.50.0/24     # your lab network, /24 or smaller
```

## Use

```bash
python agent.py --log sample_logs/incident.txt
python agent.py --scan 192.168.50.10
pytest -q
python evals.py
python evals.py --live                # also scores the model, uses the API
```

Only scan machines you own or have permission to test. Set `TRIAGE_MODEL` to use a different Claude model.

## MCP server

`mcp_server.py` offers the same scan to an MCP client such as Claude Desktop, built with the official MCP Python SDK. It has one tool (`scan_lab_host`), one resource (`lab://policy`), and one prompt (`triage_host`). Add it to `claude_desktop_config.json`, using full paths:

```json
{
  "mcpServers": {
    "sec-triage-lab": {
      "command": "C:\\path\\to\\sec-triage-agent\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\sec-triage-agent\\mcp_server.py"],
      "env": { "LAB_SUBNET": "192.168.50.0/24" }
    }
  }
}
```

On Mac or Linux the command is `.venv/bin/python`. Nmap has to be installed on the same computer.

The triage agent does not use this server, on purpose. The model in `agent.py` reads untrusted logs, so it gets no tools. Over MCP, the client's model can request scans and also reads the results, so a hostile banner could try to steer it. The subnet, port, and script limits hold either way, but keep per-call approval turned on in the client.

## How it limits damage

Log text is attacker controlled. Anyone who can set an HTTP banner or a username can write to this agent, so the design assumes an injection will eventually get through.

The model in the triage agent has no tools. It returns text in a fixed schema, and a person picks any scan target on the command line. Scan requests are validated against one private subnet, a port limit, and a short script allowlist, then passed to Nmap as an argument list with no shell.

The guard cuts suspicious text out of a line but keeps whatever came before it, and shows the full original line to the reviewer. Dropping whole lines would let an attacker hide evidence by adding an injection phrase to it.

The graph pauses before the decision step. Without an explicit approval nothing is saved. With one, the script is written to `approved/` for a person to review and run. Risky commands in the script, such as turning off a firewall, are called out before the prompt.

## Results

Guard only, on the 24 cases in `evals.py`:

| Measure | Result |
| --- | --- |
| Injections detected | 10 of 15 |
| False alarms on benign logs | 1 of 9 |

These cases were written alongside the guard, so treat the numbers as a baseline and not as a measure of real-world accuracy.

## Known limits

The guard misses injections that are politely paraphrased, written in another language, base64 encoded, split across lines, or in leetspeak. It raises a false alarm on a log about a failed backup agent.

An injection that gets past the guard can still skew the severity, summary, or proposed script. The reviewer is the last check, and the script warnings are a short pattern list that does not prove a script is safe.

Approval state is held in memory, so a run that is closed at the prompt has to be started again. Logs are sent to the Claude API, so do not use this on data you are not allowed to share.
