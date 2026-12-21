# UMN NEXORA Python SDK

Install or update from the private UMN package index:

```bash
python -m pip install --upgrade nexora
```

The NEXORA runtime configures pypi.api.umn.internal as its primary package index and keeps https://pypi.org/simple as an additional index. The private index serves the UMN NEXORA wheel; ordinary public packages remain installable from public PyPI.

## Publish an application

Applications must listen on 0.0.0.0:8080.

```python
import nexora

url = nexora.publish(port=8080, subdomain="demo")

# Private: UMN NEXORA sign-in required
private_url = nexora.publish(port=8080, subdomain="private-demo", public=False)

# Password protected
password_url = nexora.publish(
    port=8080, subdomain="password-demo",
    password="use-a-long-random-password",
)  # Supplying a password automatically makes the page private.

# Wake-on-Request: starts an isolated gVisor container on the first authorized request.
wake_url = nexora.publish(
    port=8080, subdomain="wake-demo", public=False,
    wake_on_request=True, command="python app.py",
)
```

The Wake-on-Request command is parsed into an argument vector and executed directly inside a dedicated gVisor container, not through a host shell. The container restores the user's encrypted workspace checkpoint, waits for port 8080, and is stopped after 30 minutes without requests. Workspace changes are checkpointed before removal. Starting a notebook session first checkpoints and stops active Pages containers for the same account to prevent concurrent workspace writers.

## Utility groups

The nexora namespace exports the original account, job, sharing, and Pages APIs plus workspace-safe utilities:

- workspace_*: confined file and directory operations, hashes, temporary files, ZIP/TAR archives, recursive listing and traversal protection.
- data_*: JSON, JSONL, CSV, Parquet, YAML, TOML, and Excel helpers.
- http_*: HTTP requests, JSON retrieval, uploads, downloads, and streaming-friendly request access.
- system_*: safe argv-only subprocess execution, executable lookup, environment access, and runtime information.
- notebook_*: display, Markdown, HTML, images, tables, progress widgets, and figure export.
- util_*: retries, timers, batching, grouping, flattening, encoding, compression, hashing, and parallel mapping.

All workspace_* paths are resolved under the NEXORA workspace. Traversal and symlink escapes are rejected. system_run accepts an argument list and does not invoke a shell.

```python
from nexora import (
    workspace_write_text, workspace_read_text,
    data_write_json, data_read_json,
    system_run, util_chunks,
)

workspace_write_text("results/hello.txt", "Hello from NEXORA")
data_write_json("results/status.json", {"ok": True})
print(workspace_read_text("results/hello.txt"))
print(data_read_json("results/status.json"))
print(list(util_chunks(range(10), 3)))

result = system_run(["python", "-c", "print('safe argv execution')"])
print(result.stdout)
```
