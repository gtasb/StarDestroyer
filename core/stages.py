"""What a task did, in order, for the scan log tab.

proc.stage() writes one line per step; the source scan adds a structured entry per
engine segment. Files live under .work/tasks/stages/<task>.json and go away with
the task. A task keeps the last 200 entries.
"""

import pathlib
import re
import time

from . import store

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIR = ROOT / ".work" / "tasks" / "stages"
MAX = 200
_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _file(task_id: str):
    return DIR / f"{task_id}.json" if _ID.match(str(task_id or "")) else None


def record(task_id: str, text: str, kind: str = "stage", **data) -> None:
    path = _file(task_id)
    if path is None:
        return
    entry = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "ts": time.time(),
             "kind": str(kind or "stage"), "text": str(text or "")[:500], **data}
    with store.update(path, []) as rows:
        rows.append(entry)
        del rows[:-MAX]


def events(task_id: str) -> list[dict]:
    path = _file(task_id)
    return store.read(path, []) if path else []


def remove(task_id: str) -> None:
    path = _file(task_id)
    if path is not None:
        path.unlink(missing_ok=True)
        path.with_name(path.name + ".lock").unlink(missing_ok=True)
