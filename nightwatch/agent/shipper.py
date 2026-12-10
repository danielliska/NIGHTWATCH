"""Log shipper: follow files like ``tail -F`` and push new lines to Nightwatch.

Design choices (the same trade-offs Filebeat / Vector make):

* **At-least-once delivery** - the read offset of a file is only committed to
  the state file after the API accepted the batch.  If Nightwatch is down, the
  shipper keeps retrying with backoff and nothing is lost (a crash can at
  worst re-send one batch).
* **Rotation aware** - files are tracked by inode.  When logrotate moves the
  file away (new inode) or truncates it (size < offset), reading restarts at
  the beginning of the new file.
* **Only complete lines** - a half-written last line stays in the file until
  its newline arrives.
* **First start at the end** - by default an unknown file is followed from its
  current end, so a 40 MB ``eve.json`` is not back-filled on day one
  (``start_at_beginning`` overrides that per source).
* **Filtering at the edge** - ``include`` / ``exclude`` regexes drop noisy
  records (Suricata ``stats``, auditd records the parsers ignore) before they
  cross the network.

Config (JSON)::

    {
      "api": "http://127.0.0.1:8000",
      "token_file": "/etc/nightwatch/ingest.token",
      "state_file": "/var/lib/nightwatch-agent/shipper-state.json",
      "sources": [
        {"path": "/var/log/auth.log", "hint": "syslog"},
        {"path": "/var/log/suricata/eve.json", "hint": "suricata", "host": "srv",
         "exclude": "\\"event_type\\":\\"stats\\""}
      ]
    }
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import ApiClient, ApiError, load_config, read_token

log = logging.getLogger("nightwatch.shipper")

Sender = Callable[[List[str], Optional[str], Optional[str]], None]


class FileFollower:
    def __init__(self, path: str, hint: Optional[str] = None, host: Optional[str] = None,
                 include: Optional[str] = None, exclude: Optional[str] = None,
                 start_at_beginning: bool = False, max_bytes: int = 1024 * 1024):
        self.path = path
        self.hint = hint
        self.host = host
        self.include = re.compile(include) if include else None
        self.exclude = re.compile(exclude) if exclude else None
        self.start_at_beginning = start_at_beginning
        self.max_bytes = max_bytes
        self.inode: Optional[int] = None
        self.offset: Optional[int] = None  # None = never seen

    # ----------------------------------------------------------------- state
    def state(self) -> Dict[str, Any]:
        return {"inode": self.inode, "offset": self.offset}

    def restore(self, st: Dict[str, Any]) -> None:
        self.inode = st.get("inode")
        self.offset = st.get("offset")

    def wanted(self, line: str) -> bool:
        if self.include and not self.include.search(line):
            return False
        if self.exclude and self.exclude.search(line):
            return False
        return True

    # ------------------------------------------------------------------ read
    def poll(self) -> Tuple[List[str], int, int]:
        """Return ``(lines, inode, new_offset)`` without committing anything."""
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return [], self.inode or 0, self.offset or 0
        offset = self.offset
        if offset is None:
            offset = 0 if self.start_at_beginning else st.st_size
        elif st.st_ino != self.inode or st.st_size < offset:
            log.info("%s rotated or truncated - reading from the start", self.path)
            offset = 0
        if st.st_size == offset:
            return [], st.st_ino, offset
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            chunk = fh.read(self.max_bytes)
        end = chunk.rfind(b"\n")
        if end < 0:  # no complete line yet
            if len(chunk) >= self.max_bytes:  # absurdly long line: skip it
                return [], st.st_ino, offset + len(chunk)
            return [], st.st_ino, offset
        complete = chunk[:end + 1]
        lines = [ln for ln in complete.decode("utf-8", errors="replace").splitlines()
                 if ln.strip() and self.wanted(ln)]
        return lines, st.st_ino, offset + len(complete)

    def commit(self, inode: int, offset: int) -> None:
        self.inode, self.offset = inode, offset


class Shipper:
    def __init__(self, followers: List[FileFollower], send: Sender, state_file: Optional[str] = None,
                 batch_size: int = 1000):
        self.followers = followers
        self.send = send
        self.state_file = state_file
        self.batch_size = batch_size
        self.shipped = 0
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_file or not os.path.exists(self.state_file):
            return
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            log.warning("state file %s unreadable - starting fresh", self.state_file)
            return
        for f in self.followers:
            if f.path in data:
                f.restore(data[f.path])

    def save_state(self) -> None:
        if not self.state_file:
            return
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({f.path: f.state() for f in self.followers}, fh)
        os.replace(tmp, self.state_file)  # atomic: a crash never leaves half a state file

    def run_once(self) -> int:
        """Ship everything new once.  Raises ``ApiError`` if the API is unavailable."""
        sent = 0
        for f in self.followers:
            while True:
                lines, inode, offset = f.poll()
                for i in range(0, len(lines), self.batch_size):
                    self.send(lines[i:i + self.batch_size], f.hint, f.host)
                changed = (inode, offset) != (f.inode, f.offset)
                f.commit(inode, offset)
                if changed:
                    self.save_state()
                sent += len(lines)
                if not changed:
                    break
        self.shipped += sent
        return sent

    def run_forever(self, interval: float = 2.0, max_backoff: float = 60.0) -> None:
        backoff = interval
        while True:
            try:
                n = self.run_once()
                if n:
                    log.info("shipped %d lines (total %d)", n, self.shipped)
                backoff = interval
                time.sleep(interval)
            except ApiError as exc:
                log.warning("Nightwatch unavailable (%s) - retrying in %.0fs", exc, backoff)
                time.sleep(backoff)
                backoff = min(max_backoff, backoff * 2)


def api_sender(client: ApiClient) -> Sender:
    def send(lines: List[str], hint: Optional[str], host: Optional[str]) -> None:
        client.post("/api/ingest", {"lines": lines, "hint": hint, "host": host})
    return send


def from_config(cfg: Dict[str, Any]) -> Shipper:
    client = ApiClient(cfg.get("api", "http://127.0.0.1:8000"), read_token(cfg.get("token_file")))
    followers = [FileFollower(s["path"], hint=s.get("hint"), host=s.get("host") or cfg.get("host"),
                              include=s.get("include"), exclude=s.get("exclude"),
                              start_at_beginning=bool(s.get("start_at_beginning", False)))
                 for s in cfg["sources"]]
    return Shipper(followers, api_sender(client), state_file=cfg.get("state_file"),
                   batch_size=int(cfg.get("batch_size", 1000)))


def main(config_path: str, once: bool = False, interval: float = 2.0) -> int:
    shipper = from_config(load_config(config_path))
    if once:
        print(f"shipped {shipper.run_once()} lines")
        return 0
    log.info("following %d files", len(shipper.followers))
    shipper.run_forever(interval=interval)
    return 0
