"""
NetMonitor Configuration Drift & Diff Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Computes unified and side-by-side line diffs between network switch/router configuration versions,
detects added/removed interface blocks, ACL changes, and tracks compliance drift over time.
"""

from __future__ import annotations
import difflib
from typing import List, Dict, Any, Tuple, Optional
from dataclasses import dataclass


@dataclass
class ConfigDiffLine:
    line_type: str  # ADDED, REMOVED, UNCHANGED, CONFLICT
    left_line_num: Optional[int]
    left_content: str
    right_line_num: Optional[int]
    right_content: str


@dataclass
class ConfigDiff:
    lines: List[ConfigDiffLine]
    added_count: int
    removed_count: int
    unchanged_count: int
    unified_diff: str


class ConfigDriftEngine:
    @staticmethod
    def compare_configs(old_config: str, new_config: str) -> ConfigDiff:
        old_lines = old_config.splitlines()
        new_lines = new_config.splitlines()

        matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
        diff_lines: List[ConfigDiffLine] = []
        added = 0
        removed = 0
        unchanged = 0

        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                for idx in range(i2 - i1):
                    diff_lines.append(
                        ConfigDiffLine(
                            line_type="UNCHANGED",
                            left_line_num=i1 + idx + 1,
                            left_content=old_lines[i1 + idx],
                            right_line_num=j1 + idx + 1,
                            right_content=new_lines[j1 + idx],
                        )
                    )
                    unchanged += 1
            elif tag == "replace":
                max_len = max(i2 - i1, j2 - j1)
                for idx in range(max_len):
                    l_num = (i1 + idx + 1) if (i1 + idx < i2) else None
                    l_txt = old_lines[i1 + idx] if (i1 + idx < i2) else ""
                    r_num = (j1 + idx + 1) if (j1 + idx < j2) else None
                    r_txt = new_lines[j1 + idx] if (j1 + idx < j2) else ""
                    diff_lines.append(
                        ConfigDiffLine(
                            line_type="CONFLICT",
                            left_line_num=l_num,
                            left_content=l_txt,
                            right_line_num=r_num,
                            right_content=r_txt,
                        )
                    )
                    if l_txt:
                        removed += 1
                    if r_txt:
                        added += 1
            elif tag == "delete":
                for idx in range(i2 - i1):
                    diff_lines.append(
                        ConfigDiffLine(
                            line_type="REMOVED",
                            left_line_num=i1 + idx + 1,
                            left_content=old_lines[i1 + idx],
                            right_line_num=None,
                            right_content="",
                        )
                    )
                    removed += 1
            elif tag == "insert":
                for idx in range(j2 - j1):
                    diff_lines.append(
                        ConfigDiffLine(
                            line_type="ADDED",
                            left_line_num=None,
                            left_content="",
                            right_line_num=j1 + idx + 1,
                            right_content=new_lines[j1 + idx],
                        )
                    )
                    added += 1

        unified = "\n".join(difflib.unified_diff(old_lines, new_lines, fromfile="baseline", tofile="current", lineterm=""))

        return ConfigDiff(
            lines=diff_lines,
            added_count=added,
            removed_count=removed,
            unchanged_count=unchanged,
            unified_diff=unified,
        )
