from __future__ import annotations

import hashlib
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

# 同域名下 HOST 与 HOST-SUFFIX 冲突时的优选目标：
# "HOST-SUFFIX" = 覆盖率优先（推荐，已包含精准匹配与子域名）；"HOST" = 仅保留精确匹配键
PREFERRED_EXACT_DOMAIN_TYPE = "HOST-SUFFIX"

DOMAIN_LIKE_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")
def is_exact_domain(value: str) -> bool:
    """判断是否为可做精准域名优选的纯域名（排除通配符、IP、关键词）。"""
    if any(ch in value for ch in ("*", "?", "/", ":")):
        return False
    return bool(DOMAIN_LIKE_RE.match(value))


def collapse_host_suffix_duplicates(
    external_rules: dict[tuple[str, str], ParsedRule],
    all_sources: dict[tuple[str, str], list[str]],
    primary_source: dict[tuple[str, str], str],
    prefer_type: str = PREFERRED_EXACT_DOMAIN_TYPE,
) -> list[str]:
    """仅当同一纯域名同时存在 HOST 与 HOST-SUFFIX 时按 QX 规格优选，返回折叠记录。"""
    by_domain: dict[str, list[tuple[str, str]]] = {}
    for key in external_rules:
        qx_type, value = key
        if qx_type in {"HOST", "HOST-SUFFIX"} and is_exact_domain(value):
            by_domain.setdefault(value, []).append(key)

    collapsed_records: list[str] = []
    drop_type = "HOST" if prefer_type == "HOST-SUFFIX" else "HOST-SUFFIX"

    for domain, keys in sorted(by_domain.items()):
        types_present = {t for t, _ in keys}
        if not ({"HOST", "HOST-SUFFIX"} <= types_present):
            continue

        keep_key = (prefer_type, domain)
        drop_key = (drop_type, domain)
        keep_rule = external_rules.get(keep_key)
        drop_rule = external_rules.get(drop_key)
        if not keep_rule or not drop_rule:
            continue

        # 仅在策略一致（同为拦截类）时折叠，避免丢掉特殊策略
        if keep_rule.policy != drop_rule.policy or keep_rule.params != drop_rule.params:
            continue

        # 合并溯源信息，保证被折叠规则的来源不丢失
        merged_srcs = list(all_sources.get(keep_key, []))
        for src in all_sources.get(drop_key, []):
            if src not in merged_srcs:
                merged_srcs.append(src)
        all_sources[keep_key] = merged_srcs
        if keep_key not in primary_source and drop_key in primary_source:
            primary_source[keep_key] = primary_source[drop_key]

        drop_srcs = ", ".join(all_sources.get(drop_key, []))
        collapsed_records.append(
            f"DROP {drop_key[0]}, {domain} (kept {keep_key[0]}) <= [{drop_srcs}]"
        )
        del external_rules[drop_key]
        primary_source.pop(drop_key, None)

    return collapsed_records
