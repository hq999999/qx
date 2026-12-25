from __future__ import annotations

import argparse
import hashlib
import os
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

# 你的自有规则文件（只改这个文件；与外部重复的行会在输出中注释掉，不删除）
CUSTOM_FILE = Path("custom-ad.list")
# 白名单文件（命中这里的规则会在合并外部源时剔除，不走 REJECT）
ALLOW_FILE = Path("allow.list")
# 自动生成的合并产物（给 Quantumult X 订阅用，保持纯规则行，不带行尾注释）
OUTPUT_FILE = Path("adti-ad.list")
# 独立溯源表（排查误杀/来源时查这个文件，不参与 Quantumult X 订阅解析）
SOURCE_MAP_FILE = Path("rule-sources.txt")

# 需要整合的外部规则源
URLS = [
    "https://raw.githubusercontent.com/afdriu/rule/refs/heads/main/ban.list",
    "https://raw.githubusercontent.com/abclq/home-dns-adblock/refs/heads/main/dist/quantumultx-rules.txt",
    "https://raw.githubusercontent.com/8680/GOODBYEADS/refs/heads/master/data/rules/qx.list",
    "https://yfamilys.com/rule/AntiAD.list",
    "https://raw.githubusercontent.com/217heidai/adblockfilters/refs/heads/main/rules/adblockloon.list",
    "https://anti-ad.net/surge.txt",
    "https://yfamilys.com/rewrite/adultraplus.conf",
]

# 统一映射常见规则类型（含 Quantumult X 扩展类型）
TYPE_MAP = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "HOST": "HOST",
    "HOST-SUFFIX": "HOST-SUFFIX",
    "HOST-KEYWORD": "HOST-KEYWORD",
    "HOST-WILDCARD": "HOST-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "IP6-CIDR": "IP6-CIDR",
    "GEOIP": "GEOIP",
    "USER-AGENT": "USER-AGENT",
}

# 外部拦截表默认只收拦截类策略，避免放行/代理类规则污染 adti-ad.list
ALLOWED_REJECT_POLICIES = {
    "REJECT",
    "REJECT-DROP",
    "REJECT-IMG",
    "REJECT-200",
    "REJECT-DICT",
}
SKIP_POLICIES = {"DIRECT", "PROXY", "REJECT-TINYGIF"}

# 常见网络接口/分流附加参数白名单
SUPPORTED_PARAMS = {
    "no-resolve",
    "force-cellular",
    "multi-interface",
    "multi-interface-balance",
}

# 同域名下 HOST 与 HOST-SUFFIX 冲突时的优选目标：
# "HOST-SUFFIX" = 覆盖率优先（推荐，已包含精准匹配与子域名）；"HOST" = 仅保留精确匹配键
PREFERRED_EXACT_DOMAIN_TYPE = "HOST-SUFFIX"

# 跳过折叠的特例域名集合（如需保留两条可加入这里）
SKIP_COLLAPSE_DOMAINS: set[str] = set()

# 防静默缩水熔断开关与阈值（外部规则相对上次下降超过该比例则报错退出）
ENABLE_SHRINK_GUARD = True
MAX_DROP_RATIO = 0.25

# 统计时间默认使用北京时间（东八区），避免 Runner 处于 UTC 导致看错日期
DISPLAY_TZ = ZoneInfo("Asia/Shanghai")

COMMENT_SPLIT_RE = re.compile(r"\s+#|\s+//")
DOMAIN_LIKE_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")
EXTERNAL_COUNT_RE = re.compile(r"\bExternal unique:\s*(\d+)")
NEWLINE_RE = re.compile(r"[\r\n]+")
WILDCARD_CHARS = ("*", "?")
MAX_WORKERS = 6
FETCH_RETRIES = 2
FETCH_TIMEOUT = 25


@dataclass(frozen=True)
class ParsedRule:
    """规范化后的单条规则结构：key=(类型, 值)，policy=策略，params=附加参数。"""

    key: tuple[str, str]
    policy: str
    params: tuple[str, ...]


def parse_args() -> argparse.Namespace:
    """解析命令行参数，支持触发来源与防缩水熔断控制。"""
    parser = argparse.ArgumentParser(description="Merge AdBlock rules for Quantumult X.")
    parser.add_argument(
        "--trigger",
        default="",
        help="Trigger source (e.g. schedule, workflow_dispatch, push, local)",
    )
    guard_group = parser.add_mutually_exclusive_group()
    guard_group.add_argument(
        "--shrink-guard",
        dest="shrink_guard",
        action="store_true",
        default=None,
        help="Enable shrink guard circuit breaker",
    )
    guard_group.add_argument(
        "--no-shrink-guard",
        dest="shrink_guard",
        action="store_false",
        default=None,
        help="Disable shrink guard circuit breaker",
    )
    parser.add_argument(
        "--max-drop-ratio",
        type=float,
        default=None,
        help="Max allowed drop ratio before aborting (e.g. 0.25 = 25%)",
    )
    return parser.parse_args()


def sanitize_single_line(text: str) -> str:
    """将换行符压成单个空格，防止注释或规则意外拆成多行。"""
    return NEWLINE_RE.sub(" ", text).strip()


def resolve_trigger(cli_trigger: str) -> str:
    """按 参数 > 环境变量 > 默认值 解析触发方式。"""
    raw = (
        cli_trigger
        or os.environ.get("MERGE_TRIGGER", "")
        or os.environ.get("GITHUB_EVENT_NAME", "")
        or "local"
    )
    return sanitize_single_line(raw).lower() or "unknown"


def format_precise_timestamp() -> str:
    """返回精确到秒的时间戳（优先 Asia/Shanghai）。"""
    try:
        now = datetime.now(DISPLAY_TZ)
        return now.strftime("%Y-%m-%d %H:%M:%S %Z (UTC+08:00)")
    except Exception:
        now = datetime.now(timezone.utc).astimezone()
        return now.strftime("%Y-%m-%d %H:%M:%S %z")


def resolve_shrink_guard(
    cli_flag: bool | None,
    cli_ratio: float | None,
) -> tuple[bool, float]:
    """解析熔断开关与最大允许跌幅比例。"""
    if cli_flag is not None:
        enabled = cli_flag
    else:
        env_guard = os.environ.get("SHRINK_GUARD", "").strip().lower()
        if env_guard in {"0", "false", "off", "no"}:
            enabled = False
        elif env_guard in {"1", "true", "on", "yes"}:
            enabled = True
        else:
            enabled = ENABLE_SHRINK_GUARD

    if cli_ratio is not None:
        max_drop = cli_ratio
    else:
        env_ratio = os.environ.get("MAX_DROP_RATIO", "").strip()
        max_drop = float(env_ratio) if env_ratio else MAX_DROP_RATIO

    return enabled, max(0.0, min(0.99, max_drop))


def load_previous_external_count(output_file: Path) -> int | None:
    """从现有 adti-ad.list 读取上次 External unique 数量；缺失时返回 None。"""
    if not output_file.exists():
        return None
    text = output_file.read_text(encoding="utf-8", errors="ignore")
    for line in text.splitlines()[:10]:
        match = EXTERNAL_COUNT_RE.search(line)
        if match:
            return int(match.group(1))
    return None


def short_source_tag(srcs: list[str] | tuple[str, ...]) -> str:
    """提取精简来源标签（如 qx.list），并剥离换行防止拆成多行。"""
    if not srcs:
        return "external"
    first = srcs[0].split("#", 1)[0]
    tail = first.rstrip("/").split("/")[-1] or first
    return sanitize_single_line(tail)


def strip_inline_comment(line: str) -> str:
    """剥离行内注释与首尾空白；整行注释或空行返回空字符串。"""
    s = line.strip()
    if not s or s.startswith(("#", ";", "//", "!")):
        return ""
    return COMMENT_SPLIT_RE.split(s, maxsplit=1)[0].strip()


def normalize_type_and_value(raw_type: str, raw_value: str) -> tuple[str, str] | None:
    """映射规则类型、自动升格含通配符的域名规则，并统一大小写。"""
    qx_type = TYPE_MAP.get(raw_type.upper())
    if not qx_type:
        return None

    value = raw_value.strip()
    if not value:
        return None

    # HOST / HOST-SUFFIX 包含 * 或 ? 时自动修复为 HOST-WILDCARD
    if qx_type in {"HOST", "HOST-SUFFIX"} and any(ch in value for ch in WILDCARD_CHARS):
        qx_type = "HOST-WILDCARD"

    # 域名/通配符/IP/GEOIP 统一小写；USER-AGENT 保留原大小写
    if qx_type != "USER-AGENT":
        value = value.lower()

    return (qx_type, value)


def parse_rule(line: str, default_policy: str = "REJECT") -> ParsedRule | None:
    """解析单条规则为 ParsedRule；无法识别或非规则行返回 None。"""
    clean = strip_inline_comment(line)
    if not clean:
        return None

    parts = [p.strip() for p in clean.split(",")]
    if len(parts) < 2:
        return None

    key = normalize_type_and_value(parts[0], parts[1])
    if not key:
        return None

    policy = parts[2].upper() if len(parts) >= 3 and parts[2] else default_policy
    params: list[str] = []
    for p in parts[3:]:
        low = p.lower()
        if low in SUPPORTED_PARAMS:
            params.append(low)
        elif low.startswith("via-interface="):
            params.append(p.strip())

    return ParsedRule(key=key, policy=policy, params=tuple(params))


def format_qx_rule(rule: ParsedRule) -> str:
    """将 ParsedRule 格式化为标准 Quantumult X 规则行。"""
    qx_type, value = rule.key
    base = f"{qx_type}, {value}, {rule.policy}"
    if rule.params:
        return f"{base}, {', '.join(rule.params)}"
    return base


def source_label(url: str, existing_labels: set[str] | None = None) -> str:
    """生成可读的订阅源标签；若路径尾段重名则追加短哈希防覆盖。"""
    parsed = urlparse(url)
    host = parsed.netloc
    tail = parsed.path.rstrip("/").split("/")[-1] or "index"
    label = f"{host}/{tail}"
    if existing_labels is not None and label in existing_labels:
        short_hash = hashlib.sha1(url.encode("utf-8")).hexdigest()[:6]
        label = f"{label}#{short_hash}"
    return label


def fetch_text(url: str) -> str:
    """带退避重试地拉取远程规则文本。"""
    last_err: Exception | None = None
    for attempt in range(FETCH_RETRIES + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; RuleMerger/1.0)",
                    "Accept": "text/plain,*/*",
                },
            )
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:
            last_err = exc
            if attempt < FETCH_RETRIES:
                time.sleep(1.5 * (attempt + 1))
    assert last_err is not None
    raise last_err


def load_allow_rules() -> list[tuple[str, str]]:
    """读取并去重白名单规则键列表。"""
    if not ALLOW_FILE.exists():
        return []
    rules: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in ALLOW_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        parsed = parse_rule(line)
        if parsed and parsed.key not in seen:
            seen.add(parsed.key)
            rules.append(parsed.key)
    return rules


def is_whitelisted(
    key: tuple[str, str],
    allow_rules: list[tuple[str, str]],
    allow_set: set[tuple[str, str]],
) -> str | None:
    """检查规则是否命中白名单（支持精确、后缀/通配符父域收敛与关键词匹配）。"""
    r_type, r_val = key
    if key in allow_set:
        return f"{r_type}, {r_val} (exact)"

    if r_type in {"HOST", "HOST-SUFFIX", "HOST-WILDCARD"}:
        target_domain = r_val.lstrip("*.")
        for a_type, a_val in allow_rules:
            if a_type == "HOST-SUFFIX":
                base = a_val.lstrip(".")
                if target_domain == base or target_domain.endswith("." + base):
                    return f"{a_type}, {a_val} (suffix)"
            elif a_type == "HOST-WILDCARD" and a_val.startswith("*."):
                base = a_val[2:]
                if target_domain == base or target_domain.endswith("." + base):
                    return f"{a_type}, {a_val} (wildcard)"
            elif a_type == "HOST-KEYWORD" and a_val and a_val in r_val:
                return f"{a_type}, {a_val} (keyword)"

    return None


def is_exact_domain(value: str) -> bool:
    """判断是否为可做精准域名优选的纯域名（排除通配符、IP、关键词）。"""
    if any(ch in value for ch in ("*", "?", "/", ":")):
        return False
    return bool(DOMAIN_LIKE_RE.match(value))


def is_reject_policy(policy: str) -> bool:
    """判断策略是否属于拦截族（REJECT*）。"""
    return policy.startswith("REJECT")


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
        if domain in SKIP_COLLAPSE_DOMAINS:
            continue
        types_present = {t for t, _ in keys}
        if not ({"HOST", "HOST-SUFFIX"} <= types_present):
            continue

        keep_key = (prefer_type, domain)
        drop_key = (drop_type, domain)
        keep_rule = external_rules.get(keep_key)
        drop_rule = external_rules.get(drop_key)
        if not keep_rule or not drop_rule:
            continue

        # 仅在同属 REJECT* 拦截族时折叠；若保留方无 params 但被删方有 params，则继承参数
        if not (is_reject_policy(keep_rule.policy) and is_reject_policy(drop_rule.policy)):
            continue
        if keep_rule.params and drop_rule.params and keep_rule.params != drop_rule.params:
            continue
        if not keep_rule.params and drop_rule.params:
            keep_rule = ParsedRule(
                key=keep_rule.key,
                policy=keep_rule.policy,
                params=drop_rule.params,
            )
            external_rules[keep_key] = keep_rule

        # 合并溯源信息，保证被折叠规则的来源不丢失
        merged_srcs = list(all_sources.get(keep_key, []))
        for src in all_sources.get(drop_key, []):
            if src not in merged_srcs:
                merged_srcs.append(src)
        all_sources[keep_key] = merged_srcs
        if keep_key not in primary_source and drop_key in primary_source:
            primary_source[keep_key] = primary_source[drop_key]

        drop_short = short_source_tag(all_sources.get(drop_key, []))
        collapsed_records.append(
            sanitize_single_line(
                f"DROP {drop_key[0]}, {domain} (kept {keep_key[0]}) <= [{drop_short}]"
            )
        )
        del external_rules[drop_key]
        primary_source.pop(drop_key, None)

    return collapsed_records


def main() -> None:
    args = parse_args()
    trigger_label = resolve_trigger(args.trigger)
    generated_at = format_precise_timestamp()
    guard_enabled, max_drop_ratio = resolve_shrink_guard(
        args.shrink_guard, args.max_drop_ratio
    )

    allow_rules = load_allow_rules()
    allow_set = set(allow_rules)

    # 预先分配唯一来源标签，保持与 URLS 声明顺序的对应关系
    used_labels: set[str] = set()
    url_labels: list[tuple[int, str, str]] = []
    for idx, url in enumerate(URLS):
        label = source_label(url, used_labels)
        used_labels.add(label)
        url_labels.append((idx, url, label))

    # 并发拉取外部规则源
    fetched: dict[int, tuple[str, str]] = {}
    failed_count = 0
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(1, len(url_labels)))) as pool:
        futures = {
            pool.submit(fetch_text, url): (idx, url, label)
            for idx, url, label in url_labels
        }
        for future in as_completed(futures):
            idx, url, label = futures[future]
            try:
                text = future.result()
                fetched[idx] = (label, text)
                print(f"Fetched [{label}]: {len(text.splitlines())} lines")
            except Exception as exc:
                failed_count += 1
                print(f"Failed [{label}] {url}: {exc}")

    if not fetched and URLS:
        raise SystemExit("[ABORT] All external rule sources failed to fetch.")

    primary_source: dict[tuple[str, str], str] = {}
    all_sources: dict[tuple[str, str], list[str]] = {}
    external_rules: dict[tuple[str, str], ParsedRule] = {}
    wildcard_fixed_count = 0

    # 1. 按 URL 顺序合并外部规则，保证 primary 来源稳定并记录全部命中源
    for idx in sorted(fetched.keys()):
        label, text = fetched[idx]
        for line in text.splitlines():
            parsed = parse_rule(line)
            if not parsed:
                continue
            if parsed.policy in SKIP_POLICIES or parsed.policy not in ALLOWED_REJECT_POLICIES:
                continue

            raw_clean = strip_inline_comment(line)
            raw_type = raw_clean.split(",", 1)[0].strip().upper()
            if (
                raw_type in {"HOST", "DOMAIN", "HOST-SUFFIX", "DOMAIN-SUFFIX"}
                and parsed.key[0] == "HOST-WILDCARD"
            ):
                wildcard_fixed_count += 1

            key = parsed.key
            src_list = all_sources.setdefault(key, [])
            if label not in src_list:
                src_list.append(label)

            if key not in primary_source:
                primary_source[key] = label
                external_rules[key] = parsed

    # 2. 白名单剔除外部规则（记录被剔除条目与来源到溯源表）
    allowed_records: list[str] = []
    if allow_rules:
        to_remove = []
        for key in external_rules:
            matched_by = is_whitelisted(key, allow_rules, allow_set)
            if matched_by:
                srcs = all_sources.get(key, [])
                short_src = short_source_tag(srcs)
                allowed_records.append(
                    sanitize_single_line(
                        f"{key[0]}, {key[1]}  <=  [{short_src}]  (by {matched_by})"
                    )
                )
                to_remove.append(key)

        for key in to_remove:
            del external_rules[key]
            primary_source.pop(key, None)

    # 3. 同域名下 HOST 与 HOST-SUFFIX 冲突按 QX 规格优选折叠
    collapsed_records = collapse_host_suffix_duplicates(
        external_rules, all_sources, primary_source
    )
    print(f"Collapsed HOST/HOST-SUFFIX pairs: {len(collapsed_records)}")

    # 4. 扫描自有规则，与外部规则重复或被外部 HOST-SUFFIX 覆盖的行原地注释（不删除）
    custom_output_lines: list[str] = []
    dup_count = 0
    active_custom_count = 0

    if CUSTOM_FILE.exists():
        for line in CUSTOM_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            parsed = parse_rule(line)
            superset_key = (
                ("HOST-SUFFIX", parsed.key[1])
                if parsed and parsed.key[0] == "HOST"
                else None
            )
            if parsed and (
                parsed.key in external_rules
                or (superset_key is not None and superset_key in external_rules)
            ):
                hit_key = (
                    parsed.key
                    if parsed.key in external_rules
                    else superset_key  # type: ignore[assignment]
                )
                dup_count += 1
                short_src = short_source_tag(
                    all_sources.get(hit_key, [primary_source.get(hit_key, "external")])
                )
                tag = "DUP" if hit_key == parsed.key else "DUP-SUPERSET"
                clean_line = sanitize_single_line(line)
                custom_output_lines.append(f"# [{tag} -> {short_src}] {clean_line}")
            else:
                if parsed:
                    active_custom_count += 1
                custom_output_lines.append(sanitize_single_line(line))

    # 5. 排序外部规则并在写入前执行防静默缩水熔断检查
    sorted_keys = sorted(external_rules.keys())
    external_sorted: list[str] = []
    source_map_lines: list[str] = [
        "# Rule Source Index (rule | primary | all)",
        f"# Generated at: {generated_at} | Trigger: {trigger_label}",
        "",
    ]

    for key in sorted_keys:
        rule = external_rules[key]
        rule_str = format_qx_rule(rule)
        srcs = all_sources.get(key, [primary_source.get(key, "unknown")])
        primary = srcs[0]
        all_joined = sanitize_single_line(", ".join(srcs))
        external_sorted.append(rule_str)
        source_map_lines.append(
            f"{rule_str}  |  primary={sanitize_single_line(primary)}  |  all={all_joined}"
        )

    prev_external = load_previous_external_count(OUTPUT_FILE)
    curr_external = len(external_sorted)
    if guard_enabled and prev_external and prev_external > 0:
        drop_ratio = (prev_external - curr_external) / prev_external
        if drop_ratio > max_drop_ratio:
            raise SystemExit(
                f"[CIRCUIT BREAKER] External rules dropped {drop_ratio:.1%} "
                f"({prev_external} -> {curr_external}, limit={max_drop_ratio:.1%}, "
                f"failed_sources={failed_count}). Aborting before writing {OUTPUT_FILE}."
            )

    # 6. 生成纯规则 adti-ad.list 与独立溯源表 rule-sources.txt
    header = [
        "# Merged AdBlock Rules for Quantumult X",
        f"# Generated at: {generated_at} | Trigger: {trigger_label}",
        (
            f"# Custom active: {active_custom_count} | Custom dup-commented: {dup_count} "
            f"| Whitelist removed: {len(allowed_records)} | External unique: {curr_external} "
            f"| Wildcard fixed: {wildcard_fixed_count} | Collapsed: {len(collapsed_records)}"
        ),
        "",
    ]
    divider = [
        "",
        "# === 以下为自动合并的外部规则（自有规则中与下列重复的行已在上方注释） ===",
        "",
    ]
    OUTPUT_FILE.write_text(
        "\n".join(header + custom_output_lines + divider + external_sorted) + "\n",
        encoding="utf-8",
    )

    if allowed_records:
        source_map_lines.extend(["", "# === Whitelist Removed ===", *allowed_records])
    if collapsed_records:
        source_map_lines.extend(
            ["", "# === Collapsed / Superseded ===", *collapsed_records]
        )
    SOURCE_MAP_FILE.write_text("\n".join(source_map_lines) + "\n", encoding="utf-8")

    print(
        f"Done! Trigger: {trigger_label} | Time: {generated_at} | "
        f"Failed sources: {failed_count}/{len(URLS)} | "
        f"Active custom: {active_custom_count}, Dup-commented: {dup_count}, "
        f"Whitelist removed: {len(allowed_records)}, External: {curr_external}, "
        f"Wildcard fixed: {wildcard_fixed_count}, Collapsed: {len(collapsed_records)}"
    )


if __name__ == "__main__":
    main()
