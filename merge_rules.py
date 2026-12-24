import re
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

# 你的自有规则文件（只改这个文件；与外部重复的行会在输出中注释掉，不删除）
CUSTOM_FILE = Path("custom-ad.list")
# 白名单文件（命中这里的规则会在合并外部源时剔除，不走 REJECT）
ALLOW_FILE = Path("allow.list")
# 自动生成的合并产物（给 Quantumult X 订阅用，不要手动改）
OUTPUT_FILE = Path("adti-ad.list")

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
}


def parse_rule_key(line: str) -> tuple[str, str] | None:
    """提取 (规范化类型, 值) 用于判重与白名单匹配；注释/空行返回 None。"""
    s = line.strip()
    if not s or s.startswith(("#", ";", "//", "!")):
        return None
    s = re.split(r"\s+#|\s+//", s)[0].strip()
    parts = [p.strip() for p in s.split(",")]
    if len(parts) < 2:
        return None

    rule_type = parts[0].upper()
    if rule_type not in TYPE_MAP:
        return None

    value = parts[1].lower()
    if not value:
        return None
    return (TYPE_MAP[rule_type], value)


def normalize_for_output(line: str, default_policy: str = "REJECT") -> str | None:
    key = parse_rule_key(line)
    if not key:
        return None
    qx_type, value = key
    s = re.split(r"\s+#|\s+//", line.strip())[0].strip()
    parts = [p.strip() for p in s.split(",")]
    if len(parts) >= 3 and parts[2].lower() == "no-resolve":
        return f"{qx_type}, {value}, {default_policy}, no-resolve"
    return f"{qx_type}, {value}, {default_policy}"


def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def source_label(url: str) -> str:
    host = urlparse(url).netloc
    path_tail = url.rstrip("/").split("/")[-1]
    return f"{host}/{path_tail}"


def main():
    # 1. 先拉取并汇总所有外部规则
    external_sources: dict[tuple[str, str], str] = {}
    external_lines_map: dict[tuple[str, str], str] = {}

    for url in URLS:
        label = source_label(url)
        print(f"Fetching: {url}")
        try:
            text = fetch_text(url)
            for line in text.splitlines():
                key = parse_rule_key(line)
                norm = normalize_for_output(line)
                if key and norm and key not in external_sources:
                    external_sources[key] = label
                    external_lines_map[key] = norm
        except Exception as e:
            print(f"Failed {url}: {e}")

    # 2. 读取白名单，剔除外部规则中的对应项
    allowed_count = 0
    if ALLOW_FILE.exists():
        for line in ALLOW_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            key = parse_rule_key(line)
            if key and key in external_lines_map:
                del external_lines_map[key]
                external_sources.pop(key, None)
                allowed_count += 1

    # 3. 扫描自有规则：与外部规则重复则原地注释（保留原行，不删除）
    custom_output_lines: list[str] = []
    dup_count = 0
    active_custom_count = 0

    if CUSTOM_FILE.exists():
        raw_lines = CUSTOM_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line in raw_lines:
            key = parse_rule_key(line)
            if key and key in external_sources:
                dup_count += 1
                custom_output_lines.append(
                    f"# [DUP -> {external_sources[key]}] {line}"
                )
            else:
                if key:
                    active_custom_count += 1
                custom_output_lines.append(line)

    # 4. 外部规则排序输出
    external_sorted = [external_lines_map[k] for k in sorted(external_lines_map.keys())]

    header = [
        "# Merged AdBlock Rules for Quantumult X",
        (
            f"# Custom active: {active_custom_count} | Custom dup-commented: {dup_count} "
            f"| Whitelist removed: {allowed_count} | External unique: {len(external_sorted)}"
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
    print(
        f"Done! Active custom: {active_custom_count}, "
        f"Dup-commented: {dup_count}, Whitelist removed: {allowed_count}, "
        f"External: {len(external_sorted)}"
    )


if __name__ == "__main__":
    main()
