import urllib.request
import re
from pathlib import Path

# 你的自有规则文件（会保留原有内容，并把下面的合并进去）
LOCAL_FILE = Path("adti-ad.list")

# 需要整合的外部规则源
URLS = [
    "https://raw.githubusercontent.com/afdriu/rule/refs/heads/main/ban.list",
    "https://raw.githubusercontent.com/abclq/home-dns-adblock/refs/heads/main/dist/quantumultx-rules.txt",
    "https://raw.githubusercontent.com/8680/GOODBYEADS/refs/heads/master/data/rules/qx.list",
    "https://yfamilys.com/rule/AntiAD.list",
    "https://raw.githubusercontent.com/217heidai/adblockfilters/refs/heads/main/rules/adblockloon.list",
    "https://anti-ad.net/surge.txt",
]

# Surge/Loon -> Quantumult X 类型映射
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

def normalize_line(line: str, default_policy: str = "REJECT") -> str | None:
    line = line.strip()
    if not line or line.startswith(("#", ";", "//", "!")):
        return None
    # 去掉行内注释
    line = re.split(r"\s+#|\s+//", line)[0].strip()
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 2:
        return None

    rule_type = parts[0].upper()
    if rule_type not in TYPE_MAP:
        return None

    qx_type = TYPE_MAP[rule_type]
    value = parts[1].lower()
    if not value:
        return None

    # 统一策略为 REJECT，保留 no-resolve 等附加参数（如有）
    if len(parts) >= 3 and parts[2].lower() in ("no-resolve",):
        return f"{qx_type}, {value}, {default_policy}, {parts[2].lower()}"
    return f"{qx_type}, {value}, {default_policy}"

def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore")

def main():
    seen = set()
    rules = []

    # 1. 先读取你原有的 adti-ad.list（保证自有规则排在最前面、优先保留）
    if LOCAL_FILE.exists():
        for line in LOCAL_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            norm = normalize_line(line)
            if norm and norm not in seen:
                seen.add(norm)
                rules.append(norm)

    # 2. 拉取并合并所有外部规则
    for url in URLS:
        print(f"Fetching: {url}")
        try:
            text = fetch_text(url)
            for line in text.splitlines():
                norm = normalize_line(line)
                if norm and norm not in seen:
                    seen.add(norm)
                    rules.append(norm)
        except Exception as e:
            print(f"Failed {url}: {e}")

    # 3. 排序写入（方便 diff 和维护）
    rules.sort()
    header = [
        "# Merged AdBlock Rules for Quantumult X",
        f"# Total rules: {len(rules)}",
        "",
    ]
    LOCAL_FILE.write_text("\n".join(header + rules) + "\n", encoding="utf-8")
    print(f"Done! Total unique rules: {len(rules)}")

if __name__ == "__main__":
    main()
