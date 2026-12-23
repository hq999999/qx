import urllib.request
import re
from pathlib import Path

# 你的自有规则文件（只改这个文件）
CUSTOM_FILE = Path("custom-ad.list")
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

def normalize_line(line: str, default_policy: str = "REJECT") -> str | None:
    line = line.strip()
    if not line or line.startswith(("#", ";", "//", "!")):
        return None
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

    if len(parts) >= 3 and parts[2].lower() in ("no-resolve",):
        return f"{qx_type}, {value}, {default_policy}, {parts[2].lower()}"
    return f"{qx_type}, {value}, {default_policy}"

def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="ignore")

def main():
    seen = set()
    custom_lines = []

    # 1. 原样保留 custom-ad.list（注释和你的自定义策略都不会丢）
    if CUSTOM_FILE.exists():
        raw_lines = CUSTOM_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
        custom_lines = raw_lines
        for line in raw_lines:
            norm = normalize_line(line)
            if norm:
                seen.add(norm)

    # 2. 拉取并去重外部规则
    external_rules = []
    for url in URLS:
        print(f"Fetching: {url}")
        try:
            text = fetch_text(url)
            for line in text.splitlines():
                norm = normalize_line(line)
                if norm and norm not in seen:
                    seen.add(norm)
                    external_rules.append(norm)
        except Exception as e:
            print(f"Failed {url}: {e}")

    external_rules.sort()

    header = [
        "# Merged AdBlock Rules for Quantumult X",
        f"# Custom lines: {len(custom_lines)} | External unique rules: {len(external_rules)}",
        "",
    ]
    divider = ["", "# === 以下为自动合并的外部规则 ===", ""]
    OUTPUT_FILE.write_text("\n".join(header + custom_lines + divider + external_rules) + "\n", encoding="utf-8")
    print(f"Done! External unique rules: {len(external_rules)}")

if __name__ == "__main__":
    main()
