import argparse
import os
import subprocess
import urllib.request
from pathlib import Path
import yaml

UPSTREAM_V2FLY = Path("upstream/domain-list-community/data")
UPSTREAM_META = Path("upstream/meta-rules-dat")
PATCH_ADD_DIR = Path("patches/add")
PATCH_REMOVE_DIR = Path("patches/remove")
DIST_DIR = Path("dist")


def parse_v2fly_file(name: str, visited=None):
    """递归解析 v2fly/data 下的规则文件，返回 [(rule_str, attrs_set), ...]"""
    if visited is None:
        visited = set()
    if name in visited:
        return []
    visited.add(name)

    filepath = UPSTREAM_V2FLY / name
    if not filepath.exists():
        raise FileNotFoundError(f"v2fly 上游文件不存在: {filepath}")

    results = []
    with filepath.open("r", encoding="utf-8") as f:
        for raw_line in f:
            # 去掉 # 注释
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            tokens = line.split()
            rule = tokens[0]
            attrs = {t[1:] for t in tokens[1:] if t.startswith("@")}

            if rule.startswith("include:"):
                target = rule[len("include:"):]
                sub_items = parse_v2fly_file(target, visited.copy())
                pos_attrs = {a for a in attrs if not a.startswith("-")}
                neg_attrs = {a[1:] for a in attrs if a.startswith("-")}
                for sub_rule, sub_attrs in sub_items:
                    if pos_attrs and not pos_attrs.issubset(sub_attrs):
                        continue
                    if neg_attrs and neg_attrs.intersection(sub_attrs):
                        continue
                    results.append((sub_rule, sub_attrs))
            elif rule.startswith("keyword:") or rule.startswith("regexp:"):
                # Mihomo domain 类型 .mrs 不支持 keyword 和 regexp，跳过
                continue
            elif rule.startswith("full:"):
                domain = rule[len("full:"):].strip()
                if domain:
                    results.append((domain, attrs))
            elif rule.startswith("domain:"):
                domain = rule[len("domain:"):].strip()
                if domain:
                    results.append((f"+.{domain}", attrs))
            else:
                # 裸域名默认按子域名匹配处理
                results.append((f"+.{rule}", attrs))

    return results


def read_plain_lines(filepath: Path):
    if not filepath.exists():
        raise FileNotFoundError(f"上游文件不存在: {filepath}")
    lines = []
    with filepath.open("r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.split("#", 1)[0].strip()
            if line:
                lines.append(line)
    return lines


def fetch_url_lines(url: str, rule_type: str):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        text = resp.read().decode("utf-8")
    if rule_type == "raw":
        return [text]
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if rule_type == "domain" and not line.startswith("+.") and not line.startswith("."):
            line = f"+.{line}"
        lines.append(line)
    return lines


def load_patch(directory: Path, name: str):
    filepath = directory / f"{name}.txt"
    if not filepath.exists():
        return []
    return read_plain_lines(filepath)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mihomo", default="", help="mihomo 二进制路径，留空则只生成 .list")
    args = parser.parse_args()

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    with open("rules.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    summary = []
    for name, cfg in config["rules"].items():
        rule_type = cfg["type"]
        sources = cfg.get("sources", [])

        # raw 类型（如 WebRTC.list）直接原样保存
        if rule_type == "raw":
            filename = cfg.get("filename", f"{name}.list")
            raw_url = sources[0][len("url:"):] if sources[0].startswith("url:") else sources[0]
            content = "\n".join(fetch_url_lines(raw_url, "raw"))
            out_path = DIST_DIR / filename
            out_path.write_text(content, encoding="utf-8")
            line_count = len([l for l in content.splitlines() if l.strip()])
            summary.append((name, rule_type, line_count, "OK (raw)"))
            continue

        items = set()
        for src in sources:
            if src.startswith("v2fly:"):
                v2_name = src[len("v2fly:"):]
                for rule_str, _ in parse_v2fly_file(v2_name):
                    items.add(rule_str)
            elif src.startswith("meta_geoip:"):
                geo_name = src[len("meta_geoip:"):]
                items.update(read_plain_lines(UPSTREAM_META / "geo" / "geoip" / f"{geo_name}.list"))
            elif src.startswith("meta_geolite:"):
                geo_name = src[len("meta_geolite:"):]
                items.update(read_plain_lines(UPSTREAM_META / "geo-lite" / "geoip" / f"{geo_name}.list"))
            elif src.startswith("meta_asn:"):
                asn_name = src[len("meta_asn:"):]
                items.update(read_plain_lines(UPSTREAM_META / "asn" / f"{asn_name}.list"))
            elif src.startswith("url:"):
                url = src[len("url:"):]
                items.update(fetch_url_lines(url, rule_type))

        # 应用 add 补丁
        for add_line in load_patch(PATCH_ADD_DIR, name):
            items.add(add_line)

        # 应用 remove 补丁（兼容写或不写 +. 前缀）
        remove_set = set()
        for rem_line in load_patch(PATCH_REMOVE_DIR, name):
            remove_set.add(rem_line)
            if rem_line.startswith("+."):
                remove_set.add(rem_line[2:])
            else:
                remove_set.add(f"+.{rem_line}")
        items -= remove_set

        sorted_items = sorted(items)
        list_path = DIST_DIR / f"{name}.list"
        list_path.write_text("\n".join(sorted_items) + ("\n" if sorted_items else ""), encoding="utf-8")

        status = "OK"
        if not sorted_items:
            status = "⚠️ EMPTY"
        elif args.mihomo:
            mrs_path = DIST_DIR / f"{name}.mrs"
            cmd = [args.mihomo, "convert-ruleset", rule_type, "text", str(list_path), str(mrs_path)]
            subprocess.run(cmd, check=True)
            status = "OK (.list + .mrs)"

        summary.append((name, rule_type, len(sorted_items), status))

    print("\n=== 构建结果汇总 ===")
    print(f"{'规则名称':<16} {'类型':<8} {'条目数':<8} {'状态'}")
    print("-" * 50)
    for name, rtype, count, status in summary:
        print(f"{name:<16} {rtype:<8} {count:<8} {status}")


if __name__ == "__main__":
    main()