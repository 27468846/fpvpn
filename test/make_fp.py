# -*- coding: utf-8 -*-
"""把页面里一段等长 ASCII 文本改写成另一段等长文本，生成 .fp 规则。

原理：每条规则只改一个字节。规则按位置从右往左排，
锚点取「目标字节左侧一段唯一上下文」，因此执行到某条规则时它左侧字节都还是原文。
用法: python3 make_fp.py <原始HTML> <旧串> <新串> <输出.fp> [Name前缀]
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/../tools")
from fp_engine import load_fp, apply_rules


def build(doc: bytes, old: str, new: str, prefix="demo", at=None):
    o, n = old.encode(), new.encode()
    assert len(o) == len(n), "新旧串长度必须相同"
    if at is None:
        at = doc.find(o)
    assert at >= 0, "原文里找不到旧串"
    diffs = [i for i in range(len(o)) if o[i] != n[i]]
    rules = []
    for d in sorted(diffs, reverse=True):
        pos = at + d
        made = None
        for s in range(pos - 1, max(0, pos - 64) - 1, -1):
            seq = doc[s:pos]
            if not seq:
                continue
            if doc.count(seq) == 1:
                made = (s, seq)
                break
        assert made, "规则位置无法确定唯一锚点"
        s, seq = made
        search = ",".join("%d|%02X" % (k, b) for k, b in enumerate(seq))
        off = pos - s
        rules.append((f"{prefix}-{d}", search, f"{off}|{n[d]:02X}"))
    return rules


def emit(rules, path):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("<FilterList>\n")
        for name, search, modify in rules:
            f.write(f'<Filter><Name>{name}</Name><Mode>Advanced</Mode>'
                    f'<Search>{search}</Search><Modify>{modify}</Modify></Filter>\n')
        f.write("</FilterList>\n")


if __name__ == "__main__":
    docp, old, new, outp = sys.argv[1:5]
    prefix = sys.argv[5] if len(sys.argv) > 5 else "demo"
    doc = open(docp, "rb").read()
    rs = build(doc, old, new, prefix)
    emit(rs, outp)
    got, hits = apply_rules(doc, load_fp(outp))
    exp = doc.replace(old.encode(), new.encode(), 1)
    ok = got == exp and len(hits) == len(rs)
    k = got.find(new.encode())
    print(f"rules={len(rs)} hits={len(hits)} expect={len(rs)} match={'PASS' if ok else 'FAIL'}")
    print("改动后片段:", got[max(0, k - 30): k + len(new) + 10].decode("utf-8", "replace"))
    sys.exit(0 if ok else 1)