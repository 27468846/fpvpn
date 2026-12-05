# -*- coding: utf-8 -*-
# 与 app 的 FpRules.kt 语义一致：Search/Modify 序号基准不统一，按各自 min 归一到 0-based 相对锚点偏移。
import xml.etree.ElementTree as ET
def _pairs(s):
    out={}
    for p in (s or '').split(','):
        p=p.strip()
        if '|' in p:
            k,h=p.split('|',1); out[int(k)]=int(h,16)
    return out
def load_fp(path):
    rules=[]
    for f in ET.parse(path).getroot().findall('Filter'):
        si=_pairs(f.findtext('Search')); mi=_pairs(f.findtext('Modify'))
        if si:
            mn=min(si); seq=bytes(si[k] for k in range(mn,max(si)+1))
        else:
            mn=0; seq=b''
        rules.append(dict(name=(f.findtext('Name') or '').strip(),seq=seq,base=mn,
                          mk=(min(mi) if mi else None),mv=(list(mi.values())[0] if mi else None)))
    for r in rules: r['active']=bool(r['seq']) and r['mv'] is not None
    return rules
def apply_rules(stream, rules):
    b=bytearray(stream); hits=[]
    for r in rules:
        if not r.get('active'): continue
        mseq=r['seq']; off=r['mk']-r['base']
        i=b.find(mseq)
        while i!=-1:
            pos=i+off
            if 0<=pos<len(b):
                old=b[pos]; b[pos]=r['mv']; hits.append((r['name'],i,pos,old,r['mv']))
            i=b.find(mseq,i+1)
    return bytes(b),hits
