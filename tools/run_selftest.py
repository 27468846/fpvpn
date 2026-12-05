# -*- coding: utf-8 -*-
import sys, glob; sys.path.insert(0,'/workspace/FpVpn/tools')
from fp_engine import load_fp, apply_rules
cand = glob.glob('/storage/emulated/0/*.fp') + glob.glob('/sdcard/*.fp')
print('FP_FILE:', cand)
rules=load_fp(cand[0]); act=[r for r in rules if r['active']]
print('RULES total=%d active=%d disabled=%d'%(len(rules),len(act),len(rules)-len(act)))
for r in act: print('  ACT patch_off=anchor+%d val=%02X seq=%s %s'%(r['mk']-r['base'],r['mv'],r['seq'].hex(),r['name']))
seq=act[0]['seq']
flow=bytearray(b'\xAA'*16)+bytearray(seq)+bytearray(b'\xBB'*24)
out,hits=apply_rules(bytes(flow),rules)
i=flow.find(seq); pos=i+(act[0]['mk']-act[0]['base'])
print('CASE seq=%s match@%d patch@%d %02X->%02X'%(seq.hex(),i,pos,flow[pos],out[pos]))
assert out[pos]==act[0]['mv'] and bytes(flow[:pos])==bytes(out[:pos]) and len(flow)==len(out)
print('SELFTEST PASS hits=%d'%len(hits))
