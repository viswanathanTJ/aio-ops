"""Drops every ligature from a Material Symbols font except the named icons.

Usage: prune_ligatures.py SRC DST ICON_NAME...
pyftsubset keeps every ligature whose letters are all present, which would keep
hundreds of unused icons; pruning first keeps the subset minimal.
"""
import sys
from fontTools.ttLib import TTFont
src,dst,*names=sys.argv[1:]
f=TTFont(src)
cmap=f.getBestCmap(); rev={}
for cp,g in cmap.items(): rev.setdefault(g,chr(cp))
wanted=set(names)
for lookup in f['GSUB'].table.LookupList.Lookup:
    for st in lookup.SubTable:
        if hasattr(st,'ExtSubTable'): st=st.ExtSubTable
        if not hasattr(st,'ligatures'): continue
        for first,ligs in list(st.ligatures.items()):
            st.ligatures[first]=[l for l in ligs if (rev.get(first,'?')+''.join(rev.get(c,'?') for c in l.Component)).lower() in wanted]
f.save(dst)
