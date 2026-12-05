"""Prints a JSON list of the ligature names (icon names) a font can form.

Usage: list_ligatures.py FONT
"""
import json
import sys

from fontTools.ttLib import TTFont

font = TTFont(sys.argv[1])
rev = {}
for cp, glyph in font.getBestCmap().items():
    rev.setdefault(glyph, chr(cp).lower())
out = set()
for lookup in font["GSUB"].table.LookupList.Lookup:
    for st in lookup.SubTable:
        st = getattr(st, "ExtSubTable", st)
        for first, ligs in getattr(st, "ligatures", {}).items():
            for lig in ligs:
                out.add(rev.get(first, "?") + "".join(rev.get(c, "?") for c in lig.Component))
print(json.dumps(sorted(out)))
