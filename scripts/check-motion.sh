#!/bin/sh
# Motion lint: only transform and opacity may animate.
#   - `transition` / `transition-property` may name only transform and opacity (not `all`).
#   - `@keyframes` bodies may set only transform and opacity (animation-timing-function is fine).
# Scope: web/src/**/*.css and the <style> blocks of web/src/**/*.svelte.
# Exceptions: scripts/motion-allowlist.txt (format documented there).
# Usage: check-motion.sh [root] [allowlist]   (defaults: repo root, scripts/motion-allowlist.txt)
# Prints `file:line: message` per hit and exits 1 if there is any.
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
allow=${2:-$root/scripts/motion-allowlist.txt}
cd "$root" || exit 2
[ -f "$allow" ] || allow=/dev/null
[ -d web/src ] || { echo "check-motion: no web/src under $root" >&2; exit 2; }

files=$(find web/src \( -name '*.css' -o -name '*.svelte' \) -type f | sort)
[ -n "$files" ] || exit 0

# shellcheck disable=SC2086
out=$(awk -v AL="$allow" '
function trim(s) { gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", s); return s }
function squash(s) { gsub(/[ \t\r\n]+/, " ", s); return trim(s) }
function globre(g,   r) {            # glob (* and ?) -> anchored regex
  gsub(/[.+(){}|^$\\\[\]]/, "\\\\&", g); gsub(/\*/, ".*", g); gsub(/\?/, ".", g)
  return "^" g "$"
}
function allowed(file, name,   i, n, parts, k) {
  for (i = 1; i <= nal; i++) {
    if (file !~ alre[i]) continue
    if (alname[i] == name) return 1
    n = split(name, parts, ",")
    for (k = 1; k <= n; k++) if (trim(parts[k]) == alname[i]) return 1
  }
  return 0
}
function hit(line, name, msg) {
  if (allowed(FILENAME, name)) return
  printf "%s:%d: %s (in %s)\n", FILENAME, line, msg, name
  bad = 1
}
function okprop(p) { return p == "transform" || p == "opacity" }
function check_list(val, line, name, what,   n, parts, i, w) {
  # what = "transition" (first word of each item is the property) or "property"
  gsub(/!important/, "", val)
  n = 0; depth_p = 0; cur = ""
  for (i = 1; i <= length(val); i++) {
    ch = substr(val, i, 1)
    if (ch == "(") depth_p++
    if (ch == ")") depth_p--
    if (ch == "," && depth_p == 0) { parts[++n] = cur; cur = "" } else cur = cur ch
  }
  parts[++n] = cur
  for (i = 1; i <= n; i++) {
    w = trim(parts[i]); sub(/[ \t].*/, "", w); w = tolower(w)
    if (w == "" || w == "none") continue
    if (what == "transition" && w ~ /^[0-9.]/) continue
    if (!okprop(w)) hit(line, name, "transition animates `" w "`, only transform/opacity allowed")
  }
}
function decl(text, line,   c, prop, val, name, i) {
  text = squash(text)
  if (depth == 0 || text == "") return
  c = index(text, ":"); if (c == 0) return
  prop = tolower(trim(substr(text, 1, c - 1))); val = trim(substr(text, c + 1))
  if (prop ~ /^--/) return
  if (kfdepth > 0 && depth > kfdepth) {
    if (!okprop(prop) && prop != "animation-timing-function")
      hit(line, kfname, "@keyframes " kfname " sets `" prop "`, only transform/opacity allowed")
    return
  }
  name = stack[depth]
  if (prop == "transition") check_list(val, line, name, "transition")
  else if (prop == "transition-property") check_list(val, line, name, "property")
}
BEGIN {
  nal = 0
  while ((getline l < AL) > 0) {
    sub(/[ \t]*#.*/, "", l); l = trim(l); if (l == "") continue
    c = index(l, ":"); if (c == 0) continue
    nal++; alre[nal] = globre(trim(substr(l, 1, c - 1))); alname[nal] = trim(substr(l, c + 1))
  }
}
FNR == 1 { depth = 0; kfdepth = 0; buf = ""; incom = 0; ins = 0; pd = 0; q = ""; svelte = (FILENAME ~ /\.svelte$/) }
{
  line = $0
  if (svelte) {                       # keep only <style> contents; other lines blank (line numbers stay right)
    if (!ins) {
      if (match(line, /<style[^>]*>/)) { ins = 1; line = substr(line, RSTART + RLENGTH) } else line = ""
    }
    if (ins && (i = index(line, "</style>"))) { line = substr(line, 1, i - 1); ins = 0 }
  }
  for (i = 1; i <= length(line); i++) {
    ch = substr(line, i, 1)
    if (incom) { if (ch == "*" && substr(line, i + 1, 1) == "/") { incom = 0; i++ } continue }
    if (q != "") { buf = buf ch; if (ch == q) q = ""; continue }
    if (ch == "/" && substr(line, i + 1, 1) == "*") { incom = 1; i++; continue }
    if (ch == "\"" || ch == "\047") { q = ch; if (trim(buf) == "") sline = FNR; buf = buf ch; continue }
    if (ch == "(") pd++
    if (ch == ")" && pd > 0) pd--
    if (pd == 0 && ch == "{") {
      depth++; stack[depth] = squash(buf)
      if (stack[depth] ~ /^@(-[a-z]+-)?keyframes/) { kfdepth = depth; kfname = stack[depth]; sub(/^@[^ ]+ /, "", kfname) }
      buf = ""; continue
    }
    if (pd == 0 && ch == "}") {
      decl(buf, sline); buf = ""
      if (depth == kfdepth) kfdepth = 0
      if (depth > 0) depth--
      continue
    }
    if (pd == 0 && ch == ";") { decl(buf, sline); buf = ""; continue }
    if (trim(buf) == "" && ch !~ /[ \t]/) sline = FNR
    buf = buf ch
  }
  buf = buf " "
}
END { exit bad ? 1 : 0 }
' $files)
rc=$?
if [ -n "$out" ]; then printf '%s\n' "$out"; fi
if [ "$rc" -ne 0 ] || [ -n "$out" ]; then
  echo "check-motion: only transform/opacity may animate (see scripts/motion-allowlist.txt)" >&2
  exit 1
fi
exit 0
