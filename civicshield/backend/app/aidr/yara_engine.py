"""Compact pure-Python YARA-subset engine shared by agents and the backend.

Supports rules with meta/strings/condition, text strings (nocase/wide/ascii),
hex byte patterns with ?? wildcards and regex strings. Conditions support
boolean operators, $string identifiers, any/all/N of them and of (...),
filesize and uint8/16/32 helpers. It is intentionally a subset: unsupported
syntax raises YaraError instead of silently matching. Stdlib only.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class YaraError(ValueError):
    pass


@dataclass
class StringDef:
    ident: str
    kind: str  # text | hex | regex
    raw: str = ""
    nocase: bool = False
    wide: bool = False
    ascii: bool = True
    fullword: bool = False
    hex_tokens: List[Optional[int]] = field(default_factory=list)
    regex: Any = None


@dataclass
class YaraRule:
    name: str
    tags: List[str]
    meta: Dict[str, Any]
    strings: List[StringDef]
    condition_src: str
    condition_expr: str
    source: str = ""


_HEX = "0123456789abcdefABCDEF"


def _strip_comments(src: str) -> str:
    out: List[str] = []
    i = 0
    n = len(src)
    in_str = False
    in_regex = False
    last_non_ws = ""
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == "/":
                in_regex = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            last_non_ws = c
            i += 1
            continue
        if c == "/" and last_non_ws == "=" and i + 1 < n and src[i + 1] != "/":
            in_regex = True
            out.append(c)
            last_non_ws = c
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] not in "\r\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        out.append(c)
        if not c.isspace():
            last_non_ws = c
        i += 1
    return "".join(out)


def _match_brace(src: str, start: int) -> int:
    depth = 0
    in_str = False
    in_regex = False
    i = start
    last_non_ws = "="
    while i < len(src):
        c = src[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            if c == "\\":
                i += 2
                continue
            if c == "/":
                in_regex = False
            i += 1
            continue
        if c == '"':
            in_str = True
        elif c == "/" and last_non_ws == "=":
            in_regex = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        if not c.isspace():
            last_non_ws = c
        i += 1
    raise YaraError("unterminated rule block")


def _parse_meta(text: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        val: Any = raw
        if raw.startswith('"') and raw.endswith('"'):
            try:
                val = ast.literal_eval(raw)
            except Exception:
                val = raw.strip('"')
        elif raw.lower() in ("true", "false"):
            val = raw.lower() == "true"
        elif re.fullmatch(r"-?\d+", raw):
            val = int(raw)
        meta[key] = val
    return meta


def _parse_strings(text: str) -> List[StringDef]:
    out: List[StringDef] = []
    starts = list(re.finditer(r"\$([A-Za-z0-9_]+)\s*=\s*", text))
    for idx, m in enumerate(starts):
        ident = m.group(1)
        seg_start = m.end()
        seg_end = starts[idx + 1].start() if idx + 1 < len(starts) else len(text)
        seg = text[seg_start:seg_end].strip()
        if not seg:
            raise YaraError(f"string ${ident} has no value")
        if seg.startswith('"'):
            mm = re.match(r'^"((?:\\.|[^"\\])*)"', seg, re.S)
            if not mm:
                raise YaraError(f"unterminated text string ${ident}")
            try:
                value = ast.literal_eval('"' + mm.group(1) + '"')
            except Exception:
                value = mm.group(1)
            flags = seg[mm.end():].split()
            sd = StringDef(ident=ident, kind="text", raw=value)
            for fl in flags:
                f = fl.lower()
                if f == "nocase":
                    sd.nocase = True
                elif f == "wide":
                    sd.wide = True
                elif f == "ascii":
                    sd.ascii = True
                elif f == "fullword":
                    sd.fullword = True
            if sd.wide:
                sd.ascii = "ascii" in [x.lower() for x in flags]
            out.append(sd)
        elif seg.startswith("{"):
            end = seg.find("}")
            if end < 0:
                raise YaraError(f"unterminated hex string ${ident}")
            inner = seg[1:end].strip()
            tokens: List[Optional[int]] = []
            for tok in inner.split():
                if tok in ("??", "?"):
                    tokens.append(None)
                elif len(tok) == 2 and all(c in _HEX or c == "?" for c in tok):
                    if tok[0] == "?" and tok[1] == "?":
                        tokens.append(None)
                    elif tok[0] == "?":
                        tokens.append(("mask", 0xF0, int(tok[1], 16)))  # type: ignore[arg-type]
                    elif tok[1] == "?":
                        tokens.append(("mask", 0x0F, int(tok[0], 16) << 4))  # type: ignore[arg-type]
                    else:
                        tokens.append(int(tok, 16))
                else:
                    raise YaraError(f"unsupported hex token '{tok}' in ${ident}")
            if not tokens:
                raise YaraError(f"empty hex string ${ident}")
            out.append(StringDef(ident=ident, kind="hex", hex_tokens=tokens))
        elif seg.startswith("/"):
            mm = re.match(r"^/((?:\\.|[^/\\])*)/([A-Za-z]*)\s*$", seg, re.S)
            if not mm:
                raise YaraError(f"invalid regex string ${ident}")
            pat, fl = mm.group(1), mm.group(2)
            flags = 0
            for f in fl:
                flags |= {"i": re.I, "s": re.S, "m": re.M}.get(f, 0)
            try:
                rx = re.compile(pat.encode("utf-8"), flags)
            except re.error as exc:
                raise YaraError(f"invalid regex ${ident}: {exc}") from exc
            out.append(StringDef(ident=ident, kind="regex", raw=pat, regex=rx))
        else:
            raise YaraError(f"unsupported string definition ${ident}")
    return out


def _translate_condition(cond: str, ids: List[str]) -> str:
    c = cond.strip()
    if not c:
        raise YaraError("empty condition")
    id_map = {sid: f"s_{re.sub(r'[^A-Za-z0-9_]', '_', sid)}" for sid in ids}
    all_bool = "[" + ", ".join(id_map[sid] for sid in ids) + "]" if ids else "[]"

    def _replace_of(quant: str, target: Optional[str]) -> str:
        quant = quant.lower()
        if target is None:
            bools = all_bool
        else:
            names: List[str] = []
            for part in target.split(","):
                p = part.strip()
                if not p.startswith("$"):
                    raise YaraError(f"invalid of target '{p}'")
                pid = p[1:]
                if pid.endswith("*"):
                    prefix = pid[:-1]
                    names.extend(id_map[x] for x in ids if x.startswith(prefix))
                elif pid in id_map:
                    names.append(id_map[pid])
                else:
                    raise YaraError(f"unknown string ${pid}")
            bools = "[" + ", ".join(names) + "]" if names else "[]"
        if quant == "any":
            return f"any({bools})"
        if quant == "all":
            return f"all({bools})"
        if quant.isdigit():
            return f"(count_true({bools}) >= {quant})"
        raise YaraError(f"invalid quantifier '{quant}'")

    c = re.sub(r"\b(any|all|\d+)\s+of\s+them\b",
               lambda m: _replace_of(re.match(r"(\w+)", m.group(0)).group(1), None), c, flags=re.I)
    c = re.sub(r"\b(any|all|\d+)\s+of\s*\(([^)]*)\)",
               lambda m: _replace_of(re.match(r"(\w+)", m.group(0)).group(1), m.group(2)), c, flags=re.I)
    # $identifier -> Python identifier
    def _sid(m: re.Match) -> str:
        sid = m.group(1)
        if sid not in id_map:
            raise YaraError(f"unknown string ${sid}")
        return id_map[sid]
    c = re.sub(r"\$([A-Za-z0-9_]+)", _sid, c)
    c = c.replace("&&", " and ").replace("||", " or ")
    c = re.sub(r"!(?!=)", " not ", c)
    c = re.sub(r"\btrue\b", "True", c, flags=re.I)
    c = re.sub(r"\bfalse\b", "False", c, flags=re.I)
    # Token safety check.
    allowed_kw = {
        "and", "or", "not", "True", "False", "filesize", "any", "all", "count_true",
        "uint8", "uint16", "uint32", "uint16be", "uint32be",
    }
    allowed_ids = set(id_map.values()) | allowed_kw
    pos = 0
    tokens = re.compile(r"\s*(==|!=|<=|>=|\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*|[()\[\]+\-*/%<>,])")
    while pos < len(c):
        if c[pos].isspace():
            pos += 1
            continue
        m = tokens.match(c, pos)
        if not m:
            raise YaraError(f"unsupported condition syntax near: {c[pos:pos+20]!r}")
        tok = m.group(1)
        if re.match(r"^[A-Za-z_]", tok):
            if tok not in allowed_ids:
                raise YaraError(f"unsupported condition identifier '{tok}'")
        pos = m.end()
    return c


def compile_source(src: str) -> List[YaraRule]:
    if not isinstance(src, str) or not src.strip():
        raise YaraError("rule source is empty")
    clean = _strip_comments(src)
    rules: List[YaraRule] = []
    pos = 0
    header_re = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s]+?))?\s*\{")
    while True:
        m = header_re.search(clean, pos)
        if not m:
            break
        name = m.group(1)
        tags = (m.group(2) or "").split()
        open_pos = m.end() - 1
        close_pos = _match_brace(clean, open_pos)
        body = clean[open_pos + 1:close_pos]
        pos = close_pos + 1
        sections: Dict[str, str] = {}
        found = list(re.finditer(r"(?<![A-Za-z0-9_])(meta|strings|condition)\s*:", body))
        if not found:
            raise YaraError(f"rule {name} has no sections")
        if found[0].group(1) != "meta" and found[0].group(1) != "strings" and found[0].group(1) != "condition":
            raise YaraError(f"rule {name} has invalid first section")
        for i, sm in enumerate(found):
            sec = sm.group(1)
            start = sm.end()
            end = found[i + 1].start() if i + 1 < len(found) else len(body)
            if sec in sections:
                raise YaraError(f"rule {name} duplicates section {sec}")
            sections[sec] = body[start:end]
        if "condition" not in sections:
            raise YaraError(f"rule {name} is missing a condition")
        meta = _parse_meta(sections.get("meta", ""))
        strings = _parse_strings(sections.get("strings", "")) if "strings" in sections else []
        ids = [s.ident for s in strings]
        if len(set(ids)) != len(ids):
            raise YaraError(f"rule {name} has duplicate string identifiers")
        cond_src = sections["condition"].strip()
        cond_expr = _translate_condition(cond_src, ids)
        try:
            compile(cond_expr, "<yara-condition>", "eval")
        except SyntaxError as exc:
            raise YaraError(f"rule {name} condition syntax error: {exc.msg}") from exc
        rules.append(YaraRule(name=name, tags=tags, meta=meta, strings=strings,
                              condition_src=cond_src, condition_expr=cond_expr, source=src))
    if not rules:
        raise YaraError("no valid rules found")
    return rules


def _find_text(data: bytes, needle: bytes, nocase: bool) -> List[int]:
    if not needle:
        return []
    hay = data.lower() if nocase else data
    nd = needle.lower() if nocase else needle
    out: List[int] = []
    pos = 0
    while len(out) < 50:
        i = hay.find(nd, pos)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out


def _find_hex(data: bytes, tokens: List[Any]) -> List[int]:
    n = len(tokens)
    if n == 0 or len(data) < n:
        return []
    out: List[int] = []
    for start in range(0, len(data) - n + 1):
        ok = True
        for j, tok in enumerate(tokens):
            b = data[start + j]
            if tok is None:
                continue
            if isinstance(tok, tuple):
                _, mask, val = tok
                if (b & mask) != val:
                    ok = False
                    break
            elif b != tok:
                ok = False
                break
        if ok:
            out.append(start)
            if len(out) >= 50:
                break
    return out


def _eval_rule(rule: YaraRule, data: bytes, matched: Dict[str, List[int]]) -> bool:
    size = len(data)

    def _uint(n: int, off: int, be: bool = False) -> int:
        if off < 0 or off + n > len(data):
            return 0
        return int.from_bytes(data[off:off + n], "big" if be else "little")

    env: Dict[str, Any] = {
        "filesize": size,
        "uint8": lambda off: _uint(1, int(off)),
        "uint16": lambda off: _uint(2, int(off)),
        "uint32": lambda off: _uint(4, int(off)),
        "uint16be": lambda off: _uint(2, int(off), True),
        "uint32be": lambda off: _uint(4, int(off), True),
        "any": any, "all": all,
        "count_true": lambda items: sum(1 for x in items if x),
        "True": True, "False": False,
    }
    for sd in rule.strings:
        env["s_" + re.sub(r"[^A-Za-z0-9_]", "_", sd.ident)] = bool(matched.get(sd.ident))
    try:
        return bool(eval(rule.condition_expr, {"__builtins__": {}}, env))  # noqa: S307 - strict token allowlist
    except Exception:
        return False


def scan_bytes(rules: List[YaraRule], data: bytes, filename: str = "") -> List[Dict[str, Any]]:
    """Scan a byte buffer and return matched rule dicts."""
    results: List[Dict[str, Any]] = []
    for rule in rules:
        matched: Dict[str, List[int]] = {}
        details: List[Dict[str, Any]] = []
        for sd in rule.strings:
            offsets: List[int] = []
            try:
                if sd.kind == "text":
                    value = str(sd.raw)
                    if sd.ascii or not sd.wide:
                        offsets.extend(_find_text(data, value.encode("utf-8", "replace"), sd.nocase))
                    if sd.wide:
                        w = value.encode("utf-16le", "replace")
                        offsets.extend(_find_text(data, w.lower() if sd.nocase else w, False) if not sd.nocase else _find_text(data, w, True))
                elif sd.kind == "hex":
                    offsets = _find_hex(data, sd.hex_tokens)
                elif sd.kind == "regex":
                    for mm in sd.regex.finditer(data):
                        offsets.append(mm.start())
                        if len(offsets) >= 50:
                            break
            except Exception:
                offsets = []
            if sd.fullword:
                def _fw(o: int) -> bool:
                    before = data[o - 1:o] if o > 0 else b" "
                    after = data[o + 1:o + 2] if o + 1 < len(data) else b" "
                    return not (before.isalnum() or before == b"_") and not (after.isalnum() or after == b"_")
                offsets = [o for o in offsets if _fw(o)]
            if offsets:
                matched[sd.ident] = offsets
                details.append({"id": "$" + sd.ident, "offset": offsets[0], "count": len(offsets)})
        if _eval_rule(rule, data, matched):
            results.append({
                "rule": rule.name,
                "tags": list(rule.tags),
                "meta": dict(rule.meta),
                "matched_strings": details,
                "filename": filename,
            })
    return results


def compile_and_scan(sources: List[Tuple[str, str]], data: bytes, filename: str = "") -> Tuple[List[Dict[str, Any]], List[str]]:
    """Compile (name, source) pairs; returns (matches, errors)."""
    rules: List[YaraRule] = []
    errors: List[str] = []
    for name, src in sources:
        try:
            compiled = compile_source(src)
            for r in compiled:
                if not r.meta.get("_rule_name"):
                    r.meta.setdefault("rule_name", name)
            rules.extend(compiled)
        except YaraError as exc:
            errors.append(f"{name}: {exc}")
    return scan_bytes(rules, data, filename), errors


def validate_source(src: str) -> Tuple[bool, List[str], List[str]]:
    """Return (ok, rule_names, errors) for editor validation."""
    try:
        rules = compile_source(src)
        return True, [r.name for r in rules], []
    except YaraError as exc:
        return False, [], [str(exc)]
