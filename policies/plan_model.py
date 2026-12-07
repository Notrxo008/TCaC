"""Terraform plan model for TCaC.

Provides:

1. Robust loading: UTF-8, UTF-8 with BOM and UTF-16 (the encoding produced by
   `terraform show -json > plan.json` in Windows PowerShell 5).
2. Reference resolution: values such as `bucket = aws_s3_bucket.b.id` are
   unknown at plan time and are absent from `planned_values`. They are recovered
   from the plan's `configuration` block, following input variables up the
   module tree (`var.x` -> parent `module_calls.<m>.expressions.x`). Terraform
   does not export `local` values in plan JSON, so references through
   `local.*` stay unresolved. Such links are reported, not guessed: `unresolved()`
   returns attachment resources whose link target cannot be determined from the
   plan, and rules return INDETERMINATE when one of them could change the verdict.
3. Per-resource `after_unknown` flags, so a declared-but-unknown attribute can be
   distinguished from an absent one.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Set

_INDEX = re.compile(r"\[[^\]]*\]")


def load_plan(path: str) -> Dict[str, Any]:
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw.decode("utf-8-sig")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-16")
    return json.loads(text)


def strip_index(address: str) -> str:
    return _INDEX.sub("", address)


def _module_prefix(address: str, rtype: str) -> str:
    """'module.a[0].module.b.aws_s3_bucket.x[1]' -> 'module.a.module.b.'"""
    plain = strip_index(address)
    idx = plain.find(rtype + ".")
    return plain[:idx] if idx > 0 else ""


def _ref_to_resource(ref: str) -> Optional[str]:
    """'aws_s3_bucket.this[0].id' -> 'aws_s3_bucket.this'; var./local./data./module. -> None."""
    if ref.startswith(("var.", "local.", "data.", "module.", "path.", "count.", "each.", "self.")):
        return None
    parts = strip_index(ref).split(".")
    if len(parts) >= 2 and "_" in parts[0]:
        return f"{parts[0]}.{parts[1]}"
    return None


class PlanModel:
    """Flat list of resources plus a resolver for cross-resource references."""

    def __init__(self, plan: Dict[str, Any]):
        if not isinstance(plan, dict):
            raise TypeError(f"Terraform plan must be a JSON object, got {type(plan).__name__}.")
        self.plan = plan
        self.flat_format = isinstance(plan.get("resources"), list)
        self.resources: List[Dict[str, Any]] = []
        self._config_index: Dict[str, Dict[str, Any]] = {}   # 'module.a.' -> module config
        self._parent: Dict[str, tuple] = {}                   # prefix -> (parent_prefix, call_name)
        self._unknown: Dict[str, Dict[str, Any]] = {}
        self._link_index: Dict[tuple, Dict[str, Any]] = {}
        self._unresolved: Dict[tuple, List[Dict[str, Any]]] = {}
        self._by_type: Dict[str, List[Dict[str, Any]]] = {}
        self._build()
        for r in self.resources:
            self._by_type.setdefault(r.get("type"), []).append(r)

    # ------------------------------------------------------------------ build
    def _build(self) -> None:
        if self.flat_format:
            for r in self.plan["resources"]:
                r = dict(r)
                r.setdefault("values", {})
                r["_module"] = ""
                self.resources.append(r)
            return

        for rc in self.plan.get("resource_changes", []) or []:
            au = (rc.get("change") or {}).get("after_unknown") or {}
            self._unknown[rc.get("address", "")] = au

        def walk_pv(module: Dict[str, Any]) -> None:
            for r in module.get("resources", []) or []:
                if r.get("mode", "managed") != "managed":
                    continue
                addr = r.get("address", f"{r.get('type')}.{r.get('name')}")
                self.resources.append({
                    "address": addr, "type": r.get("type"), "name": r.get("name"),
                    "values": r.get("values", {}) or {},
                    "_module": _module_prefix(addr, r.get("type", "")),
                })
            for child in module.get("child_modules", []) or []:
                walk_pv(child)

        walk_pv(self.plan.get("planned_values", {}).get("root_module", {}) or {})

        def walk_cfg(module: Dict[str, Any], prefix: str) -> None:
            self._config_index[prefix] = module
            for name, call in (module.get("module_calls") or {}).items():
                child_prefix = f"{prefix}module.{name}."
                self._parent[child_prefix] = (prefix, name)
                walk_cfg(call.get("module", {}) or {}, child_prefix)

        walk_cfg(self.plan.get("configuration", {}).get("root_module", {}) or {}, "")

    # ------------------------------------------------------------------ queries
    def of_type(self, *types: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for t in types:
            out.extend(self._by_type.get(t, []))
        return out

    def unknown(self, resource: Dict[str, Any]) -> Dict[str, Any]:
        return self._unknown.get(resource.get("address", ""), {}) or {}

    def _config_resource(self, resource: Dict[str, Any]) -> Dict[str, Any]:
        mod = self._config_index.get(resource.get("_module", ""), {})
        key = f"{resource.get('type')}.{resource.get('name')}"
        for cr in mod.get("resources", []) or []:
            if cr.get("address") == key and cr.get("mode", "managed") == "managed":
                return cr
        return {}

    def _resolve(self, refs: List[str], prefix: str, depth: int = 0) -> Set[str]:
        """Resolve a reference list to a set of index-free resource addresses."""
        out: Set[str] = set()
        if depth > 10:
            return out
        for ref in refs or []:
            target = _ref_to_resource(ref)
            if target:
                out.add(prefix + target)
            elif ref.startswith("var.") and prefix in self._parent:
                var = strip_index(ref).split(".")[1]
                parent_prefix, call = self._parent[prefix]
                call_cfg = (self._config_index.get(parent_prefix, {}).get("module_calls") or {}).get(call, {})
                expr = (call_cfg.get("expressions") or {}).get(var, {})
                out |= self._resolve(expr.get("references", []), parent_prefix, depth + 1)
        return out

    def references(self, resource: Dict[str, Any], attr: str) -> Set[str]:
        if self.flat_format:
            return set()
        expr = (self._config_resource(resource).get("expressions") or {}).get(attr, {})
        if not isinstance(expr, dict):
            return set()
        return self._resolve(expr.get("references", []), resource.get("_module", ""))

    def linked(self, sibling: Dict[str, Any], target: Dict[str, Any], attr: str = "bucket") -> bool:
        """True if `sibling.<attr>` points at `target` — by literal S3 bucket name
        (same module) or by a resolved configuration reference."""
        t_name = (target.get("values") or {}).get("bucket")
        s_val = (sibling.get("values") or {}).get(attr)
        if t_name and s_val and s_val == t_name:
            return True
        return strip_index(target.get("address", "")) in self.references(sibling, attr)

    def siblings_of(self, target: Dict[str, Any], sib_type: str, attr: str = "bucket") -> List[Dict[str, Any]]:
        """Siblings of `sib_type` linked to `target`. Uses a per-plan index (built once per
        sibling type) so that linking N buckets to M siblings costs O(N + M), not O(N * M).
        Semantics are identical to `linked()`."""
        key = (sib_type, attr)
        idx = self._link_index.get(key)
        if idx is None:
            idx = {"name": {}, "addr": {}}
            for s in self.of_type(sib_type):
                val = (s.get("values") or {}).get(attr)
                if val:
                    idx["name"].setdefault(val, []).append(s)
                for a in self.references(s, attr):
                    idx["addr"].setdefault(a, []).append(s)
            self._link_index[key] = idx
        out: List[Dict[str, Any]] = []
        t_name = (target.get("values") or {}).get("bucket")
        if t_name:
            out.extend(idx["name"].get(t_name, []))
        for s in idx["addr"].get(strip_index(target.get("address", "")), []):
            if all(s is not o for o in out):
                out.append(s)
        return out

    def unresolved(self, sib_type: str, attr: str = "bucket") -> List[Dict[str, Any]]:
        """Attachment resources of `sib_type` whose `attr` is set by an expression that cannot be
        resolved from the plan: the value is unknown at plan time (absent from planned_values)
        and its configuration references resolve to no resource address (e.g. `local.x`, a root
        variable or a data source). Such a resource may belong to any bucket in the plan."""
        key = (sib_type, attr)
        if key not in self._unresolved:
            out: List[Dict[str, Any]] = []
            if not self.flat_format:
                for s in self.of_type(sib_type):
                    if (s.get("values") or {}).get(attr):
                        continue                       # literal value known at plan time
                    expr = (self._config_resource(s).get("expressions") or {}).get(attr, {})
                    refs = expr.get("references", []) if isinstance(expr, dict) else []
                    if refs and not self.references(s, attr):
                        out.append(s)
            self._unresolved[key] = out
        return self._unresolved[key]
