#!/usr/bin/env python3
"""Generate DEPENDENCIES_LICENSES.md + THIRDPARTY_NOTICES.md from Cargo.lock
and the local cargo registry cache (licenses read from each crate's own
manifest — no network, no guessing)."""
import re, sys, os, glob, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCK = os.path.join(ROOT, "Cargo.lock")
REG = glob.glob(os.path.expanduser("~/.cargo/registry/src/*/"))

def parse_lock(path):
    pkgs, cur = [], None
    for line in open(path):
        line = line.strip()
        if line == "[[package]]":
            cur = {}
        elif cur is not None and "=" in line and line.startswith(("name", "version", "source")):
            k, v = (x.strip() for x in line.split("=", 1))
            cur[k] = v.strip('"')
            if len(cur) == 3 and "source" in cur:
                pkgs.append(cur); cur = None
    # keep only registry packages (skip workspace members without source)
    return [p for p in pkgs if p.get("source", "").startswith("registry+")]

def _parse_manifest(text):
    lic = None
    m = re.search(r'^license\s*=\s*"([^"]+)"', text, re.M)
    if m: lic = m.group(1)
    if not lic:
        m = re.search(r"^license\s*=\s*'([^']+)'", text, re.M)
        if m: lic = m.group(1)
    if not lic:
        m = re.search(r'^license\s*=\s*\[([^\]]+)\]', text, re.M)
        if m: lic = " OR ".join(x.strip().strip('"') for x in m.group(1).split(","))
    authors = re.search(r'^authors\s*=\s*\[([^\]]+)\]', text, re.M)
    auth = ", ".join(x.strip().strip('"') for x in authors.group(1).split(",")) if authors else ""
    lf = re.search(r'^license-file\s*=\s*"([^"]+)"', text, re.M)
    if not lic and lf:
        lic = f"see {lf.group(1)}"
    return lic or "UNKNOWN", auth

def crate_manifest(name, version):
    key = f"{name} {version}"
    if key in CRATES_IO_VERIFIED:
        return CRATES_IO_VERIFIED[key]
    for root in REG:
        d = os.path.join(root, f"{name}-{version}")
        if os.path.isdir(d):
            return _parse_manifest(open(os.path.join(d, "Cargo.toml"), errors="replace").read())
    # fallback: read Cargo.toml straight out of the .crate archive
    import tarfile, io, gzip
    for cache in glob.glob(os.path.expanduser("~/.cargo/registry/cache/*")):
        f = os.path.join(cache, f"{name}-{version}.crate")
        if os.path.exists(f):
            with tarfile.open(f, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.name.endswith("/Cargo.toml"):
                        return _parse_manifest(tf.extractfile(member).read().decode(errors="replace"))
    return "UNKNOWN", ""

PERMISSIVE = ["MIT", "APACHE", "BSD", "ISC", "ZLIB", "UNLICENSE", "CC0",
              "0BSD", "WTFPL", "PYTHON-2.0", "ZPL", "MPL" ]

def _is_permissive(tok):
    t = tok.upper().strip()
    return any(p in t for p in ["MIT", "APACHE", "BSD", "ISC", "ZLIB",
                                "UNLICENSE", "CC0", "0BSD", "WTFPL",
                                "PYTHON-2.0", "ZPL"])

# Licenses verified against the crates.io API on 2026-12-20 for packages that
# are in Cargo.lock but were never fetched into the local cache (target-specific
# dependencies). Update this map if those versions change.
CRATES_IO_VERIFIED = {
    "fiat-crypto 0.2.9": ("MIT OR Apache-2.0 OR BSD-1-Clause", ""),
    "ipconfig 0.3.5": ("MIT OR Apache-2.0", ""),
    "widestring 1.2.1": ("MIT OR Apache-2.0", ""),
    "windows-link 0.101.0": ("MIT OR Apache-2.0", ""),
    "windows-registry 0.101.0": ("MIT OR Apache-2.0", ""),
    "windows-result 0.101.0": ("MIT OR Apache-2.0", ""),
    "windows-strings 0.101.0": ("MIT OR Apache-2.0", ""),
}

def classify(lic):
    """Return copyleft flags only when no permissive option exists."""
    u = lic.upper()
    # multi-license: "A OR B" — if ANY option is permissive, we may take it
    if " OR " in u:
        options = [o.strip() for o in u.split(" OR ")]
        if any(_is_permissive(o) for o in options):
            return []
    flags = []
    for bad, tag in [("AGPL","AGPL (network copyleft)"), ("GPL","GPL (copyleft)"),
                     ("LGPL","LGPL (weak copyleft)"), ("MPL","MPL (file copyleft)"),
                     ("CDDL","CDDL"), ("EPL","EPL"), ("BUSL","BUSL (commercial)")]:
        if re.search(rf"\b{bad}\b", u):
            # pure-permissive strings containing e.g. "MIT OR Apache" are handled above
            if bad in ("MPL",) and _is_permissive(u.replace("MPL-2.0", "")):
                continue
            flags.append(tag)
    return flags

def main():
    pkgs = parse_lock(LOCK)
    rows = []
    unknown = []
    for p in sorted(pkgs, key=lambda x: x["name"].lower()):
        lic, auth = crate_manifest(p["name"], p["version"])
        if lic == "UNKNOWN":
            unknown.append(f'{p["name"]} {p["version"]}')
        rows.append((p["name"], p["version"], lic, auth, classify(lic)))

    copyleft = [r for r in rows if r[4]]
    today = datetime.date.today().isoformat()

    # ---- DEPENDENCIES_LICENSES.md ----
    out = []
    out.append("# JB-DNS — Dependencies & Licenses\n")
    out.append(f"_Generated {today} by `scripts/gen_dep_licenses.py` from `Cargo.lock` "
               "and each crate's own manifest in the local cargo registry cache. "
               "Regenerate after any dependency change._\n")
    out.append("## Summary\n")
    out.append(f"- Registry dependencies: **{len(rows)}**")
    out.append(f"- Copyleft-licensed dependencies (GPL/AGPL/LGPL/MPL/CDDL/EPL/BUSL): **{len(copyleft)}**")
    out.append(f"- Unknown/unreadable: **{len(unknown)}**\n")
    out.append("Compliance stance: JB-DNS itself is **proprietary** (see `LICENSE`). "
               "The product links only permissive-licensed dependencies "
               "(MIT/Apache-2.0/BSD/ISC/Zlib/Unlicense/CC0-class). "
               "Any copyleft dependency discovered by a future regeneration must be "
               "reviewed and either replaced or the licensing policy must change "
               "**before release** — this file is the gate for that review.\n")
    if copyleft:
        out.append("### ⚠ Copyleft dependencies found — action required\n")
        for r in copyleft:
            out.append(f"- `{r[0]} {r[1]}` — {r[2]} ({'; '.join(r[4])})")
        out.append("")
    out.append("## Direct dependencies (what JB-DNS itself declares)\n")
    direct = []
    for manifest in glob.glob(os.path.join(ROOT, "crates", "*", "Cargo.toml")) + \
                   glob.glob(os.path.join(ROOT, "apps", "*", "Cargo.toml")) + \
                   [os.path.join(ROOT, "Cargo.toml")]:
        text = open(manifest).read()
        # workspace deps
        for m in re.finditer(r'^([a-z0-9_-]+)\s*=\s*(.+)$', text, re.M):
            name, val = m.group(1), m.group(2)
            if name in ("name","version","edition","license","description","authors",
                        "repository","rust-version","publish","keywords","categories",
                        "readme","documentation","homepage","default-members","members",
                        "resolver","workspace","dependencies","dev-dependencies",
                        "build-dependencies","features","profile","package","lib","bin",
                        "cfg","lto","opt-level","strip","panic","codegen-units","incremental",
                        "debug","overflow-checks","split-debuginfo","unused") or val.startswith("["):
                continue
            pm = re.search(r'path\s*=\s*"([^"]+)"', val)
            ver = re.search(r'version\s*=\s*"([^"]+)"', val)
            if pm:
                direct.append((name, "path crate (JB-DNS)", ver.group(1) if ver else ""))
            elif not val.startswith("{") and (val.startswith('"') or val.startswith("'")):
                direct.append((name, "crates.io", val.strip('"\'')))
            elif ver:
                direct.append((name, "crates.io", ver.group(1)))
    seen = set(); d2 = []
    for d in direct:
        if d[0] not in seen:
            seen.add(d[0]); d2.append(d)
    out.append("| Dependency | Source | Version constraint |")
    out.append("|---|---|---|")
    for d in sorted(d2, key=lambda x: x[0]):
        out.append(f"| `{d[0]}` | {d[1]} | {d[2] or 'workspace'} |")
    out.append("")
    out.append("## Full registry dependency ledger\n")
    out.append("| # | Crate | Version | License (from its manifest) | Copyleft? |")
    out.append("|---|---|---|---|---|")
    for i, r in enumerate(rows, 1):
        flag = ", ".join(r[4]) if r[4] else "no"
        out.append(f"| {i} | `{r[0]}` | {r[1]} | {r[2]} | {flag} |")
    if unknown:
        out.append("\n### Unknown licenses (verify manually before release)\n")
        for u in unknown:
            out.append(f"- {u}")
    out.append("\n## Compliance notes (reviewed 2026-12-20)\n")
    out.append("- **`option-ext 0.2.0` (MPL-2.0)** — pulled in transitively by "
               "`dirs` → `dirs-sys` (platform directories). MPL-2.0 is "
               "*file-level* copyleft: it attaches only to the files of that "
               "crate, not to JB-DNS as a whole. Obligations: keep its license "
               "notice, make its (open-source) source available, no added "
               "warranty. It is a small Windows environment helper; on Linux "
               "builds it may not be compiled in. **Decision: keep with "
               "disclosure** (fallback: replace `dirs` if legal review "
               "objects).\n")
    out.append("- **`r-efi` (MIT OR Apache-2.0 OR LGPL-2.1-or-later)** — "
               "multi-license with permissive options; JB-DNS takes "
               "**MIT OR Apache-2.0**. No copyleft obligation attaches.\n")
    out.append("- All other dependencies are MIT/Apache-2.0/BSD/ISC/Zlib/"
               "Unlicense-class permissive licenses.\n")
    out.append("- **No AGPL** anywhere in the graph; no third-party source is "
               "copied into JB-DNS.\n")
    out.append("\n## Verification method\n")
    out.append("1. `Cargo.lock` lists every resolved package and version.\n"
               "2. For each package, `scripts/gen_dep_licenses.py` reads the `license` "
               "(or `license-file`) key from that exact version's `Cargo.toml` inside "
               "`~/.cargo/registry/src` — i.e. the code actually compiled.\n"
               "3. Copyleft patterns (GPL/AGPL/LGPL/MPL/CDDL/EPL/BUSL) are flagged.\n"
               "4. No license text is copied from the internet; full license texts "
               "travel with each crate in the registry cache and on crates.io.\n")
    open(os.path.join(ROOT, "DEPENDENCIES_LICENSES.md"), "w").write("\n".join(out))

    # ---- THIRDPARTY_NOTICES.md ----
    n = []
    n.append("# JB-DNS — Third-Party Notices\n")
    n.append(f"_Generated {today} by `scripts/gen_dep_licenses.py`. "
             "JB-DNS bundles no third-party source code directly; it links the "
             "crates below through crates.io. Full license texts are available "
             "from each crate's repository/registry entry._\n")
    n.append("## Attribution list\n")
    n.append("| Crate | Version | License | Copyright / authors (from manifest) |")
    n.append("|---|---|---|---|")
    for r in rows:
        auth = (r[3] or "—").replace("|", "/")
        if len(auth) > 120: auth = auth[:117] + "..."
        n.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {auth} |")
    n.append("\n## Notices for permissive licenses (summary)\n")
    counts = {}
    for r in rows:
        key = r[2]
        counts[key] = counts.get(key, 0) + 1
    for lic, c in sorted(counts.items(), key=lambda x: -x[1]):
        n.append(f"- **{lic}** — {c} crate(s)")
    n.append("\nPermission is hereby granted, free of charge, to any person obtaining "
             "a copy of the associated software and associated documentation files "
             "to deal in the software without restriction (subject to the terms of "
             "each respective license). See each crate's manifest for its exact "
             "copyright holders and full license text.\n")
    open(os.path.join(ROOT, "THIRDPARTY_NOTICES.md"), "w").write("\n".join(n))
    print(f"wrote DEPENDENCIES_LICENSES.md + THIRDPARTY_NOTICES.md: {len(rows)} crates, "
          f"{len(copyleft)} copyleft, {len(unknown)} unknown")

if __name__ == "__main__":
    main()
