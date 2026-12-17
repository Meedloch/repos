#!/usr/bin/env python3
"""
cve_packages.py - Pour une CVE donnée, croise plusieurs sources afin de lister :
  - les paquets affectés, par distribution
  - les paquets / versions qui corrigent la vulnérabilité (quand ils existent)

Sources interrogées (en parallèle) :
  * ubuntu   : Ubuntu Security API (ubuntu.com/security/cves/<CVE>.json)
  * osv      : OSV.dev, enregistrements UBUNTU-<CVE> et DEBIAN-<CVE>
  * redhat   : Red Hat Security Data API (RHEL), utile pour recouper Oracle Linux
  * oracle   : page CVE + errata ELSA de linux.oracle.com (parsing HTML, best-effort)
  * cve_org  : CVE.org (description, CVSS, produits amont)

Usage :
  python3 cve_packages.py CVE-2026-99991
  python3 cve_packages.py CVE-2026-99991 -o resultat.json
  python3 cve_packages.py            # demande la CVE en interactif

  # Mode liste : un fichier texte avec une CVE par ligne (# = commentaire)
  python3 cve_packages.py -f cves.txt                 # un <CVE>.json par CVE, dossier courant
  python3 cve_packages.py -f cves.txt -d rapports/    # ... dans le dossier rapports/
  python3 cve_packages.py -f cves.txt -d rapports/ --delay 1

Sorties (dans le dossier -d) :
  <CVE>.json           rapport détaillé par CVE (audit)
  pulp_packages.json   index simplifié des paquets correctifs, toutes CVE du run confondues (lu par Pulp)
  rapport_cve.txt      rapport concis : pour chaque CVE, sur quels OS le correctif est disponible
  Les fichiers sont écrits de façon atomique (fichier temporaire + renommage), donc sûrs en cron.

Codes de sortie : 0 = OK ; 2 = au moins une CVE sans source exploitable ;
                  3 = au moins une source en erreur (résultat possiblement incomplet)

Exemple cron (toutes les 4 h, sans exécutions concurrentes) :
  0 */4 * * * flock -n /tmp/cve_packages.lock python3 /opt/cve/cve_packages.py -f /opt/cve/cves.txt -d /var/lib/cve --delay 1

Dépendance : requests (Python >= 3.7)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

import requests

# --------------------------------------------------------------------------- #
# Configuration (à adapter à ton parc)
# --------------------------------------------------------------------------- #

# Codename Ubuntu -> version
UBUNTU_RELEASES = {
    "bionic": "18.04",
    "focal": "20.04",
    "jammy": "22.04",
    "noble": "24.04",
    "resolute": "26.04",
}

OL_MAJORS = {"8", "9", "10"}            # Oracle Linux suivis
RHEL_MAJORS = {"7", "8", "9", "10"}     # RHEL suivis (recoupement)

# OS pris en compte dans l'index Pulp et le rapport texte (RHEL = recoupement uniquement).
# Valeur : (format de paquet, nature des noms). Ubuntu/Debian : noms de paquets SOURCES.
FAMILY_FORMAT = {
    "Ubuntu": ("deb", "source"),
    "Debian": ("deb", "source"),
    "Oracle Linux": ("rpm", "binary"),
    "RHEL": ("rpm", "binary"),
}
TARGET_FAMILIES = ("Ubuntu", "Debian", "Oracle Linux")
ADVISORY_FAMILY = {"ubuntu": "Ubuntu", "oracle": "Oracle Linux", "redhat": "RHEL"}

PULP_FILENAME = "pulp_packages.json"
REPORT_FILENAME = "rapport_cve.txt"

TIMEOUT = 30
HEADERS = {"User-Agent": "cve-packages-lookup/1.0"}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
ELSA_RE = re.compile(r"ELSA-\d{4}-\d+")
RPM_RE = re.compile(r"([A-Za-z0-9_.+~-]+)\.(src|noarch|x86_64|aarch64|i686|i386)\.rpm")
NEVRA_RE = re.compile(r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<ver>[^-:]+)-(?P<rel>[^-]+)$")


# --------------------------------------------------------------------------- #
# Modèle de données
# --------------------------------------------------------------------------- #

@dataclass
class Entry:
    """Une observation : 'tel paquet, sur telle distro, est dans tel état selon telle source'."""
    distro: str
    package: str
    status: str                         # fixed | affected | under_investigation
    source: str
    fixed_version: str | None = None
    advisory: str | None = None
    pocket: str | None = None           # esm-apps, esm-infra, pro...
    source_package: str | None = None
    detail: str | None = None           # statut brut de la source


@dataclass
class SourceResult:
    name: str
    url: str
    state: str = "ok"                   # ok | no_data | not_found | error
    detail: str = ""
    entries: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Utilitaires
# --------------------------------------------------------------------------- #

def http_get(url: str, attempts: int = 3):
    """Retourne (état, réponse|message). état : ok | not_found | error."""
    last = ""
    for i in range(attempts):
        retry = True
        try:
            r = requests.get(url, timeout=TIMEOUT, headers=HEADERS)
        except requests.RequestException as e:
            last = f"{type(e).__name__}: {e}"
        else:
            if r.status_code == 200:
                return "ok", r
            if r.status_code == 404:
                return "not_found", None
            last = f"HTTP {r.status_code}"
            retry = r.status_code in (429, 500, 502, 503, 504)
        if not retry:
            break
        if i < attempts - 1:
            time.sleep(2 ** i)
    return "error", last


def split_nevra(nevra: str):
    """'openssl-1:3.0.7-24.el9' -> ('openssl', '1:3.0.7-24.el9')."""
    m = NEVRA_RE.match(nevra)
    if not m:
        return nevra, None
    epoch = f"{m['epoch']}:" if m["epoch"] else ""
    return m["name"], f"{epoch}{m['ver']}-{m['rel']}"


def not_ok(name: str, url: str, state: str, payload) -> SourceResult:
    return SourceResult(name, url, state, "" if state == "not_found" else str(payload))


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #

def source_ubuntu(cve: str) -> SourceResult:
    url = f"https://ubuntu.com/security/cves/{cve}.json"
    state, r = http_get(url)
    if state != "ok":
        return not_ok("ubuntu", url, state, r)

    res = SourceResult("ubuntu", url)
    data = r.json()

    for pkg in data.get("packages", []) or []:
        name = pkg.get("name")
        for st in pkg.get("statuses", []) or []:
            codename = st.get("release_codename", "")
            pocket = None
            if "/" in codename:                      # ex. esm-apps/jammy
                pocket, codename = codename.split("/", 1)
            if codename not in UBUNTU_RELEASES or not name:
                continue

            status = st.get("status", "")
            desc = st.get("description") or None
            distro = f"Ubuntu {UBUNTU_RELEASES[codename]}"

            if status == "released":
                res.entries.append(Entry(distro, name, "fixed", "ubuntu",
                                         fixed_version=desc, pocket=pocket, detail=status))
            elif status in ("needed", "needs-triage", "pending", "deferred"):
                res.entries.append(Entry(distro, name, "affected", "ubuntu",
                                         pocket=pocket, detail=status))
            # not-affected, DNE, ignored : volontairement exclus

    notices = []
    for n in data.get("notices", []) or []:
        nid = n.get("id") if isinstance(n, dict) else n
        if isinstance(nid, str):
            notices.append(nid)
    res.extra["advisories"] = sorted(set(notices))
    res.extra["priority"] = data.get("priority")

    if not res.entries:
        res.state, res.detail = "no_data", "aucun paquet pour les releases suivies"
    return res


def osv_distro(ecosystem: str):
    m = re.match(r"Debian:(\d+)", ecosystem)
    if m:
        return f"Debian {m.group(1)}", None
    m = re.match(r"Ubuntu:(Pro:)?(\d\d\.\d\d)", ecosystem)
    if m and m.group(2) in UBUNTU_RELEASES.values():
        return f"Ubuntu {m.group(2)}", ("pro" if m.group(1) else None)
    return None


def source_osv(cve: str) -> SourceResult:
    base = "https://api.osv.dev/v1/vulns/"
    res = SourceResult("osv", base)
    errors, found = [], []

    for prefix in ("UBUNTU-", "DEBIAN-"):
        vid = prefix + cve
        state, r = http_get(base + vid)
        if state == "error":
            errors.append(f"{vid}: {r}")
            continue
        if state != "ok":
            continue
        found.append(vid)

        for aff in r.json().get("affected", []) or []:
            pkg = aff.get("package") or {}
            parsed = osv_distro(pkg.get("ecosystem", ""))
            name = pkg.get("name")
            if not parsed or not name:
                continue
            distro, pocket = parsed

            fixed = None
            for rng in aff.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if ev.get("fixed"):
                        fixed = ev["fixed"]

            res.entries.append(Entry(distro, name, "fixed" if fixed else "affected", "osv",
                                     fixed_version=fixed, pocket=pocket))

    res.extra["records"] = found
    if errors:
        res.detail = "; ".join(errors)
        if not found:
            res.state = "error"
    elif not res.entries:
        res.state = "not_found" if not found else "no_data"
    return res


def rhel_major(product: str):
    m = re.fullmatch(r"Red Hat Enterprise Linux (\d+)", product or "")
    return m.group(1) if m and m.group(1) in RHEL_MAJORS else None


def source_redhat(cve: str) -> SourceResult:
    url = f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json"
    state, r = http_get(url)
    if state != "ok":
        return not_ok("redhat", url, state, r)

    res = SourceResult("redhat", url)
    data = r.json()
    advisories = set()

    for ar in data.get("affected_release", []) or []:
        major = rhel_major(ar.get("product_name"))
        nevra = ar.get("package")
        if not major or not nevra:
            continue
        name, vr = split_nevra(nevra)
        adv = ar.get("advisory")
        if adv:
            advisories.add(adv)
        res.entries.append(Entry(f"RHEL {major}", name, "fixed", "redhat",
                                 fixed_version=vr, advisory=adv))

    for ps in data.get("package_state", []) or []:
        major = rhel_major(ps.get("product_name"))
        name = ps.get("package_name")
        fix_state = ps.get("fix_state", "")
        if not major or not name:
            continue
        if fix_state in ("Affected", "Fix deferred", "Will not fix"):
            status = "affected"
        elif fix_state in ("New", "Under investigation"):
            status = "under_investigation"
        else:                                         # Not affected, Out of support scope...
            continue
        res.entries.append(Entry(f"RHEL {major}", name, status, "redhat", detail=fix_state))

    res.extra["advisories"] = sorted(advisories)
    res.extra["severity"] = data.get("threat_severity")
    if not res.entries:
        res.state, res.detail = "no_data", "aucune donnée RHEL 7-10"
    return res


def source_oracle(cve: str) -> SourceResult:
    """
    Oracle n'expose pas d'API JSON par CVE : on lit la page CVE pour récupérer les ELSA,
    puis chaque page d'errata pour en extraire les RPM (le tag .elN donne la version d'OL).
    """
    url = f"https://linux.oracle.com/cve/{cve}.html"
    state, r = http_get(url)
    if state != "ok":
        return not_ok("oracle", url, state, r)

    res = SourceResult("oracle", url)
    elsas = sorted(set(ELSA_RE.findall(r.text)))
    res.extra["advisories"] = elsas
    errors = []

    for elsa in elsas:
        st, er = http_get(f"https://linux.oracle.com/errata/{elsa}.html")
        if st != "ok":
            errors.append(f"{elsa}: {er or st}")
            continue

        per_major = defaultdict(lambda: {"src": set(), "bin": set()})
        for base, arch in RPM_RE.findall(er.text):
            parts = base.rsplit("-", 2)
            if len(parts) != 3:
                continue
            name, ver, rel = parts
            m = re.search(r"\.(?:el|ol)(\d+)", rel)
            if not m or m.group(1) not in OL_MAJORS:
                continue
            bucket = per_major[m.group(1)]
            if arch == "src":
                bucket["src"].add(name)
            else:
                bucket["bin"].add((name, f"{ver}-{rel}"))

        for major, b in per_major.items():
            distro = f"Oracle Linux {major}"
            src_name = sorted(b["src"])[0] if b["src"] else None
            if b["bin"]:
                for name, vr in sorted(b["bin"]):
                    res.entries.append(Entry(distro, name, "fixed", "oracle", fixed_version=vr,
                                             advisory=elsa, source_package=src_name))
            else:                                    # pas de binaires listés : on garde le SRPM
                for name in sorted(b["src"]):
                    res.entries.append(Entry(distro, name, "fixed", "oracle", advisory=elsa))

    if errors:
        res.detail = "; ".join(errors)
    if not res.entries:
        res.state = "error" if errors else "no_data"
        if not errors:
            res.detail = ("aucun ELSA trouvé sur la page (pas encore corrigé côté Oracle, "
                          "ou structure HTML modifiée)")
    return res


def extract_cvss(containers: dict):
    blocks = [containers.get("cna", {})] + (containers.get("adp", []) or [])
    for block in blocks:
        for metric in block.get("metrics", []) or []:
            for key, val in metric.items():
                if key.startswith("cvssV") and isinstance(val, dict):
                    return {"version": key, "score": val.get("baseScore"),
                            "severity": val.get("baseSeverity"), "vector": val.get("vectorString")}
    return None


def source_cve_org(cve: str) -> SourceResult:
    url = f"https://cveawg.mitre.org/api/cve/{cve}"
    state, r = http_get(url)
    if state != "ok":
        return not_ok("cve_org", url, state, r)

    res = SourceResult("cve_org", url)
    data = r.json()
    meta = data.get("cveMetadata", {})
    containers = data.get("containers", {})
    cna = containers.get("cna", {})

    description = next((d.get("value") for d in cna.get("descriptions", []) or []
                        if str(d.get("lang", "")).startswith("en")), None)

    affected = []
    for a in cna.get("affected", []) or []:
        versions = [{k: v[k] for k in ("version", "status", "lessThan", "lessThanOrEqual") if k in v}
                    for v in a.get("versions", []) or []]
        affected.append({"vendor": a.get("vendor"), "product": a.get("product"), "versions": versions})

    res.extra.update({
        "state": meta.get("state"),
        "published": meta.get("datePublished"),
        "description": description,
        "cvss": extract_cvss(containers),
        "upstream_affected": affected,
    })
    return res


SOURCES = (source_ubuntu, source_osv, source_redhat, source_oracle, source_cve_org)


def run_source(fn, cve: str) -> SourceResult:
    try:
        return fn(cve)
    except Exception as e:                           # une source qui plante ne bloque pas les autres
        return SourceResult(fn.__name__.replace("source_", ""), "", "error",
                            f"{type(e).__name__}: {e}")


# --------------------------------------------------------------------------- #
# Croisement des résultats
# --------------------------------------------------------------------------- #

def merge(entries):
    merged = defaultdict(dict)                       # distro -> paquet -> enregistrement
    for e in entries:
        rec = merged[e.distro].setdefault(e.package, {
            "statuses": set(), "source_status": {}, "fixed_versions": set(),
            "fixed_sources": set(), "advisories": set(), "pockets": set(),
            "source_packages": set(), "raw_status": set(),
        })
        rec["statuses"].add(e.status)
        prev = rec["source_status"].get(e.source)
        rec["source_status"][e.source] = e.status if prev in (None, e.status) else "mixed"
        if e.fixed_version:
            rec["fixed_versions"].add(e.fixed_version)
            rec["fixed_sources"].add(e.source)
        if e.advisory:
            rec["advisories"].add(e.advisory)
        if e.pocket:
            rec["pockets"].add(e.pocket)
        if e.source_package:
            rec["source_packages"].add(e.source_package)
        if e.detail:
            rec["raw_status"].add(e.detail)
    return merged


def distro_sort_key(name: str):
    return name.rsplit(" ", 1)[0], [int(x) for x in re.findall(r"\d+", name)]


def build_distributions(merged):
    out = {}
    for distro in sorted(merged, key=distro_sort_key):
        affected, fixes, still_vulnerable = [], [], []

        for pkg in sorted(merged[distro]):
            rec = merged[distro][pkg]
            statuses = rec["statuses"]

            # Résolution prudente : "fixed" seulement si aucune source ne dit le contraire.
            if "affected" in statuses:
                status = "affected"
            elif "under_investigation" in statuses:
                status = "under_investigation"
            else:
                status = "fixed"
            conflict = "fixed" in statuses and len(statuses) > 1

            item = {"package": pkg, "status": status,
                    "sources": dict(sorted(rec["source_status"].items()))}
            if conflict:
                item["conflict"] = True
            if rec["pockets"]:
                item["pockets"] = sorted(rec["pockets"])
            if rec["raw_status"]:
                item["raw_status"] = sorted(rec["raw_status"])
            affected.append(item)

            if status != "fixed":
                still_vulnerable.append(pkg)

            if rec["fixed_versions"]:
                fix = {"package": pkg,
                       "fixed_versions": sorted(rec["fixed_versions"]),
                       "sources": sorted(rec["fixed_sources"])}
                if rec["advisories"]:
                    fix["advisories"] = sorted(rec["advisories"])
                if rec["source_packages"]:
                    fix["source_packages"] = sorted(rec["source_packages"])
                if rec["pockets"]:
                    fix["pockets"] = sorted(rec["pockets"])
                fixes.append(fix)

        out[distro] = {"affected_packages": affected,
                       "fix_packages": fixes,
                       "still_vulnerable": still_vulnerable}
    return out


def build_output(cve: str, results):
    extras = {r.name: r.extra for r in results}
    upstream = extras.get("cve_org", {})

    advisories = {name: extras[name]["advisories"]
                  for name in ("ubuntu", "redhat", "oracle")
                  if extras.get(name, {}).get("advisories")}

    return {
        "cve": cve,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "published": upstream.get("published"),
        "description": upstream.get("description"),
        "cvss": upstream.get("cvss"),
        "ubuntu_priority": extras.get("ubuntu", {}).get("priority"),
        "upstream_affected": upstream.get("upstream_affected", []),
        "distributions": build_distributions(merge([e for r in results for e in r.entries])),
        "advisories": advisories,
        "sources": {r.name: {"state": r.state, "url": r.url, **({"detail": r.detail} if r.detail else {})}
                    for r in results},
        "notes": [
            "Ubuntu et Debian : les noms de paquets sont des paquets SOURCES (pas forcément les noms apt binaires).",
            "RHEL est fourni à titre de recoupement pour Oracle Linux (rebuild), pas comme preuve de correctif OL.",
            "Oracle : données extraites du HTML de linux.oracle.com (best-effort), voir sources.oracle.state.",
            "status 'affected' = pas (encore) de correctif publié, ou sources en désaccord (champ conflict).",
        ],
    }


# --------------------------------------------------------------------------- #
# Sorties dérivées : index Pulp et rapport texte
# --------------------------------------------------------------------------- #

def write_text_atomic(path: str, text: str) -> None:
    """Écrit via un fichier temporaire puis renomme : un lecteur (Pulp) ne voit jamais un fichier à moitié écrit."""
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def family_of(distro: str) -> str:
    return distro.rsplit(" ", 1)[0]


def failing_sources(report: dict):
    return sorted(n for n, s in report["sources"].items() if s["state"] == "error")


def split_evr(evr: str):
    """'1:3.0.7-24.el9' -> ('1', '3.0.7', '24.el9') ; l'epoch et la release peuvent être None."""
    epoch = None
    if ":" in evr:
        epoch, evr = evr.split(":", 1)
    version, _, release = evr.rpartition("-")
    if not version:
        return epoch, evr, None
    return epoch, version, release


def build_pulp_index(reports, crashed):
    """
    Index simplifié, à lire par Pulp : pour chaque OS, la liste (dédupliquée sur toutes les CVE)
    des paquets correctifs. Un enregistrement par couple (paquet, version).
    """
    distros, incomplete = {}, {}

    for rep in reports:
        cve = rep["cve"]
        bad = failing_sources(rep)
        if bad:
            incomplete[cve] = bad

        for distro, d in rep["distributions"].items():
            family = family_of(distro)
            if family not in TARGET_FAMILIES:
                continue
            if not d["fix_packages"]:                # rien à donner à Pulp pour cet OS
                continue
            fmt, name_type = FAMILY_FORMAT[family]
            block = distros.setdefault(distro, {
                "family": family, "version": distro.rsplit(" ", 1)[1],
                "format": fmt, "name_type": name_type, "packages": {}})

            for fix in d["fix_packages"]:
                for ver in fix["fixed_versions"]:
                    rec = block["packages"].get((fix["package"], ver))
                    if rec is None:
                        rec = {"name": fix["package"]}
                        if fmt == "rpm":
                            rec["epoch"], rec["version"], rec["release"] = split_evr(ver)
                        else:
                            rec["version"] = ver
                        rec.update({"_cves": set(), "_advisories": set(), "_pockets": set()})
                        block["packages"][(fix["package"], ver)] = rec
                    rec["_cves"].add(cve)
                    rec["_advisories"].update(fix.get("advisories", []))
                    rec["_pockets"].update(fix.get("pockets", []))

    out = {}
    for distro in sorted(distros, key=distro_sort_key):
        block = distros[distro]
        packages = []
        for key in sorted(block["packages"]):
            rec = block["packages"][key]
            item = {k: v for k, v in rec.items() if not k.startswith("_")}
            item["cves"] = sorted(rec["_cves"])
            if rec["_advisories"]:
                item["advisories"] = sorted(rec["_advisories"])
            if rec["_pockets"]:
                item["pockets"] = sorted(rec["_pockets"])
            packages.append(item)
        out[distro] = {**{k: v for k, v in block.items() if k != "packages"}, "packages": packages}

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cves": [r["cve"] for r in reports],
        "incomplete": incomplete,        # CVE dont au moins une source était en erreur (liste possiblement partielle)
        "failed": list(crashed),         # CVE non traitées (exception)
        "distributions": out,
    }


def classify(dist: dict) -> str:
    if not dist["fix_packages"]:
        return "unfixed"
    return "fixed" if not dist["still_vulnerable"] else "partial"


def build_text_report(reports, crashed):
    """Rapport concis : pour chaque CVE, sur quels OS le correctif est disponible."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"Rapport de correctifs CVE - {now}", f"{len(reports)} CVE analysée(s)", ""]

    for rep in reports:
        cvss = rep.get("cvss") or {}
        head = rep["cve"]
        if cvss.get("severity"):
            head += f" [{cvss['severity']} {cvss.get('score')}]"
        if rep.get("published"):
            head += f" - publiée le {rep['published'][:10]}"
        lines.append(head)

        groups = {"fixed": [], "partial": [], "unfixed": []}
        for distro in sorted(rep["distributions"], key=distro_sort_key):
            if family_of(distro) not in TARGET_FAMILIES:
                continue
            d = rep["distributions"][distro]
            kind = classify(d)
            label = distro
            if kind == "partial":
                total = len(d["affected_packages"])
                label += f" ({total - len(d['still_vulnerable'])}/{total} paquets)"
            if d["fix_packages"] and all(f.get("pockets") for f in d["fix_packages"]):
                label += " [ESM/Pro]"
            groups[kind].append(label)

        bad = failing_sources(rep)
        if len(bad) == len(rep["sources"]):
            lines.append("  Statut inconnu : toutes les sources sont en erreur")
        elif not any(groups.values()):
            lines.append("  Aucun paquet affecté trouvé pour les OS suivis")
        else:
            for kind, title in (("fixed", "Corrigé"), ("partial", "Partiellement corrigé"),
                                ("unfixed", "Pas de correctif")):
                if groups[kind]:
                    lines.append(f"  {title:<22}: {', '.join(groups[kind])}")
        if bad and len(bad) < len(rep["sources"]):
            lines.append(f"  Attention : sources en erreur ({', '.join(bad)}), résultat possiblement incomplet")

        advisories = sorted({a for src, ids in rep.get("advisories", {}).items()
                             if ADVISORY_FAMILY.get(src) in TARGET_FAMILIES for a in ids})
        if advisories:
            lines.append(f"  {'Advisories':<22}: {', '.join(advisories)}")
        lines.append("")

    if crashed:
        lines += ["CVE non traitées (erreur) : " + ", ".join(crashed), ""]

    lines += [
        "Légende",
        "  Corrigé                : correctif publié pour tous les paquets concernés",
        "  Partiellement corrigé  : correctif publié pour une partie des paquets (ex. variantes de noyau)",
        "  Pas de correctif       : aucun correctif publié à ce jour",
        "  [ESM/Pro]              : correctif disponible uniquement via Ubuntu Pro / ESM",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def read_cve_file(path: str):
    """
    Lit un fichier texte contenant une CVE par ligne.
    Les lignes vides et les commentaires (# ...) sont ignorés, les doublons supprimés.
    Retourne (liste de CVE dans l'ordre du fichier, [(n° de ligne, texte) invalides]).
    """
    cves, invalid, seen = [], [], set()
    with open(path, encoding="utf-8-sig") as f:
        for lineno, line in enumerate(f, 1):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            m = CVE_RE.search(text)
            if not m:
                invalid.append((lineno, text))
                continue
            cve = m.group(0).upper()
            if cve not in seen:
                seen.add(cve)
                cves.append(cve)
    return cves, invalid


def process_cve(cve: str, filename: str):
    """Interroge toutes les sources pour une CVE et écrit le rapport JSON détaillé."""
    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        results = list(pool.map(lambda fn: run_source(fn, cve), SOURCES))

    output = build_output(cve, results)
    write_text_atomic(filename, json.dumps(output, indent=2, ensure_ascii=False) + "\n")
    return output, results


def print_details(output, results):
    print("\nSources :")
    for r in results:
        suffix = f" - {r.detail}" if r.detail else ""
        print(f"  {r.name:<8} {r.state}{suffix}")

    print("\nRésumé :")
    if not output["distributions"]:
        print("  Aucun paquet trouvé.")
    for distro, d in output["distributions"].items():
        print(f"  {distro:<16} {len(d['affected_packages'])} concerné(s), "
              f"{len(d['fix_packages'])} avec correctif, {len(d['still_vulnerable'])} sans correctif")


def main() -> int:
    parser = argparse.ArgumentParser(description="Paquets affectés et correctifs pour une ou plusieurs CVE.")
    parser.add_argument("cve", nargs="?", help="ex. CVE-2026-99991 (une URL contenant la CVE convient aussi)")
    parser.add_argument("-f", "--file",
                        help="fichier texte avec une CVE par ligne (lignes vides et # ignorées)")
    parser.add_argument("-o", "--output", help="rapport détaillé d'une seule CVE (défaut : <CVE>.json)")
    parser.add_argument("-d", "--output-dir", default=".",
                        help="dossier de sortie (défaut : dossier courant)")
    parser.add_argument("--pulp-output", help=f"index Pulp (défaut : <dossier>/{PULP_FILENAME})")
    parser.add_argument("--report", help=f"rapport texte (défaut : <dossier>/{REPORT_FILENAME})")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="pause en secondes entre deux CVE en mode -f (utile en cas de rate limit)")
    args = parser.parse_args()

    if args.file and (args.cve or args.output):
        parser.error("-f ne se combine pas avec une CVE en argument ni avec -o (utilise -d pour le dossier)")

    if args.file:
        try:
            cves, invalid = read_cve_file(args.file)
        except OSError as e:
            print(f"Impossible de lire {args.file}: {e}", file=sys.stderr)
            return 1
        for lineno, text in invalid:
            print(f"[WARN] ligne {lineno} ignorée (pas de CVE valide) : {text}", file=sys.stderr)
        if not cves:
            print("Aucune CVE valide dans le fichier", file=sys.stderr)
            return 1
    else:
        raw = args.cve or input("Enter CVE: ")
        m = CVE_RE.search(raw)
        if not m:
            print("Invalid CVE format", file=sys.stderr)
            return 1
        cves = [m.group(0).upper()]

    os.makedirs(args.output_dir, exist_ok=True)
    batch = bool(args.file)
    reports = []
    crashed = []     # exception : pas de rapport pour cette CVE
    failed = []      # aucune source exploitable (toutes en erreur, ou exception)
    empty = []       # aucun paquet trouvé

    for i, cve in enumerate(cves, 1):
        filename = args.output or os.path.join(args.output_dir, f"{cve}.json")
        print(f"{f'[{i}/{len(cves)}] ' if batch else ''}Looking up {cve}...")

        try:
            output, results = process_cve(cve, filename)
        except Exception as e:                       # une CVE en échec ne bloque pas la suite
            print(f"  [ERROR] {cve}: {type(e).__name__}: {e}", file=sys.stderr)
            crashed.append(cve)
            failed.append(cve)
            continue

        reports.append(output)
        if all(r.state == "error" for r in results):
            failed.append(cve)
        if not output["distributions"]:
            empty.append(cve)

        if batch:
            dists = output["distributions"].values()
            states = " ".join(f"{r.name}:{r.state}" for r in results)
            print(f"  -> {filename} | {len(output['distributions'])} distro(s), "
                  f"{sum(len(d['affected_packages']) for d in dists)} paquet(s), "
                  f"{sum(len(d['still_vulnerable']) for d in dists)} sans correctif\n"
                  f"     {states}")
        else:
            print_details(output, results)
            print(f"\nJSON exported to {filename}")

        if batch and args.delay and i < len(cves):
            time.sleep(args.delay)

    if reports:
        pulp_path = args.pulp_output or os.path.join(args.output_dir, PULP_FILENAME)
        report_path = args.report or os.path.join(args.output_dir, REPORT_FILENAME)

        index = build_pulp_index(reports, crashed)
        write_text_atomic(pulp_path, json.dumps(index, indent=2, ensure_ascii=False) + "\n")
        write_text_atomic(report_path, build_text_report(reports, crashed))

        n_pkgs = sum(len(d["packages"]) for d in index["distributions"].values())
        print(f"\nIndex Pulp : {pulp_path} ({n_pkgs} paquet(s) correctif(s))")
        print(f"Rapport    : {report_path}")

    partial = [r["cve"] for r in reports if failing_sources(r) and r["cve"] not in failed]

    if batch:
        print(f"\nTerminé : {len(cves)} CVE, {len(failed)} en échec, {len(partial)} incomplète(s), "
              f"{len(empty)} sans paquet trouvé.")
        if failed:
            print("  En échec (aucune source exploitable) : " + ", ".join(failed))
        if partial:
            print("  Incomplètes (au moins une source en erreur) : " + ", ".join(partial))
        if empty:
            print("  Sans paquet trouvé : " + ", ".join(empty))

    return 2 if failed else (3 if partial else 0)


if __name__ == "__main__":
    sys.exit(main())
