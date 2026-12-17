#  cve_packages.py - Lister les paquets affectés par une CVE
Pour une CVE donnée, croise plusieurs sources afin de lister :  
  - les paquets affectés, par distribution
  - les paquets / versions qui corrigent la vulnérabilité (quand ils existent)

Sources interrogées (en parallèle) :
  * ubuntu   : Ubuntu Security API (ubuntu.com/security/cves/<CVE>.json)
  * osv      : OSV.dev, enregistrements UBUNTU-<CVE> et DEBIAN-<CVE>
  * redhat   : Red Hat Security Data API (RHEL), utile pour recouper Oracle Linux
  * oracle   : page CVE + errata ELSA de linux.oracle.com (parsing HTML, best-effort)
  * cve_org  : CVE.org (description, CVSS, produits amont)

## Usage :
````
  python3 cve_packages.py CVE-2026-99991
  python3 cve_packages.py CVE-2026-99991 -o resultat.json
  python3 cve_packages.py            # demande la CVE en interactif
````

  ## Mode liste : un fichier texte avec une CVE par ligne (# = commentaire)
  ````
  python3 cve_packages.py -f cves.txt                 # un <CVE>.json par CVE, dossier courant
  python3 cve_packages.py -f cves.txt -d rapports/    # ... dans le dossier rapports/
  python3 cve_packages.py -f cves.txt -d rapports/ --delay 1
````

## Sorties (dans le dossier -d) :
````
  <CVE>.json           rapport détaillé par CVE (audit)
  pulp_packages.json   index simplifié des paquets correctifs, toutes CVE du run confondues (lu par Pulp)
  rapport_cve.txt      rapport concis : pour chaque CVE, sur quels OS le correctif est disponible
  Les fichiers sont écrits de façon atomique (fichier temporaire + renommage), donc sûrs en cron.
````
Codes de sortie : 0 = OK ; 2 = au moins une CVE sans source exploitable ;
                  3 = au moins une source en erreur (résultat possiblement incomplet)

## Exemple cron (toutes les 4 h, sans exécutions concurrentes) :
````
  0 */4 * * * flock -n /tmp/cve_packages.lock python3 /opt/cve/cve_packages.py -f /opt/cve/cves.txt -d /var/lib/cve --delay 1
````

## Sources à autoriser :
* https://ubuntu.com/security/cves/*
* https://api.osv.dev/v1/vulns/*
* https://access.redhat.com/hydra/rest/securitydata/cve/*
* https://linux.oracle.com/cve/*
* https://linux.oracle.com/errata/*
* https://cveawg.mitre.org/api/cve/*

Dépendance : requests (Python >= 3.7)
