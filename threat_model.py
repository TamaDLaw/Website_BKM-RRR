#!/usr/bin/env python3
"""Generate pytm threat findings for the Website PT. BKM architecture."""

from collections import defaultdict
from importlib.metadata import version

from pytm import Actor, Boundary, Dataflow, Datastore, DatastoreType, Server, TM


STRIDE_CUES = (
    ("Repudiation", ("repudiat", "audit log", "log manipulation")),
    (
        "Denial of Service",
        (
            "denial of service",
            "flood",
            "excessive allocation",
            "resource exhaustion",
            "ping of the death",
            "service disruption",
            "availability",
            "overflow",
        ),
    ),
    (
        "Information Disclosure",
        (
            "disclos",
            "leak",
            "sniff",
            "intercept",
            "exfiltrat",
            "sensitive data",
            "unprotected data",
            "lifting sensitive",
            "reverse engineering",
        ),
    ),
    (
        "Elevation of Privilege",
        (
            "privilege",
            "authorization",
            "access control",
            "escalat",
            "unauthorized",
            "privileged",
            "bypass",
        ),
    ),
    (
        "Spoofing",
        (
            "spoof",
            "impersonat",
            "authentication",
            "credential",
            "session hijack",
            "sidejacking",
            "principal",
            "replay",
            "trust in client",
        ),
    ),
    (
        "Tampering",
        (
            "tamper",
            "manipulat",
            "inject",
            "poison",
            "modif",
            "alter",
            "path traversal",
            "schema",
            "file content",
            "xss",
            "input data",
        ),
    ),
)

STRIDE_ID_OVERRIDES = {
    "AA01": "Elevation of Privilege",
    "AC01": "Elevation of Privilege",
    "AC02": "Tampering",
    "AC03": "Tampering",
    "AC04": "Tampering",
    "AC05": "Tampering",
    "AC06": "Tampering",
    "AC07": "Elevation of Privilege",
    "AC08": "Tampering",
    "AC09": "Elevation of Privilege",
    "AC10": "Information Disclosure",
    "AC11": "Spoofing",
    "AC12": "Elevation of Privilege",
    "AC13": "Elevation of Privilege",
    "AC14": "Elevation of Privilege",
    "AC15": "Tampering",
    "AC16": "Spoofing",
    "AC17": "Spoofing",
    "AC18": "Spoofing",
    "AC19": "Spoofing",
    "AC20": "Spoofing",
    "AC21": "Tampering",
    "AC23": "Information Disclosure",
    "AC24": "Spoofing",
    "CR01": "Spoofing",
    "CR02": "Information Disclosure",
    "CR03": "Spoofing",
    "CR04": "Spoofing",
    "CR05": "Information Disclosure",
    "CR06": "Tampering",
    "CR08": "Tampering",
    "DE02": "Tampering",
    "DE04": "Repudiation",
    "DS04": "Tampering",
    "HA01": "Tampering",
    "HA02": "Information Disclosure",
    "HA03": "Information Disclosure",
    "HA04": "Information Disclosure",
    "INP02": "Denial of Service",
    "INP18": "Information Disclosure",
}

STRIDE_ORDER = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
    "Unmapped (manual review)",
)


def stride_category(finding):
    """Map pytm's generic threat text to one STRIDE category heuristically."""
    threat_id = finding.threat_id.upper()
    if threat_id in STRIDE_ID_OVERRIDES:
        return STRIDE_ID_OVERRIDES[threat_id]

    text = f"{threat_id} {finding.description}".lower()

    for category, cues in STRIDE_CUES:
        if any(cue in text for cue in cues):
            return category

    prefix = finding.threat_id[:2].upper()
    prefix_categories = {
        "AA": "Spoofing",
        "CR": "Spoofing",
        "DO": "Denial of Service",
        "DE": "Information Disclosure",
        "DR": "Information Disclosure",
        "DS": "Information Disclosure",
        "IN": "Tampering",
        "SC": "Tampering",
        "HA": "Information Disclosure",
        "AC": "Elevation of Privilege",
    }
    return prefix_categories.get(prefix, "Unmapped (manual review)")


def render_value(value):
    text = str(value or "Tidak tersedia").strip()
    return text.replace("\n", "\n  ")


def main():
    TM.reset()
    tm = TM(
        "Website PT. BKM",
        description=(
            "Website profil dan katalog PT. Bumi Karya Membangun. "
            "Compose menjalankan Apache/PHP 8.2 pada port 8080:80, MySQL 8.0 "
            "pada jaringan internal port 3306, serta Uptime Kuma pada port 3001. "
            "Database db_bkm memiliki tabel admin, produk, dan kontak_sales. "
            "Images dipasang melalui bind mount ./:/var/www/html."
        ),
    )

    docker_network = Boundary("Jaringan Internal Docker Compose")
    host_filesystem = Boundary("Host filesystem (bind mount images)")

    visitor = Actor("Pengunjung Publik")
    administrator = Actor("Administrator", isAdmin=True)

    web = Server(
        "Kontainer Web (Apache + PHP 8.2)",
        inBoundary=docker_network,
        port=80,
        protocol="HTTP",
        description=(
            "Melayani halaman publik, autentikasi melalui login.php, sesi admin, "
            "dan manajemen CRUD melalui admin.php serta endpoint terkait."
        ),
    )
    web.usesSessionTokens = True

    database = Datastore(
        "Kontainer Database MySQL 8.0 (db_bkm)",
        inBoundary=docker_network,
        type=DatastoreType.SQL,
        port=3306,
        protocol="MySQL",
        description="Tabel aktual: admin, produk, kontak_sales.",
    )
    database.usesEnvironmentVariables = True

    images = Datastore(
        "Direktori gambar produk images/",
        inBoundary=host_filesystem,
        description=(
            "Bind mount proyek ke /var/www/html; aplikasi menyimpan gambar di "
            "/var/www/html/images/."
        ),
    )

    monitoring = Server(
        "Kontainer Monitoring (Uptime Kuma)",
        inBoundary=docker_network,
        port=3001,
        protocol="HTTP",
        description="Uptime Kuma dapat melakukan health check melalui jaringan Compose.",
    )

    Dataflow(
        visitor,
        web,
        "Permintaan halaman publik",
        protocol="HTTP",
        dstPort=8080,
    )
    Dataflow(
        web,
        visitor,
        "Respons halaman dan katalog publik",
        protocol="HTTP",
    )
    Dataflow(
        administrator,
        web,
        "Login, sesi, dan permintaan administrasi",
        protocol="HTTP",
        dstPort=8080,
        usesSessionTokens=True,
    )
    Dataflow(
        web,
        administrator,
        "Respons login dan hasil operasi admin",
        protocol="HTTP",
    )
    Dataflow(
        web,
        database,
        "Kueri dan hasil SQL aplikasi",
        protocol="MySQL",
        dstPort=3306,
    )
    Dataflow(
        database,
        web,
        "Hasil kueri database",
        protocol="MySQL",
        dstPort=3306,
    )
    Dataflow(
        web,
        images,
        "Baca, unggah, ganti, dan hapus gambar produk",
        protocol="Filesystem bind mount",
    )
    Dataflow(
        monitoring,
        web,
        "Health check HTTP Uptime Kuma ke web:80",
        protocol="HTTP",
        dstPort=80,
    )
    Dataflow(
        web,
        monitoring,
        "Respons health check HTTP",
        protocol="HTTP",
    )

    # check() validates the model; resolve() runs pytm's rules without rendering diagrams.
    tm.check()
    tm.resolve()

    findings_by_stride = defaultdict(list)
    for finding in tm.findings:
        findings_by_stride[stride_category(finding)].append(finding)

    print("# Hasil Pytm Threat Modeling - Website PT. BKM")
    print()
    print(f"- Versi pytm: {version('pytm')}")
    print(f"- Total temuan pytm: {len(tm.findings)}")
    print(f"- Model: {tm.name}")
    print()
    print(
        "> pytm menghasilkan threat findings generik, bukan label STRIDE bawaan. "
        "Kategori STRIDE di bawah dipetakan secara heuristik dari ID dan teks "
        "temuan; kategori 'Unmapped' perlu ditinjau manual."
    )
    print(
        "> Asumsi model: Uptime Kuma memeriksa endpoint HTTP web:80. "
        "docker-compose.yml menyediakan kontainernya, tetapi tidak menetapkan "
        "target monitor di konfigurasi."
    )
    print()

    if not tm.findings:
        print("Tidak ada finding yang cocok dengan aturan pytm untuk model ini.")
        return

    for category in STRIDE_ORDER:
        findings = findings_by_stride.get(category, [])
        if not findings:
            continue

        print(f"## {category} ({len(findings)})")
        print()
        for finding in findings:
            print(f"### {finding.threat_id}: {finding.description}")
            print()
            print(f"- Target: {finding.target}")
            print(f"- Severity: {finding.severity or 'Tidak tersedia'}")
            print(f"- Likelihood: {finding.likelihood or 'Tidak tersedia'}")
            print(f"- Pytm finding ID: {finding.id}")
            print()
            print("**Detail**")
            print()
            print(render_value(finding.details))
            print()
            print("**Kondisi aturan pytm**")
            print()
            print(f"`{finding.condition or 'Tidak tersedia'}`")
            print()
            print("**Mitigasi**")
            print()
            print(render_value(finding.mitigations))
            print()
            print("**Contoh**")
            print()
            print(render_value(finding.example))
            print()
            print(f"**Referensi:** {render_value(finding.references)}")
            print()


if __name__ == "__main__":
    main()
