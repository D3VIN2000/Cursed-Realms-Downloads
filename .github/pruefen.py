#!/usr/bin/env python3
"""Prüft dieses Repository: nur erlaubte Dateien, echte Siegel, richtige Prüfsummen, keine toten Links.

  python3 .github/pruefen.py [Ordner]
"""
import base64, hashlib, html, json, pathlib, plistlib, re, subprocess, sys, tarfile, tempfile, urllib.parse, zipfile

V = r"\d+(?:\.\d+)+"
ALLOWED = [re.compile(pattern) for pattern in (
    r"README\.md", r"index\.html", r"_config\.yml", r"LIZENZEN\.txt", r"\.gitattributes", r"manifest\.json(\.sig)?", r"\.github/(pruefen\.py|workflows/pruefen\.yml)",
    r"docs/(index\.html|\.nojekyll|[a-z0-9_]+\.(webp|png|jpg|mp4|ttf|css))",
    r"Metadata/(versions\.json|checksums\.json|siegel_\d+\.txt)",
    r"Media/" + V + r"/[a-z0-9_]+\.(webp|ogv)",
    r"Launcher/launcher\.json(\.sig)?", r"Launcher/(Windows|macOS|Linux)/Cursed-Realms-Launcher-" + V + r"-(Windows\.zip|macOS\.zip|Linux\.tar\.gz)",
    r"Downloads/Beta (" + V + r")/(Windows|macOS|Linux)/Cursed-Realms-Beta-\1-(Windows\.zip|macOS\.zip|Linux\.tar\.gz)",
)]
# In einem fertigen Archiv darf nur das hier liegen. Quellcode fiele sofort auf.
INSIDE = re.compile(r"(Cursed Realms( Launcher)?/(CursedRealms(Launcher)?\.(exe|x86_64)|LIES_MICH\.txt|BUILD_INFO\.txt|LIZENZEN\.txt)|LIZENZEN\.txt"
                    r"|Cursed Realms( Launcher)?\.app/Contents/(Info\.plist|PkgInfo|_CodeSignature/CodeResources|MacOS/Cursed Realms( Launcher)?"
                    r"|Resources/([\w-]+\.lproj/InfoPlist\.strings|Cursed Realms( Launcher)?\.pck|icon\.icns|PrivacyInfo\.xcprivacy)))")
SECRETS = re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}"
                     rb"|[\w.+-]+@(?:gmail|gmx|web|outlook|hotmail|t-online|icloud|yahoo)\.\w+")
PLATFORMS = {"windows", "macos", "linux"}
KEEP = 3


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_archive(path):
    """{ Name: Inhalt }, ohne etwas auf die Festplatte zu schreiben."""
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            return {i.filename: archive.read(i) for i in archive.infolist() if not i.is_dir()}
    with tarfile.open(path, "r:gz") as archive:
        return {i.name: archive.extractfile(i).read() if i.isfile() else b"" for i in archive if not i.isdir()}


def is_sealed(root, name):
    content = (root / name).read_bytes()
    with tempfile.TemporaryDirectory() as folder:
        for line in (root / (name + ".sig")).read_text("ascii").split():
            seal = pathlib.Path(folder, "siegel"); seal.write_bytes(base64.b64decode(line, validate=True))
            for key in sorted((root / "Metadata").glob("siegel_*.txt")):
                if subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(seal)],
                                  input=content, capture_output=True).returncode == 0:
                    return True
    return False


def check(root):
    problems = []
    bad = problems.append
    files = sorted(p for p in root.rglob("*") if (p.is_file() or p.is_symlink()) and ".git" not in p.relative_to(root).parts[:1])
    names = {p.relative_to(root).as_posix() for p in files}
    for path in files:
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not any(rule.fullmatch(name) for rule in ALLOWED):
            bad(f"{name}: gehört nicht hierher")
        elif path.suffix in (".json", ".html", ".md", ".txt", ".yml", ".sig") and SECRETS.search(path.read_bytes()):
            bad(f"{name}: enthält etwas, das wie ein Geheimnis oder eine private Adresse aussieht")
    for name in ("README.md", "index.html", "_config.yml", "docs/index.html", "manifest.json", "Launcher/launcher.json", "Metadata/versions.json", "Metadata/checksums.json"):
        if name not in names:
            return problems + [f"{name} fehlt"]
    listed = {}
    for name in ("manifest.json", "Launcher/launcher.json"):
        if not is_sealed(root, name):
            bad(f"{name}: Das Siegel stimmt nicht")
        for version in json.loads((root / name).read_text("utf-8"))["versions"]:
            title = f"{version['stage']} {version['version']}"
            if set(version["platforms"]) != PLATFORMS:
                bad(f"{title}: Es fehlt ein Betriebssystem")
            stands = set()
            for package in version["platforms"].values():
                path = root / package["path"]
                listed[package["path"]] = package
                if package["path"] not in names:
                    bad(f"{package['path']} fehlt"); continue
                data = path.read_bytes()
                if len(data) != package["size"] or sha(data) != package["sha256"]:
                    bad(f"{package['path']}: Prüfsumme oder Größe stimmt nicht"); continue
                if not urllib.parse.unquote(package["url"]).endswith("/" + package["path"]):
                    bad(f"{package['path']}: Die Adresse zeigt woandershin")
                inside = read_archive(path)
                if {n: (len(d), sha(d)) for n, d in inside.items()} != {n: (f["size"], f["sha256"]) for n, f in package["files"].items()}:
                    bad(f"{package['path']}: Der Inhalt ist anders als in der Liste")
                for inner, content in inside.items():
                    if not INSIDE.fullmatch(inner):
                        bad(f"{package['path']}: enthält {inner}")
                    if inner.endswith(".txt") and SECRETS.search(content):
                        bad(f"{package['path']}: {inner} enthält etwas Privates")
                    if inner.endswith("LIZENZEN.txt") and ("LIZENZEN.txt" not in names or content != (root / "LIZENZEN.txt").read_bytes()):
                        bad(f"{package['path']}: {inner} ist anders als die öffentliche")
                    if inner.endswith("BUILD_INFO.txt"):
                        text = content.decode("utf-8")
                        if f"Version:   {version['version']} " not in text:
                            bad(f"{package['path']}: ist eine andere Version")
                        stands.add(re.search(r"Stand: +(\S+)", text)[1])
                    if inner.endswith("Contents/Info.plist") and not plistlib.loads(content)["CFBundleShortVersionString"].startswith(version["version"]):
                        bad(f"{package['path']}: ist eine andere Version")
            if len(stands) > 1:
                bad(f"{title}: Die Betriebssysteme haben verschiedene Stände")
            for item in version.get("media", []):
                listed[item["path"]] = item
                if item["path"] not in names or sha((root / item["path"]).read_bytes()) != item["sha256"]:
                    bad(f"{item['path']} fehlt oder ist verändert")
    for name in sorted(names):
        if name.startswith(("Downloads/", "Media/")) or re.match(r"Launcher/.*/", name):
            if name not in listed:
                bad(f"{name}: steht in keiner Liste")
    folders = {n.split("/")[1] for n in names if n.startswith("Downloads/")}
    if len(folders) > KEEP:
        bad(f"Es liegen {len(folders)} Versionen da, erlaubt sind {KEEP}")
    sums = json.loads((root / "Metadata/checksums.json").read_text("utf-8"))["files"]
    if sums != {n: {"size": e["size"], "sha256": e["sha256"]} for n, e in listed.items()}:
        bad("Metadata/checksums.json passt nicht zu den Listen")
    # Jeder Link der Seite muss auf etwas zeigen, das es gibt.
    base = json.loads((root / "manifest.json").read_text("utf-8"))["base_url"]
    for name, folder in (("docs/index.html", "docs/"), ("index.html", "")):
        page = html.unescape((root / name).read_text("utf-8"))
        ids = set(re.findall(r'\bid="([^"]+)"', page))
        for link in set(re.findall(r'\b(?:href|src|poster)="([^"]*)"', page)):
            if link.startswith("#"):
                found = link[1:] in ids
            elif link.startswith(base):
                found = urllib.parse.unquote(link[len(base):]) in names
            elif link.startswith("https://"):
                found = True
            else:
                found = folder + link.split("?")[0] in names
            if not found:
                bad(f"{name}: Der Link „{link}“ führt ins Leere")
    return problems


if __name__ == "__main__":
    place = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1]).resolve()
    found = check(place)
    for problem in found:
        print("FEHLER ", problem)
    print("ERGEBNIS: " + (f"{len(found)} Fehler" if found else "alles in Ordnung"))
    sys.exit(1 if found else 0)
