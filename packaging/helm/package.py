"""Render, validate and locally package the management chart without a cluster."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
os.chdir(root)
os.environ["KUBECONFIG"] = os.devnull
source = Path("packaging/helm/zonectl")
out = Path("build/chart")
out.mkdir(parents=True, exist_ok=True)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def check(chart):
    subprocess.run(["ruby", "packaging/helm/check.rb", chart], check=True)


epoch = int(git("show", "-s", "--format=%ct", "HEAD"))
version = f"0.1.0-dev.{epoch}+{git('rev-parse', 'HEAD')[:12]}"
if git("status", "--porcelain"):
    version += ".modified"

# Package exactly the reviewed inputs. Local values and credential files
# must never be swept into an archive by a recursive chart directory copy.
inputs = {"Chart.yaml", "values.yaml", "values.schema.json", "templates/management.yaml"}
if {str(p.relative_to(source)) for p in source.rglob("*") if not p.is_dir()} != inputs:
    raise SystemExit("Unexpected chart inputs. Review them before packaging.")
with tempfile.TemporaryDirectory(dir=out) as temp:
    chart = Path(temp) / "zonectl"
    for name in sorted(inputs):
        file = source / name
        if file.is_symlink() or file.resolve() != root / file:
            raise SystemExit("Chart inputs must be regular files")
        dest = chart / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, dest)
        dest.chmod(0o644)
        os.utime(dest, (epoch, epoch))
    # Every copy of the chart shows its license.
    shutil.copyfile(root / "LICENSE", chart / "LICENSE")
    (chart / "LICENSE").chmod(0o644)
    os.utime(chart / "LICENSE", (epoch, epoch))
    check(chart)
    subprocess.run(["helm", "package", chart, "--version", version, "--destination", temp], check=True)
    archive, = Path(temp).glob("*.tgz")
    check(archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.replace(out / archive.name)
    manifest = f"{digest}  {archive.name}\n"
    (out / "SHA256SUMS").write_text(manifest)
    print(manifest, end="")
