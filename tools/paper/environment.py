"""Record the environment of a local paper rerun without embedding absolute paths."""
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import re
import subprocess

if __package__:
    from .run import DIGEST, MACHINES, PIN, require
else:
    from run import DIGEST, MACHINES, PIN, require

HERE = Path(__file__).resolve().parent


def output(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).strip()


def jdk(version):
    home = Path(os.environ["JAVA" + version])
    require(home.is_absolute(), "Use an absolute JDK path")
    info = output(home / "bin/java", "-XshowSettings:properties", "-version")
    props = {k.strip(): v.strip() for k, _, v in
             (line.partition(" = ") for line in info.splitlines() if " = " in line)}
    require(props["java.specification.version"] == version, "Unexpected Java major version")
    require(props["os.arch"] in ({"aarch64", "arm64"} if platform.system() == "Darwin"
                                 else {"amd64", "x86_64"}), "Unexpected JDK architecture")
    return {k: props[k] for k in ("java.vendor", "java.runtime.version", "os.arch")}


def capture():
    host = MACHINES[platform.system(), platform.machine()]
    current = output("git", "-C", HERE, "rev-parse", "HEAD")
    require(re.fullmatch("[a-f0-9]{40}", current), "runner revision")
    require(not output("git", "-C", HERE, "status", "--porcelain", "--", ".", "../occasional/resharp"),
            "Commit the runner changes before measuring")
    dotnet = Path(os.environ["DOTNET"])
    require(dotnet.is_absolute(), "Use an absolute .NET path")
    runtimes = output(dotnet, "--list-runtimes")
    require("Microsoft.NETCore.App 10.0.11 " in runtimes, "Missing .NET runtime 10.0.11")
    cpu = (output("sysctl", "-n", "machdep.cpu.brand_string") if host == "apple" else
           next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")))
    libraries = "dylib" if host == "apple" else "so"
    paths = ["base.jar", "data/index.json", "classes/Paper.class", "paper-rust",
             "net/Driver.dll", "net/Resharp.dll", "net/Resharp.Runtime.dll", "net/FSharp.Core.dll"]
    for module in ("wide", "events"):
        paths.extend([f"jni/{module}/build/librmatch_{module}.{libraries}",
                      f"jni/{module}/build/rmatch-jni-{module}.jar"])
    hashes = {name: DIGEST(Path(name).read_bytes()) for name in paths}
    hashes.update({name: DIGEST((HERE / name).read_bytes()) for name in ("cases.json", "run.py")})
    require(hashes["base.jar"] == PIN, "Unexpected rmatch binary")
    return dict(commit=current, created=datetime.now(timezone.utc).isoformat(), host=host, cpu=cpu,
                os=platform.platform(), java={v: jdk(v) for v in ("21", "27")},
                dotnet="10.0.11", sha256=hashes, rustc=output("rustc", "--version"),
                cc=output(os.environ.get("CC", "cc"), "--version").splitlines()[0])


if __name__ == "__main__":
    import json
    metadata = capture()
    path = Path("records") / metadata["host"] / "provenance.json"
    path.parent.mkdir(exist_ok=True)
    with path.open("x", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
        f.write("\n")
    print(path.parent.resolve())
