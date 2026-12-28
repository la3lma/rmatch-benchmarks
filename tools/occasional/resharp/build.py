"""Build the three archived RE# adapters and the separate Matomo adapter."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
SDK = "10.0.400"
SDK_RUNTIME = "10.0.11"
ENGINE = "1.0.6"
RUNTIMES = json.loads((HERE / "runtimes.json").read_bytes())
# https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/10.0/releases.json
SDK_ARCHIVES = {
    "linux-x64": "1033977dd837150e0814cf0c5d5b17ceb63925fda7ba2158b47258a4bd7c048cf82eac3bc1166f3146f53124a3f5fba09db1de1260d2ce96399860303b404b48",
    "osx-arm64": "e440e9a58d4ff7741c8342ac3e086fa9ee2dadc25e01c0449a88317a74cfbd63625b8092c3b2a131ae14b16ab3401e9cc470e578e4c65a72a0b5786bd2308cde",
}
# Bytes of the dependencies actually loaded in the December 28 sweep.
ASSEMBLIES = {
    "FSharp.Core.dll": "81c56f4c12ce7c1c415f7751361c31ea59a1e2e1364f1a17a8ba7dae19788821",
    "Resharp.Runtime.dll": "6a78fac6bb9a916f211c81ae46313e43cbc0cf717d403cea7c9b7252dbd7ac02",
    "Resharp.dll": "c75a46eb8eacfc2ba9084546fcb5e723659b5a8bd5c544656704aeed22971293",
}
PROJECTS = {name: HERE / name / "Driver.csproj" for name in ("driver", "group", "overlap")}
PROJECTS["matomo"] = HERE.parent / "MatomoResharp" / "MatomoResharp.csproj"


def host():
    return {("Darwin", "arm64"): "apple", ("Linux", "x86_64"): "linux"}[
        platform.system(), platform.machine()]


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def install(work):
    """Optional user-local installation into a new directory. No shell profile edits."""
    target = work / "sdk"
    if target.exists():
        raise FileExistsError(f"{target} exists. Reuse it without --install-sdk.")
    rid = "osx-arm64" if host() == "apple" else "linux-x64"
    url = f"https://builds.dotnet.microsoft.com/dotnet/Sdk/{SDK}/dotnet-sdk-{SDK}-{rid}.tar.gz"
    _download(target, url, SDK_ARCHIVES[rid])


def fsharp_feed():
    """Keep the original managed package independent of the SDK distribution."""
    feed = HERE / "feed"
    expected = "873cd56a60c7516c9173b8d975752be7bb7076a93abd4323f2c201d52bc6b9a7"
    if digest(feed / "FSharp.Core.10.1.400.nupkg") != expected:
        raise ValueError("Unexpected FSharp.Core package")
    return feed


def source_identity():
    sources = {}
    for name, project in PROJECTS.items():
        for path in (project, project.with_name("Program.cs"), project.with_name("packages.lock.json")):
            sources[f"{name}/{path.name}"] = digest(path)
    return {"sdk": SDK, "sources": sources, "builder": digest(Path(__file__))}


def fetch_archive(url, archive, sha512):
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3",
                    "--max-time", "600", "-o", archive, url], check=True)
    if digest(archive, "sha512") != sha512:
        raise ValueError("Unexpected .NET archive. Nothing was extracted.")


def _download(target, url, sha512):
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp) / "sdk.tar.gz"
        fetch_archive(url, archive, sha512)
        stage = Path(tmp) / "extracted"
        stage.mkdir()
        subprocess.run(["tar", "-xzf", archive, "-C", stage], check=True)
        stage.rename(target)


def runtime(work, version, *, fetch=False):
    """Use a dedicated host and one exact shared framework per requested version."""
    rid = "osx-arm64" if host() == "apple" else "linux-x64"
    target = work / "runtimes" / version
    if fetch and not target.exists():
        target.parent.mkdir(exist_ok=True)
        url = (f"https://builds.dotnet.microsoft.com/dotnet/Runtime/{version}/"
               f"dotnet-runtime-{version}-{rid}.tar.gz")
        _download(target, url, RUNTIMES[version][rid])
    cmd = target / "dotnet"
    if not cmd.is_file():
        raise FileNotFoundError(f"Prepare .NET {version} first")
    frameworks = subprocess.check_output([cmd, "--list-runtimes"], text=True).splitlines()
    if len(frameworks) != 1 or not frameworks[0].startswith(f"Microsoft.NETCore.App {version} ["):
        raise ValueError(f"Expected exactly .NET {version} in {target}, got {frameworks}")
    return cmd


def dotnet(work):
    local = work / "sdk/dotnet"
    cmd = str(local) if local.is_file() else shutil.which("dotnet")
    if not cmd:
        raise FileNotFoundError("Use prepare --install-sdk or put the pinned SDK on PATH")
    versions = subprocess.check_output([cmd, "--list-sdks"], text=True).splitlines()
    prefix = SDK + " ["
    paths = [Path(v[len(prefix):-1]) / SDK for v in versions if v.startswith(prefix)]
    if len(paths) != 1:
        raise ValueError(f"Requires .NET SDK {SDK}. Use prepare --install-sdk.")
    runtimes = subprocess.check_output([cmd, "--list-runtimes"], text=True)
    if not any(v.startswith(f"Microsoft.NETCore.App {SDK_RUNTIME} [") for v in runtimes.splitlines()):
        raise ValueError(f"Missing .NET runtime {SDK_RUNTIME}")
    return cmd, paths[0]


def binaries(work):
    """A missing or changed library is never silently substituted."""
    result = {}
    for name, project in PROJECTS.items():
        folder = work / "bench" / name
        for lib, sha in ASSEMBLIES.items():
            if digest(folder / lib) != sha:
                raise ValueError(f"Different engine assembly in {name}/{lib}")
        for suffix in (".dll", ".deps.json", ".runtimeconfig.json"):
            path = folder / (project.stem + suffix)
            result[f"{name}/{path.name}"] = digest(path)
    return {**ASSEMBLIES, **result}


def build(work):
    cmd, _ = dotnet(work)
    # NuGet.org and the SDK ship different FSharp.Core builds with the same
    # version. Select the source by package ID and still require the lock file.
    env = dict(os.environ, DOTNET_CLI_HOME=str(work / "cli"), NUGET_PACKAGES=str(work / "packages"),
               NUGET_HTTP_CACHE_PATH=str(work / "http"), DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_NOLOGO="1")
    builder = work / "builder"
    builder.mkdir(exist_ok=True)
    (builder / "global.json").write_text(json.dumps({"sdk": {"version": SDK, "rollForward": "disable"}}))
    config = ET.fromstring("""<configuration>
      <packageSources><clear/><add key="sdk"/><add key="nuget.org" value="https://api.nuget.org/v3/index.json"/></packageSources>
      <packageSourceMapping>
        <packageSource key="sdk"><package pattern="FSharp.Core"/></packageSource>
        <packageSource key="nuget.org"><package pattern="Resharp"/></packageSource>
      </packageSourceMapping>
    </configuration>""")
    config.find("packageSources/add").set("value", str(fsharp_feed()))
    nuget = builder / "NuGet.Config"
    ET.ElementTree(config).write(nuget, encoding="utf-8")
    for name, project in PROJECTS.items():
        artifacts = work / "artifacts" / name
        common = [project, "--artifacts-path", artifacts, "--disable-build-servers"]
        subprocess.run([cmd, "restore", *common, "--locked-mode", "--configfile", nuget],
                       cwd=builder, env=env, check=True)
        subprocess.run([cmd, "build", *common, "-c", "Release", "--no-restore",
                        "-p:IncludeSourceRevisionInInformationalVersion=false",
                        "--output", work / "bench" / name], cwd=builder, env=env, check=True)
    manifest = binaries(work)
    subprocess.run([sys.executable, PROJECTS["matomo"].with_name("smoke.py"),
                    work / "bench/matomo/MatomoResharp.dll", "--dotnet", cmd, "--runtime", SDK_RUNTIME],
                   cwd=builder, env=env, check=True)
    record = {**source_identity(), "binaries": manifest}
    (work / "binaries.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
