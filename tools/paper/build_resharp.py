"""Build the paper adapter with pinned dependencies from the RC2 harness."""
from pathlib import Path
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "occasional" / "resharp"))
import build as pinned


def build(work):
    work = work.resolve()
    cmd, _ = pinned.dotnet(work)
    project = HERE / "resharp" / "Driver.csproj"
    reference = pinned.PROJECTS["driver"]
    for path in [project, project.with_name("packages.lock.json")]:
        if pinned.digest(path) != pinned.digest(reference.with_name(path.name)):
            raise ValueError("Expected RC2 dependency versions")
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, DOTNET_CLI_HOME=str(work / "cli"), NUGET_PACKAGES=str(work / "packages"),
               NUGET_HTTP_CACHE_PATH=str(work / "http"), DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
    config = ET.fromstring("""<configuration>
      <packageSources><clear/><add key="sdk"/><add key="nuget.org" value="https://api.nuget.org/v3/index.json"/> </packageSources>
      <packageSourceMapping>
        <packageSource key="sdk"><package pattern="FSharp.Core"/></packageSource>
        <packageSource key="nuget.org"><package pattern="Resharp"/></packageSource>
      </packageSourceMapping>
    </configuration>""")
    config.find("packageSources/add").set("value", str(pinned.fsharp_feed()))
    nuget = work / "NuGet.Config"
    ET.ElementTree(config).write(nuget, encoding="utf-8")
    (work / "global.json").write_text('{"sdk":{"version":"10.0.400","rollForward":"disable"}}')
    opt = [project, "--artifacts-path", work / "obj", "--disable-build-servers"]
    subprocess.run([cmd, "restore", *opt, "--locked-mode", "--configfile", nuget], env=env, cwd=work, check=True)
    subprocess.run([cmd, "build", *opt, "-c", "Release", "--no-restore",
                    "-p:IncludeSourceRevisionInInformationalVersion=false", "--output", work / "bin"],
                   env=env, cwd=work, check=True)
    for file, sha in pinned.ASSEMBLIES.items():
        if pinned.digest(work / "bin" / file) != sha:
            raise ValueError(f"Unexpected engine assembly {file}")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
