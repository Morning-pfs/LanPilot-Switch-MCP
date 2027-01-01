"""Build two onedir distributions. Run via build_release_bundles.ps1."""

import tomllib
from pathlib import Path

from PyInstaller.utils.hooks import copy_metadata
from PyInstaller.utils.win32 import versioninfo as vi

scripts = Path(SPECPATH)
src = scripts.parent / "src"
manifest = str(scripts / "LanPilot-Agent.manifest")
icon = str(src / "lanpilot_switch/assets/lanpilot.ico")
languages = [(str(src / "lanpilot_switch/locales/*.json"), "lanpilot_switch/locales")]
assets = [(str(src / "lanpilot_switch/assets/*"), "lanpilot_switch/assets")]
exclude = ["pytest", "_pytest", "jsonschema.benchmarks", "setuptools", "ruff", "IPython", "pip", "numpy"]


version = tomllib.loads((scripts.parent / "pyproject.toml").read_text("utf8"))["project"]["version"]
numbers = (*map(int, version.split(".")), 0)


def launcher(graph, archive, name, console):
    info = vi.VSVersionInfo(
        ffi=vi.FixedFileInfo(filevers=numbers, prodvers=numbers),
        kids=[
            vi.StringFileInfo(
                [
                    vi.StringTable(
                        "040904B0",
                        [
                            vi.StringStruct("FileDescription", name),
                            vi.StringStruct("FileVersion", version),
                            vi.StringStruct("OriginalFilename", name + ".exe"),
                            vi.StringStruct("ProductName", "LanPilot Switch"),
                            vi.StringStruct("ProductVersion", version),
                        ],
                    )
                ]
            ),
            vi.VarFileInfo([vi.VarStruct("Translation", [1033, 1200])]),
        ],
    )
    return EXE(
        archive,
        graph.scripts,
        [],
        exclude_binaries=True,
        name=name,
        version=info,
        icon=icon,
        console=console,
        manifest=None if console else manifest,
        upx=False,
        strip=False,
    )


agent = Analysis(
    [str(src / "lanpilot_switch/agent/app.py")],
    pathex=[str(src)],
    datas=languages + assets,
    hiddenimports=[
        "comtypes.gen.UIAutomationClient",
        "comtypes.gen.stdole",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols.http.h11_impl",
        "anyio._backends._asyncio",
        "mss.windows.gdi",
    ],
    excludes=[*exclude, "lanpilot_switch.client", "mcp", "httpx"],
)
agent_exe = launcher(agent, PYZ(agent.pure), "LanPilot-Agent", False)
COLLECT(agent_exe, agent.binaries, agent.datas, name="Agent", upx=False)

# Store common bytecode in _internal once. An ordinary PYZ is otherwise embedded in each EXE.
client = Analysis(
    [str(scripts / "client_entry.py")],
    pathex=[str(src)],
    datas=languages + assets + copy_metadata("mcp"),
    hiddenimports=["anyio._backends._asyncio", "mcp.server.fastmcp", "mcp.server.stdio"],
    excludes=[*exclude, "fastapi", "mss", "comtypes", "PIL", "lanpilot_switch.agent.server"],
    noarchive=True,
)
archive = PYZ(client.pure)
setup = launcher(client, archive, "LanPilot-Setup", False)
mcp = launcher(client, archive, "lanpilot-mcp", True)
cli = launcher(client, archive, "lanpilot", True)
runtime_data = [item for item in client.datas if "benchmarks" not in Path(item[0]).parts]
COLLECT(setup, mcp, cli, client.binaries, runtime_data, name="Client", upx=False)
