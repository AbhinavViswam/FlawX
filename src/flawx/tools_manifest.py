"""Pinned tool release manifest with human-confirmed SHA-256 checksums. Task: FX-088 (ADR-024)."""

from __future__ import annotations

import platform
from dataclasses import dataclass
from typing import Literal

ArchiveType = Literal["zip", "tar.gz", "binary"]

ZAP_IMAGE_REF = (
    "zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
)


@dataclass(frozen=True)
class PlatformArtifact:
    url: str
    sha256: str
    archive_type: ArchiveType
    binary_path: str  # relative path of executable inside extracted archive (or target filename)


@dataclass(frozen=True)
class ToolManifest:
    name: str
    version: str
    artifacts: dict[tuple[str, str], PlatformArtifact]


def current_platform() -> tuple[str, str]:
    """Normalize current `(os, arch)` to manifest keys: e.g. `('windows', 'amd64')`."""
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        os_key = "windows"
    elif sys_name == "darwin":
        os_key = "darwin"
    else:
        os_key = "linux"

    mach = platform.machine().lower()
    if mach in {"amd64", "x86_64", "x64"}:
        arch_key = "amd64"
    elif mach in {"arm64", "aarch64"}:
        arch_key = "arm64"
    else:
        arch_key = mach
    return os_key, arch_key


MANIFEST: dict[str, ToolManifest] = {
    "opengrep": ToolManifest(
        name="opengrep",
        version="2.1.0",
        artifacts={
            ("windows", "amd64"): PlatformArtifact(
                url="https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_windows_x86.zip",
                sha256="de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab",
                archive_type="zip",
                binary_path="opengrep.exe",
            ),
            ("linux", "amd64"): PlatformArtifact(
                url="https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
                sha256="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974",
                archive_type="binary",
                binary_path="opengrep",
            ),
            ("linux", "arm64"): PlatformArtifact(
                url="https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_aarch64",
                sha256="3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092",
                archive_type="binary",
                binary_path="opengrep",
            ),
            ("darwin", "amd64"): PlatformArtifact(
                url="https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_x86",
                sha256="4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da",
                archive_type="binary",
                binary_path="opengrep",
            ),
            ("darwin", "arm64"): PlatformArtifact(
                url="https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_arm64",
                sha256="0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd",
                archive_type="binary",
                binary_path="opengrep",
            ),
        },
    ),
    "gitleaks": ToolManifest(
        name="gitleaks",
        version="8.30.1",
        artifacts={
            ("windows", "amd64"): PlatformArtifact(
                url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
                sha256="d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
                archive_type="zip",
                binary_path="gitleaks.exe",
            ),
            ("linux", "amd64"): PlatformArtifact(
                url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
                sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                archive_type="tar.gz",
                binary_path="gitleaks",
            ),
            ("linux", "arm64"): PlatformArtifact(
                url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
                sha256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
                archive_type="tar.gz",
                binary_path="gitleaks",
            ),
            ("darwin", "amd64"): PlatformArtifact(
                url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz",
                sha256="dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
                archive_type="tar.gz",
                binary_path="gitleaks",
            ),
            ("darwin", "arm64"): PlatformArtifact(
                url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz",
                sha256="b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
                archive_type="tar.gz",
                binary_path="gitleaks",
            ),
        },
    ),
    "trivy": ToolManifest(
        name="trivy",
        version="0.77.0",
        artifacts={
            ("windows", "amd64"): PlatformArtifact(
                url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip",
                sha256="a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
                archive_type="zip",
                binary_path="trivy.exe",
            ),
            ("linux", "amd64"): PlatformArtifact(
                url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
                sha256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
                archive_type="tar.gz",
                binary_path="trivy",
            ),
            ("linux", "arm64"): PlatformArtifact(
                url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz",
                sha256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
                archive_type="tar.gz",
                binary_path="trivy",
            ),
            ("darwin", "amd64"): PlatformArtifact(
                url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-64bit.tar.gz",
                sha256="80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
                archive_type="tar.gz",
                binary_path="trivy",
            ),
            ("darwin", "arm64"): PlatformArtifact(
                url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz",
                sha256="83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
                archive_type="tar.gz",
                binary_path="trivy",
            ),
        },
    ),
    "nuclei": ToolManifest(
        name="nuclei",
        version="3.11.1",
        artifacts={
            ("windows", "amd64"): PlatformArtifact(
                url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip",
                sha256="bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2",
                archive_type="zip",
                binary_path="nuclei.exe",
            ),
            ("linux", "amd64"): PlatformArtifact(
                url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip",
                sha256="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
                archive_type="zip",
                binary_path="nuclei",
            ),
            ("linux", "arm64"): PlatformArtifact(
                url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_arm64.zip",
                sha256="8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07",
                archive_type="zip",
                binary_path="nuclei",
            ),
            ("darwin", "amd64"): PlatformArtifact(
                url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_amd64.zip",
                sha256="75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a",
                archive_type="zip",
                binary_path="nuclei",
            ),
            ("darwin", "arm64"): PlatformArtifact(
                url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_arm64.zip",
                sha256="7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0",
                archive_type="zip",
                binary_path="nuclei",
            ),
        },
    ),
    "osv": ToolManifest(
        name="osv",
        version="2.7.1",
        artifacts={
            ("windows", "amd64"): PlatformArtifact(
                url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe",
                sha256="7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
                archive_type="binary",
                binary_path="osv-scanner.exe",
            ),
            ("linux", "amd64"): PlatformArtifact(
                url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
                sha256="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
                archive_type="binary",
                binary_path="osv-scanner",
            ),
            ("linux", "arm64"): PlatformArtifact(
                url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64",
                sha256="983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
                archive_type="binary",
                binary_path="osv-scanner",
            ),
            ("darwin", "amd64"): PlatformArtifact(
                url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_amd64",
                sha256="b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
                archive_type="binary",
                binary_path="osv-scanner",
            ),
            ("darwin", "arm64"): PlatformArtifact(
                url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_arm64",
                sha256="b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
                archive_type="binary",
                binary_path="osv-scanner",
            ),
        },
    ),
}
