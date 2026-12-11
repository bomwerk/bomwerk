#!/usr/bin/env python3
"""Run a cross-toolchain build under `bomwerk observe` and check it is recorded.

Usage: run_observe_cross_case.py <bomwerk-binary> <shim-binary>

A firmware build calls its compiler by a prefixed name (`arm-none-eabi-gcc`),
and before T138 observe wrapped only the bare names, so such a build left no
record and `trim` judged the firmware's libraries from whatever else the trace
held. This drives the real mechanism end to end: observe discovers the
prefixed tools on PATH, shims them, the build calls them by name, and the
records come out under the name the build used.

No cross toolchain is needed. A temp `toolbin/` holds `arm-none-eabi-gcc` and
`arm-none-eabi-ar` scripts that exec the host `cc` and `ar` by ABSOLUTE path:
calling them by name would go through observe's own `cc`/`ar` shims and record
a second, misleading invocation. The scripts make the test portable to every
CI host (Linux and macOS) while exercising exactly the part that changed:
discovery, shimming and the recorded tool name.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CROSS_PREFIX = "arm-none-eabi-"

BUILD_SCRIPT = f"""#!/bin/sh
set -e
{CROSS_PREFIX}gcc -c lib/greet.c -o greet.o
{CROSS_PREFIX}ar rcs libgreet.a greet.o
{CROSS_PREFIX}gcc hello.c libgreet.a -o hello
"""

GREET_SOURCE = "int greet(void) { return 0; }\n"
HELLO_SOURCE = "int greet(void);\nint main(void) { return greet(); }\n"


def fail(message):
    print(f"observe cross case FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def run(command, cwd, env, phase):
    """Run one phase, echoing its output so a CI failure is readable."""
    completed = subprocess.run(command, cwd=str(cwd), env=env, capture_output=True, text=True)
    print(f"=== {phase}: {' '.join(str(part) for part in command)} ===")
    print(f"--- exit {completed.returncode} ---")
    if completed.stdout:
        print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    return completed


def write_wrapper(path, real_tool):
    path.write_text(f'#!/bin/sh\nexec "{real_tool}" "$@"\n')
    path.chmod(0o755)


def main():
    if len(sys.argv) != 3:
        fail(f"usage: {Path(sys.argv[0]).name} <bomwerk> <shim>")
    bomwerk_binary = Path(sys.argv[1]).resolve()
    shim_binary = Path(sys.argv[2]).resolve()

    host_cc = shutil.which("cc")
    host_ar = shutil.which("ar")
    if host_cc is None or host_ar is None:
        fail("this case needs a host `cc` and `ar` on PATH")

    with tempfile.TemporaryDirectory(prefix="bomwerk_observe_cross_") as temporary_root:
        workspace = Path(temporary_root).resolve()
        toolbin = workspace / "toolbin"
        toolbin.mkdir()
        write_wrapper(toolbin / f"{CROSS_PREFIX}gcc", host_cc)
        write_wrapper(toolbin / f"{CROSS_PREFIX}ar", host_ar)

        source_directory = workspace / "src"
        (source_directory / "lib").mkdir(parents=True)
        (source_directory / "lib" / "greet.c").write_text(GREET_SOURCE)
        (source_directory / "hello.c").write_text(HELLO_SOURCE)
        (source_directory / "build.sh").write_text(BUILD_SCRIPT)
        trace_path = workspace / "trace.jsonl"

        environment = dict(os.environ)
        environment["BOMWERK_SHIM_BINARY"] = str(shim_binary)
        environment["PATH"] = str(toolbin) + os.pathsep + environment.get("PATH", "")
        environment.pop("BOMWERK_TRACE", None)

        build = run(
            [bomwerk_binary, "observe", "--trace", str(trace_path), "--", "/bin/sh", "build.sh"],
            cwd=source_directory, env=environment, phase="cross build under observe",
        )
        if build.returncode != 0:
            fail(f"cross build under observe exited {build.returncode}, expected 0 (clean)")

        records = [
            json.loads(line)
            for line in trace_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        tools = sorted(record["tool"] for record in records)
        print(f"=== recorded tools: {tools} ===")

        # Exactly the three build steps under their cross names. The host
        # driver behind the stand-in may also run its own linker by name
        # (collect2 searching PATH for `ld`), which observe records honestly,
        # so linker records are allowed; any other tool is not.
        cross_tools = sorted(tool for tool in tools if tool.startswith(CROSS_PREFIX))
        expected_tools = sorted(
            [f"{CROSS_PREFIX}gcc", f"{CROSS_PREFIX}gcc", f"{CROSS_PREFIX}ar"]
        )
        if cross_tools != expected_tools:
            fail(f"recorded {cross_tools}, expected exactly {expected_tools}")
        unexpected = [
            tool for tool in tools
            if not tool.startswith(CROSS_PREFIX) and not tool.split("-")[-1].startswith("ld")
        ]
        if unexpected:
            fail(f"recorded tools the build never called by name: {unexpected}")

        compile_records = [
            record for record in records
            if record["tool"] == f"{CROSS_PREFIX}gcc" and "-c" in record["argv"]
        ]
        if len(compile_records) != 1 or "lib/greet.c" not in compile_records[0]["argv"]:
            fail(f"no {CROSS_PREFIX}gcc compile of lib/greet.c was recorded")

        shim_directory = source_directory / ".bomwerk" / "shims"
        cross_shim = shim_directory / f"{CROSS_PREFIX}gcc"
        if not cross_shim.exists():
            fail(f"no {cross_shim.name} shim was created in {shim_directory}")
        sidecar = shim_directory / f"{CROSS_PREFIX}gcc.real"
        if not sidecar.is_file():
            fail(f"no {sidecar.name} sidecar beside the shim")
        if sidecar.read_text().strip() != str(toolbin / f"{CROSS_PREFIX}gcc"):
            fail(f"{sidecar.name} names {sidecar.read_text().strip()}, not the toolbin tool")

        if not (source_directory / "hello").is_file():
            fail("the build reported success but wrote no hello binary")

    print("observe cross case passed")


if __name__ == "__main__":
    main()
