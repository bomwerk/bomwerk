# Warning codes

Every warning bomwerk raises carries a stable, permanent id like `BW-CORE-004`: this is
the full list Community can produce, generated from `core::WarningCode` in
`src/core/warning_code.cpp`. `tests/python/test_warning_codes_reference.py` checks this
file against that source on every change, so it cannot drift silently.

An id's meaning never changes once shipped, and an id is never reused for a different
cause, even after the cause it names becomes unreachable. The numbering has gaps on
purpose (for example `BW-VULN-007` is missing): a composed build can register its own
codes alongside these without ever colliding with one, so a gap here is a code owned
by something other than this Community build, not a mistake in this table.

Two ids are not in the table because they are not something you would ever suppress:
`BW-EXT-000` is a fallback used only if a caller misuses the lookup API directly, and
`BW-UNKNOWN` is a defensive fallback the compiler-checked switch in
`warning_code.cpp` guarantees is unreachable.

## Finding out which codes your repository actually triggers

The table below is everything bomwerk *can* raise; a given repository usually
triggers only a handful. Ask bomwerk directly instead of guessing from this list:

```bash
bomwerk scan . --warnings warnings.json --quiet
```

Each entry in `warnings.json` looks like this:

```json
{
  "code": "BW-CORE-004",
  "ecosystem": "npm",
  "message": "manifest declares ranges only, no lockfile alongside it",
  "count": 3,
  "suppressed": false,
  "affected_paths": ["frontend/package.json", "tools/package.json"]
}
```

`count` collapses every occurrence of the same `(code, ecosystem)` pair into one
entry, so a lockfile-wide issue is one line, not hundreds. Copy the `code` (and,
to scope it to one ecosystem, append `:` and the `ecosystem` value) straight into
`bomwerk.toml`'s `[warnings] suppress` list, documented in the
[README's Configuration section](../README.md#configuration).

## Suppressing a code

```toml
[warnings]
suppress = ["BW-CORE-004:npm", "BW-GIT-004"]
```

- `"BW-CORE-004:npm"` suppresses that cause only when it fires for the `npm`
  ecosystem; the same cause still counts toward the exit code for every other
  ecosystem.
- `"BW-GIT-004"` (no `:ecosystem` suffix) suppresses that cause everywhere it
  fires.

Suppressing a code never removes it from any artifact: it still appears on the
console, in `--warnings`, and with `"suppressed": true` in the manifest above.
The only thing suppression changes is whether that occurrence counts toward
`--fail-on warnings` (the default `--fail-on` policy), so a repository you have
already reviewed and accepted stops failing your pipeline over a cause you
cannot fix.

## All codes

### Manifest and lockfile parsing, file walking, purls

| Code | Meaning |
| --- | --- |
| `BW-CORE-001` | Nesting exceeds the JSON depth limit |
| `BW-CORE-002` | File is not valid JSON |
| `BW-CORE-003` | File is not valid TOML |
| `BW-CORE-004` | Manifest declares ranges only, no lockfile alongside it |
| `BW-CORE-005` | A real lockfile was found with no parser for it yet |
| `BW-CORE-006` | Package/dependency count budget reached |
| `BW-CORE-007` | Manifest/lockfile file count budget reached |
| `BW-CORE-008` | File exceeds its byte budget |
| `BW-CORE-009` | File could not be read |
| `BW-CORE-010` | An assembled component purl failed validation |
| `BW-CORE-011` | Entries without a resolvable name/version were skipped |
| `BW-CORE-012` | An entry had an unreadable shape and was skipped |
| `BW-CORE-013` | A recognized lockfile's format/version is not supported |
| `BW-CORE-014` | The manifest's own component lacks enough identity to emit |
| `BW-CORE-015` | A name or version depends on an unresolved variable |
| `BW-CORE-016` | A dependency declaration has no name, repository or URL |
| `BW-CORE-017` | A dependency is not pinned to a resolved reference |
| `BW-CORE-018` | A directory or linked file could not be read |
| `BW-CORE-019` | A skipped build-output directory holds a recognized manifest |
| `BW-CORE-020` | A supplied purl is malformed |
| `BW-CORE-021` | A --manifest-list/--exclude-list file is unreadable |
| `BW-CORE-022` | A --manifest-list/--exclude-list file is empty |

### `bomwerk.toml` validation

| Code | Meaning |
| --- | --- |
| `BW-CONFIG-001` | Config file is not valid TOML |
| `BW-CONFIG-002` | Config file could not be read |
| `BW-CONFIG-003` | Config file exceeds its size cap |
| `BW-CONFIG-004` | A config key has the wrong value type |
| `BW-CONFIG-005` | A config array entry is invalid or unsafe |
| `BW-CONFIG-006` | Config names an unknown key |
| `BW-CONFIG-007` | Config names an unknown table |
| `BW-CONFIG-008` | A top-level config key is not a table |
| `BW-CONFIG-009` | A config value does not match its expected format |
| `BW-CONFIG-010` | Config uses a key that has been removed |
| `BW-CONFIG-011` | Config carries a secret directly instead of by reference |
| `BW-CONFIG-012` | A config section is missing required keys and stays unconfigured |
| `BW-CONFIG-013` | A config/metadata file could not be written |

### Git metadata (`.gitmodules`, `.git/config`)

| Code | Meaning |
| --- | --- |
| `BW-GIT-001` | A .git config file has an invalid structure |
| `BW-GIT-002` | A submodule entry has no path |
| `BW-GIT-003` | A submodule entry has an unsafe path |
| `BW-GIT-004` | A submodule is not initialized |
| `BW-GIT-005` | A submodule's url is missing or cannot be resolved |
| `BW-GIT-006` | A submodule's commit was read from the superproject index |
| `BW-GIT-007` | The git index could not be read |

### `observe` (build-trace capture)

| Code | Meaning |
| --- | --- |
| `BW-OBSERVE-001` | No build trace file was written |
| `BW-OBSERVE-002` | Trace lines were unreadable and were dropped |
| `BW-OBSERVE-003` | The trace exceeds its line limit |
| `BW-OBSERVE-004` | The trace could not be rewritten in canonical order |
| `BW-OBSERVE-005` | The shim binary was not found or not executable |
| `BW-OBSERVE-006` | The shim directory could not be created |
| `BW-OBSERVE-007` | A tool shim could not be created or recorded |
| `BW-OBSERVE-008` | No compiler, linker or archiver was found on PATH |
| `BW-OBSERVE-009` | The trace holds no compiler invocations naming a source file |
| `BW-OBSERVE-010` | Observed compile/link evidence lies outside the scan root |
| `BW-OBSERVE-011` | A compile/link argument was a response file bomwerk does not open |
| `BW-OBSERVE-012` | A link argument did not resolve to a file bomwerk observed |
| `BW-OBSERVE-013` | An auto-detected build trace could not be applied |
| `BW-OBSERVE-014` | A build trace judged zero components as used |
| `BW-OBSERVE-015` | The build trace does not cover the build; nothing was judged unused |

### `binscan` (ELF/`ar` reader)

| Code | Meaning |
| --- | --- |
| `BW-BINSCAN-001` | A binary artifact could not be read |
| `BW-BINSCAN-002` | A binary artifact exceeds its size cap |
| `BW-BINSCAN-003` | A binary artifact has a malformed ELF/ar header |
| `BW-BINSCAN-004` | Binary-level dependency evidence is partial for this run |

### Fingerprint corpus (`scan --fingerprint-index`)

| Code | Meaning |
| --- | --- |
| `BW-FINGERPRINT-001` | The fingerprint corpus index could not be read |
| `BW-FINGERPRINT-002` | The fingerprint corpus index uses an unsupported schema version |
| `BW-FINGERPRINT-003` | Fingerprint corpus index entries were skipped |
| `BW-FINGERPRINT-004` | The fingerprint corpus and a declared version disagree |
| `BW-FINGERPRINT-005` | A fingerprint match had no component to enrich |
| `BW-FINGERPRINT-006` | The fingerprint matcher stopped at its file budget |

These only occur when you pass `--fingerprint-index`; without it no corpus is
read and none of them can fire. `BW-FINGERPRINT-001` and `-002` mean the index
was rejected whole and the scan continued without it, so the SBOM is complete
but carries no fingerprint evidence. `BW-FINGERPRINT-004` is the interesting
one: the corpus says a vendored directory holds one version and a manifest or a
version header says another. bomwerk keeps what the project declared and
records both, because a disagreement is a finding, not a defect in either
source.

### Vendored C/C++ (the vendored-source heuristic)

| Code | Meaning |
| --- | --- |
| `BW-VENDORED-001` | A vendoring record and the library's own files state different versions |

A vendoring record is a note beside copied-in code, such as Godot's
`thirdparty/README.md` or a `README.chromium`. It says which upstream release
the copy came from. When it names a different release than the library's own
version header or `CMakeLists.txt`, the record has usually gone stale. bomwerk
reports the library's version, keeps both as evidence, and names both files
and both values in the warning. See [vendored versions](vendored-versions.md).

### SBOM readers (`trim`, `binscan` re-reading a CycloneDX/SPDX document)

| Code | Meaning |
| --- | --- |
| `BW-SBOM-001` | An SBOM document could not be read |
| `BW-SBOM-002` | An SBOM document is not in the expected/recognized format |
| `BW-SBOM-003` | An SBOM component entry was skipped |

### Output writers

| Code | Meaning |
| --- | --- |
| `BW-OUTPUT-001` | A --report-config field is invalid |

### Vulnerability matching (OSV/NVD clients, license-fallback enrichment, HTTP transport)

| Code | Meaning |
| --- | --- |
| `BW-VULN-001` | The vulnerability cache could not be opened |
| `BW-VULN-002` | A request targeted a non-allowlisted endpoint and was refused |
| `BW-VULN-003` | An HTTP request failed |
| `BW-VULN-004` | An HTTP request returned an unexpected status |
| `BW-VULN-005` | A feed response was malformed |
| `BW-VULN-006` | Vulnerability match coverage is incomplete for this run |
| `BW-VULN-008` | License-fallback enrichment is incomplete for this run |

## Informational codes (`BW-GIT-006`)

Almost every code means the run is degraded: it counts toward exit code 1 unless you
suppress it. An informational code does not. It describes a result that is complete and
exact, and tells you how it was obtained. It is still printed (at info level), written to
`--warnings` and shown in the HTML report, so nothing about it is hidden; it simply never
fails a build on its own. Which codes are informational is a maintainer decision, recorded
in `src/core/warning_code.cpp`, and today there is one.

`BW-GIT-006` fires for a submodule that was never checked out, the shape every default CI
clone has (`actions/checkout` does not fetch submodules unless asked). bomwerk reads the
commit the superproject pins for it from `.git/index`, where git records it as a gitlink
entry: the exact commit `git submodule update` would check out. The purl carries that
commit (`pkg:github/openssl/openssl@<commit>`) at High confidence, the same as a
checked-out HEAD, because the identity is exact; only the submodule's own files are
absent, which matters only if you meant to scan inside it with
`--include-submodule-contents`. Without a readable index (an exported tree with no `.git`,
or an index bomwerk refuses), the submodule stays unversioned and `BW-GIT-004` fires as
before; `BW-GIT-007` then says why the index did not help. bomwerk refuses an index
rather than guess when it is a split index (`core.splitIndex`), a sparse index (`index.sparse`), an unknown version, over
128 MiB, or structurally inconsistent. Index versions 2, 3 and 4, and SHA-1 and SHA-256
repositories, are read.

## Unresolved build variables (`BW-CORE-015`)

CMake `${NAME}`, MSBuild `$(Name)` and Maven `${name}` are resolved by the build
system at configure time, so a manifest can name a dependency, or pin its
version, with text that only means something once the build runs. bomwerk never
runs a build, so it expands what the scanned tree itself defines and leaves out
the rest. A purl never contains an unexpanded variable.

What is read, by ecosystem:

| Ecosystem | Variables expanded from |
| --- | --- |
| CMake | `set(<name> <value>)` in any CMake file of the tree, including in a different file than the declaration |
| NuGet | the project's own `<PropertyGroup>`, every `Directory.Build.props` and `Directory.Packages.props` above it, whatever those import from inside the scan root, and the root's `eng/Versions.props` and `eng/Version.Details.props` |
| Maven | the pom's own `<properties>`, `project.version`, `project.groupId`, `project.artifactId` and the `project.parent.*` pseudo-properties, one level deep |

A variable defined more than once with different values is ambiguous and is
never expanded, so a version is never taken from the wrong file. In CMake a
`function()` or `macro()` parameter, a `foreach()` variable and a `set()` of a
list count as ambiguous too. Nothing is evaluated: CMake `if()`, `string()` and
`list()`, MSBuild `Condition` attributes and property functions, and anything
needing a parent pom in another file stay unresolved.

What happens to a dependency that still carries a variable:

| Unresolved part | Result |
| --- | --- |
| The name, with no literal repository to name it instead | The dependency is dropped |
| The version, a CMake repository, URL or `URL_HASH` | The field is left out, and the component stays at low confidence |
| A Maven `groupId` or `artifactId` | The dependency is dropped |
| A Maven pom's own `groupId`, `artifactId` or `version` | The pom's own component is skipped (`BW-CORE-014`) |

Each case raises `BW-CORE-015` with the file and line in the message. A
component kept without a version has no purl version to match against a
vulnerability feed, so the coverage summary counts it as `unversioned-purl`.

## Unreadable directories (`BW-CORE-018`)

The file walk reads one directory at a time, so how deeply a repository is nested does not
matter. When a directory cannot be opened, or reading it fails part way, bomwerk names it in a
`BW-CORE-018` warning, carries on with every other directory and exits 1: manifests below the
named directory may be missing from the SBOM. Fix the permissions and scan again, or leave the
directory out on purpose with `[scan] exclude` in `bomwerk.toml`. A symbolic link to a
directory is never followed, and the built-in and `--exclude-list` directories are never opened
for indexing.

A symbolic link that bomwerk may not follow, because it points into a directory it cannot
read, is named with the same code, since a manifest may sit behind it. A link that leads
nowhere (to a missing path, or round to itself) holds nothing and is not reported.
