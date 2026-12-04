# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Find the module BOMs a Maven build wrote, for maven_merge.

The reactor POM names the modules: those under <modules> (or Maven 4's
<subprojects>), followed recursively. Maven 4 gives a pom-packaged POM
of a later model than 4.0.0 that carries neither list its direct
subdirectories holding a pom.xml, so discovery does too. Each module
whose build binds
cyclonedx-maven-plugin's makeBom leaves target/bom.json beside its POM.
A BOM the repository owning its module tracks, or one behind a symlink,
is not the build's output and is skipped with a warning.

A module only a profile lists may not have been built, and a pom-packaged
module that neither declares nor inherits a dependency has nothing to
scan; neither is required to write a BOM. Every other
module is, so a gap in the merged document is a gap in the build.
"""

from __future__ import annotations

import os
import subprocess
from collections import deque
from dataclasses import dataclass, field
from xml.etree import ElementTree
from xml.parsers import expat

from scripts.maven_version import contains

BOM = os.path.join("target", "bom.json")

# core.fsmonitor is forced off, since a repository's own configuration
# could otherwise name a program for git to run.
GIT = ("git", "-c", "core.fsmonitor=false")

# Variables that would point git at a repository other than the one
# owning the module.
GIT_ENVIRONMENT = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
)


def shown(value: str) -> str:
    """Escape workflow-command metacharacters, % first."""
    for raw, escaped in (("%", "%25"), ("\r", "%0D"), ("\n", "%0A")):
        value = value.replace(raw, escaped)
    return value


def warn(message: str) -> None:
    """Print a workflow warning."""
    print(f"::warning::{shown(message)}")


def in_repository(directory: str) -> bool:
    """Whether a .git entry lies at or above ``directory``."""
    current = os.path.abspath(directory)
    while True:
        if os.path.lexists(os.path.join(current, ".git")):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def git_tracked(module: str) -> bool | None:
    """Whether the repository owning ``module`` tracks its BOM.

    None means git could not answer: git is missing, or it refuses a
    repository it considers of dubious ownership. A module in no
    repository at all tracks nothing.
    """
    if not in_repository(module):
        return False
    environment = {
        key: value for key, value in os.environ.items() if key not in GIT_ENVIRONMENT
    }
    try:
        listed = subprocess.run(
            [*GIT, "-C", module, "ls-files", "-z", "--", BOM],
            capture_output=True,
            check=True,
            env=environment,
            timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(listed)


class ReactorError(Exception):
    """The reactor POM cannot be read or names a module it must not."""


@dataclass
class Discovery:
    """What the reactor's modules left behind.

    ``gaps`` lists each required module whose BOM did not merge: it
    wrote none, or its BOM was skipped as tracked or linked.
    """

    boms: list[str] = field(default_factory=lambda: list[str]())
    tracked: list[str] = field(default_factory=lambda: list[str]())
    linked: list[str] = field(default_factory=lambda: list[str]())
    missing: list[str] = field(default_factory=lambda: list[str]())
    gaps: list[str] = field(default_factory=lambda: list[str]())


# groupId, artifactId and version; None where the POM omits one.
Coordinates = tuple[str | None, str | None, str | None]


@dataclass
class Pom:
    """What discovery reads from one module's POM."""

    path: str
    directory: str
    listed: bool
    modules: list[str]
    optional_modules: list[str]
    # Maven 4 finds this POM's subprojects itself: it lists none.
    implicit: bool
    aggregator: bool
    declares_dependencies: bool
    # The parent's relativePath; None without a parent.
    parent: str | None
    # The coordinates <parent> names, and the module's own, the
    # parent's groupId and version standing in for any it omits.
    parent_coordinates: Coordinates
    coordinates: Coordinates


def local(tag: str) -> str:
    """Drop the namespace from an element tag: POM 4.0.0, 4.1.0 or none."""
    return tag.rsplit("}", 1)[-1]


def children(element: ElementTree.Element, *path: str) -> list[ElementTree.Element]:
    """Follow ``path`` by local names from ``element``."""
    found = [element]
    for name in path:
        found = [child for node in found for child in node if local(child.tag) == name]
    return found


def text(element: ElementTree.Element) -> str:
    """Return an element's stripped text."""
    return (element.text or "").strip()


def refuse_document_type(content: bytes, name: str) -> None:
    """Raise when ``content`` declares a document type, in any encoding.

    expat detects the encoding as ElementTree's parser does, and stops
    at the declaration, before any entity it defines is expanded.
    """

    def refuse(*_: object) -> None:
        raise ReactorError(f"{name} declares a document type; a POM carries none.")

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    try:
        _ = parser.Parse(content, True)
    except expat.ExpatError as error:
        raise ReactorError(f"{name} is not well-formed XML: {error}.") from error


def first(element: ElementTree.Element, *path: str) -> str | None:
    """Return the text of the first element at ``path``, if any."""
    found = children(element, *path)
    return text(found[0]) if found else None


def read_pom(path: str, top: str, listed: bool) -> Pom:
    """Parse the POM at ``path``, naming it relative to ``top`` on error."""
    name = relative(path, top)
    try:
        with open(path, "rb") as handle:
            content = handle.read()
    except OSError as error:
        raise ReactorError(f"Cannot read {name}: {error.strerror}.") from error
    # No POM carries a document type, and refusing one keeps entity
    # expansion out of a parser fed a checkout's contents.
    refuse_document_type(content, name)
    try:
        project = ElementTree.fromstring(content)
    except ElementTree.ParseError as error:
        raise ReactorError(f"{name} is not well-formed XML: {error}.") from error
    if local(project.tag) != "project":
        raise ReactorError(f"{name} is not a Maven POM: its root is not <project>.")

    def module_paths(*base: str) -> list[str]:
        return [
            text(entry)
            for kind, item in (("modules", "module"), ("subprojects", "subproject"))
            for entry in children(project, *base, kind, item)
        ]

    packaging = [text(entry) for entry in children(project, "packaging")]
    # modelVersion is optional from 4.1.0, where the namespace gives it.
    model = first(project, "modelVersion") or project.tag.rpartition("}")[0][-5:]
    lists = children(project, "modules") + children(project, "subprojects")
    dependencies = children(project, "dependencies", "dependency") + children(
        project, "profiles", "profile", "dependencies", "dependency"
    )
    parent = None
    parents = children(project, "parent")
    if parents:
        relative_paths = children(parents[0], "relativePath")
        parent = (
            text(relative_paths[0]) if relative_paths else os.path.join("..", "pom.xml")
        )
    return Pom(
        path=path,
        directory=os.path.dirname(path),
        listed=listed,
        modules=module_paths(),
        optional_modules=module_paths("profiles", "profile"),
        implicit=packaging == ["pom"] and not lists and model not in ("", "4.0.0"),
        aggregator=packaging == ["pom"],
        declares_dependencies=bool(dependencies),
        parent=parent,
        parent_coordinates=(
            first(project, "parent", "groupId"),
            first(project, "parent", "artifactId"),
            first(project, "parent", "version"),
        ),
        coordinates=(
            first(project, "groupId") or first(project, "parent", "groupId"),
            first(project, "artifactId"),
            first(project, "version") or first(project, "parent", "version"),
        ),
    )


def module_pom(base: str, entry: str, owner: str) -> str:
    """Resolve the module ``entry`` a POM in ``base`` lists to its POM file."""
    if not entry or "${" in entry:
        raise ReactorError(
            f"{owner} lists the module '{entry}', which discovery cannot"
            + " resolve without Maven; list it by a literal path."
        )
    return locate(base, entry)


def locate(base: str, entry: str) -> str:
    """Resolve a module or relativePath ``entry`` from ``base`` to a POM.

    Maven reads a backslash in either as a separator, on any system.
    """
    target = os.path.normpath(os.path.join(base, entry.replace("\\", "/")))
    return target if os.path.isfile(target) else os.path.join(target, "pom.xml")


def subdirectories(directory: str) -> list[str]:
    """Name the direct subdirectories of ``directory`` holding a pom.xml.

    These are the subprojects Maven 4 gives a POM that lists none.
    """
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    return [
        name
        for name in names
        if os.path.isfile(os.path.join(directory, name, "pom.xml"))
    ]


def within(path: str, top: str) -> bool:
    """Whether ``path``, links resolved, lies under ``top``."""
    real, root = os.path.realpath(path), os.path.realpath(top)
    return real == root or real.startswith(root + os.sep)


def identity(path: str) -> tuple[str, str]:
    """Key a POM by its resolved directory as well as itself.

    Modules whose POMs link to one file are distinct modules, each with
    its own target/bom.json.
    """
    return os.path.realpath(os.path.dirname(path)), os.path.realpath(path)


def reactor(top: str, pom: str) -> list[Pom]:
    """Read the reactor rooted at ``top/pom``, required modules first."""
    root = os.path.join(top, pom)
    if not within(root, top):
        raise ReactorError(f"The reactor POM {pom} lies outside path_prefix.")
    if not os.path.isfile(root):
        raise ReactorError(
            f"No reactor POM at {relative(root, top)}; merge mode reads the"
            + " modules from it."
        )
    poms: list[Pom] = []
    seen: set[tuple[str, str]] = set()
    queue = deque([(root, True)])
    optional: list[str] = []
    while queue or optional:
        if not queue:
            queue.append((optional.pop(0), False))
        path, listed = queue.popleft()
        key = identity(path)
        if key in seen:
            continue
        # The directory as well as the POM: a linked POM could pass,
        # while discovery reads the BOM beside the link.
        if not (within(path, top) and within(os.path.dirname(path), top)):
            if listed:
                raise ReactorError(
                    f"The reactor lists {relative(path, top)}, outside path_prefix."
                )
            # The build may never have activated the profile.
            warn(
                f"Skipped {relative(path, top)}: only a profile lists it,"
                + " and it lies outside path_prefix."
            )
            continue
        if not os.path.isfile(path):
            if listed:
                raise ReactorError(
                    f"The reactor lists {relative(path, top)}, which does not exist."
                )
            continue
        seen.add(key)
        found = read_pom(path, top, listed)
        poms.append(found)
        owner = relative(path, top)
        for entry in found.modules:
            queue.append((module_pom(found.directory, entry, owner), listed))
        if found.implicit:
            for name in subdirectories(found.directory):
                queue.append((os.path.join(found.directory, name, "pom.xml"), listed))
        optional.extend(
            module_pom(found.directory, entry, owner)
            for entry in found.optional_modules
        )
    return poms


def names_parent(declared: Coordinates, parent: Pom) -> bool:
    """Whether the POM at a module's relativePath is the parent it names.

    Maven resolves the parent from a repository when that POM's
    coordinates differ. An omitted coordinate, which Maven 4 infers
    from the relativePath POM, matches, as does a version in a declared
    version range.
    """
    (group, artifact, version), (found_group, found_artifact, found_version) = (
        declared,
        parent.coordinates,
    )
    return (
        group in (None, found_group)
        and artifact in (None, found_artifact)
        and (
            version in (None, found_version)
            or (found_version is not None and contains(version, found_version))
        )
    )


def required(poms: list[Pom], top: str) -> set[str]:
    """Name the directories of the modules that must write a BOM.

    A pom-packaged module is optional only when neither it nor any
    parent declares a dependency; a parent discovery cannot read from
    path_prefix, such as one Maven resolves from a repository, might,
    so its children stay required.
    """
    by_path = {identity(found.path): found for found in poms}

    def has_dependencies(found: Pom, visiting: frozenset[tuple[str, str]]) -> bool:
        if found.declares_dependencies:
            return True
        if found.parent is None:
            return False
        # An empty relativePath has Maven resolve the parent from a
        # repository, out of discovery's sight.
        if not found.parent:
            return True
        target = locate(found.directory, found.parent)
        if not (within(target, top) and os.path.isfile(target)):
            return True
        key = identity(target)
        if key not in by_path:
            by_path[key] = read_pom(target, top, False)
        if not names_parent(found.parent_coordinates, by_path[key]):
            return True
        # Maven rejects a parent cycle; a revisit proves nothing.
        if key in visiting:
            return True
        return has_dependencies(by_path[key], visiting | {key})

    return {
        found.directory
        for found in poms
        if found.listed
        and not (
            found.aggregator
            and not has_dependencies(found, frozenset({identity(found.path)}))
        )
    }


def module_boms(top: str, pom: str = "pom.xml") -> list[str]:
    """Name the target/bom.json of each reactor module, links resolved."""
    return [
        os.path.realpath(os.path.join(found.directory, BOM))
        for found in reactor(top, pom)
    ]


def discover(top: str, pom: str = "pom.xml") -> Discovery:
    """Find each reactor module's BOM under ``top``, in reactor order."""
    found = Discovery()
    poms = reactor(top, pom)
    needed = required(poms, top)
    # Two POMs in one directory share its target/bom.json.
    for path in dict.fromkeys(module.directory for module in poms):
        bom = os.path.join(path, BOM)
        gap = path in needed
        # git checks the alias, not what a link points at, so a linked
        # target or BOM could pass off a tracked file, or one outside
        # path_prefix, as this build's output.
        linked = os.path.islink(os.path.dirname(bom)) or os.path.islink(bom)
        if not (os.path.lexists(bom) if linked else os.path.isfile(bom)):
            found.missing.append(path)
            if gap:
                found.gaps.append(path)
            continue
        state = True if linked else git_tracked(path)
        if state:
            why = "it is behind a symlink" if linked else "the repository tracks it"
            warn(
                f"Skipped {relative(bom, top)}: {why},"
                + " so it is not trusted as this build's output."
            )
            (found.linked if linked else found.tracked).append(bom)
            if gap:
                found.gaps.append(path)
            continue
        if state is None:
            warn(
                "Could not ask git whether the repository tracks"
                + f" {relative(bom, top)}; merging it as the build's output."
            )
        found.boms.append(bom)
    return found


def relative(path: str, top: str) -> str:
    """Name ``path`` relative to ``top`` for the log."""
    return os.path.normpath(os.path.relpath(path, top))
