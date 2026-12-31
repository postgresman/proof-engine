# PROOF Source Tree Fingerprint v1

Algorithm identifier: `proof-source-tree-v1`

## Purpose

The fingerprint identifies the source files that PROOF is about to verify. A Git
commit is not enough: the working tree can contain changes that no commit records.

It is a SHA-256 digest over a canonical list of files. It is not a Git tree hash.
Any change to this definition requires a new identifier; v1 is never redefined.

The fingerprint does **not** show that the source is correct, who owns the
repository, whether a runner was honest, or that all files were read at a single
point in time.

## Snapshot boundary

The snapshot covers the whole repository, even when PROOF is started in a
subdirectory.

Included:

- Tracked files that exist in the working tree, with their current content. Staged
  and unstaged changes are therefore part of the fingerprint.
- Untracked files that the project's own `.gitignore` files do not ignore.
- Symbolic links, as links. They are never followed.

Not included:

- Tracked files that are deleted. A tracked path that is now a directory, or that
  lies behind a symbolic link, counts as deleted.
- Untracked files ignored by a `.gitignore` file in the project. The user's global
  ignore file, the system one, and `.git/info/exclude` are **not** applied, because
  they would make the result depend on the machine and could hide files.
- Everything in an ignored directory, including any Git repository there. PROOF does
  not search ignored directories, so such a repository is neither fingerprinted nor
  rejected.
- Untracked FIFOs, sockets, and devices. Git does not list them, so PROOF does not
  see them.
- Empty directories and the contents of `.git`.

An untracked `.gitignore` file has the same effect as a tracked one. It can ignore
itself together with other files, and then neither it nor those files are in the
snapshot. Tracked files are always included, whatever the ignore rules say.

The fingerprint therefore does not cover everything on disk, and it does not cover
all code that can run. Installed dependencies in an ignored `vendor/` directory, for
example, are outside it.

Rejected with an error, never skipped:

- Submodules.
- Nested repositories within the snapshot, that is, outside ignored directories. This
  includes a `.git` entry in any directory that contains a listed file.
- Untracked directories and `.gitignore` files that Git cannot read, because the list
  of files would be incomplete.
- Listed paths that are neither regular files nor symbolic links.
- Paths and symbolic link targets that are not valid UTF-8.
- Absolute paths, and paths with an empty, `.`, `..`, or `.git` component.
- Files that cannot be read.

## Entries

| Field | Regular file | Symbolic link |
| --- | --- | --- |
| Path | relative to the repository root, separated by `/` | same |
| Type | `F` | `L` |
| Executable flag | `1` if the owner's execute bit is set, otherwise `0` | `0` |
| Length | content length in bytes | target length in bytes |
| Digest | SHA-256 of the content | SHA-256 of the exact target bytes |

PROOF does not normalize paths, neither their case nor their Unicode form. It takes the
bytes that Git reports, requires valid UTF-8, and sorts and hashes exactly those bytes.
Names that look the same but consist of different bytes are different paths. Git on macOS
can itself change a name before reporting it; see
[Unicode file names](#unicode-file-names). Hard links are separate entries.

Timestamps, owner, group, other permission bits, inode numbers, and absolute paths
are not part of the fingerprint.

## Canonical encoding

All integers are unsigned, 64-bit, and big-endian.

```text
"PROOF-SOURCE-TREE-V1" 0x00
number of entries
for each entry:
    path length
    path                 UTF-8 bytes
    type                 1 byte: ASCII "F" (0x46) or "L" (0x4C)
    executable flag      1 byte: ASCII "1" (0x31) or "0" (0x30)
    length               content or target length
    digest               32 raw bytes
```

The fingerprint is the SHA-256 of this stream in lowercase hexadecimal.

`file_count` is the number of entries. `byte_count` is the sum of their lengths.

## Test vector

| Path | Type and flag | Content or target |
| --- | --- | --- |
| `B.txt` | `F0` | empty |
| `bin/run` | `F1` | `#!/bin/sh\n` |
| `link` | `L0` | `z.txt` |
| `z.txt` | `F0` | `hello\n` |
| `é.txt` (U+00E9) | `F0` | `x` |

`\n` is one newline byte. The rows are in canonical order: 5 entries, 22 bytes of
content and targets, 306 bytes of canonical encoding.

```text
b6ff39a357cd8f34876ca6f56f33354ac679188b9a951117eb40fe72983c1b37
```

## Working-tree state

The state is separate from the fingerprint. A dirty tree has a valid fingerprint.

| State | Meaning |
| --- | --- |
| `clean` | Git reports no change to tracked files, and there are no untracked files in the snapshot. |
| `dirty` | At least one change, conflict, or untracked file exists. |
| `unknown` | The state could not be determined reliably. It is never reported as `clean`. |

| Reason | Meaning |
| --- | --- |
| `tracked_modified` | A tracked file's content, mode, or type changed. |
| `tracked_deleted` | A tracked file was deleted. |
| `tracked_added` | A new file was added to the index. |
| `renamed_or_copied` | Git detected a rename or copy. |
| `conflicts` | The index contains unresolved merge conflicts. |
| `untracked_files` | The snapshot contains untracked files. |
| `hidden_index_entries` | Files are marked `assume-unchanged` or `skip-worktree`, so Git may hide changes. The state is `unknown`. Sparse checkouts are affected. |
| `git_status_unavailable` | Git's status could not be read or understood. The state is `unknown`. |

`clean` means that Git reported no differences according to its own index,
attributes, and conversion rules. It does not mean that all file system contents are
included in the fingerprint, or that the files are byte-identical to the commit.
Ignored files and directories are outside the snapshot and do not affect the state.

The two results answer different questions:

- The fingerprint is calculated from the bytes that PROOF reads for each listed path.
  It describes the working tree, so staging a change does not alter it.
- The state is Git's comparison of the commit, the index, and the working tree. A
  change makes it `dirty` whether or not it is staged.

Git compares file metadata with its index before comparing content, and it applies
line-ending and other conversions. A `clean` checkout with converted line endings
therefore has different bytes and a different fingerprint. Configured filters are
disabled (see below), so a file managed by Git LFS can be reported as modified when it
is not.

## Collection safeguards

### Git

PROOF requires Git 2.32 or newer. Git runs without a shell, with the path of the
repository root as its working directory, a 30-second limit per command, and an
environment built from scratch.
Global and system configuration are disabled. A repository can still have its own
configuration, so everything there that could run a program is overridden:

- `core.fsmonitor`, `core.hooksPath`, and credential and password helpers;
- every configured `filter.*` command;
- all transports, so that Git cannot fetch missing objects.

Settings that could hide changes, such as `core.fileMode` and `core.ignoreCase`, are
overridden too. PROOF stops if `core.worktree` points to another directory.

`core.precomposeUnicode` is always `true`, so that the repository's configuration cannot
change the list of paths. It matters for Git on macOS; see
[Unicode file names](#unicode-file-names).

The filters are listed by one Git command and disabled in a later one. If another
process adds a filter to the repository's configuration in between, Git can still run
it. This is a known limitation of v1.

Git reports an unreadable directory or `.gitignore` file only as a warning and still
succeeds. While listing untracked files, PROOF therefore treats any warning as an
error. This can also reject a `.gitignore` that is a symbolic link, because Git refuses to
read one. For other commands the exit code decides. Git's messages are never
shown, because they can contain file names.

The output of each command is limited to 256 MiB, and its messages to 1 MiB. The limit
applies while Git is running: PROOF stops Git as soon as it is exceeded and reports an
error, or the state `unknown` if only the state is affected. A tracked file with a long
path needs about 150 bytes, so well over a million files fit. A larger repository cannot
be inspected.

Because global configuration is disabled, `safe.directory` has no effect.
Repositories owned by another user, which are common in containers, are rejected.

### Files

- The repository root is opened at the start, and its device and inode numbers
  identify it from then on. That descriptor stays open, so the numbers cannot be
  reused. PROOF opens the root again for each pass over the files, before each Git
  command, and at the end, and stops if the path leads to another directory.
- Each directory below the root is opened relative to its parent's descriptor without
  following symbolic links.
- Files are opened relative to their directory, without following links and without
  blocking, and are checked through the open descriptor.
- Content is read in 1 MiB chunks. A file whose metadata changes while it is read
  causes an error. PROOF reads at most one byte more than the size the file had when it
  was opened, so a file that keeps growing cannot delay the result forever.
- After hashing, the metadata of every path is checked again, and Git is asked again
  for the commit, file list, and state. Any difference causes an error.

These checks detect changes that can be observed. They do not create an atomic
snapshot. A process that changes files during the run can still go unnoticed.

### Files and Git facts can disagree

The descriptors protect the identity of the directory from which PROOF reads file
contents. They do not protect Git, which finds the repository by its path. If the root
is replaced after a check and restored before the next one, or if `.git` is
manipulated, Git can describe a different repository.

- The contents in the fingerprint come from the verified root, but not from a single
  moment.
- The list of paths comes from Git, so files can be missing from the fingerprint.
- The commit, branch, `origin`, and state also come from Git. They can be inconsistent
  with the fingerprinted files, and the state can be falsely `clean`.

This race has been reproduced and is accepted for v1. The
[threat model](../threat-model.md#repository-root-replacement-while-git-runs) describes
what an attacker needs and when a result must not be relied on.

## Platform support and limitations

- Linux and macOS are supported. Platforms without descriptor-relative file access,
  such as Windows, are rejected.
- File systems differ. On a case-insensitive file system, two tracked paths that
  differ only in case refer to the same file and are both listed.
- The size of a single source file is not limited.
- The number of files is limited only indirectly. The complete list of tracked files, and
  separately that of untracked files, must fit into the 256 MiB allowed for the output of
  one Git command (see [Git](#git)). The limit applies to the size of the list, not to the
  files' contents. If it is exceeded, PROOF stops with an error and gives no fingerprint.
- Memory use grows with the number and length of paths, not with file size.

### Unicode file names

Some characters can be written in more than one way: `é` is either one code point
(composed) or `e` followed by a combining accent (decomposed). Fingerprints are not
promised to be equal across platforms when names differ in this way.

The following was observed with Git 2.54 on macOS 27, on APFS and HFS+. Other versions
and file systems can behave differently.

- Git reports the name of an untracked file in its own precomposed representation, even if
  the name is stored decomposed. This is not always Unicode's NFC form: U+212B, for
  example, stays unchanged, and so can some sequences of combining marks.
- Git reports a tracked name exactly as it is in the index.
- Patterns in `.gitignore` are compared with the precomposed name. A composed pattern
  also matched a file stored under a decomposed name. A decomposed pattern matched
  neither form, so the file was listed as untracked. The spelling of a pattern can
  therefore decide which files are in the fingerprint and whether the state is `dirty`.

If the index contains a decomposed name, the result depends on what else is there:

| Situation | Paths listed for the file | State |
| --- | --- | --- |
| Composed name neither tracked nor ignored | both names | `dirty` |
| Composed name ignored by `.gitignore` | tracked name only | `clean` if unchanged |
| Both names tracked with the same content | both names | `clean` if unchanged |
| Both names tracked with different content | both names | `dirty` |

When two names are listed, both lead to the same file on these file systems, and its
content is counted twice. In the cases that can be `clean`, changing the file made the
state `dirty`.

Unverified: a file system could allow both spellings as two separate files. Git on macOS
might then report both under one name. PROOF lists equal paths only once, so one of the
files could be missing from the fingerprint, and Git could even report the state as
`clean`. This has not been reproduced: on the file systems tried on macOS (APFS, HFS+,
exFAT, FAT32, and UDF), both spellings led to the same file. Network file systems were not
tried.
