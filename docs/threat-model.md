
# Threat Model

## Assets

- Source code and revision identity.
- Verification results.
- Evidence bundles.
- Signing keys.
- Execution environment metadata.

## Threats

- Evidence modification.
- Forged or untrusted signatures.
- Incorrect source revision attribution.
- Uncommitted or hidden changes presented as a clean revision.
- Repository configuration that makes Git run programs.
- Symbolic links or concurrent changes that redirect file access.
- Malicious project code.
- Secret leakage.
- Resource exhaustion.
- Compromised execution infrastructure.

## Initial mitigations

- SHA-256 digests.
- Ed25519 signatures through DSSE.
- Trusted public-key verification.
- Offline verification.
- Docker isolation with restricted permissions.
- No secrets in evidence by default.
- A source fingerprint calculated from file contents, not from Git metadata.
- An `unknown` working-tree state that is never reported as clean.
- An error, not a shorter file list, when Git cannot read part of the source.
- A repository root that is identified by device and inode when PROOF reads files. Git
  still finds it by its path; see
  [below](#repository-root-replacement-while-git-runs).
- Git without inherited environment, global configuration, discovered filters, hooks,
  or network access, and with limits on time and output.
- File access relative to verified directories, without following symbolic links.

## Limitations

Docker is not a complete security boundary.
A compromised host or dishonest runner can produce misleading evidence.

The source fingerprint covers only the paths that PROOF lists. It does not cover the
whole file system, all dependencies, or all code that can run. Outside it are:

- Ignored files and directories, such as an ignored `vendor/`. They do not affect the
  working-tree state either.
- Repositories inside ignored directories. PROOF does not search there, so it does not
  reject them. Submodules, and nested repositories outside ignored directories, are
  rejected.
- Files hidden by an untracked `.gitignore`, which can also ignore itself. Someone who
  can write to the working tree can hide untracked files this way. Tracked files cannot
  be hidden by ignore rules.
- Untracked special files such as FIFOs and sockets.

The source is not read atomically. Changes during inspection are detected when they
are observable, but a concurrent process can still go unnoticed.

The installed `git` and `php` programs are trusted. PROOF only refuses copies found
inside the project.

The repository's local metadata and configuration are trusted as well:

- `clean` means only that Git reported no differences according to its own index,
  attributes, and conversion rules. It does not mean that the files are byte-identical
  to the commit. Someone with write access to the repository can manipulate it.
- The list of files comes from Git. Their contents are read by PROOF itself.
- PROOF disables the filters it finds in the repository's configuration. A process that
  adds a filter during the inspection can still make Git run a program. A future version
  could avoid this by not using Git operations that apply filters, or by working from a
  single copy of the configuration.

The recorded `origin` URL contains no user name, password, query, or fragment. PROOF
cannot recognize a secret in the path of the URL, or in a branch or file name.

PROOF must communicate these limitations clearly.

### Repository root replacement while Git runs

This is a known race in v1. It has been reproduced, including false successful results.

PROOF pins the identity of the root directory for its own file access, and it checks
at defined points that the path still leads to that directory. Git is a separate
program. It receives the path and resolves the root and its metadata by itself, so the
pinned descriptor does not protect it.

A check detects a replacement that is still in place at that moment. It cannot prove
that the path was stable while a Git command ran. If the root is replaced after one
check and restored before the next, Git can describe a different repository than the
one whose files PROOF reads. PROOF can then report success with:

- the wrong commit or branch;
- an incomplete file list, so that files are missing from the fingerprint;
- a wrong working-tree state, including a false `clean`;
- the wrong `origin` URL.

PROOF collects the commit, branch, file list, and state twice and compares them, so
these are wrong only if both collections are affected in the same way. It reads
`origin` once, so a single replacement is enough.

What an attacker needs:

- Write access to ordinary files in the working tree is not enough, because it does not
  allow renaming the root in its parent directory.
- A process that can rename or replace the root in its parent directory can use the
  race, if it has a suitable second repository and the right timing.
- A process that can write to `.git` does not need this race. It can influence or forge
  everything that Git reports, also permanently. `.git` is not pinned.

This risk is accepted for v1. An inspection is not an atomic snapshot and gives no
guarantee against hostile changes while it runs. Its result must not be used as
trustworthy input for signing while untrusted processes can write to `.git`, change the
directories involved, or rename or replace the root.

Future work, not implemented: before evidence is signed, inspect a private copy that
other processes cannot change, or establish an immutable input in another way.
Optionally, `origin` could also be collected twice. That would make the race harder to
use, but would not remove it.
