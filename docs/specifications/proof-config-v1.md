# PROOF Configuration v1

## Purpose

`proof.yaml` declares which verification checks apply to a project. It is the
complete execution plan: PROOF runs the checks listed there and nothing else.

The structure is defined by
[`schemas/proof-config-v1.schema.json`](../../schemas/proof-config-v1.schema.json)
(JSON Schema Draft 2020-12). This document also covers the rules a schema cannot
express.

## Example

```yaml
version: 1

project:
  name: example-laravel-app
  type: php

verification:
  profile: laravel

  checks:
    - id: php-tests
      name: PHP Tests
      command:
        - php
        - artisan
        - test
      required: true
      timeout: 600

    - id: static-analysis
      name: PHPStan
      command:
        - vendor/bin/phpstan
        - analyse
      required: true
      timeout: 300

    - id: coding-style
      name: Laravel Pint
      command:
        - vendor/bin/pint
        - --test
      required: true
      timeout: 120
```

## Fields

Every field is mandatory except `timeout`. Unknown properties are rejected at
every level.

### Root

| Field | Type | Constraints |
| --- | --- | --- |
| `version` | integer | Exactly `1`. |
| `project` | mapping | See below. |
| `verification` | mapping | See below. |

### `project`

| Field | Type | Constraints |
| --- | --- | --- |
| `name` | string | 1–128 characters. No leading whitespace or control characters. |
| `type` | string | `php`. |

### `verification`

| Field | Type | Constraints |
| --- | --- | --- |
| `profile` | string | `php` or `laravel`. |
| `checks` | list | At least one check. |

### `verification.checks[]`

| Field | Type | Constraints |
| --- | --- | --- |
| `id` | string | 1–64 characters: lowercase letters, digits, `.`, `_`, `-`. Starts with a letter or digit. Unique within the file. |
| `name` | string | Same constraints as `project.name`. |
| `command` | list of strings | Executable followed by its arguments. See below. |
| `required` | boolean | `true` or `false`. There is no default. |
| `timeout` | integer | 1–3600 seconds. Defaults to `300`. |

`command` is an argument array and is never interpreted by a shell, so pipes,
redirections, globs, and variable expansion have no effect. Each item is at most
4096 characters without NUL characters. The executable must be non-empty and must
not start with whitespace; arguments may be empty strings.

Quote arguments that YAML would read as another type, such as `"8080"` or `"yes"`.

Checks will run from the project root once the runner is implemented.

## Profiles

A profile identifies the ecosystem and verification context. In v1 it **does not**
add, change, or execute checks.

| Profile | Context |
| --- | --- |
| `php` | Generic PHP project. |
| `laravel` | Laravel application. |

## YAML restrictions

Only the JSON-compatible subset of YAML is accepted, so that a file cannot mean
something other than what a reviewer sees. The file must be a regular file
containing one UTF-8 document of at most 1 MiB. The following are errors:

- Duplicate mapping keys, and keys that are not strings.
- Anchors (`&name`), aliases (`*name`), and merge keys (`<<`).
- Directives such as `%YAML` and `%TAG`.
- Tags other than the standard null, boolean, integer, float, string, sequence,
  and mapping tags. Unquoted dates count as timestamps and are rejected.
- Booleans other than plain, lowercase `true` and `false`. YAML 1.1 would also
  accept `yes`, `no`, `on`, `off`, and other capitalizations. Tagged forms such as
  `!!bool true` are rejected too.
- Integers not written in plain decimal. YAML 1.1 would read `0600` as 384 and
  `10:00` as 600.
- Nesting deeper than 32 levels.
- More than 20,000 YAML nodes. Each mapping, list, key, and value is one node.
- The line separators U+0085, U+2028, and U+2029 anywhere in the file, including
  comments. YAML ends the line there, but many editors do not show it.
- Bidirectional control characters (U+061C, U+200E, U+200F, U+202A–U+202E, and
  U+2066–U+2069) anywhere in the file, including as escapes such as `"\u202e"`.

## Validation

```bash
proof validate                     # uses ./proof.yaml
proof validate path/to/proof.yaml
```

**Validation does not execute commands.** It also does not check that the
executables exist or inspect installed tools.

1. The file is read and parsed. Validation stops at the first error in this step.
2. The data is checked against the JSON Schema.
3. Semantic rules are applied. In v1 this is the uniqueness of check IDs.

Problems found in steps 2 and 3 are reported together, up to 100 in total:

```text
Configuration error:
- verification.profile: unsupported profile 'symfony' (supported: php, laravel)
- verification.checks[1].id: duplicate check ID 'php-tests' (first used by verification.checks[0])
```

If there are more, validation stops and the output ends with:

```text
Additional errors were omitted because the validation error limit was reached.
```

| Exit code | Meaning |
| --- | --- |
| `0` | The configuration is valid. |
| `1` | The configuration could not be loaded or is invalid. Errors go to stderr. |
| `2` | Incorrect command-line usage. |
| `3` | Internal error: the installation has no usable schema. |

Invalid configuration is never repaired. JSON Schema considers `300.0` an integer;
PROOF is stricter and rejects it.

A valid configuration is only well-formed. Validation makes no claim about whether
checks would pass, are sufficient, or are safe to run.

## Security considerations

- The file type and size limit are checked on the opened file, not on its path, so
  replacing the file during validation does not bypass them.
- Control characters in displayed file paths are escaped.
- `proof.yaml` defines commands that a future runner will execute. Review changes
  to it as you would review code, especially from untrusted contributors.
- Do not put secrets in `proof.yaml`. Commands are expected to become part of the
  evidence. PROOF does not detect secrets.
- Error messages do not repeat command arguments or custom YAML tag names. Mapping
  keys, check IDs, and unsupported profile or type names are shortened to 80
  characters.
- Validation works offline. The schema is bundled with the package.

## Future extensions

- The schema rejects unknown properties, so older engines fail explicitly on
  features they do not support instead of ignoring them.
- Any change that alters the meaning of an existing valid file requires a new
  `version` with its own schema and specification.
- Working directories, environment variables, network settings, Docker
  configuration, and profile-based check templates are intentionally absent.
  Templates, if introduced, must keep the resulting execution plan visible.
