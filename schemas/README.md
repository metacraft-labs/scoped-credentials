# Schemas

| Schema                          | Describes                                                                                                                  |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `canonical-entry.schema.json`   | The canonical form of a scope entry ([§2.2](../docs/semantics.md#22-the-canonical-form))                                   |
| `compact-entry.schema.json`     | The compact form ([§2.1](../docs/semantics.md#21-the-compact-form)), as a pattern equivalent to its ABNF                   |
| `registry-entry.schema.json`    | A service's vocabulary registry entry ([§2.8](../docs/semantics.md#28-the-vocabulary-registry)); `tenant_kind` is required |
| `problem-extension.schema.json` | The insufficient-scope problem document and its extension members ([§6.1](../docs/semantics.md#61-the-refusal))            |
| `vector-file.schema.json`       | A suite file of `vectors/` ([runner contract §2, §3](../docs/runner-contract.md#2-every-vector))                           |
| `manifest.schema.json`          | `vectors/manifest.json`                                                                                                    |
| `runner-report.schema.json`     | The report a port's runner writes ([runner contract §6](../docs/runner-contract.md#6-reporting))                           |

A schema refers to another by file name (`canonical-entry.schema.json#/$defs/action`),
so keep the directory together.

## The profile the schemas keep to

The schemas are [JSON Schema draft 2020-12](https://json-schema.org/draft/2020-12),
readable by any validator of that draft. They use only these keywords:
`$schema`, `$id`, `$ref`, `$defs`, `$comment`, `title`, `description`, `type`,
`enum`, `const`, `properties`, `required`, `additionalProperties`, `items`,
`minItems`, `maxItems`, `uniqueItems`, `minLength`, `maxLength`, `pattern`,
`minimum`, `maximum`, `minProperties`, `propertyNames`, `oneOf`, `anyOf`,
`allOf`, `not`, `if`, `then` and `else`.

Their `pattern`s use only this subset of ECMA-262 regular expressions:
literals, `.`, the anchors `^` and `$`, ASCII bracket classes with ranges and
negation, the escapes `\d`, `\s`, `\w` and an escaped punctuation character,
groups `( … )` and `(?: … )`, alternation `|`, and the greedy quantifiers `*`,
`+`, `?`, `{n}`, `{n,}` and `{n,m}`.

The corpus's own validator (`tools/corpus/schema_subset.nim`) implements
exactly this profile and refuses a schema that leaves it, so a keyword can
never be silently ignored; `just test` checks every schema against it.
