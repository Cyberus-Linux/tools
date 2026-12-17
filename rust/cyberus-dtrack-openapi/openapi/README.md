# OpenAPI Specifications

This directory contains OpenAPI specifications that we feed into [Progenitor](https://github.com/oxidecomputer/progenitor) to generate API clients. Progenitor does not support everything that can be expressed in OpenAPI specifications and thus there is some degree of fiddling required to get Progenitor to accept a specification.

In this document, we try to keep track where the specifications come from and what has been done to them to make Progenitor happy. That being said, if you come here because you want to upgrade an OpenAPI specification, please double-check whether any Progenitor limitation that is mentioned here is still there.

## Process of Updating a Specification

1. Replace the specification JSON document with the new specification.
2. Try to compile the project.
  - If it succeeds -> Done.
  - If progenitor complains, fix the issue and goto step 2.

## Common Issues

- Progenitor chokes on content type `*/*`. It can usually be replaced by `application/json`.
- Progenitor doesn't support `multipart/form-data`. See the [upstream issue](https://github.com/oxidecomputer/progenitor/issues/518).
- Progenitor doesn't support multiple content types as return values.
- Progenitor tries to come up with good human-readable names for types. This might result in type name clashes.
- Progenitor enforces types and constraints. When a string arrives when the spec wants an object, this will cause an error. When strings don't match expected patterns, this will cause an error.

## DTrack

`dependencytrack-v2.json` is the specification of the Dependency-Track 5 **v2 API**, which the API server serves at `/api/v2/openapi.yaml`. We imported version 5.2.1. The v1 API is not covered; the few v1 calls we need are written by hand in `vex-to-dtrack/src/dtrack.rs`.

The specification was first imported unchanged (only converted from YAML to JSON). Each of the following changes is a separate commit, whose message contains the `jq` command that made it, so `git log -- dependencytrack-v2.json` shows all manual edits.
