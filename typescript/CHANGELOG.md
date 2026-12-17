# Changelog

All notable changes to `@pogly/spacetimedb-oauth` are listed here. It follows [semantic versioning](https://semver.org/).

## Unreleased

## 0.1.6 (2026-12-17)

- SpacetimeDB 2.19: peer range widened to `>=2.13.0 <2.20.0`. No code changes.
- Demos, CI and docs moved to SpacetimeDB 2.19.

## 0.1.5 (2026-12-10)

- Works with SpacetimeDB 2.18: the `spacetimedb` peer range is now `>=2.13.0 <2.19.0`. No code changes.
- Demos, CI and docs moved to SpacetimeDB 2.18.

## 0.1.4 (2026-12-10)

- Works with SpacetimeDB 2.15, 2.16 and 2.17: the `spacetimedb` peer range is now `>=2.13.0 <2.18.0`. No code changes.
- Demos, CI and docs moved to SpacetimeDB 2.17. The C# demo's `.csproj` uses the .NET 10 layout from 2.15 (WASM settings only when building for `wasi-wasm`).

## 0.1.3 (2026-10-30)

- Works with SpacetimeDB 2.14: the `spacetimedb` peer range is now `2.13.* || 2.14.*`, and 2.13 is the minimum because the `Result` typing below relies on its fix. A module built with the 2.14 library needs a 2.14 or newer host.
- Procedures no longer use an `any` cast around their `Result`, and the rule that every `Result` must be string,string is gone. The procedures keep their signatures, so the schema is unchanged.
- `package.json` declares `submodule.category` for the [SpacetimeDB submodule registry](https://spacetimedb.com/submodules).

## 0.1.2 (2026-10-13)

- Works with SpacetimeDB 2.12: the `spacetimedb` peer range is now `2.11.* || 2.12.*`. No code changes.

## 0.1.1 (2026-10-10)

- First release published from CI through npm trusted publishing, with provenance. No code changes.

## 0.1.0 (2026-10-10)

- First release on npm.
