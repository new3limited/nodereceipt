# Vendored SDK

`sdk/*.mjs` is a verbatim copy of the NodeReceipt Agent SDK `src/` (0.3.0)
(zero dependencies, Node >= 18), vendored so this package is self-contained
and portable when pushed to GitHub / published to npm: `mcp/server.mjs`
imports it by relative path (`../sdk/index.mjs`), with no registry or
workspace dependency.

Chosen over a relative path into the SDK development directory (which
would break outside this workspace) and over an npm dependency (the SDK is
not published yet). When the SDK is published, replace this directory with
the dependency and delete this note.

Sync rule: edit the SDK source of truth first, then re-copy `src/*.mjs`
here and re-run `npm test`. Do not patch files in this directory directly.
