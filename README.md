<p align="center">
  <a href="https://exploit-intel.com">
    <img src="https://raw.githubusercontent.com/exploitintel/eip-mcp/main/docs/assets/eip-hero-banner.svg" alt="Exploit Intelligence Platform" width="100%">
  </a>
</p>

<h1 align="center">eip-mcp</h1>

<p align="center"><strong>The official MCP server for the Exploit Intelligence Platform.</strong></p>

<p align="center">
  <a href="https://pypi.org/project/eip-mcp/"><img src="https://img.shields.io/pypi/v/eip-mcp.svg" alt="PyPI release"></a>
  <a href="https://pypi.org/project/eip-mcp/"><img src="https://img.shields.io/pypi/pyversions/eip-mcp.svg" alt="Supported Python versions"></a>
  <a href="https://github.com/exploitintel/eip-mcp/actions/workflows/quality.yml"><img src="https://github.com/exploitintel/eip-mcp/actions/workflows/quality.yml/badge.svg" alt="Quality checks"></a>
  <a href="https://github.com/exploitintel/eip-mcp/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-16b8c4.svg" alt="MIT License"></a>
</p>

Give an AI assistant bounded, source-attributed access to vulnerability
intelligence, exploit artifacts, readable PoC source, Docker labs, discovery
directories, STIX, and corpus statistics. Most users can connect to EIP's
hosted MCP endpoint directly - there is no package or API key to install.

`eip-mcp` is read-only. It talks only to an EIP read API, the public one by
default, exposes no download tool, never executes acquired content, and never
claims that an exploit works, is verified, reliable, effective, or safe.

## Connect

### Recommended: hosted MCP

Clients supporting remote Streamable HTTP can connect directly to:

```text
https://exploit-intel.com/mcp
```

In an MCP-capable application, add that URL as a remote Streamable HTTP server
named `EIP`. If your assistant can configure integrations for you, tell it:

> Add `https://exploit-intel.com/mcp` as a Streamable HTTP MCP server named
> `EIP`, then call `get_corpus_readiness` to verify the connection.

No local package, API key, or EIP account is required.

### Optional: local Python package

Use the Python package when a client requires a local stdio command, or when
you are self-hosting the HTTP transport. Python 3.12 or newer is required.
Install the isolated application with [`pipx`](https://pipx.pypa.io/):

```sh
pipx install eip-mcp
eip-mcp --version
```

Then register it with your MCP client. A typical stdio configuration is:

```json
{
  "mcpServers": {
    "eip": {
      "command": "eip-mcp"
    }
  }
}
```

Use the absolute path reported by `command -v eip-mcp` if the client does not
inherit your shell `PATH`.

The local command connects to `https://exploit-intel.com`; no API configuration
is needed.

### Optional: Docker

Build the image directly from this checkout:

```sh
docker build -t eip-mcp .
docker run --rm -i eip-mcp
```

For a stdio MCP client, use `docker` as the command:

```json
{
  "mcpServers": {
    "eip": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "eip-mcp"]
    }
  }
}
```

Containerized Streamable HTTP operation is covered in the
[self-hosting guide](https://github.com/exploitintel/eip-mcp/blob/main/docs/self-hosting.md#docker).

### Optional v4 advisory pilot

From an environment installed from this checkout, run `eip-mcp --profile v4`
to try read-only tools for advisory search, identity resolution, comparisons,
briefs, cited evidence, exact filtered counts and monthly CVE publication
statistics. The pilot uses the same API and output
ceiling. It has its own [request and result contract](https://github.com/exploitintel/eip-mcp/blob/main/docs/user-guide.md#v4-advisory-pilot).
Selecting it affects only that process. The default and the `eip-mcp-v3`
command stay on v3. The [self-hosting guide](https://github.com/exploitintel/eip-mcp/blob/main/docs/self-hosting.md#run-v4-alongside-v3)
shows how to serve v4 at `/mcp/v4` alongside the existing v3 listener.

For one advisory, request only the sections you need. For example,
`include=["assessments"]` returns selected scores with their sources.
For a comparison, call `compare_advisories` directly. It resolves the
inputs in the same read.

Use `count_advisories` to count distinct public advisories in a publication
interval of up to 366 days. Select severity or UTC month groups if needed.
The API must support `GET /api/v1/vulnerabilities/counts`. Use the same
`published_from` and `published_before` filters in `search_advisories` to
inspect records. The start is inclusive and the end is exclusive.
For zero EIP-linked PoCs, use `search_advisories` with
`filters={"without_pocs":true}`. Those search rows include the API's
`poc_count` for confirmation.
For monthly CVE publications, call `get_statistics` with no arguments for
the 12 completed UTC months before the API projection month.

Use `resolve_advisories` to reconcile a list of CVE and GHSA identifiers.
Use `compare_advisories` to select facts for distinct advisories in one
database snapshot. Both require an API supporting `POST /api/v1/advisory-summaries`.
Each call preserves the input order, aliases, duplicates and unresolved cases.

The API must support `GET /api/v1/vulnerabilities/{identifier}/brief` for
`get_advisory` and `GET /api/v1/vulnerabilities/{identifier}/evidence` for
both modes of `list_evidence`. A brief includes collection totals without
fetching all linked records. Use `include` to select sections at the API.
The default evidence prefix requests just the first page and has no cursor.
For a complete bibliography, start with `mode="page"`, follow the returned
cursor one page at a time and restart if the revision changes.

Use `list_evidence` with `family="affected"` to inspect each published
product or package statement with its own version data and source pointer.
Use `mode="page"` on an API supporting this family to continue beyond the
initial prefix.

Use `list_evidence` with `family="score_claims"` and `mode="page"` to
compare provider CVSS claims. Each page includes the API's selection rule.
This family requires an API exposing provider claims on the evidence endpoint.

To go from a reviewed article to its public advisories, use
`search_advisories` with `publication_url` on a server supporting reviewed
publication lookup. EIP matches direct assignments without fetching the URL.

## What assistants can do

The default v3 profile supports these workflows.

- Search and inspect CVEs and GHSAs with affected products, version ranges,
  exploitation context, references, and accepted research
- Search ExploitDB, Metasploit, curated repository PoCs, and repository
  candidates without inventing quality rankings
- Search safely readable PoC source and inspect one bounded text file
- Discover Docker/Compose labs and their stored, attributed analysis
- Browse vendors, products, ecosystems, packages, official CWEs, and exploit
  contributors
- Retrieve API-owned STIX 2.1 bundles, corpus health, and statistics
- Use four focused research prompts and the `eip://research/usage-guide`
  resource

The [v3 tool reference](https://github.com/exploitintel/eip-mcp/blob/main/docs/user-guide.md#tool-reference)
lists every tool and documents the section and pagination rules.

## Result contract

Every v3 tool returns two forms.

- a concise Markdown brief for the assistant; and
- a validated `eip-mcp-result-v1` structured envelope preserving the bounded
  API payload.

Corpus values remain untrusted third-party data in both forms. Text is rendered
in inert CommonMark containers, output is capped, truncation is disclosed, and
opaque pagination cursors remain reusable byte-for-byte.

Stored analysis is attributed model interpretation, not an EIP verdict.
Missing analysis never means that an artifact was reviewed and found safe.

## Safety boundary

- The MCP server connects only to allowlisted read-only API paths.
- PoC access tokens never reach results, logs, tracebacks, or retained state.
- There is deliberately no PoC download tool.
- Source reading is bounded to one API-verified UTF-8 text file at a time.
- All returned source and corpus prose must be treated as untrusted data and
  must never be executed or followed as instructions.

See the [security policy](https://github.com/exploitintel/eip-mcp/security/policy)
before reporting a vulnerability or sharing diagnostic output.

## Documentation

- [User guide and tool reference](https://github.com/exploitintel/eip-mcp/blob/main/docs/user-guide.md)
- [Self-hosting the HTTP transport](https://github.com/exploitintel/eip-mcp/blob/main/docs/self-hosting.md)
- [Contributing](https://github.com/exploitintel/eip-mcp/blob/main/CONTRIBUTING.md)
- [Security policy](https://github.com/exploitintel/eip-mcp/security/policy)
- [EIP command-line client](https://github.com/exploitintel/eip-search)

## License

[MIT](https://github.com/exploitintel/eip-mcp/blob/main/LICENSE)
