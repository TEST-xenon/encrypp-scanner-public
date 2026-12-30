# Hosted MCP and desktop scanner setup

Encrypp's MCP endpoint is `https://encrypp.com/mcp`. A compatible desktop or
browser AI client connects to that HTTPS endpoint and signs in through
Supabase with Google or GitHub. MCP access is free, with resource and abuse
limits. The hosted service scans authorized GitHub repositories. Browser
clients cannot request local folder scans.

## Desktop folder scanning

Install the `encrypp-inv` scanner on the desktop. In the hosted MCP client,
call `pair_desktop` to get a code valid for 10 minutes. Then run the scanner
in a local terminal:

```sh
encrypp-inv desktop-connect --pair-code <code> --folder project=<absolute-folder-path> --share-results
```

`project` is a folder ID sent to the service; the absolute folder path stays
on the desktop. You may pass more than one `--folder ID=PATH`. The scanner
connects outbound over HTTPS, polls for jobs, and scans only folders you
explicitly mapped. In the desktop MCP client, call `start_local_scan` with
`folder_id: "project"`, then use `get_scan`, `list_findings`, and
`coverage_report` to read the result.

The `--share-results` flag enables report sharing for this connection. For
each scan, the terminal previews the exact reduced JSON and asks you to
approve its upload. Declining marks that job failed without uploading results.
Relative file paths and line numbers may appear in findings. Source file
bytes, raw snippets, absolute local paths, and function names are not uploaded.
The command requires an interactive terminal and refuses to pair without the
flag. The paired device token
lives in process memory only; stopping the command drops the connection. The
hosted device authorization remains valid until expiry or revocation, but a
new `pair_desktop` code is needed to reconnect because the token is not saved.

The AI client may send MCP tool results to its own model provider. Review its
privacy settings separately.

## GitHub scanning

Call hosted `start_scan` with a validated GitHub repository URL. Private
repositories also require the Encrypp read-only GitHub App to be installed
and the signed-in user to have current access. Google or GitHub login alone
does not grant repository access. The local CLI remains available for direct
scans using local Git credentials:

```sh
encrypp-inv scan https://github.com/OWNER/REPO --format json
```

Real desktop and browser client compatibility has not been validated yet.
Supabase project configuration, GitHub App credentials, and deployment are
required before the hosted workflow can be used outside development.
