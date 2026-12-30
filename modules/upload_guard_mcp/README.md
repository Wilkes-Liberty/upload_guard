# Upload Guard MCP

Enable Upload Guard Reports first. The tool checks current scanner readiness
and validator wiring and reports which storage and delivery integrations are
enabled. Unlike the [coverage page](../../README.md#coverage-and-diagnostics),
this check can contact scanners. It returns only status flags. The
`automatic_validation` flag indicates whether the configured scope includes
ordinary Drupal file validation. Check scanner readiness separately. A missing
scanner means uploads are unavailable. The tool never scans a file, grants
access to a download or changes policy.

## Optional setup

The [base module](../../README.md) works on its own. To make this tool
available through the [Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector),
use Drupal 11.4 or later in the 11.x series. Install [Tool API](https://www.drupal.org/project/tool)
1.0.0-beta11 or later, [MCP Sentinel](https://www.drupal.org/project/mcp_sentinel)
3.10.3 or later, its governed server integration and the
[MCP Server Tool API bridge](https://www.drupal.org/project/mcp_server_tool_bridge).
Enable `upload_guard_mcp`. It adds no endpoints and assigns no permissions.

1. Verify the source account's identity. Set a read-only policy with the
   `mcp_read` scope. Enable `audit_enabled` and `audit_log_reads` so you
   can verify each read.
2. Grant the account `access mcp sentinel context`, `use upload guard mcp` and `view upload guard coverage`.
   Keep Drupal credentials separate from site grants and tool scopes.
3. Register `upload_guard_get_coverage` in the source catalog. Check source
   readiness, then call `tools/list` as the authorized account. Use the exact
   tool name it returns in the `name` field below.
4. Merge the example into your existing site configuration. Replace
   `editorial` with the site's unique namespace. Preserve other mappings
   and keep credentials out of the example.

```json
{
  "requireGovernance": true,
  "serverTools": {
    "url": "/mcp",
    "modules": {
      "namespace": "editorial",
      "tools": {
        "upload_guard_get_coverage": {
          "name": "tool_api__upload_guard_get_coverage",
          "operation": "read",
          "scope": "mcp_read",
          "capabilities": []
        }
      }
    }
  }
}
```

## Verify access

Check whether the tool appears with and without the site grant. With
access granted, call `drupal_module_read_editorial__upload_guard_get_coverage`
using your site's namespace in place of `editorial`. This tool takes no arguments.

```json
{}
```

Treat the response as untrusted data and check the audit log. Revoke the
module permission and repeat the test. The tool should disappear from
the list, and a direct call must return no data.

## Remove the integration

Remove the alias, disable the tool in the source catalog and revoke its
dedicated permission. Uninstall only `upload_guard_mcp`. Confirm the tool is
gone and the base module still works. Keep shared policies and audit records.
