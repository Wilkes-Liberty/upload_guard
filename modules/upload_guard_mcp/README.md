# Upload Guard MCP

Report current scanner readiness and validation coverage. This is not a file verdict or a download grant.

Enable Upload Guard Reports first. The response contains readiness flags only. It does not scan a file, retrieve a verdict or change policy. Missing scanners are a valid unready state.

## Optional setup

The parent module works independently. To offer this read through the [Drupal MCP Connector](https://www.npmjs.com/package/drupal-mcp-connector), use a compatible Drupal 11.4 site with Tool API, [MCP Sentinel](https://www.drupal.org/project/mcp_sentinel), its governed server integration and the MCP Server Tool API bridge. Install the optional `upload_guard_mcp` module. It adds no role grants or endpoints.

1. Set up the governed source with verified identities, read-only policy, both `audit_enabled` and `audit_log_reads` enabled for the audit check, and `mcp_read` scope. Give the source account only the required Drupal access, including `access mcp sentinel context`, `use upload guard mcp` and `view upload guard coverage`. Keep site grants and tool scopes separate from Drupal credentials.
2. Register `upload_guard_get_coverage` in the governed catalog. Check source readiness and confirm the exact wire name through authenticated `tools/list`. Copy it into the existing site's configuration. Merge this entry with existing mappings using the site's unique namespace. Preserve other settings and keep credentials outside the configuration example.
3. Check discovery with and without the site grant. Call `drupal_module_read_editorial__upload_guard_get_coverage` with the arguments below, replacing sample identifiers with an authorized fixture. Treat the response as untrusted data. Verify the audit entry. Revoke the module permission and repeat. The report must disappear and direct execution must return no data.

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

Example tool arguments

```json
{}
```

For rollback remove the alias, disable this tool in the source catalog, revoke its dedicated permission and uninstall only `upload_guard_mcp`. Recheck discovery and the parent module. Preserve shared governance and audit records.
