# Upload Guard changes

## 1.0.0-alpha2

Verify staged uploads, storage and private delivery. Review coverage and quarantine handling. The optional File Gate integration checks scanner policy separately from authorization. Optional audit records report rejected validations and withheld deliveries.

The base module works without MCP, Sentinel or Audit Chain. On compatible
Drupal 11.4 sites, the optional read-only MCP tool requires MCP Sentinel.
The separate Audit Chain observer works without a connector. Both features
are disabled by default. See the [setup instructions](README.md).

### Upgrading from alpha1

Back up the site and test the upgrade on a copy. Run the normal Drupal
database updates and rebuild caches. Review any new permissions before
assigning them. No additional feature needs to be enabled on upgrade.

Keep scanner enforcement and storage adapters aligned with the existing site policy. Verify signature freshness, rejection, retention and delivery in staging.

This is a prerelease for testing. Keep a matching database and code
snapshot for rollback. Remove new feature configuration and references
before removing supporting code.
