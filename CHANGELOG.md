# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 3.0.0

For Zeek 8.1 or later. Check your settings when upgrading: the defaults no
longer name any site.

- Links are extracted with the package's own pattern. Zeek's url_regex was
  used by mistake; it only stops at a blank, so a link at the end of a
  line or inside an HTML tag was stored with what followed it and never
  matched a click.
- Mass-mailing notices (ExternalMassMail, TargetedSubject and the others)
  work on a cluster: the manager dropped every record because it looked
  for the worker's connection.
- No site in the defaults: site_domain, site_sub_domains, site_email and
  the ignore patterns match nothing until you set them. Notice texts say
  "site recipients".
- The package no longer changes table_expire_interval,
  table_incremental_step, exit_only_after_terminate, Site::local_nets or
  Config::config_files.
- The two feeds are read only when their paths are set.
- configure-variables-in-this-file.zeek is an example and is not loaded:
  put your settings in your own site policy.
- Cluster messages are sent with Cluster::publish.
- No output on stdout; no errors for messages without a Message-ID or
  Received path, or for odd POST bodies.
- The scripts load what they need, so they work in bare mode.
- Tests run on synthetic traces and need only an installed Zeek and btest;
  one of them runs a four-node cluster.
