@load base/frameworks/notice
@load base/frameworks/cluster
@load base/frameworks/input
@load base/frameworks/files
@load base/protocols/smtp
@load base/protocols/http
@load base/utils/site
@load base/utils/urls

@load ./base-vars.zeek
@load ./email-alerts-batch.zeek

@load ./log-smtp-urls.zeek
@load ./log-clicked-urls.zeek
@load ./smtp-sensitive-uris.zeek

@load ./smtp-malicious-indicators.zeek
@load ./distribute-smtp-urls-workers.zeek
@load ./smtp-url-clicks.zeek

@load ./http-sensitive_POSTs.zeek

@load ./zeek-done.zeek
@load ./smtp-analysis-notice-policy.zeek

@load ./manager.zeek
@load ./smtp-thresholds.zeek
@load ./smtp-file-download.zeek

# Site settings, when present (not part of the public package).
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 )
@load ./site.zeek
@endif
