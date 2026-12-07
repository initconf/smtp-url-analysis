# @TEST-DOC: A message with links, a mass mailing, and a click on one of the links: the links are logged, the suspicious ones and the mass mailing raise notices, the click is logged with the message it came from, and the download and the password POST that follow raise notices.
#
# @TEST-EXEC: zeek -C -r $TRACES/smtp-url-analysis.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: zeek-cut note < notice.log | sort | uniq -c | sed 's/^ *//' > notices.out
# @TEST-EXEC: zeek-cut url < smtpurl_links.log | sort > links.out
# @TEST-EXEC: zeek-cut id.orig_h url from subject < smtp_clicked_urls.log > clicks.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: btest-diff links.out
# @TEST-EXEC: btest-diff clicks.out
# @TEST-EXEC: test ! -s out
# @TEST-EXEC: test ! -f reporter.log
