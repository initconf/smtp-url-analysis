# @TEST-DOC: The package parses on its own, also from a directory of another name (as after zkg install), and works in bare mode.
#
# @TEST-EXEC: zeek --parse-only $PACKAGE 2> parse.err
# @TEST-EXEC: test ! -s parse.err
# @TEST-EXEC: zeek -b --parse-only $PACKAGE
# @TEST-EXEC: cp -r $PACKAGE installed-under-another-name
# @TEST-EXEC: zeek --parse-only ./installed-under-another-name
# @TEST-EXEC: zeek -b -C -r $TRACES/smtp-url-analysis.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: test -s smtpurl_links.log && test -s smtp_clicked_urls.log && grep -q SMTPurl::FileDownload notice.log
