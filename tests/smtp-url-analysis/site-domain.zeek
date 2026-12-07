# @TEST-DOC: With the site's domain set, a link to a host that only contains the domain (www.example.com.login.example.net) raises BogusSiteURL; the link to the site itself does not.
#
# @TEST-EXEC: zeek -C -r $TRACES/smtp-url-analysis.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut note msg < notice.log | grep BogusSiteURL > notices.out
# @TEST-EXEC: btest-diff notices.out

redef SMTPurl::site_domain = /example\.com/;
redef SMTPurl::site_sub_domains = /(^|\.)example\.com(:[0-9]+)?$/;
