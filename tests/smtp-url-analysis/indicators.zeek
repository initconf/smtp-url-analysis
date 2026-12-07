# @TEST-DOC: A sender and a subject from the indicator feed are reported; nothing else from the feed's notices is raised.
#
# @TEST-EXEC: zeek -C -r $TRACES/smtp-url-analysis.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut note sub < notice.log | grep Malicious_ | sort > notices.out
# @TEST-EXEC: btest-diff notices.out

redef SMTPurl::smtp_indicator_feed = getenv("FILES") + "/indicators.tsv";

# The trace waits until the feed has been read.
event zeek_init() &priority=100
	{
	suspend_processing();
	}

event Input::end_of_data(name: string, source: string)
	{
	if ( name == "smtp_malicious_indicators" )
		continue_processing();
	}
