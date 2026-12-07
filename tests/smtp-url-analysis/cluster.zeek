# @TEST-DOC: Cluster (manager, proxy, 2 workers, ZeroMQ): worker-1 sees the mail and worker-2 the web traffic. The link reaches worker-2 through the manager, so the click is logged with its message and the download is reported; the mass mailing is counted on the manager.
#
# @TEST-REQUIRES: have-zeromq
# @TEST-GROUP: cluster
#
# @TEST-PORT: XPUB_PORT
# @TEST-PORT: XSUB_PORT
# @TEST-PORT: LOG_PULL_PORT
#
# @TEST-EXEC: chmod +x ./check-log.sh
# The nodes run in subdirectories with ".." on ZEEKPATH: make the package loadable from
# there by a fixed name, whatever the checkout directory is called.
# @TEST-EXEC: ln -s $PACKAGE package-under-test
# @TEST-EXEC: cp $FILES/zeromq/cluster-layout-no-logger.zeek cluster-layout.zeek
# @TEST-EXEC: cp $FILES/zeromq/test-bootstrap.zeek zeromq-test-bootstrap.zeek
# @TEST-EXEC: cp $FILES/test-site.zeek test-site.zeek
#
# @TEST-EXEC: btest-bg-run manager  "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=manager  zeek -b ../manager.zeek >out"
# @TEST-EXEC: btest-bg-run proxy    "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=proxy    zeek -b ../node.zeek >out"
# @TEST-EXEC: btest-bg-run worker-1 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-1 zeek -b -C -r $TRACES/smtp-url-analysis-part1.pcap ../worker.zeek >out"
# @TEST-EXEC: btest-bg-run worker-2 "ZEEKPATH=$ZEEKPATH:.. && CLUSTER_NODE=worker-2 zeek -b -C -r $TRACES/smtp-url-analysis-part2.pcap ../worker.zeek >out"
#
# @TEST-EXEC: btest-bg-wait 90
#
# @TEST-EXEC: zeek-cut note < manager/notice.log | sort | uniq -c | sed 's/^ *//' > notes.out
# @TEST-EXEC: zeek-cut id.orig_h url from subject < manager/smtp_clicked_urls.log > clicks.out
# @TEST-EXEC: btest-diff notes.out
# @TEST-EXEC: btest-diff clicks.out

# @TEST-START-FILE common.zeek
@load ./zeromq-test-bootstrap
@load base/frameworks/cluster
@load base/protocols/conn

@load package-under-test
@load test-site

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.01sec;

global finish: event() &is_used;
# @TEST-END-FILE

# @TEST-START-FILE manager.zeek
@load ./common.zeek

global nodes_down: set[string] = { "manager" };
global done = F;

event check_log()
	{
	if ( ! done && file_size("DONE") < 0 )
		system("../check-log.sh");
	if ( file_size("DONE") >= 0 )
		done = T;
	if ( done )
		{
		Cluster::publish(Cluster::worker_topic, finish);
		Cluster::publish(Cluster::proxy_topic, finish);
		}
	schedule 0.2sec { check_log() };
	}

event Cluster::node_down(name: string, id: string)
	{
	add nodes_down[name];
	if ( |nodes_down| == |Cluster::nodes| )
		terminate();
	}

event zeek_init()
	{
	schedule 0.2sec { check_log() };
	}
# @TEST-END-FILE

# @TEST-START-FILE node.zeek
@load ./common.zeek

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE worker.zeek
@load ./common.zeek

# Hold the trace until every other node is there, so that nothing this worker
# publishes is lost. worker-2, which sees the click, also waits for the link
# from the mail that worker-1 sees.
global up: set[string];
global have_link = ( Cluster::node != "worker-2" );
global running = F;

function go()
	{
	if ( running || ! have_link || |up| < |Cluster::nodes| - 1 )
		return;
	running = T;
	continue_processing();
	}

event zeek_init() &priority=100
	{
	suspend_processing();
	}

event Cluster::node_up(name: string, id: string)
	{
	add up[name];
	go();
	}

event SMTPurl::m_w_smtpurls_add(link: string, mail_info: SMTPurl::mi) &priority=-5
	{
	if ( link == "http://download.example.net/tool.exe" )
		{
		have_link = T;
		go();
		}
	}

event finish()
	{
	terminate();
	}
# @TEST-END-FILE

# @TEST-START-FILE check-log.sh
#!/bin/sh
# DONE once the click is logged and the notices are in, plus a grace period so that
# a duplicate would also land.
[ -f DONE ] && exit 0
[ -f notice.log ] && [ -f smtp_clicked_urls.log ] || exit 0
if grep -q FileDownload notice.log && grep -q SensitivePOST notice.log && grep -q ExternalMassMail notice.log; then
	sleep 3
	echo "DONE" > DONE
fi
exit 0
# @TEST-END-FILE
