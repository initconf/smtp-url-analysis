=================
smtp-url-analysis
=================

Follows the links in e-mail into web traffic. The package extracts the links
from mail seen over SMTP, remembers them, and when a host on your network
requests one of them over HTTP it logs the click together with the message the
link came from. On top of that it raises notices for a set of phishing
heuristics.

It sees what Zeek sees: mail over unencrypted SMTP and clicks over unencrypted
HTTP. Links to https sites are logged, but their clicks cannot be seen.

Needs Zeek 8.1 or later. Tested on 8.1.1, 8.2.1, 9.0-dev and 9.1-dev.

Installation
------------

::

    zkg install zeek/initconf/smtp-url-analysis

or ``@load`` the ``scripts`` directory of a checkout. Then set at least your
domains (see Configuration).

Logs
----

``smtpurl_links.log``
    Every link found in a message: ``ts``, ``uid``, ``id``, ``host``, ``url``.

``smtp_clicked_urls.log``
    A link from a message that was requested over HTTP: the HTTP connection,
    ``host``, ``url``, and from the message ``mail_ts``, ``mail_uid``, ``from``,
    ``to``, ``subject``.

Example, from the test trace::

    10.1.0.50  http://download.example.net/tool.exe  "Help Desk" <promo@example.net>  Your account

Notices
-------

About the links in a message:

``SMTPurl::SensitiveURI``
    The link matches ``suspicious_text_in_url``.
``SMTPurl::DottedURL``
    The link has an IP address in place of a host name.
``SMTPurl::WatchedFileType``
    The link ends in a file type from ``suspicious_file_types``. Noisy; meant
    for logging.
``SMTPurl::BogusSiteURL``
    The host contains your domain but is not one of your hosts, as in
    ``http://www.example.com.login.example.net/``.
``SMTPurl::MsgBody``
    The text matches ``suspicious_text_in_body`` and says "click here".

After a click:

``SMTPurl::FileDownload``
    The clicked link returned a file whose type matches ``watch_mime_types``
    (by default Windows programs).
``SMTP::SensitivePOST``
    An HTTP POST whose body mentions a password, or a POST to a server that
    hosted a clicked link.
``SMTP::SensitivePasswd``
    Such a POST mentions your domain and carries what looks like a strong
    password.

From the indicator feed (``smtp_indicator_feed``):

``SMTPurl::Malicious_Mailfrom``, ``Malicious_from``, ``Malicious_Mailto``, ``Malicious_rcptto``, ``Malicious_reply_to``, ``Malicious_subject``, ``Malicious_Path``, ``Malicious_URL``, ``Malicious_Attachment``
    The sender, a recipient, the reply address, the subject, a relay address,
    a link or an attachment name is on the list. These notices get
    ``Notice::ACTION_EMAIL``.

Mass mailings, counted per sender and per subject over four hours:

``SMTPurl::ExternalMassMail``, ``ExternalBCCSender``, ``InternalMassMail``, ``InternalBCCSender``
    A sender reached 50, 100, 250, ... recipients (``smtp_threshold``).
    Internal or external by ``site_email``; BCC when the To header says
    undisclosed recipients.
``SMTPurl::TargetedSubject``, ``SubjectMassMail``, ``bcc_HighVolumeSubject``
    A subject reached 25, 50, 100, ... recipients (``smtp_subject_threshold``).
``SMTPurl::ManyMsgOrigins``
    A sender's mail came from more than 20 different origin addresses.

Configuration
-------------

``scripts/configure-variables-in-this-file.zeek`` is an example with every
setting; it is not loaded. Copy what you need into your site policy. The ones
that matter most::

    redef SMTPurl::site_domain = /example\.com/;
    redef SMTPurl::site_sub_domains = /(^|\.)example\.com(:[0-9]+)?$/;
    redef SMTPurl::site_email = /@(.*\.)?example\.com/;
    redef SMTPurl::ignore_mailfroms += /zeek@/;      # your own alert mail

Until ``site_domain`` and ``site_email`` are set there is no BogusSiteURL and
every sender counts as external.

The feeds are tab-separated files, read again when they change, and not read
when their path is empty.

``smtp_indicator_feed``: anything to look for, whatever its kind::

    #fields	indicator	description
    bad@example.net	a sender from an earlier case
    Invoice overdue	a subject from an earlier case

``ok_bulk_sender_ip_feed``: senders (or subjects) that may send mass mail::

    #fields	mailfrom
    newsletter@example.net

On a cluster
------------

A worker that sees a message sends each new link to the manager, which passes
it to all workers; whichever worker sees the click reports it to the manager,
which writes ``smtp_clicked_urls.log``. Mass mailings are counted on the
manager, from the SMTP records the workers send. The indicator feed is read by
every node. No proxy is needed.

A click that arrives within moments of its message can be missed: the link has
to travel worker, manager, worker first.

Limits
------

- Links are kept for 12 hours after they were last looked up; a click later
  than that is not connected to its message.
- With this package loaded Zeek's ``detect-MHR`` policy is loaded too, which
  looks up file hashes at Team Cymru's Malware Hash Registry over DNS.
- ``SMTP::SensitivePOST`` is raised for every cleartext POST that mentions a
  password, click or not, and twice when the server also hosted a clicked link.
- Several notice types are declared and never raised (URLClick, RareURLClick,
  AddressSpoofer, NameSpoofer and others): they belong to heuristics that need
  a database and are not part of this package.

Tests
-----

::

    cd tests && btest -d

Five tests on synthetic traces (``tests/Traces/make-trace.py`` builds them), one
with a manager, a proxy and two workers over ZeroMQ. They need only an
installed Zeek and btest.
