#!/usr/bin/env python3
"""Build the synthetic traces for the tests. Standard library only; no TCP checksums
(run zeek with -C).

    python3 make-trace.py [output-directory]

10.1.0.0/16 is the local network: the mail server 10.1.0.25 and the client
10.1.0.50. Everything else is a documentation address, and every name is under
example.com (the site in the tests), example.net or example.org.

smtp-url-analysis.pcap:

  1. A message from promo@example.net to alice@example.com. Its text says
     "phishing" and "click here" (-> MsgBody) and holds these links:
       http://www.example.com/help                        the site itself
       http://www.example.com.login.example.net/verify    -> BogusSiteURL, once the
                                                             site's domain is set
       http://192.0.2.80/c.jpg                            -> DottedURL
       http://files.example.net/docs/invoice.pdf          -> WatchedFileType
       http://phish.example.net/exploit/login             -> SensitiveURI
       http://download.example.net/tool.exe               clicked below
  2. A message from bulk@example.net to 55 recipients     -> ExternalMassMail (50),
                                                             TargetedSubject (25)
  3. A message from bad@example.net, subject "Invoice overdue": sender and
     subject are on the indicator list of one test        -> Malicious_Mailfrom,
                                                             Malicious_subject
  4. 10.1.0.50 fetches http://download.example.net/tool.exe, a Windows program
     (an MZ/PE header followed by zero bytes)             -> smtp_clicked_urls.log,
                                                             FileDownload
  5. 10.1.0.50 posts a user name and a password to the
     same server                                          -> SMTP::SensitivePOST
  6. 10.1.0.51 fetches http://other.example.org/index.html, a link from no
     message                                              -> nothing

For the cluster test the messages (1-3) are also written to
smtp-url-analysis-part1.pcap and the web traffic (4-6) to
smtp-url-analysis-part2.pcap: one worker sees the mail, another one the click.
"""
import os
import struct
import sys

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
BASE_TIME = 1798761600      # fixed, so that the traces are the same on every run
MAILSRV, RELAY, CLIENT, WEB = "10.1.0.25", "198.51.100.25", "10.1.0.50", "192.0.2.90"


def ip(a):
    return bytes(int(x) for x in a.split("."))


def pkt(src, sport, dst, dport, seq, ack, flags, payload=b""):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip(src), ip(dst))
    return eth + iph + tcp


def session(t, cli, cport, srv, sport, exchange):
    """A TCP connection. exchange: list of ("c" or "s", bytes). Returns (time, frame)s."""
    out, cs, ss = [], 1000, 5000

    def add(frame):
        out.append((t + len(out) * 0.001, frame))

    add(pkt(cli, cport, srv, sport, cs, 0, 0x02)); cs += 1
    add(pkt(srv, sport, cli, cport, ss, cs, 0x12)); ss += 1
    add(pkt(cli, cport, srv, sport, cs, ss, 0x10))
    for who, data in exchange:
        for i in range(0, len(data), 1200):
            chunk = data[i:i + 1200]
            if who == "c":
                add(pkt(cli, cport, srv, sport, cs, ss, 0x18, chunk)); cs += len(chunk)
                add(pkt(srv, sport, cli, cport, ss, cs, 0x10))
            else:
                add(pkt(srv, sport, cli, cport, ss, cs, 0x18, chunk)); ss += len(chunk)
                add(pkt(cli, cport, srv, sport, cs, ss, 0x10))
    add(pkt(cli, cport, srv, sport, cs, ss, 0x11)); cs += 1
    add(pkt(srv, sport, cli, cport, ss, cs, 0x11)); ss += 1
    add(pkt(cli, cport, srv, sport, cs, ss, 0x10))
    return out


def mail(t, cport, mailfrom, rcpts, from_hdr, to_hdr, subject, msgid, body):
    ex = [("s", b"220 mail.example.com ESMTP\r\n"),
          ("c", b"EHLO relay.example.net\r\n"), ("s", b"250 mail.example.com\r\n"),
          ("c", ("MAIL FROM:<%s>\r\n" % mailfrom).encode()), ("s", b"250 OK\r\n")]
    for r in rcpts:
        ex += [("c", ("RCPT TO:<%s>\r\n" % r).encode()), ("s", b"250 OK\r\n")]
    ex += [("c", b"DATA\r\n"), ("s", b"354 End data with <CR><LF>.<CR><LF>\r\n")]
    msg = ("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: Thu, 31 Dec 2026 00:00:00 +0000\r\n"
           "Message-ID: <%s@relay.example.net>\r\nMIME-Version: 1.0\r\n"
           "Content-Type: text/plain; charset=us-ascii\r\n\r\n%s\r\n.\r\n"
           % (from_hdr, to_hdr, subject, msgid, body))
    ex += [("c", msg.encode()), ("s", b"250 OK queued\r\n"), ("c", b"QUIT\r\n"), ("s", b"221 Bye\r\n")]
    return session(t, RELAY, cport, MAILSRV, 25, ex)


def http(t, cli, cport, srv, request, response):
    return session(t, cli, cport, srv, 80, [("c", request), ("s", response)])


def response(body, ctype):
    return ("HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n"
            % (ctype, len(body))).encode() + body


BODY1 = "\r\n".join([
    "Dear user,",
    "to protect your mailbox from phishing please click here and confirm:",
    "http://www.example.com.login.example.net/verify",
    "More about this at http://www.example.com/help",
    "Picture: http://192.0.2.80/c.jpg",
    "Statement: http://files.example.net/docs/invoice.pdf",
    "Portal: http://phish.example.net/exploit/login",
    "Viewer: http://download.example.net/tool.exe",
    "Thank you.",
])

# A minimal Windows program header: MZ, the offset of the PE header, PE.
PROGRAM = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\x00\x00" + struct.pack("<HH", 0x14C, 1) + bytes(400)

mails, web = [], []
mails += mail(1.0, 40001, "promo@example.net", ["alice@example.com"],
              '"Help Desk" <promo@example.net>', "alice@example.com", "Your account", "m1", BODY1)
mails += mail(2.0, 40002, "bulk@example.net", ["user%02d@example.com" % i for i in range(55)],
              "bulk@example.net", "list@example.com", "Big news", "m2", "Nothing to click in this one.")
mails += mail(3.0, 40003, "bad@example.net", ["bob@example.com"],
              "bad@example.net", "bob@example.com", "Invoice overdue", "m3", "Please pay.")

web += http(10.0, CLIENT, 41001, WEB,
            b"GET /tool.exe HTTP/1.1\r\nHost: download.example.net\r\nUser-Agent: zeek-test/1.0\r\nAccept: */*\r\n\r\n",
            response(PROGRAM, "application/octet-stream"))
form = b"user=bob&password=Secret-12345"
web += http(11.0, CLIENT, 41002, WEB,
            b"POST /login.php HTTP/1.1\r\nHost: download.example.net\r\nUser-Agent: zeek-test/1.0\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + str(len(form)).encode() + b"\r\n\r\n" + form,
            response(b"<html>ok</html>\n", "text/html"))
web += http(12.0, "10.1.0.51", 41003, "192.0.2.91",
            b"GET /index.html HTTP/1.1\r\nHost: other.example.org\r\nUser-Agent: zeek-test/1.0\r\nAccept: */*\r\n\r\n",
            response(b"<html>ok</html>\n", "text/html"))


def write(fname, frames):
    path = os.path.join(OUT_DIR, fname)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in sorted(frames, key=lambda x: x[0]):
            usec = int(round(t * 1000000))
            f.write(struct.pack("<IIII", BASE_TIME + usec // 1000000, usec % 1000000, len(fr), len(fr)) + fr)
    print(path, len(frames), "frames")


write("smtp-url-analysis.pcap", mails + web)
write("smtp-url-analysis-part1.pcap", mails)
write("smtp-url-analysis-part2.pcap", web)
