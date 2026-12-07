# Example settings. This file is not loaded by the package: copy what you need
# into your own site policy (local.zeek), after the package is loaded.

# Your domains. A link whose host contains site_domain without being one of
# your hosts (site_sub_domains) raises BogusSiteURL, for example
# http://www.example.com.login.example.net/.
redef SMTPurl::site_domain = /example\.com/;
redef SMTPurl::site_sub_domains = /(^|\.)example\.com(:[0-9]+)?$/;

# Addresses at your site: internal senders, and recipients counted as yours.
redef SMTPurl::site_email = /@(.*\.)?example\.com/;

# Links.
redef SMTPurl::suspicious_text_in_url += /\/auth\/view\/share\/|LoginVerification\.php/;
redef SMTPurl::suspicious_file_types += /\.xls$|\.doc$|\.docx$|\.rar$|\.exe$|\.zip$/;
redef SMTPurl::ignore_file_types += /\.gif$|\.jpg$|\.css$/;
redef SMTPurl::ignore_fp_links += /lists\.example\.com/;

# Mail that is not looked at: your own alert mail, and your relays.
redef SMTPurl::ignore_mailfroms += /zeek@/;
redef SMTPurl::ignore_mail_originators += { 192.0.2.0/24 };

# Text in a message body that, together with "click here", raises MsgBody.
redef SMTPurl::suspicious_text_in_body += /[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]/;

# Feeds (tab-separated, see the README). Unset: not read.
redef SMTPurl::smtp_indicator_feed = "/path/to/smtp_malicious_indicators.out";
redef SMTPurl::ok_bulk_sender_ip_feed = "/path/to/ok_bulk_senders";

# Downloads from a clicked link that raise FileDownload.
redef SMTPurl::watch_mime_types += /application\/java-archive|application\/msword|application\/pdf/;

# Skip https links and ignored file types early (they cannot be seen clicked).
redef SMTPurl::OPTIMIZATION = T;
