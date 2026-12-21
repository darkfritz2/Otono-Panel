#!/usr/bin/perl
# Otono Panel: one request to CSF's own web interface, ConfigServer::DisplayUI, which CSF installs
# for the control panels it supports. The agent runs this as root (csf_ui.go): the query string in
# OTONO_CSF_QUERY, a form body on stdin, the visitor's address in REMOTE_ADDR. It prints a CGI
# header and the page; links in the page are relative to the panel's frame URL.
use strict;
use lib '/usr/local/csf/lib';
use ConfigServer::DisplayUI;
use ConfigServer::Config;

my %form;
my $body = do { local $/; <STDIN> } // '';
for my $pair ( split /&/, ( $ENV{OTONO_CSF_QUERY} // '' ) . '&' . $body ) {
    next if $pair eq '';
    my ( $k, $v ) = split /=/, $pair, 2;
    for ( $k, $v ) {
        $_ //= '';
        tr/+/ /;
        s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    }
    # Only & separates fields: otonod audits the form and reads it the same way.
    # A repeated field is joined with NUL, as the Webmin and cPanel front ends of CSF do.
    $form{$k} = exists $form{$k} ? "$form{$k}\0$v" : $v;
}

open( my $fh, '<', '/etc/csf/version.txt' ) or die "CSF is not installed\n";
my $version = <$fh> // '';
close $fh;
$version =~ s/[^0-9A-Za-z.\-]//g;
my $codename = ConfigServer::Config->getCodename() // '';
$codename =~ s/[^0-9A-Za-z .\-]//g;

my $images = 'images';
my $action = $form{action} // '';
# These answer the page's own background requests: output only, no page around it.
my $bare = $action eq 'tailcmd' || $action =~ /^cf/ || $action eq 'logtailcmd' || $action eq 'loggrepcmd';

print "Content-type: text/html\r\n\r\n";
unless ($bare) {
    print <<"HTML";
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ConfigServer Security &amp; Firewall</title>
<script>
// The panel frames this page sandboxed (opaque origin), where reading localStorage throws and stops
// CSF's scripts. A store in memory stands in.
// shortcut: CSF's theme choice is forgotten on the next page, upgrade if admins miss it.
try { window.localStorage; } catch (e) {
  ['localStorage', 'sessionStorage'].forEach(function (name) {
    var m = {};
    Object.defineProperty(window, name, { configurable: true, value: {
      getItem: function (k) { return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; },
      setItem: function (k, v) { m[k] = String(v); },
      removeItem: function (k) { delete m[k]; },
      clear: function () { m = {}; },
      key: function (i) { var k = Object.keys(m); return i < k.length ? k[i] : null; },
      get length() { return Object.keys(m).length; }
    } });
  });
}
try { document.documentElement.setAttribute('data-theme', localStorage.getItem('theme') || 'light'); } catch (e) {}
</script>
<link rel="stylesheet" href="$images/bootstrap/css/bootstrap.min.css?v=$version">
<link rel="stylesheet" href="$images/configserver.css?v=$version">
<script>var csfCodename = "$codename";</script>
<script src="$images/csf.min.js?v=$version"></script>
<script src="$images/jquery.min.js?v=$version"></script>
<script src="$images/csfont.min.js?v=$version"></script>
<script src="$images/bootstrap/js/bootstrap.min.js?v=$version"></script>
<style>.mobilecontainer{display:none}.normalcontainer{display:block}</style>
</head>
<body>
<div id="loader"></div>
<div class="container-fluid">
<div class="panel panel-default"><h4><img src="$images/csf_small.png" alt="" style="padding-left:10px"> ConfigServer Security &amp; Firewall - csf v$version</h4></div>
HTML
}

ConfigServer::DisplayUI::main( \%form, 'index', 0, $images, $version );

unless ($bare) {
    print <<"HTML";
<script>
\$('#loader').hide();
\$(function () { \$('[data-tooltip="tooltip"]').tooltip(); });
</script>
</body>
</html>
HTML
}
