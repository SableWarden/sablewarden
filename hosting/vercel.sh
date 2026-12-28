#!/bin/sh
# Three SableWarden rules for the firewall of Vercel. They fit the free Hobby plan.
# Guide: https://github.com/SableWarden/sablewarden/blob/main/docs/hosting.md
#
# Run this in the folder of your project, after "vercel link". It only prepares the rules.
# They work after you have read them and typed: vercel firewall publish
set -eu

# Programs that name themselves as an attack tool get a check that people pass.
vercel firewall rules add "SableWarden tools" --yes --action challenge \
	--description "Check visitors that name an attack tool" \
	--condition '{"type":"user_agent","op":"re","value":"[Ss]qlmap|[Nn]ikto|[Nn]uclei|[Pp]rojectdiscovery|[Ww]pscan|[Gg]obuster|[Ff]eroxbuster|[Dd]irbuster|[Ff]uzz [Ff]aster [Uu] [Ff]ool|[Nn]map [Ss]cripting [Ee]ngine|[Mm]asscan|[Zz]grab|[Dd]alfox|[Ww]fuzz|[Cc]ommix|[Aa]ntifox|[Ss]copeweaver|[Hh]exstrike|[Cc]yberstrikeai|[Nn]yxstrike|[Dd]ecepticon/|[Xx]algorix|[Pp]entagi/|[Nn]eurosploit|[Rr]aptor [Ss]ecurity [Ss]canner|[Pp]entest-[Aa]i|[Bb]litzstrike|[Pp]entesterflow|[Pp]entestcopilot/|[Pp]ensar-[Aa]pex|WPScan|DirBuster|HexStrike"}'

# Files that scanners look for. Remove this rule if you serve WordPress through Vercel.
vercel firewall rules add "SableWarden paths" --yes --action challenge \
	--description "Check requests for files that only scanners want" \
	--condition '{"type":"raw_path","op":"re","value":"^/+(\\.env|\\.git/|\\.svn/|\\.aws/|\\.ssh/|\\.DS_Store|wp-(admin|login|config|content|includes)|xmlrpc\\.php|phpmyadmin|phpinfo|cgi-bin/|vendor/phpunit|actuator/(env|heapdump)|server-status)"}'

# More than 600 requests in a minute from one address. Built files of Next.js do not count.
vercel firewall rules add "SableWarden flood" --yes --action rate_limit \
	--description "Stop an address after 600 requests in 60 seconds" \
	--condition '{"type":"path","op":"pre","value":"/"}' \
	--condition '{"type":"path","op":"pre","value":"/_next/static/","neg":true}' \
	--rate-limit-window 60 --rate-limit-requests 600 --rate-limit-keys ip --rate-limit-action rate_limit

echo
echo "Nothing is live yet. Read the rules:   vercel firewall diff"
echo "Then switch them on:                   vercel firewall publish"
echo "Or throw them away:                    vercel firewall discard"
