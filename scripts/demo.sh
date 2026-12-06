#!/bin/sh
# Starts a throwaway zoxot server with a few sessions, for trying the app in
# a simulator: state in build/demo, the server on 127.0.0.1:${PORT:-7713}.
# Then run `ZOXOT_HOME=build/demo bin/zoxot pair -addr 127.0.0.1:7713`.
set -eu
cd "$(dirname "$0")/.."
PORT=${PORT:-7713}
ZOXOT_HOME=$PWD/build/demo
export ZOXOT_HOME
bin=$PWD/bin/zoxot

if [ -f build/demo/serve.pid ]; then
	kill "$(cat build/demo/serve.pid)" 2>/dev/null || true
	# shellcheck disable=SC2046 # one ID per word
	"$bin" kill $("$bin" ls | awk 'NR > 1 { print $1 }') 2>/dev/null || true
	sleep 0.5
fi
rm -rf build/demo
# A home and an environment of its own, so the sessions don't run your shell
# setup. Each says (OSC 7) it's in a folder under /Users/dev, which the app
# shows as ~/..., not where this checkout is.
HOME=$PWD/build/demo/home
mkdir -p "$HOME"
export HOME

# Stand-in Claude Code, Codex and Pi in ~/.local/bin, where the server
# looks, with saved sessions where each keeps them (in /Users/dev like the
# rest; continuing one falls back to this home), and a subagent's and a
# script's run the list leaves out.
mkdir -p "$HOME/.local/bin"
for agent in claude codex pi; do
	printf '#!/bin/sh\nprintf "%s: continuing %%s\\r\\n> " "$2"\nexec sh\n' "$agent" >"$HOME/.local/bin/$agent"
	chmod +x "$HOME/.local/bin/$agent"
done
# session FILE MINUTES-AGO LINE... writes a session file, last touched then.
session() {
	f=$1 ago=$2
	shift 2
	mkdir -p "$(dirname "$f")"
	printf '%s\n' "$@" >"$f"
	touch -t "$(date -v-"$ago"M +%Y%m%d%H%M.%S 2>/dev/null || date +%Y%m%d%H%M.%S)" "$f"
}
claude=$HOME/.claude/projects/-Users-dev-app
user() { printf '{"type":"user","cwd":"%s","message":{"role":"user","content":"%s"}}' "$1" "$2"; }
session "$claude/3f2a9c1e-5b7d-4e8a-9c6f-1d2e3f4a5b6c.jsonl" 12 "$(user /Users/dev/app 'Make the parser accept tabs')"
session "$claude/8b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e.jsonl" 190 "$(user /Users/dev/app 'Why does the release build skip the icons?')" \
	'{"type":"ai-title","aiTitle":"Fix missing icons in release builds","sessionId":"8b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"}'
session "$claude/3f2a9c1e-5b7d-4e8a-9c6f-1d2e3f4a5b6c/subagents/agent-a1.jsonl" 11 \
	'{"type":"user","cwd":"/Users/dev/app","isSidechain":true,"message":{"role":"user","content":"Find the lexer"}}'
codex=$HOME/.codex/sessions/$(date +%Y/%m/%d)
meta() { printf '{"type":"session_meta","payload":{"id":"%s","cwd":"%s","source":"%s"}}' "$1" "$2" "$3"; }
ask() { printf '{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"%s"}]}}' "$1"; }
session "$codex/rollout-1-019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b.jsonl" 45 "$(meta 019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b /Users/dev/infra cli)" \
	"$(ask '<environment_context>shell</environment_context>')" "$(ask 'Review the deploy plan before applying it')"
session "$codex/rollout-2-019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5c.jsonl" 5 "$(meta 019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5c /Users/dev/infra exec)" \
	"$(ask 'Summarize the logs')"
pi=$HOME/.pi/agent/sessions/--Users-dev-site--
session "$pi/1_019a3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d.jsonl" 95 \
	'{"type":"session","version":"3","id":"019a3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d","cwd":"/Users/dev/site"}' \
	'{"type":"message","id":"a1","message":{"role":"user","content":[{"type":"text","text":"Make the footer links work on small screens"}]}}'
session "$codex/rollout-3-019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5d.jsonl" 1500 "$(meta 019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5d /Users/dev/app cli)" \
	"$(ask 'Add a test for the empty config')"
env -i HOME="$HOME" ZOXOT_HOME="$ZOXOT_HOME" ZOXOT_SHELL=/bin/sh ZOXOT_UPDATE_BASE=off SHELL=/bin/sh PATH=/usr/bin:/bin:/usr/sbin:/sbin LANG=en_US.UTF-8 \
	nohup "$bin" serve -addr "127.0.0.1:$PORT" -no-gtach -no-discovery >build/demo/serve.log 2>&1 &
echo $! >build/demo/serve.pid
sleep 1

# zoxot new starts the session itself, with its own environment.
new() { env -i HOME="$HOME" ZOXOT_HOME="$ZOXOT_HOME" ZOXOT_SHELL=/bin/sh ZOXOT_UPDATE_BASE=off SHELL=/bin/sh PATH=/usr/bin:/bin:/usr/sbin:/sbin LANG=en_US.UTF-8 "$bin" new -dir "$HOME" "$1" >/dev/null; }
shell="exec env PS1='\$ ' sh"
at() { printf '\\033]7;file://workstation/Users/dev/%s\\007' "$1"; }

ask=$(printf %s 'Apply 3 to add, 1 to change?' | base64)
new "printf '\033]2;deploy plan\007$(at infra)\033[1mPlan:\033[0m \033[32m3 to add\033[0m, \033[33m1 to change\033[0m, \033[31m0 to destroy\033[0m\r\n\r\n  \033[32m+\033[0m aws_s3_bucket.logs\r\n  \033[32m+\033[0m aws_iam_role.reader\r\n  \033[33m~\033[0m aws_cloudfront_distribution.site\r\n\r\nApply these changes? [y/N] \033]7501;state=blocked:kind=permission:app=terraform:msg=$ask\033\\\\'; read a; echo \"answer: \$a\"; $shell"
new "printf '\033]2;tests\007$(at site)\033]7501;state=working:progress=60\007'; for i in 1 2 3 4 5 6; do printf '\033[32mok\033[0m   example.com/site/pkg%s   0.%ss\r\n' \$i \$i; done; $shell"
work=$(printf %s 'Running go test ./...' | base64)
new "printf '\033]2;agent\007$(at app)> Make the parser accept tabs\r\n\r\n\033[36m*\033[0m Read parser/lex.go\r\n\033[36m*\033[0m Edited parser/lex.go (+12 -3)\r\n\033[36m*\033[0m Running go test ./...\r\n\033]7501;state=working:app=agent:msg=$work\007'; exec sleep 86400"
echo "serving on 127.0.0.1:$PORT"
