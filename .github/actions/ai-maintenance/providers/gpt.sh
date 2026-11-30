# shellcheck shell=bash
# Provider "gpt": Pi coding agent (`pi --mode json`) with an OpenAI API key.
# Calls the OpenAI Responses API directly, so it works with both ChatGPT
# subscription monthly API credits and purchased API balances (unlike
# `codex exec`, which OpenAI blocks on API-credit-enrolled organizations).
# Pool options: "model" ("<model> [effort]": --provider openai --model,
# --thinking; clamped levels are reported via ai_report_effort), "base_url"
# (written to an owner-only models.json and removed after the run).
# Version: PI_VERSION (npm @earendil-works/pi-coding-agent).

# shellcheck disable=SC2034 # read by run.sh
PROVIDER_EXHAUSTED_REGEX='insufficient_quota|exceeded your current quota|credit_balance_exhausted|incorrect api key'
# shellcheck disable=SC2034 # read by run.sh
PROVIDER_INSTALL_ENV='PI_VERSION'
# shellcheck disable=SC2034 # read by run.sh
PROVIDER_TRANSCRIPT=pi.jsonl

gpt_dir() { printf '%s/pi' "$AI_TOOLS_DIR"; }

provider_install() {
    ai_npm_install "$(gpt_dir)" "@earendil-works/pi-coding-agent@${PI_VERSION:-1.7.0}"
}

# provider_run KEY PROMPT_FILE FINAL_FILE MODEL OPTIONS_JSON EFFORT
provider_run() {
    local key=$1 prompt=$2 final=$3 model=$4 options=$5 effort=${6:-} stream rc agent_dir used last_msg
    stream="$AI_ATTEMPT_DIR/pi.jsonl"
    agent_dir="$AI_ATTEMPT_DIR/pi-agent"
    last_msg="$AI_ATTEMPT_DIR/last-assistant.json"
    (umask 077 && mkdir -p "$agent_dir")
    # Pass base_url through an owner-only models.json, reading options on
    # stdin so gateway credentials never appear in process arguments.
    if jq -e '(.base_url // "") != ""' >/dev/null <<<"$options"; then
        (umask 077 && jq -c '{providers: {openai: {baseUrl: .base_url}}}' <<<"$options" >"$agent_dir/models.json")
    fi
    # The container is the sandbox. Disable extensions, MCP and untrusted
    # project-local config (--no-approve still loads AGENTS.md); --offline
    # avoids startup version/catalog requests to pi.dev.
    local -a args=(--mode json --no-session --no-extensions --no-mcp --no-approve
        --agent-dir "$agent_dir" --offline)
    # Pi requires --model whenever --provider is given; without a model,
    # exporting only OPENAI_API_KEY selects Pi's default OpenAI model.
    [ -n "$model" ] && args+=(--provider openai --model "${model#openai/}")
    [ -n "$effort" ] && args+=(--thinking "$effort")
    # Only the pool key may authenticate; drop any other provider keys so
    # Pi always routes through OpenAI with this attempt's key. The prompt
    # goes on standard input, never in process arguments.
    (
        unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_OAUTH_TOKEN \
            CLAUDE_CODE_OAUTH_TOKEN GEMINI_API_KEY GOOGLE_API_KEY \
            OPENROUTER_API_KEY AZURE_OPENAI_API_KEY AZURE_OPENAI_BASE_URL \
            OPENAI_BASE_URL OPENAI_ORG_ID OPENAI_PROJECT_ID CODEX_API_KEY
        export OPENAI_API_KEY="$key" PI_OFFLINE=1
        exec "$(gpt_dir)/node_modules/.bin/pi" "${args[@]}" <"$prompt"
    ) |
        tee "$stream" |
        jq --unbuffered -Rr 'fromjson? | objects |
            if .type == "message_end" and (.message | type) == "object" and .message.role == "assistant" then
                (.message.content[]? | objects
                    | if .type == "text" then .text
                      elif .type == "toolCall" then "→ \(.name)"
                      else empty end),
                (if (.message.stopReason // "") == "error" or (.message.stopReason // "") == "aborted" then
                    "error: \(.message.errorMessage // .message.stopReason)"
                 else empty end)
            elif .type == "auto_retry_end" and .success == false then
                "error: \(.finalError // "retry failed")"
            else empty end'
    rc=${PIPESTATUS[0]}
    rm -f "$agent_dir/models.json"
    # Read pi.jsonl incrementally: keep only the last assistant message_end
    # record in memory and derive final text, stopReason and effort from it.
    (umask 077 && jq -nRc '
        reduce inputs as $line (null;
            (try ($line | fromjson) catch null) as $e
            | if ($e | type) == "object" and $e.type == "message_end"
                 and ($e.message | type) == "object" and $e.message.role == "assistant" then
                $e.message
              else . end)
    ' "$stream" >"$last_msg") || rm -f "$last_msg"
    if [ -s "$last_msg" ]; then
        jq -r 'objects | [.content[]? | objects | select(.type == "text") | .text] | join("\n")' "$last_msg" >"$final" || true
    else
        : >"$final"
    fi
    # Pi --mode json exits 0 on API/provider errors and signals failure
    # through stopReason on the final assistant message.
    if [ "$rc" -eq 0 ] && { [ ! -s "$last_msg" ] || ! jq -e 'type == "object" and (.stopReason // "") == "stop"' "$last_msg" >/dev/null; }; then
        rc=1
    fi
    jq -Rr 'fromjson? | objects |
        if .type == "message_end" and (.message | type) == "object" and .message.role == "assistant" and (.message.errorMessage // "") != "" then
            .message.errorMessage
        elif .type == "auto_retry_end" and .success == false and (.finalError // "") != "" then
            .finalError
        else empty end' "$stream" >"$AI_ATTEMPT_DIR/error.txt" || true
    if [ -n "$effort" ] && [ -s "$last_msg" ]; then
        used=$(jq -r 'objects | (.providerThinkingLevel // .thinkingLevel // "")' "$last_msg" 2>/dev/null || true)
        if [ -n "$used" ] && [ "$used" != "$effort" ] && ai_is_effort "$used"; then
            ai_report_effort "$used"
        fi
    fi
    rm -f "$last_msg"
    return "$rc"
}
