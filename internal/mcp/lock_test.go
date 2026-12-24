package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/elitesoft/teapot/internal/engine"
)

// While the vault is idle-locked, a gated tool answers "setup" with the unlock
// message and does not run.
func TestLockedVaultAnswersSetup(t *testing.T) {
	eng := testEngine(t)
	eng.Lock()
	cs, ctx := connect(t, eng)
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "ssh_exec", Arguments: map[string]any{"host": "root@192.0.2.1", "command": "ls"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var out struct{ Decision, Message string }
	_ = json.Unmarshal(raw, &out)
	if out.Decision != "setup" || out.Message != engine.LockedMsg {
		t.Fatalf("locked ssh_exec = %s", raw)
	}
	if n := eng.Needs(); len(n) != 1 || n[0].Kind != engine.NeedUnlock {
		t.Fatalf("needs = %+v", n)
	}
	// A tool without a decision field reports an error instead.
	res, err = cs.CallTool(ctx, &msdk.CallToolParams{Name: "secret_set", Arguments: map[string]any{"service": "s", "env": "dev", "name": "X", "generate": 20}})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatal("secret_set ran on a locked vault")
	}
	if err == nil && !strings.Contains(textOf(res), "locked") {
		t.Fatalf("secret_set error = %q", textOf(res))
	}
}

func textOf(r *msdk.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*msdk.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}
