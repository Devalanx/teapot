package mcp

import (
	"context"
	"errors"
	"reflect"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/elitesoft/teapot/internal/engine"
)

// addGated registers a tool whose every call goes through the engine's idle lock
// (PLAN_PHASE6 D2): it counts as activity, and while the vault is locked the agent
// gets decision "setup" telling it the user must unlock Teapot — the tool never runs.
func addGated[In, Out any](s *msdk.Server, eng *engine.Engine, t *msdk.Tool, h msdk.ToolHandlerFor[In, Out]) {
	msdk.AddTool(s, t, func(ctx context.Context, ss *msdk.ServerSession, p *msdk.CallToolParamsFor[In]) (*msdk.CallToolResultFor[Out], error) {
		end, msg := eng.AgentBegin(ctx)
		defer end()
		if msg != "" {
			var out Out
			if setDecision(&out, "setup", msg) {
				return done(out, "setup — "+msg), nil
			}
			return nil, errors.New(msg)
		}
		return h(ctx, ss, p)
	})
}

// setDecision fills Decision/Message on a result struct that has them.
func setDecision(out any, decision, msg string) bool {
	v := reflect.ValueOf(out).Elem()
	if v.Kind() != reflect.Struct {
		return false
	}
	d, m := v.FieldByName("Decision"), v.FieldByName("Message")
	if !d.IsValid() || !m.IsValid() || d.Kind() != reflect.String || m.Kind() != reflect.String || !d.CanSet() || !m.CanSet() {
		return false
	}
	d.SetString(decision)
	m.SetString(msg)
	return true
}
