// Package claude carries the Claude Code pieces Teapot installs with `teapot setup`
// (the skill and the guard hook), so a packaged binary needs no repo checkout.
package claude

import _ "embed"

//go:embed skills/teapot/SKILL.md
var Skill []byte

//go:embed hooks/teapot-guard.py
var GuardHook []byte
