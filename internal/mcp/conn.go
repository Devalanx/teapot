package mcp

import (
	"errors"
	"io"
	"reflect"
	"unsafe"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ConnTransport is an MCP transport over one stream connection, with the same
// newline-delimited JSON framing as stdio (the hardened daemon serves each unix
// socket connection with it, so `teapot mcp` can proxy stdio byte for byte).
//
// go-sdk v0.2.0 has this transport (ioTransport) but doesn't export a constructor
// for an arbitrary stream, so this builds a StdioTransport and points its stream at
// rwc. Pinned SDK version; TestConnTransport fails loudly if the layout changes.
func ConnTransport(rwc io.ReadWriteCloser) (msdk.Transport, error) {
	t := &msdk.StdioTransport{}
	f := reflect.ValueOf(t).Elem().FieldByName("ioTransport").FieldByName("rwc")
	if !f.IsValid() || f.Type() != reflect.TypeFor[io.ReadWriteCloser]() {
		return nil, errors.New("mcp: unexpected go-sdk StdioTransport layout")
	}
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(rwc))
	return t, nil
}
