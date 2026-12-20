package export

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/elitesoft/teapot/internal/store"
)

// Postman v2.1.0 collection shapes (only the fields we emit).
type pmCollection struct {
	Info     pmInfo   `json:"info"`
	Item     []pmItem `json:"item"`
	Variable []pmVar  `json:"variable,omitempty"`
}
type pmInfo struct {
	Name   string `json:"name"`
	Schema string `json:"schema"`
}
type pmItem struct {
	Name    string     `json:"name"`
	Item    []pmItem   `json:"item,omitempty"`    // folder children
	Request *pmRequest `json:"request,omitempty"` // leaf request
}
type pmRequest struct {
	Method string     `json:"method"`
	Header []pmHeader `json:"header"`
	URL    pmURL      `json:"url"`
	Body   *pmBody    `json:"body,omitempty"`
}
type pmHeader struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}
type pmURL struct {
	Raw string `json:"raw"`
}
type pmBody struct {
	Mode string `json:"mode"`
	Raw  string `json:"raw"`
}
type pmVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

const pmSchema = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"

// Postman builds a Postman v2.1 collection from the given canonical activities (one
// per code — pass the latest successful call for each code). Requests are grouped
// into a folder per service. Secrets appear as {{NAME}} placeholders and are
// declared as collection variables (empty) so the importer fills them — real values
// are never written into a collection.
func Postman(name string, canonical []store.Activity) ([]byte, error) {
	if name == "" {
		name = "Teapot export"
	}
	folders := map[string]*pmItem{} // service -> folder
	order := []string{}             // service order (first-seen)
	secrets := map[string]bool{}

	// deterministic: sort by service then code
	acts := append([]store.Activity(nil), canonical...)
	sort.Slice(acts, func(i, j int) bool {
		if acts[i].Service != acts[j].Service {
			return acts[i].Service < acts[j].Service
		}
		return acts[i].Code < acts[j].Code
	})

	for _, a := range acts {
		req := toRequest(a, secrets)
		svc := a.Service
		if svc == "" {
			svc = "default"
		}
		f, ok := folders[svc]
		if !ok {
			f = &pmItem{Name: svc}
			folders[svc] = f
			order = append(order, svc)
		}
		f.Item = append(f.Item, pmItem{Name: itemName(a), Request: &req})
	}

	col := pmCollection{Info: pmInfo{Name: name, Schema: pmSchema}}
	for _, svc := range order {
		col.Item = append(col.Item, *folders[svc])
	}
	names := make([]string, 0, len(secrets))
	for s := range secrets {
		names = append(names, s)
	}
	sort.Strings(names)
	for _, s := range names {
		col.Variable = append(col.Variable, pmVar{Key: s, Value: ""})
	}
	return json.MarshalIndent(col, "", "  ")
}

func toRequest(a store.Activity, secrets map[string]bool) pmRequest {
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = "GET"
	}
	rawURL := a.URL
	headers := map[string]string{}
	for k, v := range a.ReqHeaders {
		headers[k] = v
	}
	for _, in := range a.Injections {
		secrets[in.Secret] = true
		ph := "{{" + in.Secret + "}}"
		switch strings.ToLower(in.Mode) {
		case "bearer":
			headers["Authorization"] = "Bearer " + ph
		case "basic":
			headers["Authorization"] = "Basic " + ph
		case "header":
			headers[in.Key] = ph
		case "query":
			sep := "?"
			if strings.Contains(rawURL, "?") {
				sep = "&"
			}
			rawURL += sep + in.Key + "=" + ph
		}
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	hdr := make([]pmHeader, 0, len(keys))
	for _, k := range keys {
		hdr = append(hdr, pmHeader{Key: k, Value: headers[k]})
	}
	req := pmRequest{Method: method, Header: hdr, URL: pmURL{Raw: rawURL}}
	if a.ReqBody != "" {
		req.Body = &pmBody{Mode: "raw", Raw: a.ReqBody}
	}
	return req
}

func itemName(a store.Activity) string {
	if a.Code != "" {
		return a.Code
	}
	return a.Method + " " + a.URL
}
