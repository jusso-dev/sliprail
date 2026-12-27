package k8sproxy

import (
	"net/http"
	"net/url"
	"strings"
)

// requestInfo describes a Kubernetes API request in the terms used by Kubernetes RBAC.
type requestInfo struct {
	verb        string
	group       string
	resource    string
	subresource string
	namespace   string
	name        string
	// discovery marks calls kubectl makes on its own to learn what the cluster supports. They are not recorded.
	discovery bool
	path      string
	command   []string // container command for exec and attach
	container string
}

// parseRequest interprets a Kubernetes API path such as /apis/apps/v1/namespaces/web/deployments/api/scale.
func parseRequest(method, path string, query url.Values) requestInfo {
	info := requestInfo{verb: strings.ToLower(method), path: path}
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })

	switch {
	case len(parts) >= 3 && parts[0] == "api":
		parts = parts[2:]
	case len(parts) >= 4 && parts[0] == "apis":
		info.group = parts[1]
		parts = parts[3:]
	default:
		info.discovery = (method == http.MethodGet || method == http.MethodHead) && isDiscoveryPath(parts)
		return info
	}

	watch := query.Get("watch") == "true" || query.Get("watch") == "1"
	if parts[0] == "watch" { // deprecated /watch/ prefix, still served
		watch = true
		parts = parts[1:]
	}
	if len(parts) >= 3 && parts[0] == "namespaces" && parts[2] != "status" && parts[2] != "finalize" {
		info.namespace = parts[1]
		parts = parts[2:]
	}
	if len(parts) > 0 {
		info.resource = parts[0]
	}
	if len(parts) > 1 {
		info.name = parts[1]
	}
	if len(parts) > 2 {
		info.subresource = parts[2]
	}
	if info.subresource == "exec" || info.subresource == "attach" {
		info.command, info.container = query["command"], query.Get("container")
	}

	switch method {
	case http.MethodGet, http.MethodHead:
		switch {
		case watch:
			info.verb = "watch"
		case info.name == "":
			info.verb = "list"
		default:
			info.verb = "get"
		}
	case http.MethodPost:
		info.verb = "create"
	case http.MethodPut:
		info.verb = "update"
	case http.MethodPatch:
		info.verb = "patch"
	case http.MethodDelete:
		info.verb = "delete"
		if info.name == "" {
			info.verb = "deletecollection"
		}
	}
	return info
}

// isDiscoveryPath recognises the few paths that describe the API or its health. Anything else outside
// the resource API, such as /logs or /debug/pprof, can expose sensitive data and is recorded.
func isDiscoveryPath(parts []string) bool {
	if len(parts) == 0 {
		return true
	}
	switch parts[0] {
	case "api", "apis", "openapi", "version", "healthz", "livez", "readyz":
		return true
	}
	return false
}

// String renders the request the way an operator would describe it, for the session's command log.
func (i requestInfo) String() string {
	if i.resource == "" {
		return i.verb + " " + i.path
	}
	var b strings.Builder
	verb, subresource := i.verb, i.subresource
	if i.isExec() { // the HTTP verb depends on kubectl's version and means nothing to a reader
		verb, subresource = i.subresource, ""
	}
	b.WriteString(verb + " " + i.resource)
	if i.group != "" {
		b.WriteString("." + i.group)
	}
	if i.name != "" {
		b.WriteString("/" + i.name)
	}
	if subresource != "" {
		b.WriteString(" (" + subresource + ")")
	}
	if i.namespace != "" {
		b.WriteString(" -n " + i.namespace)
	}
	if i.container != "" {
		b.WriteString(" -c " + i.container)
	}
	if len(i.command) > 0 {
		b.WriteString(" -- " + strings.Join(i.command, " "))
	}
	return b.String()
}

func (i requestInfo) readOnly() bool {
	return i.verb == "get" || i.verb == "list" || i.verb == "watch"
}

// blockReason explains why a request is refused whatever the cluster's own RBAC allows.
func (i requestInfo) blockReason(allowExec bool) string {
	if i.resource == "serviceaccounts" && i.subresource == "token" {
		return "creating service account tokens is blocked because they would outlive this grant"
	}
	if allowExec {
		return ""
	}
	switch i.subresource {
	case "portforward", "proxy":
		return "port forwarding and proxying are blocked because Sliprail cannot record the traffic"
	}
	return ""
}

func (i requestInfo) isExec() bool {
	return i.resource == "pods" && (i.subresource == "exec" || i.subresource == "attach")
}

// alertReason returns why a permitted request deserves a reviewer's attention, or "".
func (i requestInfo) alertReason() string {
	switch {
	case i.subresource == "exec" || i.subresource == "attach":
		return "Unrecorded shell access to a container"
	case i.subresource == "portforward" || i.subresource == "proxy":
		return "Unrecorded network access through the cluster"
	case i.resource == "secrets":
		return "Access to Kubernetes secrets"
	case i.group == "rbac.authorization.k8s.io" && !i.readOnly():
		return "Change to cluster permissions"
	case i.group == "certificates.k8s.io" && !i.readOnly():
		return "Change to cluster certificates"
	case strings.HasSuffix(i.resource, "webhookconfigurations") && !i.readOnly():
		return "Change to cluster admission controls"
	case i.resource == "":
		return "Access to the API server outside its resource API"
	case i.verb == "deletecollection":
		return "Bulk delete"
	case i.verb == "delete" && (i.resource == "namespaces" || i.resource == "nodes" || i.resource == "persistentvolumes"):
		return "Delete of a cluster-wide resource"
	}
	return ""
}
