package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/planimpact"
)

const ProtocolVersion = "2024-11-05"

// ToolNames lists the canonical MCP tool names exposed by ithildin.
var ToolNames = []string{
	"ithildin_summary",
	"ithildin_search",
	"ithildin_get_entity",
	"ithildin_trace",
	"ithildin_impact",
	"ithildin_spofs",
	"ithildin_drift",
	"ithildin_preflight",
	"ithildin_plan_impact",
}

// Server serves JSON-RPC 2.0 MCP requests over line-delimited stdio.
type Server struct {
	version string
	loadFn  func() (*graph.MergedGraph, error)
}

// NewServer constructs an MCP server backed by a fixed graph snapshot.
func NewServer(version string, g *graph.MergedGraph) *Server {
	return &Server{
		version: version,
		loadFn:  func() (*graph.MergedGraph, error) { return g, nil },
	}
}

// NewServerWithLoader constructs an MCP server that reloads the graph before each tool/resource read,
// so edits to .ithildin/intent/ or fresh `ithildin discover` snapshots take effect without restarting MCP.
func NewServerWithLoader(version string, loadFn func() (*graph.MergedGraph, error)) *Server {
	return &Server{version: version, loadFn: loadFn}
}

type nullableID struct {
	present bool
	raw     json.RawMessage
}

func (n *nullableID) UnmarshalJSON(data []byte) error {
	n.present = true
	n.raw = append(n.raw[:0], data...)
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      nullableID      `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Serve runs the JSON-RPC loop reading from in and writing responses to out until EOF.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp := s.handle(req)
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handle(req rpcRequest) *rpcResponse {
	// Per JSON-RPC 2.0, notifications omit "id" and MUST NOT receive a response.
	if !req.ID.present {
		return nil
	}
	id := req.ID.raw

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"serverInfo": map[string]string{
					"name":    "ithildin",
					"version": s.version,
				},
				"capabilities": map[string]any{
					"tools":     map[string]any{},
					"resources": map[string]any{},
				},
			},
		}

	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{}}

	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{"tools": toolDefinitions()},
		}

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		result := s.callTool(params.Name, params.Arguments)
		return &rpcResponse{JSONRPC: "2.0", ID: id, Result: result}

	case "resources/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"resources": []map[string]string{
					{"uri": "ithildin://summary", "name": "Topology Summary", "mimeType": "application/json"},
					{"uri": "ithildin://graph.json", "name": "Merged Architecture Graph", "mimeType": "application/json"},
				},
			},
		}

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		g, err := s.loadFn()
		if err != nil {
			return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32603, Message: "failed to load architecture graph: " + err.Error()}}
		}
		var payload any
		switch params.URI {
		case "ithildin://summary":
			payload = g.Summary()
		case "ithildin://graph.json":
			payload = map[string]any{
				"entities":   g.SortedEntities(),
				"edges":      g.Edges,
				"drift":      g.Drift,
				"guardrails": g.Guardrails,
				"runbooks":   g.Runbooks,
			}
		default:
			return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32002, Message: "resource not found: " + params.URI}}
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"contents": []map[string]string{
					{"uri": params.URI, "mimeType": "application/json", "text": string(raw)},
				},
			},
		}

	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) callTool(name string, args map[string]any) map[string]any {
	strArg := func(key string) string {
		if args == nil {
			return ""
		}
		if v, ok := args[key].(string); ok {
			return v
		}
		return ""
	}
	intArg := func(key string, def int) (int, error) {
		if args == nil {
			return def, nil
		}
		raw, exists := args[key]
		if !exists || raw == nil {
			return def, nil
		}
		v, ok := raw.(float64)
		if !ok || v != float64(int(v)) {
			return 0, fmt.Errorf("argument '%s' must be an integer", key)
		}
		return int(v), nil
	}

	okJSON := func(v any) map[string]any {
		raw, _ := json.MarshalIndent(v, "", "  ")
		return map[string]any{
			"content": []map[string]string{{"type": "text", "text": string(raw)}},
			"isError": false,
		}
	}
	errText := func(msg string) map[string]any {
		return map[string]any{
			"content": []map[string]string{{"type": "text", "text": msg}},
			"isError": true,
		}
	}

	g, err := s.loadFn()
	if err != nil {
		return errText("failed to load architecture graph: " + err.Error())
	}

	switch name {
	case "ithildin_summary":
		return okJSON(g.Summary())

	case "ithildin_search":
		res := g.Search(graph.SearchOpts{
			Kind:   strArg("kind"),
			Layer:  strArg("layer"),
			Tag:    strArg("tag"),
			Status: strArg("status"),
			Query:  strArg("query"),
		})
		return okJSON(res)

	case "ithildin_get_entity":
		id := strArg("id")
		if id == "" {
			return errText("required argument 'id' is missing")
		}
		depth, err := intArg("depth", 1)
		if err != nil {
			return errText(err.Error())
		}
		view, err := g.GetNeighborhoodDirected(id, depth, strArg("direction"))
		if err != nil {
			return errText(err.Error())
		}
		return okJSON(view)

	case "ithildin_trace":
		from := strArg("from")
		to := strArg("to")
		if from == "" || to == "" {
			return errText("required arguments 'from' and 'to' are missing")
		}
		maxDepth, err := intArg("max_depth", 8)
		if err != nil {
			return errText(err.Error())
		}
		paths, err := g.TracePaths(from, to, maxDepth)
		if err != nil {
			return errText(err.Error())
		}
		return okJSON(map[string]any{"from": from, "to": to, "paths": paths})

	case "ithildin_impact":
		id := strArg("id")
		if id == "" {
			return errText("required argument 'id' is missing")
		}
		action := strArg("action")
		if action == "" {
			action = "failure"
		}
		rep, err := g.AnalyzeImpact(id, action)
		if err != nil {
			return errText(err.Error())
		}
		return okJSON(rep)

	case "ithildin_spofs":
		includeAll := false
		if args != nil {
			if v, ok := args["include_all"].(bool); ok {
				includeAll = v
			}
		}
		return okJSON(g.FindSPOFsWithOptions(graph.SPOFOptions{IncludeAll: includeAll}))

	case "ithildin_drift":
		return okJSON(map[string]any{"count": len(g.Drift), "findings": g.Drift})

	case "ithildin_preflight":
		id := strArg("id")
		action := strArg("action")
		if id == "" || action == "" {
			return errText("required arguments 'id' and 'action' are missing")
		}
		rep, err := g.EvaluatePreflight(id, action)
		if err != nil {
			return errText(err.Error())
		}
		return okJSON(rep)

	case "ithildin_plan_impact":
		planPath := strArg("plan_path")
		planJSON := strArg("plan_json")
		if planPath == "" && planJSON == "" {
			return errText("either 'plan_path' or 'plan_json' argument is required")
		}
		var raw []byte
		if planJSON != "" {
			raw = []byte(planJSON)
		} else {
			var err error
			raw, err = os.ReadFile(planPath)
			if err != nil {
				return errText("failed to read plan_path: " + err.Error())
			}
		}
		rep, err := planimpact.AnalyzeTerraformPlan(g, raw)
		if err != nil {
			return errText(err.Error())
		}
		return okJSON(rep)

	default:
		return errText(fmt.Sprintf("unknown tool %q", name))
	}
}

func toolDefinitions() []toolDef {
	return []toolDef{
		{
			Name:        "ithildin_summary",
			Description: "Return a compact, token-efficient summary of the entire cross-layer topology, clusters, drift counts, and top SPOFs.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "ithildin_search",
			Description: "Search and filter entities by kind, layer, tag, status, or text/IP/domain substring.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":   map[string]any{"type": "string", "description": "Entity kind (host, compute, cluster, workload, storage, database, route, code_unit, etc.)"},
					"layer":  map[string]any{"type": "string", "description": "Logical layer (edge, compute, platform, data, code, ops)"},
					"tag":    map[string]any{"type": "string"},
					"status": map[string]any{"type": "string"},
					"query":  map[string]any{"type": "string", "description": "Substring match against ID, name, description, IP/address, or attributes"},
				},
			},
		},
		{
			Name:        "ithildin_get_entity",
			Description: "Inspect an entity with its N-hop neighbors, relationships, linked guardrails, and runbooks.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":        map[string]any{"type": "string"},
					"depth":     map[string]any{"type": "integer", "minimum": 0, "maximum": 4, "default": 1},
					"direction": map[string]any{"type": "string", "enum": []string{"both", "out", "in"}, "default": "both", "description": "Traversal direction: both, out (downstream deps + parent hosts), or in (upstream consumers)"},
				},
			},
		},
		{
			Name:        "ithildin_trace",
			Description: "Trace shortest cross-layer dependency paths between two entities (e.g., route -> workload -> compute -> host -> code).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"from", "to"},
				"properties": map[string]any{
					"from":      map[string]any{"type": "string"},
					"to":        map[string]any{"type": "string"},
					"max_depth": map[string]any{"type": "integer", "default": 8},
				},
			},
		},
		{
			Name:        "ithildin_impact",
			Description: "Calculate quorum- and HA-aware blast radius for failing, rebooting, draining, or removing an entity.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":     map[string]any{"type": "string"},
					"action": map[string]any{"type": "string", "default": "failure"},
				},
			},
		},
		{
			Name:        "ithildin_spofs",
			Description: "Automatically detect and rank single points of failure (SPOFs) across the architecture graph (filters HA-absorbed members and 1:1 leaf routes unless include_all is true).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"include_all": map[string]any{"type": "boolean", "default": false, "description": "Include HA-absorbed peers, surviving cluster members, and 1:1 leaf route tautologies"},
				},
			},
		},
		{
			Name:        "ithildin_drift",
			Description: "List all drift findings between declared Git intent and cached live observed state.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "ithildin_preflight",
			Description: "Evaluate all executable guardrails and safety checks BEFORE modifying, draining, rebooting, or deleting an entity.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "action"},
				"properties": map[string]any{
					"id":     map[string]any{"type": "string"},
					"action": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "ithildin_plan_impact",
			Description: "Analyze the cross-layer blast radius and guardrails for every destructive or modifying change in a Terraform/OpenTofu JSON plan (`terraform show -json tfplan`).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"plan_path": map[string]any{"type": "string", "description": "Path to a Terraform/OpenTofu JSON plan file"},
					"plan_json": map[string]any{"type": "string", "description": "Inline Terraform/OpenTofu JSON plan string"},
				},
			},
		},
	}
}
